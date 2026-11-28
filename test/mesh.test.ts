// 4.3: hromada/mesh - a mesh in three lines: found, invite, join; names and caps; a relay; revocation.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInviteOffline, createMesh, decodeInvite, joinMesh, parseTtl, type Mesh } from "../src/mesh.js";
import { PeerNode, startRelay } from "../src/index.js";
import { b64url, canonicalJson, utf8 } from "../src/util.js";
import { ed25519 } from "@noble/curves/ed25519.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "pv-mesh-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const stopAll = (ms: Mesh[]) => async () => { for (const m of ms) await m.stop(); };

test("found, invite, join: one short string, a credential for the joiner's own key, both see each other by name", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "laptop", ...fast }); ms.push(A);
  assert.equal(A.isFounder, true);
  const inv = A.createInvite({ ttl: "10m", role: "worker", addrs: [`127.0.0.1:${A.port}`] });
  assert.ok(inv.startsWith("hromada://") && inv.length < 320, `short: ${inv.length}`);
  assert.deepEqual(decodeInvite("pvlink://" + inv.slice("hromada://".length)).exp, decodeInvite(inv).exp, "a 4.3 invite (pvlink://) is read too");
  const B = await joinMesh(inv, { dir: join(d, "b"), name: "gpu-box", caps: ["gpu"], ...fast }); ms.push(B);
  assert.equal(B.isFounder, false); assert.equal(B.role, "worker"); assert.equal(B.id, A.id);
  assert.ok(await until(() => A.members().some((m) => m.name === "gpu-box" && m.caps.includes("gpu") && m.role === "worker")));
  assert.ok(await until(() => B.members().some((m) => m.name === "laptop")));
  if (process.platform !== "win32") assert.equal(statSync(join(d, "b", "mesh.json")).mode & 0o077, 0, "the keys are readable by this user only");
  // the invite is used: a second device cannot join with it
  await assert.rejects(joinMesh(inv, { dir: join(d, "c"), ...fast, timeoutMs: 3000 }));
  // and the guest identity itself is refused now
  const x = decodeInvite(inv), dev = b64url(ed25519.getPublicKey(x.seed));
  const g = new PeerNode({ self: () => ({ cred: b64url(utf8(canonicalJson({ v: 2, owner: "", dev, kem: b64url(new Uint8Array(32)), name: "~invite", exp: x.exp }))), csig: b64url(x.csig), devSeed: x.seed }), issuers: [x.issuer], discoveryPort: 0 });
  t.after(() => g.stop());
  await g.start();
  assert.equal(await g.connect("127.0.0.1", A.port), null);
});

test("an expired invite is refused before anything is dialled; ttl strings", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), ...fast }); ms.push(A);
  const inv = A.createInvite({ ttl: 1000, addrs: [`127.0.0.1:${A.port}`] });
  await new Promise((r) => setTimeout(r, 2100));
  await assert.rejects(joinMesh(inv, { dir: join(d, "b"), ...fast }), /expired/);
  assert.deepEqual([parseTtl("10m"), parseTtl("2h"), parseTtl("30s"), parseTtl(500)], [600_000, 7_200_000, 30_000, 500]);
  assert.throws(() => parseTtl("soon"));
  assert.throws(() => decodeInvite("hromada://AAAA"));
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b2"), ...fast }); ms.push(B);
  assert.throws(() => B.createInvite(), /founded/);
});

test("both restart from their folders: the same port, the same mesh, connected again with no invite", async (t) => {
  const d = tmp(t);
  let A = await createMesh({ dir: join(d, "a"), name: "laptop", ...fast });
  let B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "box", ...fast });
  const port = A.port, id = A.id;
  await B.stop(); await A.stop();
  A = await createMesh({ dir: join(d, "a"), ...fast });
  B = await createMesh({ dir: join(d, "b"), ...fast });
  t.after(stopAll([A, B]));
  assert.equal(A.port, port); assert.equal(B.id, id); assert.equal(A.name, "laptop");
  assert.ok(await until(() => B.members().some((m) => m.name === "laptop") && A.members().some((m) => m.name === "box")));
});

test("callAny by cap: the least busy member; one that hangs is left for the next; no_peer when none has it", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), ...fast }); ms.push(A);
  const W1 = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "w1"), name: "w1", caps: ["gpu"], ...fast }); ms.push(W1);
  const W2 = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "w2"), name: "w2", caps: ["gpu", "ollama"], ...fast }); ms.push(W2);
  W1.serve("infer", () => true, () => new Promise(() => {})); // hangs
  W2.serve("infer", () => true, (m, b) => ({ by: "w2", from: m.name, b }));
  assert.ok(await until(() => A.members().filter((m) => m.caps.includes("gpu")).length === 2));
  for (let i = 0; i < 3; i++) assert.equal(((await A.callAny({ cap: "gpu" }, "infer", { i }, { timeoutMs: 300 })) as { by: string }).by, "w2");
  assert.equal(((await A.callAny({ cap: "ollama" }, "infer", 1)) as { by: string }).by, "w2");
  assert.equal(((await A.call("w2", "infer", 2)) as { by: string }).by, "w2");
  await assert.rejects(A.callAny({ cap: "tpu" }, "infer", 1, { waitMs: 100 }), /no_peer|no member/);
  // a member that goes mid-call: the call moves on
  await W2.stop(); ms.splice(ms.indexOf(W2), 1);
  W1.advertise({ caps: ["gpu"] });
  await assert.rejects(A.callAny({ cap: "ollama" }, "infer", 1, { waitMs: 300 }));
});

test("two members that cannot reach each other meet in the relay; the founder revokes one and the other drops it too", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const relay = await startRelay({ host: "127.0.0.1" }); t.after(() => relay.close());
  const r = { relay: { host: "127.0.0.1", port: relay.port }, ...fast };
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...r }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "b", ...r }); ms.push(B);
  const C = await joinMesh(A.createInvite({ addrs: [] }), { dir: join(d, "c"), name: "c", ...r }); ms.push(C); // no extra address (the invite still carries the founder's LAN ones)
  assert.ok(await until(() => C.members().some((m) => m.name === "founder")), "C reached the founder through the relay");
  assert.ok(await until(() => B.members().some((m) => m.name === "c") && C.members().some((m) => m.name === "b"), 10_000), "B and C met in the relay");
  A.revoke(C.dev);
  assert.ok(await until(() => !A.members().some((m) => m.name === "c") && !B.members().some((m) => m.name === "c"), 8000), "C is dropped by the founder and by B");
});

test("an invite made by another process (a CLI) while the mesh is open elsewhere: the open one takes the guest", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "server", ...fast }); ms.push(A);
  const inv = createInviteOffline({ dir: join(d, "a"), addrs: [`127.0.0.1:${A.port}`] });
  const B = await joinMesh(inv, { dir: join(d, "b"), name: "laptop", ...fast }); ms.push(B);
  assert.ok(await until(() => A.members().some((m) => m.name === "laptop")));
  A.advertise({ caps: ["x"] }); // the open mesh saves its state: the used invite does not come back from the folder
  await assert.rejects(joinMesh(inv, { dir: join(d, "c"), ...fast, timeoutMs: 3000 }));
  assert.throws(() => createInviteOffline({ dir: join(d, "b") }), /founded/);
});
