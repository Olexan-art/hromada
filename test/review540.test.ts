// 5.4: a guest that lost the founder's answer comes back under hideIdentity and through a relay; callAny without a
// second member after a dropped connection; the clocks of a connection.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, hkdfSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { createMesh, decodeInvite, joinMesh, type Mesh } from "../src/mesh.js";
import { PeerNode } from "../src/index.js";
import { relayDial, relayRoom, startRelay } from "../src/relay.js";
import { ERROR_HINTS } from "../src/proto.js";
import { b64url, canonicalJson, utf8 } from "../src/util.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-540-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const key = () => b64url(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));

/** The guest identity joinMesh makes from an invite: the same credential, and its pre-shared key (hideIdentity). */
async function guest(t: { after: (f: () => unknown) => void }, inv: string) {
  const x = decodeInvite(inv), dev = b64url(ed25519.getPublicKey(x.seed)), owner = createHash("sha256").update("pvm-invite:" + dev).digest("hex").slice(0, 32);
  const gk = new Uint8Array(hkdfSync("sha256", x.seed, Buffer.alloc(0), "hromada invite psk", 32));
  const g = new PeerNode({ self: () => ({ cred: b64url(utf8(canonicalJson({ v: 2, owner, dev, kem: b64url(new Uint8Array(32)), name: "~invite", exp: x.exp }))), csig: b64url(x.csig), devSeed: x.seed }), issuers: [x.issuer], discoveryPort: 0, privateBeacon: true, privateHello: true, psk: { mine: () => gk, keys: () => [gk] } });
  t.after(() => g.stop()); await g.start();
  return { g, dev };
}

test("hideIdentity: a guest that lost its answer connects again with the invite's key and gets the same answer", async (t) => {
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", hideIdentity: true, ...fast }); t.after(() => A.stop());
  const inv = A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), k = key();
  const { g } = await guest(t, inv);
  assert.ok(await g.connect("127.0.0.1", A.port), "the first connection");
  const first = (await g.call(A.dev, "pvm-enroll", { dev: k, name: "box" })) as { cred: string };
  await g.stop();
  const { g: g2 } = await guest(t, inv);
  assert.ok(await g2.connect("127.0.0.1", A.port), "the invite's key is still taken in the minute after the enrolment");
  const again = (await g2.call(A.dev, "pvm-enroll", { dev: k, name: "box" })) as { cred: string };
  assert.equal(again.cred, first.cred);
});

test("relay only: a guest that lost its answer meets the founder in the relay room again", async (t) => {
  const relay = await startRelay(); t.after(() => relay.close());
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast, relay: { host: "127.0.0.1", port: relay.port } }); t.after(() => A.stop());
  const inv = A.createInvite({ addrs: [] }), k = key();
  const { g, dev } = await guest(t, inv);
  assert.ok(await relayDial(g, "127.0.0.1", relay.port, relayRoom(dev, A.dev, ""), 10_000), "through the relay");
  const first = (await g.call(A.dev, "pvm-enroll", { dev: k, name: "box" })) as { cred: string };
  await g.stop();
  const { g: g2 } = await guest(t, inv);
  assert.ok(await relayDial(g2, "127.0.0.1", relay.port, relayRoom(dev, A.dev, ""), 10_000), "the founder waits in the room again");
  const again = (await g2.call(A.dev, "pvm-enroll", { dev: k, name: "box" })) as { cred: string };
  assert.equal(again.cred, first.cred);
});

test("a join through a relay only, under hideIdentity, end to end", async (t) => {
  const relay = await startRelay(); t.after(() => relay.close());
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", hideIdentity: true, ...fast, relay: { host: "127.0.0.1", port: relay.port } }); t.after(() => A.stop());
  const B = await joinMesh(A.createInvite({ addrs: [] }), { dir: join(d, "b"), name: "away", ...fast, relay: { host: "127.0.0.1", port: relay.port }, timeoutMs: 20_000 }); t.after(() => B.stop());
  assert.ok(await until(() => A.members().some((m) => m.dev === B.dev), 15_000));
});

test("callAny({ retryOnGone: false }): a member that drops during the call is not followed by a second one", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop().catch(() => {}); });
  const A = await createMesh({ dir: join(d, "a"), ...fast }); ms.push(A);
  let ranOnW2 = 0, startedOnW1 = 0;
  const W1 = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "w1"), name: "w1", caps: ["pay"], ...fast }); ms.push(W1);
  const W2 = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "w2"), name: "w2", caps: ["pay"], ...fast }); ms.push(W2);
  // w1 takes the call, then its process ends before it answers
  W1.serve("charge", () => true, () => { startedOnW1++; setTimeout(() => void W1.stop(), 20); return new Promise(() => {}); });
  W2.serve("charge", () => true, () => { ranOnW2++; return "ok"; });
  assert.ok(await until(() => A.members().filter((m) => m.caps.includes("pay")).length === 2));
  let gone: unknown = null;
  for (let i = 0; i < 40 && !startedOnW1; i++) {
    const before = ranOnW2;
    try { await A.callAny({ cap: "pay" }, "charge", null, { timeoutMs: 5000, retryOnGone: false, retryOnTimeout: false }); } catch (e) { gone = e; assert.equal(ranOnW2, before, "not run on w2 as well"); }
  }
  assert.equal(startedOnW1, 1, "the call reached w1");
  assert.equal((gone as { code?: string })?.code, "gone");
});

test("callAny: by default a member that drops is followed by the next one (at least once)", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop().catch(() => {}); });
  const A = await createMesh({ dir: join(d, "a"), ...fast }); ms.push(A);
  let ranOnW2 = 0, startedOnW1 = 0;
  const W1 = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "w1"), name: "w1", caps: ["pay"], ...fast }); ms.push(W1);
  const W2 = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "w2"), name: "w2", caps: ["pay"], ...fast }); ms.push(W2);
  W1.serve("charge", () => true, () => { startedOnW1++; setTimeout(() => void W1.stop(), 20); return new Promise(() => {}); });
  W2.serve("charge", () => true, () => { ranOnW2++; return "ok"; });
  assert.ok(await until(() => A.members().filter((m) => m.caps.includes("pay")).length === 2));
  for (let i = 0; i < 40 && !startedOnW1; i++) assert.equal(await A.callAny({ cap: "pay" }, "charge", null, { timeoutMs: 5000 }), "ok");
  assert.equal(startedOnW1, 1);
  assert.ok(ranOnW2 >= 1, "the call that reached w1 was answered by w2");
});

test("key_limit has a hint", () => {
  assert.match(ERROR_HINTS.key_limit ?? "", /rk1/);
});
