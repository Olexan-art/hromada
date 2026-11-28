// 5.0, second review (an independent read of the first review's fixes): N1-N4, the signed revocation list, invite addresses.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { createMesh, decodeInvite, joinMesh, type Mesh } from "../src/mesh.js";
import { PeerNode, relayDial, relayRoom, startRelay, type Conn } from "../src/index.js";
import { ISSUER_PUB, testDevice } from "../src/testing.js";
import { b64url, canonicalJson, utf8 } from "../src/util.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-rev2-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const stopAll = (ms: Mesh[]) => async () => { for (const m of ms) await m.stop(); };
const st = (m: Mesh) => (m as unknown as { st: { revoked: string[]; groups?: Record<string, string[]>; slots?: Array<{ cred: string }> } }).st;
const devOfCred = (cred: string) => (JSON.parse(Buffer.from(cred, "base64url").toString()) as { dev: string }).dev;

/** A node holding an invite's guest identity - what anyone with the invite string can make. */
async function guest(t: { after: (f: () => unknown) => void }, inv: string) {
  const x = decodeInvite(inv), dev = b64url(ed25519.getPublicKey(x.seed)), owner = createHash("sha256").update("pvm-invite:" + dev).digest("hex").slice(0, 32);
  const g = new PeerNode({ self: () => ({ cred: b64url(utf8(canonicalJson({ v: 2, owner, dev, kem: b64url(new Uint8Array(32)), name: "~invite", exp: x.exp }))), csig: b64url(x.csig), devSeed: x.seed }), issuers: [x.issuer], discoveryPort: 0 });
  t.after(() => g.stop()); await g.start();
  return g;
}

test("N1: a leaked invite cannot put another member's or the founder's identities in its group (revoking it would revoke them)", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const S = await createMesh({ dir: join(d, "s"), name: "server", ...fast }); ms.push(S);
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  const victimSlot = devOfCred(st(L).slots![0]!.cred), founderSlot = devOfCred(st(S).slots![0]!.cred);
  const g = await guest(t, S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }));
  assert.ok(await g.connect("127.0.0.1", S.port));
  const attacker = b64url(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));
  await g.call(S.dev, "pvm-enroll", { dev: attacker, name: "evil", more: [victimSlot, founderSlot] });
  assert.deepEqual(st(S).groups![attacker], [], "neither slot was taken into the attacker's group");
  await S.revoke(attacker);
  assert.equal(st(S).revoked.includes(victimSlot) || st(S).revoked.includes(founderSlot), false);
  const L2 = await createMesh({ dir: join(d, "l"), slot: "auto", ...fast }); ms.push(L2);
  assert.ok(await until(() => S.members().some((m) => m.dev === L2.dev)), "the victim's second identity still connects");
});

test("N2: a restricted peer's binary frames do not reach a layer (blockFrame)", async (t) => {
  const a = testDevice("layer"), b = testDevice("guest");
  const got: number[] = [];
  class Layer extends PeerNode { protected override blockFrame(_c: Conn, tag: number) { got.push(tag); } }
  const A = new Layer({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0, restrict: (p) => (p.dev === b.dev ? [] : null) });
  const B = new PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0 });
  t.after(async () => { await A.stop(); await B.stop(); });
  await A.start(); await B.start();
  assert.ok(await B.connect("127.0.0.1", A.port));
  const c = (B as unknown as { byDev: Map<string, Conn> }).byDev.get(a.dev)!;
  c.sendBin(7, 1, { codec: 0, payload: Buffer.from("x") });
  await new Promise((r) => setTimeout(r, 300));
  assert.deepEqual(got, []);
  assert.equal(A.peers().length, 1, "the frame is dropped, the connection stays (a guest may still enrol)");
});

test("N3: revoke by name follows the credential's name, not an advertised one; the device is cut off at once", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const slow = { discoveryPort: 0 }; // default timings: the heartbeat is 15 s, so a cut within 1 s is not the heartbeat's
  const S = await createMesh({ dir: join(d, "s"), name: "server", ...slow }); ms.push(S);
  // mallory first: a lookup by advertised name would find mallory before the real laptop
  const M = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "m"), name: "mallory", ...slow }); ms.push(M);
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...slow }); ms.push(L);
  M.advertise({ name: "laptop" });
  assert.ok(await until(() => S.members().filter((m) => m.name === "laptop").length === 2), "both say laptop");
  await S.revoke("laptop");
  assert.ok(await until(() => !S.node.peers().some((p) => p.dev === L.dev), 1000), "the real laptop is cut off within a second");
  assert.ok(S.node.peers().some((p) => p.dev === M.dev), "mallory, who only advertised the name, stays");
  assert.ok(st(S).revoked.includes(L.dev) && !st(S).revoked.includes(M.dev));
});

test("N4: a duplicate connection that loses the tie ends without ending the streams of the one kept", async (t) => {
  const relay = await startRelay({ host: "127.0.0.1" }); t.after(() => relay.close());
  const a = testDevice("a"), b = testDevice("b");
  const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const B = new PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0 });
  t.after(async () => { await A.stop(); await B.stop(); });
  await A.start(); await B.start();
  assert.ok(await B.connect("127.0.0.1", A.port), "direct first");
  const got: Buffer[] = [];
  let ended = false;
  A.onStream("keep", (_p, s) => { s.on("data", (x: Buffer) => got.push(x)); s.on("end", () => { ended = true; }); });
  const s = B.openStream(a.dev, "keep"); s.write(Buffer.from("one"));
  assert.ok(await until(() => got.length === 1));
  // a relayed connection now: it ranks below the direct one and is closed as a duplicate on both sides
  const room = relayRoom(a.dev, b.dev);
  await Promise.all([relayDial(A, "127.0.0.1", relay.port, room, 5000), relayDial(B, "127.0.0.1", relay.port, room, 5000)]);
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(ended, false, "the stream on the direct connection is still open");
  s.write(Buffer.from("two"));
  assert.ok(await until(() => got.length === 2), "and still carries data");
});

test("signed revocations travel member to member: a member that never meets the founder again refuses the device", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "b", ...fast }); ms.push(B);
  const X = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "x"), name: "stolen", ...fast }); ms.push(X);
  let D = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "d"), name: "d", ...fast });
  await D.stop(); // D is away while the founder revokes
  await A.revoke("stolen");
  assert.ok(await until(() => st(B).revoked.includes(X.dev), 15_000), "B heard it from the founder");
  await A.stop(); ms.splice(ms.indexOf(A), 1);
  // D comes back and meets only B
  D = await createMesh({ dir: join(d, "d"), ...fast }); ms.push(D);
  assert.ok(await D.node.connect("127.0.0.1", B.port));
  assert.ok(await until(() => st(D).revoked.includes(X.dev), 15_000), "D learned the founder's signed list from B");
  await X.node.connect("127.0.0.1", D.port);
  // 5.3.3: waited for, not slept on (a loaded machine was still in the handshake after 300 ms)
  assert.ok(await until(() => D.node.refused.includes("revoked"), 15_000), `D refused: ${D.node.refused.join()}`);
  assert.equal(D.node.peers().some((p) => p.dev === X.dev), false, "and refuses the revoked device");
  // a list a member signed itself is not taken
  const fake = utf8(canonicalJson({ v: 1, mesh: D.id, seq: 99, revoked: [B.dev] }));
  const bSeed = Buffer.from((JSON.parse(readFileSync(join(d, "b", "mesh.json"), "utf8")) as { devSeed: string }).devSeed, "base64url");
  B.node.sendMsg(D.dev, "pvm-ad", { n: "b", c: [], k: [], rl: { b: b64url(fake), s: b64url(ed25519.sign(fake, bSeed)) } });
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(st(D).revoked.includes(B.dev), false, "a member cannot forge the founder's list");
});

test("an invite address that is not IPv4:port is an error, not silently dropped", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), ...fast }); ms.push(A);
  for (const a of ["myhost.example.com:41818", "[::1]:41818", "1.2.3.4:70000", "300.1.1.1:80"]) assert.throws(() => A.createInvite({ addrs: [a] }), /bad_addr|IPv4/, a);
  assert.ok(A.createInvite({ addrs: ["203.0.113.5:41818"] }).startsWith("hromada://"));
});

test("N4 in files: a file going over a relay when the direct connection takes over ends at once, not after its 30 s timeout", async (t) => {
  const relay = await startRelay({ host: "127.0.0.1" }); t.after(() => relay.close());
  const d = tmp(t), src = join(d, "big.bin");
  const { writeFileSync } = await import("node:fs");
  writeFileSync(src, Buffer.alloc(300 * 1024 * 1024, 1));
  const a = testDevice("a"), b = testDevice("b");
  const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const B = new PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0, onFileOffer: () => join(d, "got.bin") });
  t.after(async () => { await A.stop(); await B.stop(); });
  await A.start(); await B.start();
  const room = relayRoom(a.dev, b.dev);
  await Promise.all([relayDial(A, "127.0.0.1", relay.port, room, 5000), relayDial(B, "127.0.0.1", relay.port, room, 5000)]);
  assert.equal(A.links()[0]?.link, "relay");
  const t0 = Date.now(), sending = A.sendFile(b.dev, src, { sha256: "0".repeat(64) });
  await new Promise((r) => setTimeout(r, 150));
  await A.connect("127.0.0.1", B.port); // the direct connection replaces the relayed one mid-transfer
  const r = await sending;
  assert.equal(r.ok, false);
  assert.ok(Date.now() - t0 < 10_000, `ended after ${Date.now() - t0} ms`);
});
