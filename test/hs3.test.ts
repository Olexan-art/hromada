// 5.1 (hs3): the private hello with a pre-shared key (Noise XXpsk0) - an active prober learns nothing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PeerNode, type Wire } from "../src/index.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 3000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const K1 = new Uint8Array(32).fill(7), K2 = new Uint8Array(32).fill(9);
const node = (name: string, psk?: { key: Uint8Array | null; required?: boolean }) => {
  const d = testDevice(name);
  return { d, n: new PeerNode({ self: () => d, issuers: [ISSUER_PUB], discoveryPort: 0, ...(psk ? { psk: { mine: () => psk.key, keys: () => (psk.key ? [psk.key] : []), required: psk.required } } : {}) }) };
};
/** Two wires that count what each side writes. */
function counted(): { a: Wire; b: Wire; fromA: Buffer[]; fromB: Buffer[] } {
  const [a, b] = memoryPair(), fromA: Buffer[] = [], fromB: Buffer[] = [];
  const wa = a.write.bind(a), wb = b.write.bind(b);
  a.write = (x: Uint8Array) => { fromA.push(Buffer.from(x)); return wa(x); };
  b.write = (x: Uint8Array) => { fromB.push(Buffer.from(x)); return wb(x); };
  return { a, b, fromA, fromB };
}

test("hs3: two nodes with the same key meet over Noise XXpsk0", async (t) => {
  const A = node("a", { key: K1, required: true }), B = node("b", { key: K1, required: true });
  t.after(async () => { await A.n.stop(); await B.n.stop(); });
  const [wa, wb] = memoryPair(); A.n.adopt(wa); B.n.adopt(wb);
  assert.ok(await until(() => A.n.peers().length === 1 && B.n.peers().length === 1));
  assert.ok(A.n.protoOf(B.d.dev).includes("hs3"));
});

test("hs3: a prober without the key, or with another key, gets nothing of the node - in either handshake role", async () => {
  for (let round = 0; round < 12; round++) {
    const honest = node("honest", { key: K1, required: true }), prober = node("prober", round % 2 ? { key: K2 } : undefined);
    const w = counted();
    honest.n.adopt(w.a); prober.n.adopt(w.b);
    await new Promise((r) => setTimeout(r, 150));
    assert.equal(honest.n.peers().length + prober.n.peers().length, 0, "nobody connected");
    const sent = Buffer.concat(w.fromA), credential = Buffer.from(honest.d.cred);
    assert.equal(sent.includes(credential), false, "the credential never left in the clear");
    // the honest node wrote its private hello and, at most, Noise message 1 (an ephemeral key and a tag): no message 2
    // or 3, which are the ones that carry a credential
    const frames: number[] = []; for (let o = 0; o + 4 <= sent.length; o += 4 + sent.readUInt32BE(o)) frames.push(sent.readUInt32BE(o));
    assert.ok(frames.length <= 2, `round ${round}: ${frames.length} frames`);
    if (frames.length === 2) assert.equal(frames[1], 32 + 16, "only Noise message 1");
    const codes = [...honest.n.refused, ...prober.n.refused];
    assert.ok(codes.some((c) => c === "bad_psk" || c === "old_peer" || c === "bad_proof"), `round ${round}: ${codes}`);
    await honest.n.stop(); await prober.n.stop();
  }
});

test("hs3: without `required` a node still meets one without a key (hs2); with it, it does not", async (t) => {
  const A = node("a", { key: K1 }), B = node("b"), C = node("c", { key: K1, required: true });
  t.after(async () => { await A.n.stop(); await B.n.stop(); await C.n.stop(); });
  const [w1, w2] = memoryPair(); A.n.adopt(w1); B.n.adopt(w2);
  assert.ok(await until(() => A.n.peers().length === 1), "optional key: hs2 with a node that has none");
  assert.equal(A.n.protoOf(B.d.dev).includes("hs3"), false);
  const B2 = node("b2"); t.after(() => B2.n.stop());
  const [w3, w4] = memoryPair(); C.n.adopt(w3); B2.n.adopt(w4);
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(C.n.peers().length, 0, "a required key refuses it");
});

test("hs3 in a mesh (hideIdentity): a member joins with its invite's key, connects with the mesh's, a stranger gets nothing", async (t) => {
  const { mkdtempSync, rmSync } = await import("node:fs"), { tmpdir } = await import("node:os"), { join } = await import("node:path");
  const { createMesh, joinMesh } = await import("../src/mesh.js");
  const d = mkdtempSync(join(tmpdir(), "hr-hs3-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
  const A = await createMesh({ dir: join(d, "a"), name: "founder", hideIdentity: true, ...fast }); t.after(() => A.stop());
  const inv = A.createInvite({ addrs: [`127.0.0.1:${A.port}`] });
  const B = await joinMesh(inv, { dir: join(d, "b"), name: "laptop", ...fast }); t.after(() => B.stop());
  assert.ok(await until(() => A.members().some((m) => m.name === "laptop")), "the member is in");
  assert.ok(A.node.protoOf(B.dev).includes("hs3"), "and talks hs3 (it learned hideIdentity from the founder)");
  // a stranger with a valid-looking node (another issuer) and no key: refused before anything about the founder is sent
  const s = node("stranger"); t.after(() => s.n.stop());
  await s.n.start();
  assert.equal(await s.n.connect("127.0.0.1", A.port), null);
  assert.ok(A.node.refused.includes("old_peer") || A.node.refused.includes("bad_psk"));
});

test("hs3: whichever side the handshake makes the initiator, a guest joins (12 joins), also with an invite made by another process", async (t) => {
  const { mkdtempSync, rmSync } = await import("node:fs"), { tmpdir } = await import("node:os"), { join } = await import("node:path");
  const { createMesh, createInviteOffline, joinMesh } = await import("../src/mesh.js");
  const d = mkdtempSync(join(tmpdir(), "hr-hs3j-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
  const A = await createMesh({ dir: join(d, "a"), name: "founder", hideIdentity: true, ...fast }); t.after(() => A.stop());
  for (let i = 0; i < 12; i++) {
    const inv = i % 3 === 2 ? createInviteOffline({ dir: join(d, "a"), addrs: [`127.0.0.1:${A.port}`] }) : A.createInvite({ addrs: [`127.0.0.1:${A.port}`] });
    const B = await joinMesh(inv, { dir: join(d, "b" + i), name: "m" + i, ...fast, timeoutMs: 8000 }).catch((e) => { throw new Error(`join ${i} (${i % 3 === 2 ? "offline" : "invite"}): ${e.message}; founder refused: ${A.node.refused.join(",")}`); });
    assert.ok(await until(() => A.members().some((m) => m.dev === B.dev)), `join ${i} (${i % 3 === 2 ? "offline invite" : "invite"})`);
    await B.stop();
  }
});
