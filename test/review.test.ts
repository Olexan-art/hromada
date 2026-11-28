// 3.7: the findings of the outside review, each with its test.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import type { TestOptions as LanOptions } from "./pages.js";
import { TestNode as LanNode } from "./pages.js";
import { ISSUER_PUB, issue, memoryPair, testDevice } from "../src/testing.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64url } from "../src/util.js";

const until = async (f: () => boolean, ms = 3000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 5)); return f(); };
const pair = (a: Partial<LanOptions> = {}, b: Partial<LanOptions> = {}, da = testDevice("a"), db = testDevice("b")) => {
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a }), B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, ...b });
  return { A, B, da, db };
};

test("aead2: current peers seal frames with node:crypto AES-256-GCM; a peer without it gets the JS XChaCha, both work", async (t) => {
  for (const proto of [undefined, ["kdf2", "bin1", "rk1", "file1", "hs2", "ph1"]]) {
    const got: unknown[] = [];
    const { A, B } = pair(proto ? { protocol: proto } : {}, { onPages: async (_p, _c, r) => { got.push(...r); return true; } });
    t.after(async () => { await A.stop(); await B.stop(); });
    const [wa, wb] = memoryPair(); A.adopt(wa); B.adopt(wb);
    assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
    assert.equal(A.protoOf(A.peers()[0].dev).includes("aead2"), !proto);
    for (let i = 0; i < 20; i++) A.sendPages(A.peers()[0].dev, 1, i, [{ i, pad: "x".repeat(5000) }]);
    assert.ok(await until(() => got.length === 20));
  }
});

test("two connections to one peer at once: both sides keep the same one, and the peer stays connected", async (t) => {
  const { A, B } = pair();
  t.after(async () => { await A.stop(); await B.stop(); });
  const [w1, w2] = memoryPair(), [w3, w4] = memoryPair();
  A.adopt(w1); B.adopt(w2); B.adopt(w3); A.adopt(w4);
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(A.peers().length, 1); assert.equal(B.peers().length, 1);
  const got: unknown[] = []; B.handle("gm-x", () => true, (_p, m) => got.push(m.n));
  A.sendMsg(A.peers()[0].dev, "gm-x", { n: 1 });
  assert.ok(await until(() => got.length === 1), "the connection both kept carries messages");
});

test("resume: only the whole prefix the note names is taken (a part longer than its contiguous prefix had holes)", async (t) => {
  const d = mkdtempSync(join(tmpdir(), "pv-rev-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  const data = randomBytes(1024 * 1024), sha = createHash("sha256").update(data).digest("hex");
  writeFileSync(join(d, "src.bin"), data);
  // a part of 3/4 of the file whose note says only the first quarter is whole (the rest had a hole)
  const holed = Buffer.from(data.subarray(0, 768 * 1024)); holed.fill(0, 256 * 1024, 512 * 1024);
  writeFileSync(join(d, "in.bin.part"), holed);
  writeFileSync(join(d, "in.bin.part.json"), JSON.stringify({ sha256: sha, size: data.length, chunk: 64 * 1024, contig: 256 * 1024 }));
  const { A, B } = pair({}, { onFileOffer: () => join(d, "in.bin") });
  await B.start(); await A.start(); t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await A.connect("127.0.0.1", B.port));
  const r = await A.sendFile(A.peers()[0].dev, join(d, "src.bin"), { chunk: 64 * 1024 });
  assert.deepEqual([r.ok, r.resumedFrom], [true, 256 * 1024]);
  assert.ok(readFileSync(join(d, "in.bin")).equals(data));
});

test("a credential that expires during the connection ends it; so does one the application revokes", async (t) => {
  const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
  const short = { ...issue("short@example.test", { dev, kem: b64url(new Uint8Array(32)), name: "short" }, Date.now() + 800), devSeed };
  const revoked = new Set<string>();
  const { A, B } = pair({ timings: { pingMs: 50, silentMs: 2000 } }, { timings: { pingMs: 50, silentMs: 2000 }, isRevoked: (p) => revoked.has(p.dev) }, short as ReturnType<typeof testDevice>);
  t.after(async () => { await A.stop(); await B.stop(); });
  const [wa, wb] = memoryPair(); A.adopt(wa); B.adopt(wb);
  assert.ok(await until(() => B.peers().length === 1));
  assert.ok(await until(() => B.refused.includes("expired"), 3000), "ended when its credential expired");
  const { A: C, B: D, da } = pair({ timings: { pingMs: 50, silentMs: 2000 } }, { timings: { pingMs: 50, silentMs: 2000 }, isRevoked: (p) => revoked.has(p.dev) });
  t.after(async () => { await C.stop(); await D.stop(); });
  const [w1, w2] = memoryPair(); C.adopt(w1); D.adopt(w2);
  assert.ok(await until(() => D.peers().length === 1));
  revoked.add(da.dev);
  assert.ok(await until(() => D.refused.includes("revoked")), "ended when revoked");
});

test("an announcement with a port that is not a port is dropped (it threw inside the UDP handler)", () => {
  const { A } = pair();
  assert.doesNotThrow(() => (A as any).heard(Buffer.from(JSON.stringify({ p: "pv-lan", v: 1, d: "zzzz", port: 70000 })), "127.0.0.1"));
  assert.doesNotThrow(() => (A as any).heard(Buffer.from(JSON.stringify({ p: "pv-lan", v: 1, d: "zzzz", port: -1 })), "127.0.0.1"));
});

test("private hello: someone else's valid credential with the attacker's own key is refused (checked before this side's credential goes out)", async (t) => {
  for (let k = 0; k < 6; k++) { // both roles come up over a few tries (who starts depends on random challenges)
    const real = testDevice("real"), thief = testDevice("thief");
    const forged = { ...real, devSeed: thief.devSeed } as ReturnType<typeof testDevice>;
    const { A, B } = pair({ privateHello: true }, { privateHello: true }, testDevice("honest"), forged);
    t.after(async () => { await A.stop(); await B.stop(); });
    const [wa, wb] = memoryPair(); A.adopt(wa); B.adopt(wb);
    assert.ok(await until(() => A.refused.includes("bad_proof") || A.refused.includes("bad_cred") || B.refused.length > 0));
    assert.equal(A.peers().length, 0);
  }
});

test("reconnect: a peer this node dialled is dialled again when its connection drops, until forgotten", async (t) => {
  const { A, B } = pair({ reconnect: { maxDelayMs: 500 } }, {});
  await B.start(); await A.start(); t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await A.connect("127.0.0.1", B.port));
  const dev = A.peers()[0].dev;
  assert.deepEqual(A.rememberedPeers(), [dev]);
  for (const c of (B as any).conns) c.end("closed"); // the network drops: B is still there
  assert.ok(await until(() => A.peers().length === 0, 2000));
  assert.ok(await until(() => A.peers().length === 1, 4000), "dialled again");
  A.forget(dev);
  for (const c of (B as any).conns) c.end("closed");
  await new Promise((r) => setTimeout(r, 1500));
  assert.equal(A.peers().length, 0, "forgotten: not dialled again");
});
