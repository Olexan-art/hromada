// 5.4.1: joinMesh within timeoutMs, a call whose body cannot be sent, concurrent handlers per peer, the rekey before a
// frame that would take the key past its volume.
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, joinMesh } from "../src/mesh.js";
import { Conn } from "../src/conn.js";
import type { HromadaError } from "../src/proto.js";
import { TestNode as LanNode, type TestOptions as LanOptions } from "./pages.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-541-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };

/** A socket that takes TCP and never says a word. */
async function silent(t: { after: (f: () => unknown) => void }) {
  const held: net.Socket[] = [];
  const srv = net.createServer((s) => { held.push(s); s.on("error", () => {}); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  t.after(() => new Promise<void>((r) => { for (const s of held) s.destroy(); srv.close(() => r()); }));
  return (srv.address() as net.AddressInfo).port;
}

test("joinMesh: timeoutMs bounds the whole join, a first address that takes TCP and says nothing included", async (t) => {
  const d = tmp(t), dead = await silent(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); t.after(() => A.stop());
  const addrs = [`127.0.0.1:${dead}`, `127.0.0.1:${A.port}`];
  const t0 = Date.now();
  await assert.rejects(joinMesh(A.createInvite({ addrs }), { dir: join(d, "b"), name: "b", ...fast, timeoutMs: 300 }));
  assert.ok(Date.now() - t0 < 3000, `gave up after ${Date.now() - t0} ms (it took over 10 s)`);
  // with time enough, the silent address costs its share and the founder is reached at the next one
  const t1 = Date.now();
  const B = await joinMesh(A.createInvite({ addrs }), { dir: join(d, "c"), name: "c", ...fast, timeoutMs: 30_000 }); t.after(() => B.stop());
  assert.ok(Date.now() - t1 < 25_000, `joined in ${Date.now() - t1} ms`);
  // the member then dials the founder at the invite's addresses as a member (the silent one first)
  assert.ok(await until(() => A.members().some((m) => m.dev === B.dev), 20_000));
});

function joined(a: Partial<LanOptions> = {}, b: Partial<LanOptions> = {}) {
  const da = testDevice("a541"), db = testDevice("b541");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, ...b });
  const [wa, wb] = memoryPair();
  A.adopt(wa); B.adopt(wb);
  return { A, B, db };
}

test("call(): a body JSON cannot hold rejects at once and leaves nothing waiting; the next call works", async (t) => {
  const { A, B, db } = joined();
  t.after(async () => { await A.stop(); await B.stop(); });
  B.serve("echo", () => true, (_p, b) => b);
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  const t0 = Date.now();
  await assert.rejects(A.call(db.dev, "echo", { n: 1n }, { timeoutMs: 20_000 }), TypeError);
  assert.ok(Date.now() - t0 < 1000);
  const inner = A as unknown as { calls: Map<string, unknown>; callOn: Map<string, unknown> };
  assert.equal(inner.calls.size, 0, "no call entry left");
  assert.equal(inner.callOn.size, 0);
  assert.deepEqual(await A.call(db.dev, "echo", { n: 1 }), { n: 1 });
});

test("a peer cannot run more than maxConcurrentCalls handlers at once: past it the answer is busy", async (t) => {
  const { A, B, db } = joined({}, { limits: { maxConcurrentCalls: 3 } });
  t.after(async () => { await A.stop(); await B.stop(); });
  const waiting: Array<() => void> = [];
  let started = 0;
  B.serve("slow", () => true, () => { started++; return new Promise<string>((r) => waiting.push(() => r("done"))); });
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  const calls = Array.from({ length: 5 }, () => A.call(db.dev, "slow", null, { timeoutMs: 10_000 }).then((v) => v, (e: HromadaError) => e.code));
  assert.ok(await until(() => started === 3), `started ${started}`);
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(started, 3, "the two past the limit never ran");
  for (const w of waiting.splice(0)) w();
  assert.deepEqual((await Promise.all(calls)).sort(), ["busy", "busy", "done", "done", "done"]);
  // the slots are free again
  const again = A.call(db.dev, "slow", null);
  assert.ok(await until(() => waiting.length === 1)); waiting[0]!();
  assert.equal(await again, "done");
  // the default (64) lets a normal burst through
  const { A: C, B: D, db: dd } = joined();
  t.after(async () => { await C.stop(); await D.stop(); });
  D.serve("quick", () => true, async () => { await new Promise((r) => setTimeout(r, 20)); return 1; });
  assert.ok(await until(() => C.peers().length === 1 && D.peers().length === 1));
  assert.deepEqual(await Promise.all(Array.from({ length: 60 }, () => C.call(dd.dev, "quick"))), new Array(60).fill(1));
});

test("rk1: the key changes before a frame that would take it past its volume, large frames included", async (t) => {
  const saved = Conn.KEY_VOLUME;
  Conn.KEY_VOLUME = 4 * 1024 * 1024;
  const proto = Conn.prototype as unknown as { sealParts: (parts: Uint8Array[]) => void };
  const real = proto.sealParts;
  let most = 0;
  proto.sealParts = function (this: { sentUnderKey: number }, parts: Uint8Array[]) { real.call(this, parts); most = Math.max(most, this.sentUnderKey); };
  t.after(() => { Conn.KEY_VOLUME = saved; proto.sealParts = real; });
  const { A, B, db } = joined();
  try {
    assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
    const big = "x".repeat(1_500_000); // a frame larger than the old fixed margin (1 MiB)
    for (let i = 0; i < 12 && A.peers().length; i++) { A.sendMsg(db.dev, "gm-big", { big }); await new Promise((r) => setTimeout(r, 5)); }
    assert.equal(A.peers().length, 1, "still connected");
    assert.ok(A.stats().rekeys >= 3, `rekeys ${A.stats().rekeys}`);
    assert.ok(most <= Conn.KEY_VOLUME, `${most} bytes under one key, the volume is ${Conn.KEY_VOLUME}`);
  } finally { await A.stop(); await B.stop(); }
});
