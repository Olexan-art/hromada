// 5.5 (wave 1): addresses dialled staggered, neighbouring chunks read at once, and drop's backpressure (a receiver slower
// than its sender holds the connection instead of cutting the transfer).
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { createMesh, dialStaggered, joinMesh, type Mesh } from "../src/mesh.js";
import { DROP_READ_GROUP, dropGroups, dropReceive, dropSend, writeAt } from "../src/drop.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-55-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
async function silent(t: { after: (f: () => unknown) => void }) {
  const held: net.Socket[] = [];
  const srv = net.createServer((s) => { held.push(s); s.on("error", () => {}); });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", () => r()));
  t.after(() => new Promise<void>((r) => { for (const s of held) s.destroy(); srv.close(() => r()); }));
  return `127.0.0.1:${(srv.address() as net.AddressInfo).port}`;
}

test("dialStaggered: the next address after a gap or a failure, two at most at once, stops when done or at the deadline", async () => {
  const log: string[] = [];
  let live = 0, most = 0, done = false;
  const dial = (h: string, p: number) => new Promise<null>((r) => {
    log.push(`${h}:${p}`); live++; most = Math.max(most, live);
    const ms = p === 1 ? 5000 : p === 2 ? 50 : 20; // 1 hangs, 2 fails fast, 3 answers
    setTimeout(() => { live--; if (p === 3) done = true; r(null); }, ms);
  });
  const t0 = Date.now();
  await dialStaggered(["h:1", "h:2", "h:1", "h:3", "h:4"], dial, { done: () => done, until: Date.now() + 10_000, gapMs: 100 });
  assert.ok(Date.now() - t0 < 1000, `${Date.now() - t0} ms: the hanging address did not hold the others back`);
  assert.deepEqual(log, ["h:1", "h:2", "h:3"], "each address once, in order, none after done");
  assert.ok(most <= 2, `${most} at once`);
  const t1 = Date.now();
  await dialStaggered(["h:1", "h:1"], dial, { done: () => false, until: Date.now() + 300, gapMs: 100 });
  assert.ok(Date.now() - t1 < 1000, "the deadline ends it");
});

test("joinMesh and a member opening again: a silent first address costs a quarter second, not ten", async (t) => {
  const d = tmp(t), dead = await silent(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const A = await createMesh({ dir: join(d, "a"), name: "home", ...fast }); ms.push(A);
  let t0 = Date.now();
  const B = await joinMesh(A.createInvite({ addrs: [dead, `127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "b", ...fast });
  assert.ok(Date.now() - t0 < 5000, `joined in ${Date.now() - t0} ms`);
  await B.stop();
  const st = JSON.parse(readFileSync(join(d, "b", "mesh.json"), "utf8"));
  st.addrs = { [A.dev]: [dead, `127.0.0.1:${A.port}`] }; writeFileSync(join(d, "b", "mesh.json"), JSON.stringify(st));
  t0 = Date.now();
  const B2 = await createMesh({ dir: join(d, "b"), ...fast }); ms.push(B2);
  assert.ok(await until(() => B2.members().some((m) => m.dev === A.dev), 5000), "met through the second address");
  assert.ok(Date.now() - t0 < 5000, `${Date.now() - t0} ms`);
});

test("dropGroups: neighbouring chunks together, scattered ones alone, a group at most DROP_READ_GROUP", () => {
  const chunks: { off: number; len: number }[] = []; let off = 0;
  for (const len of [100, 200, 300, 400, 500, 600]) { chunks.push({ off, len }); off += len; }
  assert.deepEqual(dropGroups([0, 1, 2, 4, 5], chunks), [[0, 1, 2], [4, 5]]);
  assert.deepEqual(dropGroups([1, 3, 5], chunks), [[1], [3], [5]]);
  assert.deepEqual(dropGroups([], chunks), []);
  const big = Array.from({ length: 10 }, (_, i) => ({ off: i * (DROP_READ_GROUP / 4), len: DROP_READ_GROUP / 4 }));
  assert.deepEqual(dropGroups(big.map((_, i) => i), big).map((g) => g.length), [4, 4, 2]);
});

async function pair(t: { after: (f: () => unknown) => void }, d: string, o: { maxInFlight?: number } = {}) {
  const ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const A = await createMesh({ dir: join(d, "a"), name: "laptop", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "nas", ...fast }); ms.push(B);
  const got: string[] = [];
  dropReceive(B, { into: join(d, "inbox"), ...o, onFile: (e) => got.push(`${e.name}:${e.ok}${e.code ? ":" + e.code : ""}`) });
  assert.ok(await until(() => A.members().some((m) => m.name === "nas")));
  return { A, got };
}

test("dropSend reads neighbouring chunks at once: a whole file in a few reads", async (t) => {
  const d = tmp(t), { A } = await pair(t, d);
  const src = join(d, "v.bin"); writeFileSync(src, randomBytes(12 * 1024 * 1024));
  const probe = await open(src, "r"), proto = Object.getPrototypeOf(probe) as { read: (...a: unknown[]) => Promise<unknown> }; await probe.close();
  const real = proto.read; let reads = 0;
  proto.read = function (this: unknown, ...a: unknown[]) { reads++; return real.apply(this, a); };
  try { await dropSend(A, "nas", src); } finally { proto.read = real; }
  assert.ok(reads <= 8, `${reads} reads for 12 MB (one a chunk was about 190)`);
  assert.deepEqual(readFileSync(join(d, "inbox", "v.bin")), readFileSync(src));
});

test("a receiver slower than its sender holds the connection: the transfer slows down and arrives, it is not cut", async (t) => {
  const d = tmp(t), { A, got } = await pair(t, d, { maxInFlight: 2 * 1024 * 1024 });
  const src = join(d, "v.bin"); writeFileSync(src, randomBytes(16 * 1024 * 1024));
  // the receiver's disk: 4 ms a write
  const probe = await open(src, "r"), proto = Object.getPrototypeOf(probe) as { write: (...a: unknown[]) => Promise<unknown> }; await probe.close();
  const real = proto.write;
  proto.write = async function (this: unknown, ...a: unknown[]) { await new Promise((r) => setTimeout(r, 4)); return real.apply(this, a); };
  try { await dropSend(A, "nas", src, { timeoutMs: 60_000 }); } finally { proto.write = real; }
  assert.deepEqual(readFileSync(join(d, "inbox", "v.bin")), readFileSync(src));
  assert.deepEqual(got, ["v.bin:true"]);
  assert.equal(A.members().length, 1, "the connection stayed up");
});

test("writeAt: a short write goes on from where it stopped; a write that takes nothing is an error", async () => {
  const out = Buffer.alloc(20); let calls = 0;
  const fh = { write: async (b: Buffer, o: number, l: number, p: number) => { calls++; const n = Math.min(l, 3); b.copy(out, p, o, o + n); return { bytesWritten: n }; } };
  await writeAt(fh, Buffer.from("0123456789"), 5);
  assert.equal(out.subarray(5, 15).toString(), "0123456789");
  assert.equal(calls, 4);
  await assert.rejects(writeAt({ write: async () => ({ bytesWritten: 0 }) }, Buffer.from("x"), 0), /io/);
});

test("a disk error on the receiver releases the hold: the connection carries the next transfer", async (t) => {
  const d = tmp(t), { A, got } = await pair(t, d, { maxInFlight: 2 * 1024 * 1024 });
  const src = join(d, "v.bin"); writeFileSync(src, randomBytes(16 * 1024 * 1024));
  const probe = await open(src, "r"), proto = Object.getPrototypeOf(probe) as { write: (...a: unknown[]) => Promise<unknown> }; await probe.close();
  const real = proto.write;
  // the receiver's disk fails slowly, so the queue fills and the connection is held
  proto.write = async () => { await new Promise((r) => setTimeout(r, 4)); throw Object.assign(new Error("disk"), { code: "EIO" }); };
  const within = <T>(p: Promise<T>, ms: number) => Promise.race([p, new Promise<never>((_, j) => setTimeout(() => j(new Error(`stuck for ${ms} ms: the connection is still held`)), ms).unref())]);
  try { await within(dropSend(A, "nas", src, { timeoutMs: 20_000 }).catch(() => null), 15_000); } finally { proto.write = real; }
  assert.ok(await until(() => got.length === 1, 10_000), "the failed transfer is reported");
  assert.equal(got[0]!.split(":")[1], "false");
  writeFileSync(src, randomBytes(4 * 1024 * 1024));
  await within(dropSend(A, "nas", src, { timeoutMs: 20_000 }), 15_000);
  assert.deepEqual(readFileSync(join(d, "inbox", "v.bin")), readFileSync(src));
  assert.equal(A.members().length, 1, "the connection stayed up");
});
