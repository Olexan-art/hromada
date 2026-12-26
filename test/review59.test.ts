// 5.9: what the review of 2026-12-26 found - each reproduced first, and failing on 5.8.0: a peer with many small requests
// was disconnected instead of slowed down; offers sent together passed the limit on files coming in.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { dropReceive, dropSend } from "../src/drop.js";
import { FileService } from "../src/files.js";
import { PeerNode, type LanOptions } from "../src/index.js";
import { createMesh, joinMesh, type Mesh } from "../src/mesh.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

type T = { after: (f: () => unknown) => void };
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const until = async (f: () => unknown, ms = 10_000) => { const t0 = Date.now(); while (!f()) { if (Date.now() - t0 > ms) return false; await wait(5); } return true; };
const tmp = (t: T) => { const d = mkdtempSync(join(tmpdir(), "hr-59-")); t.after(() => rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 })); return d; };
async function pair(t: T, b: Partial<LanOptions> = {}, a: Partial<LanOptions> = {}) {
  const da = testDevice("a"), db = testDevice("b");
  const A = new PeerNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a }), B = new PeerNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, ...b });
  await A.start(); await B.start();
  t.after(async () => { await A.stop(100); await B.stop(100); });
  assert.ok(await A.connect("127.0.0.1", B.port));
  assert.ok(await until(() => A.peers().length && B.peers().length));
  return { A, B, a: da.dev, b: db.dev };
}

// ---------- the message limit ----------

test("5.9: 9000 quick calls in a row are slowed down, all answered, over the same connection", async (t) => {
  const { A, B, b } = await pair(t);
  B.serve("echo", () => true, (_p, x) => x);
  const since = A.links()[0]!.since;
  for (let i = 0; i < 9000; i += 20) assert.deepEqual(await Promise.all(Array.from({ length: 20 }, (_, k) => A.call(b, "echo", i + k))), Array.from({ length: 20 }, (_, k) => i + k));
  assert.deepEqual([A.refused, B.refused], [[], []]);
  assert.equal(A.links()[0]!.since, since, "the same connection");
  assert.ok(B.stats().slowed > 0, "and it says that it slowed the peer down");
});

test("5.9: a flood is held to the limit: what is handled a second, what waits in memory, and the program goes on", async (t) => {
  const limits = { msgsPerSec: 1000, burst: 500 };
  const { A, B, b } = await pair(t, { limits });
  let got = 0, last = -1, inOrder = true;
  B.handle("flood", (m) => typeof m.n === "number", (_p, m) => { got++; inOrder &&= m.n === last + 1; last = m.n as number; });
  const t0 = performance.now(), pad = "x".repeat(1000);
  for (let i = 0; i < 60_000; i++) A.sendMsg(b, "flood", { n: i, pad }); // about 60 MB, not one look at the back pressure
  let most = 0, gap = 0, at = performance.now();
  for (const end = at + 2000; performance.now() < end;) {
    await wait(5);
    const c = [...(B as any).conns][0]; most = Math.max(most, c.have);
    gap = Math.max(gap, performance.now() - at); at = performance.now();
  }
  const s = (performance.now() - t0) / 1000;
  assert.ok(got > 500 && got <= 500 + 1000 * s, `${got} in ${s.toFixed(1)} s`);
  assert.ok(inOrder, "none lost, none out of order");
  assert.ok(most < 1024 * 1024, `${most} bytes waited in the node; the rest waits in the sender`);
  assert.equal(B.peers().length, 1); assert.deepEqual(B.refused, []);
  assert.ok(gap < 2000, `the event loop went on turning (longest gap ${gap.toFixed(0)} ms)`);
});

test("5.9: being slowed down is not silence, and an answer still comes within its time", async (t) => {
  const timings = { pingMs: 100, silentMs: 400 };
  // 2 a second after the first 10: most of the time the peer waits, longer than the silence allowed
  const { A, B, b } = await pair(t, { timings, limits: { msgsPerSec: 2, burst: 10 } }, { timings: { pingMs: 60_000, silentMs: 60_000 } });
  let got = 0;
  B.handle("note", () => true, () => { got++; });
  for (let i = 0; i < 14; i++) A.sendMsg(b, "note", {});
  assert.ok(await until(() => got >= 12, 8000), `${got}`);
  assert.equal(B.peers().length, 1); assert.deepEqual(B.refused, []);
});

test("5.9: a transport that cannot be paused still has an end: past the cap the connection ends with `rate`", async (t) => {
  const da = testDevice("a"), db = testDevice("b");
  const A = new PeerNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0 }), B = new PeerNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, limits: { msgsPerSec: 10, burst: 10 } });
  t.after(async () => { await A.stop(); await B.stop(); });
  const [wa, wb] = memoryPair();
  A.adopt(wa); B.adopt(wb);
  assert.ok(await until(() => A.peers().length && B.peers().length));
  for (let k = 0; k < 60 && B.peers().length; k++) { for (let i = 0; i < 1000; i++) A.sendMsg(db.dev, "flood", { i }); await wait(1); }
  assert.ok(await until(() => B.refused.includes("rate")), "memory is bounded there too");
});

test("5.9: a stream beside many small messages arrives whole while the peer is slowed down", async (t) => {
  const { A, B, b } = await pair(t, { limits: { msgsPerSec: 2000, burst: 200 } });
  let bytes = 0, ended = false, notes = 0;
  B.onStream("bulk", (_p, s) => { s.on("data", (d: Buffer) => { bytes += d.length; }); s.on("end", () => { ended = true; }); });
  B.handle("note", () => true, () => { notes++; });
  const s = A.openStream(b, "bulk"), chunk = Buffer.alloc(256 * 1024);
  for (let i = 0; i < 80; i++) { for (let k = 0; k < 15; k++) A.sendMsg(b, "note", {}); if (!s.write(chunk)) await new Promise<void>((r) => s.once("drain", () => r())); }
  s.end();
  assert.ok(await until(() => ended && notes === 1200, 15_000), `${bytes} bytes, ${notes} notes`);
  assert.equal(bytes, 80 * chunk.length); assert.equal(s.cut, false); assert.deepEqual(B.refused, []);
});

// ---------- drop: files coming in ----------

const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const offer = (name: string, data = Buffer.alloc(10, 1)) => ({ name, size: data.length, sha256: sha(data), chunks: [[data.length, sha(data)]] });
async function meshes(t: T, d: string, o: { idleMs?: number } = {}) {
  const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 4000 } } }, ms: Mesh[] = [];
  t.after(async () => { for (const m of ms) await m.stop(); });
  const A = await createMesh({ dir: join(d, "a"), name: "laptop", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "nas", ...fast }); ms.push(B);
  const got: string[] = [], inbox = join(d, "inbox");
  dropReceive(B, { into: inbox, ...o, onFile: (e) => got.push(`${e.name}:${e.ok}${e.code ? ":" + e.code : ""}`) });
  assert.ok(await until(() => A.members().some((m) => m.name === "nas")));
  const nas = A.members().find((m) => m.name === "nas")!.dev;
  const tryOffers = async (names: string[]) => { const r = await Promise.allSettled(names.map((n) => A.call(nas, "pvm-drop-offer", offer(n)))); return { taken: r.flatMap((x) => (x.status === "fulfilled" ? [(x.value as { id: number }).id] : [])), codes: r.flatMap((x) => (x.status === "rejected" ? [x.reason.code as string] : [])) }; };
  return { A, B, ms, nas, got, inbox, tryOffers };
}
const parts = (dir: string) => (existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(".part")) : []);

test("5.9: drop: 40 offers sent together: 2 taken, 38 told `busy`, and nothing of them on the disk", async (t) => {
  const { tryOffers, inbox } = await meshes(t, tmp(t));
  const { taken, codes } = await tryOffers(Array.from({ length: 40 }, (_, i) => `f${i}.bin`));
  assert.equal(taken.length, 2, `${taken.length} taken`);
  assert.deepEqual([codes.length, new Set(codes)], [38, new Set(["busy"])]);
  assert.equal(parts(inbox).length, 2);
});

test("5.9: drop: two offers for one name sent together: one taken", async (t) => {
  const { tryOffers } = await meshes(t, tmp(t));
  const { taken, codes } = await tryOffers(["same.bin", "same.bin"]);
  assert.deepEqual([taken.length, codes], [1, ["busy"]]);
});

test("5.9: drop: a slot is free again after every ending: done, refused at the end, a refused offer, cut, idle, gone", async (t) => {
  const d = tmp(t), { A, ms, nas, got, inbox, tryOffers } = await meshes(t, d, { idleMs: 1200 });
  const src = join(d, "x.bin"); writeFileSync(src, randomBytes(300_000));
  const both = async (what: string) => { const r = await tryOffers(["p1.bin", "p2.bin", "p3.bin"]); assert.deepEqual([r.taken.length, r.codes], [2, ["busy"]], "after " + what); return r.taken; };
  // done, more times than there are slots; and at once, as many as there are
  for (let i = 0; i < 5; i++) assert.equal((await dropSend(A, "nas", src, { name: `d${i}.bin` })).size, 300_000);
  // offers that end in an error: a folder where the part should be
  for (let i = 0; i < 4; i++) { mkdirSync(join(inbox, `e${i}.bin.part`)); await assert.rejects(A.call(nas, "pvm-drop-offer", offer(`e${i}.bin`)), /io/); }
  for (let i = 0; i < 4; i++) rmSync(join(inbox, `e${i}.bin.part`), { recursive: true });
  // refused at the end: the chunk never came
  for (const id of await both("done and errors")) {
    const s = A.node.openStream(nas, "pvm-drop"); s.write(Buffer.from(JSON.stringify({ drop: id }) + "\n")); s.end();
    await wait(50);
    assert.deepEqual(await A.call(nas, "pvm-drop-done", { id }), { ok: false, code: "missing" });
  }
  // cut: the stream ends early and nobody says done
  for (const id of await both("missing")) { const s = A.node.openStream(nas, "pvm-drop"); s.write(Buffer.from(JSON.stringify({ drop: id }) + "\n")); s.end(); }
  got.length = 0;
  assert.ok(await until(() => got.length === 2, 6000), got.join());
  await both("cut");
  // idle
  got.length = 0;
  assert.ok(await until(() => got.length === 2, 8000), got.join());
  assert.deepEqual(got.map((g) => g.split(":")[2]), ["idle", "idle"]);
  await both("idle");
  // gone: at once, not at the next sweep
  got.length = 0;
  await A.stop(); ms.splice(ms.indexOf(A), 1);
  assert.ok(await until(() => got.length === 2, 3000), got.join());
  assert.deepEqual(got.map((g) => g.split(":")[2]), ["gone", "gone"]);
  assert.deepEqual(parts(inbox), []);
});

test("5.9: drop: a send that fails on this side frees the receiver's slot without waiting for it to go quiet", async (t) => {
  const d = tmp(t), { A } = await meshes(t, d);
  const src = join(d, "x.bin"); writeFileSync(src, randomBytes(600_000));
  await assert.rejects(dropSend(A, "nas", src, { onProgress: () => { throw new Error("stopped by the program"); } }), /stopped by the program/);
  // the receiver sees the stream end now; it stayed open here for as long as the connection did
  assert.equal((A.node as any).streams.count(A.members()[0]!.dev), 0);
});

// ---------- sendFile: files coming in ----------

test("5.9: sendFile: many files sent together: never more than the limit, by device, one being checked at its end included", async (t) => {
  const d = tmp(t);
  let now = 0;
  const { A, B, b } = await pair(t, { maxFilesPerPeer: 2, onFileOffer: (_p, m) => join(d, "in-" + m.name) });
  const files = (B as any).files;
  const src = join(d, "s.bin"), data = randomBytes(3 * 1024 * 1024); writeFileSync(src, data);
  // the check at the end, made slow, so files pile up there: it was no longer counted
  const finish = files.finish.bind(files);
  files.finish = async (r: unknown) => { now = Math.max(now, files.slots.size); await wait(150); return finish(r); };
  const r = await Promise.all(Array.from({ length: 12 }, (_, i) => A.sendFile(b, src, { name: `f${i}` })));
  assert.equal(r.filter((x) => x.ok).length, 2); assert.equal(r.filter((x) => x.code === "busy").length, 10);
  assert.ok(now <= 2);
  const first = A.sendFile(b, src, { name: "g0" }), second = A.sendFile(b, src, { name: "g1" });
  await until(() => files.slots.size === 2 && files.incoming.size === 0); // both are being checked
  assert.equal((await A.sendFile(b, src, { name: "g2" })).code, "busy", "a file being checked holds its slot");
  assert.ok((await first).ok && (await second).ok);
  assert.ok((await A.sendFile(b, src, { name: "g3" })).ok, "and frees it");
  assert.equal(files.slots.size, 0);
});

test("5.9: sendFile: a slot is free after a refusal, an error, a sender that gave up, and a lost connection; the part resumes", async (t) => {
  const saved = FileService.IDLE_TICK_MS; FileService.IDLE_TICK_MS = 100; t.after(() => { FileService.IDLE_TICK_MS = saved; });
  const d = tmp(t), src = join(d, "s.bin"), data = randomBytes(4 * 1024 * 1024); writeFileSync(src, data);
  const { A, B, a, b } = await pair(t, { maxFilesPerPeer: 1, onFileOffer: (_p, m) => (m.name === "no" ? null : join(d, m.name)) });
  const files = (B as any).files, conn = (A as any).byDev.get(b);
  const meta = { name: "in.bin", mime: "", size: data.length, sha256: sha(data), chunk: 1024 * 1024 };
  assert.equal((await A.sendFile(b, src, { name: "no" })).code, "refused");
  assert.equal((await A.sendFile(b, src, { name: "missing-folder/x" })).code, "io");
  assert.equal(files.slots.size, 0);
  // a sender that offers, sends one chunk, and says nothing more while its connection lives
  conn.send({ t: "fileOffer", f: { ...meta, id: 1000 } });
  assert.ok(await until(() => files.incoming.get(`${a}|1000`)?.fh));
  conn.sendFileChunk(1000, 0, data.subarray(0, meta.chunk));
  assert.equal((await A.sendFile(b, src, { name: "other.bin" })).code, "busy");
  assert.ok(await until(() => files.slots.size === 0), "put aside when nothing comes");
  const r = await A.sendFile(b, src, { name: "in.bin" });
  assert.deepEqual([r.ok, r.resumedFrom], [true, meta.chunk], "its part was kept for a resume");
  assert.ok(readFileSync(join(d, "in.bin")).equals(data));
  // the connection goes mid-way and the peer is back at once: it waits for its own files to close, and resumes
  conn.send({ t: "fileOffer", f: { ...meta, name: "two.bin", id: 1001 } });
  assert.ok(await until(() => files.incoming.get(`${a}|1001`)?.fh));
  conn.sendFileChunk(1001, 0, data.subarray(0, meta.chunk));
  assert.ok(await until(() => files.incoming.get(`${a}|1001`)?.contig === meta.chunk));
  const aside = files.putAside.bind(files);
  files.putAside = async (x: unknown) => { await wait(200); return aside(x); };
  B.disconnect(a, "closed");
  assert.ok(await until(() => !A.peers().length));
  assert.ok(await A.connect("127.0.0.1", B.port));
  const r2 = await A.sendFile(b, src, { name: "two.bin" });
  assert.deepEqual([r2.ok, r2.resumedFrom], [true, meta.chunk]);
  assert.equal(files.slots.size, 0);
});
