// 3.1.1: a peer with a valid credential still cannot take a node down, talk it down to older keys, overwrite a file or
// leave something waiting forever. Each test was red (or crashed the process) before its fix.
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { ed25519 } from "@noble/curves/ed25519.js";
import type { LanOptions } from "../src/index.js";
import { checkMsg, LanNode } from "../src/crawl.js";
import { b64url } from "../src/util.js";
import { ISSUER_PUB, issue } from "./issuer.js";

function device(name: string) {
  const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
  return { ...issue(name + "@example.test", { dev, kem: b64url(new Uint8Array(32)), name }), devSeed, dev };
}
async function pair(t: any, b: Partial<LanOptions> = {}, a: Partial<LanOptions> = {}) {
  const da = device("a"), db = device("b");
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, ...b });
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a });
  await B.start(); await A.start();
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await A.connect("127.0.0.1", B.port));
  while (!A.peers().length || !B.peers().length) await new Promise((r) => setTimeout(r, 5));
  return { A, B, dev: A.peers()[0].dev };
}
const until = async (f: () => boolean, ms = 3000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
/** Sends any object through A's encrypted channel, as a hostile peer's program would. */
const raw = (A: LanNode, m: unknown) => { const c = [...(A as any).conns][0]; (c as any).send(m); };
const dir = () => mkdtempSync(join(tmpdir(), "pv-p0-"));

test("garbage in every message type: the connection ends with bad_frame, the node lives and takes the next peer", async (t) => {
  const junk: unknown[] = [null, 5, "x", [], { t: 5 }, { t: "task" }, { t: "task", task: null }, { t: "task", task: { id: 7, urls: [] } },
    { t: "task", task: { id: "a", origin: "o", urls: [{ url: 1 }], maxRps: 1 } }, { t: "keep", copy: { queue: "no" } }, { t: "keep", copy: null },
    { t: "pages", crawlId: "x", batch: 0, recs: [] }, { t: "pages", crawlId: 1, batch: 0, recs: null }, { t: "pagesAck", crawlId: 1, batch: 0 },
    { t: "end", id: {}, n: 1 }, { t: "page" }, { t: "cancel", id: null }, { t: "fileOffer", f: null }, { t: "fileAck", id: -1, i: 0 },
    { t: "fileReply", id: 1, ok: "yes" }, { t: "pagesZ", crawlId: 1, batch: 1, codec: 999, z: "" }, { t: "unkeep", crawlId: -3 }];
  const db = device("b");
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, onTask: async () => {}, onKeep: () => {}, onPages: async () => true, onFileOffer: () => null });
  await B.start(); t.after(() => B.stop());
  for (const [k, m] of junk.entries()) {
    const A = new LanNode({ self: () => device("a" + k), issuers: [ISSUER_PUB], discoveryPort: 0 });
    await A.start();
    assert.ok(await A.connect("127.0.0.1", B.port), `case ${k}: connects`);
    const before = B.refused.filter((c) => c === "bad_frame").length;
    raw(A, m);
    assert.ok(await until(() => B.refused.filter((c) => c === "bad_frame").length > before || B.refused.length >= 20), `case ${k} ${JSON.stringify(m)}: refused`);
    await A.stop();
  }
  assert.equal(checkMsg({ t: "future-message", any: 1 }), "unknown");
});

test("an unknown message type is ignored (a newer peer's), the connection stays open", async (t) => {
  const { A, B } = await pair(t);
  raw(A, { t: "x-future", hello: 1 });
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(B.peers().length, 1);
});

test("an app callback that throws does not take the node down: the batch is answered false", async (t) => {
  const { A, B, dev } = await pair(t, { onPages: () => { throw new Error("app bug"); }, onKeep: () => { throw new Error("app bug"); } });
  assert.deepEqual(await A.sendBlocks(dev, 1, 0, [], {}), []);
  assert.equal(A.sendPages(dev, 1, 0, [{ a: 1 }]), true);
  A.sendKeep(dev, { crawlId: 1, origin: "https://x.test", queue: [], done: [], remaining: 0, maxRps: 1, at: 1 });
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(B.peers().length, 1, "still connected");
});

test("a hello whose additions were cut on the way is refused: no downgrade to the 1.x keys", async (t) => {
  const da = device("a"), db = device("b");
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0 });
  await B.start(); await A.start();
  t.after(async () => { await A.stop(); await B.stop(); proxy.close(); });
  // a man in the middle: removes `x` from the first frame (the hello) in each direction
  const strip = () => { let first = true, buf = Buffer.alloc(0); return (d: Buffer, out: net.Socket) => {
    if (!first) return out.write(d);
    buf = Buffer.concat([buf, d]); if (buf.length < 4) return; const len = buf.readUInt32BE(0); if (buf.length < 4 + len) return;
    const h = JSON.parse(buf.subarray(4, 4 + len).toString()); delete h.x; const body = Buffer.from(JSON.stringify(h)), head = Buffer.alloc(4); head.writeUInt32BE(body.length);
    out.write(Buffer.concat([head, body, buf.subarray(4 + len)])); first = false; }; };
  const proxy = net.createServer((client) => {
    const up = net.connect({ host: "127.0.0.1", port: B.port }), s1 = strip(), s2 = strip();
    client.on("data", (d) => s1(d, up)); up.on("data", (d) => s2(d, client));
    client.on("close", () => up.destroy()); up.on("close", () => client.destroy()); client.on("error", () => {}); up.on("error", () => {});
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
  const peer = await A.connect("127.0.0.1", (proxy.address() as net.AddressInfo).port);
  assert.equal(peer, null);
  assert.ok(await until(() => A.refused.includes("bad_hello") || B.refused.includes("bad_hello")));
  assert.equal(B.peers().length, 0);
});

test("requireProto: a peer without the required additions is refused as old_peer", async (t) => {
  const db = device("b"), da = device("a");
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, requireProto: ["kdf2", "rk1"] });
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, protocol: [] });
  await B.start(); await A.start(); t.after(async () => { await A.stop(); await B.stop(); });
  await A.connect("127.0.0.1", B.port);
  assert.ok(await until(() => B.refused.includes("old_peer")));
  assert.equal(B.peers().length, 0);
});

test("files: an existing file is never overwritten unless asked; a symbolic link is refused; too many at once are busy", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  const data = randomBytes(300_000); writeFileSync(join(d, "src.bin"), data);
  writeFileSync(join(d, "mine.txt"), "mine");
  let answer: any = join(d, "mine.txt");
  const { A, dev } = await pair(t, { onFileOffer: () => answer });
  assert.equal((await A.sendFile(dev, join(d, "src.bin"))).code, "exists");
  assert.equal(readFileSync(join(d, "mine.txt"), "utf8"), "mine");
  answer = { path: join(d, "mine.txt"), overwrite: true };
  assert.equal((await A.sendFile(dev, join(d, "src.bin"))).ok, true);
  assert.ok(readFileSync(join(d, "mine.txt")).equals(data));
  let linked = true; try { symlinkSync(join(d, "src.bin"), join(d, "link.bin")); } catch { linked = false; } // Windows without the right
  if (linked) { answer = { path: join(d, "link.bin"), overwrite: true }; assert.equal((await A.sendFile(dev, join(d, "src.bin"))).code, "bad_path"); }
  const busy = await pair(t, { onFileOffer: () => join(d, "x.bin"), maxFilesPerPeer: 0 });
  assert.equal((await busy.A.sendFile(busy.dev, join(d, "src.bin"))).code, "busy");
  // an empty file and a file of exactly one chunk
  writeFileSync(join(d, "empty"), ""); writeFileSync(join(d, "one"), randomBytes(16 * 1024));
  const p = await pair(t, { onFileOffer: (_p, m) => join(d, "got-" + m.name) });
  assert.equal((await p.A.sendFile(p.dev, join(d, "empty"))).ok, true);
  assert.equal(readFileSync(join(d, "got-empty")).length, 0);
  assert.equal((await p.A.sendFile(p.dev, join(d, "one"), { chunk: 16 * 1024 })).ok, true);
  assert.ok(readFileSync(join(d, "got-one")).equals(readFileSync(join(d, "one"))));
});

test("a peer that goes mid-file: the sender hears at once (not after its 30 s timeout); the part is kept for a resume", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  writeFileSync(join(d, "big.bin"), randomBytes(48 * 1024 * 1024));
  // the receiver goes once its part exists and the transfer has begun (by the file, not by the clock: a loaded machine is slow)
  let B!: LanNode;
  const p = await pair(t, { onFileOffer: () => { const t = setInterval(() => { if (existsSync(join(d, "in.bin.part"))) { clearInterval(t); void B.stop(); } }, 10); return join(d, "in.bin"); } });
  B = p.B; const { A, dev } = p;
  const t0 = Date.now(), r = await A.sendFile(dev, join(d, "big.bin"), { window: 1, chunk: 16 * 1024 });
  assert.equal(r.ok, false);
  assert.equal(r.code, "gone");
  assert.ok(Date.now() - t0 < 5000, `answered in ${Date.now() - t0} ms`);
  assert.ok(existsSync(join(d, "in.bin.part")) && !existsSync(join(d, "in.bin")));
});

test("task ids: a second task with an active id is answered at once and does not take the first one's place", async (t) => {
  let release!: () => void;
  const gate = new Promise<void>((r) => { release = r; });
  const { A, dev } = await pair(t, { onTask: async (_p, task, page) => { await gate; page({ url: task.urls[0].url }); } });
  const task = { id: "t1", origin: "https://x.test", urls: [{ url: "https://x.test/a", depth: 0 }], maxRps: 1 };
  const got: unknown[] = [];
  const first = A.runTask(dev, task, (r) => got.push(r));
  assert.deepEqual(await A.runTask(dev, task, () => {}), { n: 0, code: "duplicate" });
  release();
  assert.deepEqual(await first, { n: 1, code: undefined });
  assert.equal(got.length, 1);
});

test("the event loop keeps turning while 64 MB go both through the sender and the receiver (asynchronous file work)", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  writeFileSync(join(d, "big.bin"), randomBytes(64 * 1024 * 1024));
  const { A, dev } = await pair(t, { onFileOffer: () => join(d, "in.bin") });
  const h = monitorEventLoopDelay({ resolution: 5 }); h.enable();
  const r = await A.sendFile(dev, join(d, "big.bin"));
  h.disable();
  assert.equal(r.ok, true);
  const p99 = h.percentile(99) / 1e6;
  assert.ok(p99 < 150, `p99 event-loop delay ${p99.toFixed(1)} ms`);
});
