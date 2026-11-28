// pvlink 3.0: binary block frames, keys bound to the handshake and renewed during a connection, a small frame limit
// before a peer has proved itself, windowed transfer - and a 1.x peer still talks to a 3.0 one.
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { ed25519 } from "@noble/curves/ed25519.js";
import { AEAD2, rekeyTimings, type Block, type LanOptions } from "../src/index.js";
import { LanNode } from "../src/crawl.js";
import { b64url } from "../src/util.js";
import { ISSUER_PUB, issue } from "./issuer.js";

function device(name: string) {
  const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
  return { ...issue(name + "@example.test", { dev, kem: b64url(new Uint8Array(32)), name }), devSeed, dev };
}
const codec = { caps: ["rp7"], decode: (b: Block) => JSON.parse(b.payload.toString("utf8")) as unknown[] };
const block = (i: number, n = 3): Block => ({ codec: 7, payload: Buffer.from(JSON.stringify(Array.from({ length: n }, (_, k) => ({ i, k, pad: "x".repeat(200) })))) });
async function pair(t: any, a: Partial<LanOptions> = {}, b: Partial<LanOptions> = {}) {
  const da = device("a"), db = device("b");
  const got: unknown[][] = [];
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, blocks: codec, onPages: async (_p, _c, r) => { got.push(r); return true; }, ...b });
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, blocks: codec, ...a });
  await B.start(); await A.start();
  t.after(async () => { await A.stop(); await B.stop(); });
  let wire = 0;
  ((B as any).server as net.Server).on("connection", (s) => s.on("data", (d: Buffer) => { wire += d.length; }));
  assert.ok(await A.connect("127.0.0.1", B.port));
  while (!A.peers().length || !B.peers().length) await new Promise((r) => setTimeout(r, 5));
  return { A, B, dev: A.peers()[0].dev, got, wire: () => wire };
}

test("two 3.0 peers agree on every addition; blocks go as binary frames, a third smaller than base64 in JSON", async (t) => {
  const { A, dev, got, wire } = await pair(t);
  assert.deepEqual(A.protoOf(dev), ["kdf2", "bin1", "rk1", "file1", "hs2", "ph1", "rpc1", "mf1", "st1", "aead2"].filter((x) => x !== "aead2" || AEAD2));
  const blocks = Array.from({ length: 20 }, (_, i) => block(i, 50));
  const payload = blocks.reduce((n, b) => n + b.payload.length, 0);
  const before = wire();
  assert.deepEqual(await A.sendBlocks(dev, 1, 0, blocks), blocks.map(() => true));
  assert.equal(got.flat().length, 20 * 50);
  const used = wire() - before;
  assert.ok(used < payload * 1.05, `binary: ${used} bytes on the wire for ${payload} of payload`);
});

test("a 1.x peer and a 3.0 peer still connect and exchange blocks (base64 in JSON, the old keys)", async (t) => {
  for (const [a, b] of [[{ protocol: [] }, {}], [{}, { protocol: [] }]] as const) {
    const { A, dev, got } = await pair(t, a, b);
    assert.deepEqual(A.protoOf(dev), []);
    assert.deepEqual(await A.sendBlocks(dev, 2, 0, [block(1), block(2)]), [true, true]);
    assert.equal(got.flat().length, 6);
  }
});

test("keys renewed during a connection: every message after many renewals still arrives, in order", async (t) => {
  rekeyTimings({ frames: 3 });
  t.after(() => rekeyTimings({ frames: 100_000 }));
  const { A, dev, got } = await pair(t);
  const blocks = Array.from({ length: 40 }, (_, i) => block(i, 1));
  assert.deepEqual(await A.sendBlocks(dev, 3, 0, blocks, { window: 1 }), blocks.map(() => true));
  assert.deepEqual(got.map((r: any) => r[0].i), blocks.map((_, i) => i));
});

test("windowed transfer: eight in flight, and each block's own answer (a refused one is false, the rest true)", async (t) => {
  let n = 0;
  const { A, dev } = await pair(t, {}, { onPages: async () => { const k = ++n; await new Promise((r) => setTimeout(r, 20)); return k !== 5; } });
  const t0 = Date.now();
  const res = await A.sendBlocks(dev, 4, 100, Array.from({ length: 16 }, (_, i) => block(i)), { window: 8 });
  assert.equal(res.filter((x) => !x).length, 1);
  assert.ok(Date.now() - t0 < 16 * 20, "in parallel, not one round trip after another");
});

test("before a peer has proved who it is, a frame over 16 KB ends the connection", async (t) => {
  const db = device("b");
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0 });
  await B.start(); t.after(() => B.stop());
  const s = net.connect({ host: "127.0.0.1", port: B.port });
  s.on("error", () => {}); // the server cuts it off: a reset is the expected end
  await new Promise((r) => s.once("connect", r));
  const head = Buffer.alloc(4); head.writeUInt32BE(64 * 1024);
  s.write(head); s.write(Buffer.alloc(1024));
  const t0 = Date.now();
  while (!B.refused.includes("too_large") && Date.now() - t0 < 3000) await new Promise((r) => setTimeout(r, 20));
  s.destroy();
  assert.ok(B.refused.includes("too_large"));
});

test("a tampered frame ends the connection (no record of it reaches the app)", async (t) => {
  const { A, B, dev, got } = await pair(t);
  // flip a byte in what A's socket sends next
  const conn = [...(A as any).conns][0], sock = (conn as any).sock as net.Socket, write = sock.write.bind(sock);
  (sock as any).write = (b: Uint8Array) => { const c = Buffer.from(b); c[c.length - 1] ^= 0xff; return write(c); };
  A.sendBlock(dev, 5, 0, block(1));
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(got.length, 0);
  assert.ok(B.refused.includes("bad_frame"));
});
