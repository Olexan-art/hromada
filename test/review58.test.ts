// 5.8: what a review found in the life of connections - each reproduced first, and failing on 5.7.2.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PeerNode } from "../src/index.js";
import { createMesh } from "../src/mesh.js";
import { relayDial, relayRoom, startRelay } from "../src/relay.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const until = async (f: () => unknown, ms = 10_000) => { const t0 = Date.now(); while (!f()) { if (Date.now() - t0 > ms) return false; await wait(10); } return true; };
const node = async (name: string, o: Record<string, unknown> = {}) => {
  const d = testDevice(name);
  const n = new PeerNode({ self: () => d, issuers: [ISSUER_PUB], discoveryPort: 0, ...o });
  await n.start();
  return { n, d };
};
const relayed = async () => {
  const a = await node("a"), b = await node("b");
  const [x, y] = memoryPair();
  a.n.adopt(x, false, "", "relay");
  b.n.adopt(y, false, "", "relay");
  await until(() => a.n.peers().length && b.n.peers().length);
  return { a, b };
};

test("5.8: two peers dialling each other at once from different addresses keep one connection", async (t) => {
  const probe = await node("p");
  const net = await import("node:net");
  const ok = await new Promise<boolean>((r) => { const s = net.connect(probe.n.port, "127.0.0.2"); s.once("connect", () => { s.destroy(); r(true); }); s.once("error", () => r(false)); });
  await probe.n.stop();
  if (!ok) return t.skip("127.0.0.2 does not reach this machine (macOS)");
  for (let i = 0; i < 12; i++) {
    const a = await node("a"), b = await node("b");
    await Promise.all([a.n.connect("127.0.0.2", b.n.port), b.n.connect("127.0.0.1", a.n.port)]);
    await wait(1200);
    assert.ok(a.n.peers().length === 1 && b.n.peers().length === 1, `run ${i}: both connections ended`);
    await a.n.stop(); await b.n.stop();
  }
});

test("5.8: a steady stream of 64 KB writes on a fast link is not cut as a flood", async () => {
  const a = await node("a"), b = await node("b");
  await a.n.connect("127.0.0.1", b.n.port);
  let got = 0, ended = false;
  b.n.onStream("bulk", (_p, s) => { s.on("data", (d: Buffer) => (got += d.length)); s.on("end", () => (ended = true)); });
  const s = a.n.openStream(b.d.dev, "bulk"), chunk = Buffer.alloc(65536), total = 600 * 1024 * 1024;
  for (let sent = 0; sent < total; sent += chunk.length) if (!s.write(chunk)) await new Promise<void>((r) => s.once("drain", () => r()));
  s.end();
  assert.ok(await until(() => ended, 30_000));
  assert.equal(got, total);
  assert.deepEqual(b.n.refused, [], "nothing refused");
  await a.n.stop(); await b.n.stop();
});

test("5.8: small writes of one turn arrive whole and in order, and stop() sends what waits", async () => {
  const a = await node("a"), b = await node("b");
  await a.n.connect("127.0.0.1", b.n.port);
  const parts: Buffer[] = [];
  let ended = false;
  b.n.onStream("small", (_p, s) => { s.on("data", (d: Buffer) => parts.push(d)); s.on("end", () => (ended = true)); });
  const s = a.n.openStream(b.d.dev, "small"), buf = Buffer.alloc(4);
  for (let i = 0; i < 5000; i++) { buf.writeUInt32BE(i); s.write(buf); } // the same buffer each time: the stream copies
  await a.n.stop();
  assert.ok(await until(() => ended, 5000));
  const all = Buffer.concat(parts);
  assert.equal(all.length, 20_000);
  for (let i = 0; i < 5000; i++) assert.equal(all.readUInt32BE(i * 4), i);
  assert.ok(parts.length < 100, `${parts.length} frames for 5000 writes`);
  await b.n.stop();
});

test("5.8: stop() lets what was written go out first", async () => {
  const a = await node("a"), b = await node("b");
  await a.n.connect("127.0.0.1", b.n.port);
  let got = 0, ended = false;
  b.n.onStream("backup", (_p, s) => { s.on("data", (d: Buffer) => (got += d.length)); s.on("end", () => (ended = true)); });
  const s = a.n.openStream(b.d.dev, "backup");
  for (let i = 0; i < 64; i++) s.write(Buffer.alloc(1024 * 1024));
  s.end();
  await a.n.stop();
  assert.ok(await until(() => ended, 5000));
  assert.equal(got, 64 * 1024 * 1024);
  await b.n.stop();
});

test("5.8: a direct link that replaces a relayed one leaves a stream on the old one to finish; a cut one says so", async () => {
  const { a, b } = await relayed();
  let got = 0, ended = false, cut: boolean | undefined;
  b.n.onStream("backup", (_p, s) => { s.on("data", (d: Buffer) => (got += d.length)); s.on("end", () => { ended = true; cut = s.cut; }); });
  const s = a.n.openStream(b.d.dev, "backup");
  const writing = (async () => { for (let i = 0; i < 30; i++) { s.write(Buffer.alloc(65536)); await wait(50); } s.end(); })();
  await wait(300);
  await a.n.connect("127.0.0.1", b.n.port);
  try {
    await writing;
    assert.ok(await until(() => ended));
    assert.equal(got, 30 * 65536);
    assert.equal(cut, false);
    assert.ok(await until(() => b.n.links()[0]?.link === "direct", 15_000), "and the direct link takes over once it is done");
  } finally {
    await a.n.stop(); await b.n.stop();
  }
  // a connection that really dies under a stream: its reader learns it was cut
  const r = await relayed();
  let cut2: boolean | undefined;
  r.b.n.onStream("backup", (_p, s2) => { s2.on("data", () => {}); s2.on("end", () => (cut2 = s2.cut)); });
  const s2 = r.a.n.openStream(r.b.d.dev, "backup");
  s2.write(Buffer.alloc(100_000));
  await wait(100);
  for (const c of (r.a.n as unknown as { conns: Set<{ end(code: string): void }> }).conns) c.end("timeout");
  assert.ok(await until(() => cut2 !== undefined));
  assert.equal(cut2, true);
  await r.a.n.stop(); await r.b.n.stop();
});

test("5.8: a relay that closes the socket (a wrong token) is answered at once, not after the timeout", async () => {
  const a = await node("a");
  const relay = await startRelay({ host: "127.0.0.1", token: "x".repeat(20) });
  const t0 = Date.now();
  assert.equal(await relayDial(a.n, "127.0.0.1", relay.port, relayRoom("a", "b"), 12_000, { token: "y".repeat(20) }), null);
  assert.ok(Date.now() - t0 < 3000, `${Date.now() - t0} ms`);
  await relay.close(); await a.n.stop();
});

test("5.8: a mesh with the DHT on is ready at once when no DHT node answers", async (t) => {
  try { (await import("node:module")).createRequire(import.meta.url)("hyperswarm"); } catch { return t.skip("no hyperswarm here"); }
  const t0 = Date.now();
  const m = await createMesh({ dir: mkdtempSync(join(tmpdir(), "hromada-58-")), name: "x", discoveryPort: 0, dht: { bootstrap: [{ host: "127.0.0.1", port: 9 }] } });
  assert.ok(Date.now() - t0 < 5000, `${Date.now() - t0} ms`);
  await m.stop();
});
