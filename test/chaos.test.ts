// 4.2: chaos - a proxy between two nodes that cuts the byte stream into pieces of 1-7 bytes with jitter, and one that
// drops the connection in the middle of calls, streams and file fetches. Nothing may hang, and nothing may stay behind.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, connect, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { makeManifest, PeerNode } from "../src/index.js";
import { ISSUER_PUB, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 5)); return f(); };
const node = (name: string) => { const d = testDevice(name); return { d, n: new PeerNode({ self: () => d, issuers: [ISSUER_PUB], discoveryPort: 0 }) }; };

/** A TCP proxy to `port`. With `chop`, every write is cut into pieces of 1-7 bytes, sent with now and then a pause. */
function proxy(port: number, chop: boolean): Promise<{ port: number; server: Server; socks: Set<Socket>; cut: () => void }> {
  const socks = new Set<Socket>();
  const pump = (from: Socket, to: Socket) => {
    if (!chop) { from.pipe(to); return; }
    const q: Buffer[] = []; let busy = false;
    const run = async () => {
      if (busy) return; busy = true;
      while (q.length) {
        const b = q.shift()!;
        for (let o = 0; o < b.length;) {
          const k = 1 + Math.floor(Math.random() * 7);
          if (to.destroyed) { q.length = 0; break; }
          to.write(b.subarray(o, o + k)); o += k;
          if (Math.random() < 0.002) await new Promise((r) => setTimeout(r, Math.random() * 3));
        }
      }
      busy = false;
    };
    from.on("data", (d: Buffer) => { q.push(d); void run(); });
  };
  const server = createServer((a) => {
    const b = connect(port, "127.0.0.1");
    for (const s of [a, b]) { socks.add(s); s.on("error", () => {}); s.on("close", () => { socks.delete(s); a.destroy(); b.destroy(); }); }
    pump(a, b); pump(b, a);
  });
  return new Promise((r) => server.listen(0, "127.0.0.1", () => r({
    port: (server.address() as { port: number }).port, server, socks,
    cut: () => { server.close(); for (const s of socks) s.destroy(); },
  })));
}

const leftovers = (n: PeerNode) => {
  const x = n as unknown as { calls: Map<string, unknown>; swarm: { waits: Map<string, unknown> }; streams: { open_: Map<string, unknown> }; files: { fileWaits: Map<string, unknown> } };
  return { calls: x.calls.size, swarmWaits: x.swarm.waits.size, streams: x.streams.open_.size, fileWaits: x.files.fileWaits.size };
};
const clean = { calls: 0, swarmWaits: 0, streams: 0, fileWaits: 0 };

test("chaos: a byte stream cut into 1-7 byte pieces with jitter - handshake, calls, a stream and a fetch all arrive whole", async (t) => {
  const d = mkdtempSync(join(tmpdir(), "pv-chaos-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  const A = node("a"), B = node("b");
  await B.n.start();
  const px = await proxy(B.n.port, true);
  t.after(async () => { px.cut(); await A.n.stop(); await B.n.stop(); });
  assert.ok(await A.n.connect("127.0.0.1", px.port), "the handshake survives a stream cut into pieces");
  assert.ok(await until(() => B.n.peers().length === 1));
  B.n.serve("gm-echo", () => true, (_p, b) => b);
  const bodies = Array.from({ length: 30 }, (_, i) => ({ i, pad: "y".repeat(i * 97) }));
  assert.deepEqual(await Promise.all(bodies.map((b) => A.n.call(B.d.dev, "gm-echo", b))), bodies);
  const got: Buffer[] = []; let ended = false;
  B.n.onStream("gm-log", (_p, s) => { s.on("data", (x: Buffer) => got.push(x)); s.on("end", () => { ended = true; }); });
  const big = randomBytes(200_000), s = A.n.openStream(B.d.dev, "gm-log");
  s.write(big.subarray(0, 77)); s.write(big.subarray(77)); s.end();
  assert.ok(await until(() => ended, 20_000));
  assert.ok(Buffer.concat(got).equals(big));
  const data = randomBytes(300_000); writeFileSync(join(d, "src.bin"), data);
  const m = await makeManifest(join(d, "src.bin"), testDevice("owner"), { chunk: 64 * 1024 });
  B.n.share(m, join(d, "src.bin"));
  const r = await A.n.fetchFile(m, join(d, "got.bin"), [B.d.dev], { timeoutMs: 20_000 });
  assert.equal(r.ok, true, r.code);
  assert.ok(readFileSync(join(d, "got.bin")).equals(data));
  assert.deepEqual(leftovers(A.n), clean); assert.deepEqual(leftovers(B.n), clean);
});

test("chaos: the connection dropped during a call, a stream, a fetch and a file send - all end at once, nothing is left", async (t) => {
  const d = mkdtempSync(join(tmpdir(), "pv-chaos-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  const A = node("a"), B = node("b");
  // B is slow on purpose: it answers late, and serves the file chunk by chunk
  const B2 = new PeerNode({ self: () => B.d, issuers: [ISSUER_PUB], discoveryPort: 0, onFileOffer: () => join(d, "in.bin") });
  await B2.start();
  const px = await proxy(B2.port, false);
  t.after(async () => { px.cut(); await A.n.stop(); await B2.stop(); });
  assert.ok(await A.n.connect("127.0.0.1", px.port));
  assert.ok(await until(() => B2.peers().length === 1));
  B2.serve("gm-slow", () => true, () => new Promise((r) => setTimeout(() => r(1), 60_000).unref()));
  let streamEnded = false; B2.onStream("gm-log", (_p, s) => s.on("data", () => {}));
  // large enough that no machine finishes it before the cut (8 MB did, on a fast Mac)
  const data = randomBytes(64 * 1024 * 1024); writeFileSync(join(d, "src.bin"), data);
  const m = await makeManifest(join(d, "src.bin"), testDevice("owner"), { chunk: 64 * 1024 });
  B2.share(m, join(d, "src.bin"));

  const t0 = Date.now();
  const call = A.n.call(B.d.dev, "gm-slow", null).then(() => "answered", (e: { code?: string }) => e.code);
  const s = A.n.openStream(B.d.dev, "gm-log"); s.on("end", () => { streamEnded = true; });
  const pump = setInterval(() => { if (!s.ended) s.write(randomBytes(64 * 1024)); }, 1);
  const fetch = A.n.fetchFile(m, join(d, "got.bin"), [B.d.dev], { window: 4, timeoutMs: 30_000 });
  const send = A.n.sendFile(B.d.dev, join(d, "src.bin"), { chunk: 64 * 1024 });
  await new Promise((r) => setTimeout(r, 80));
  px.cut();

  const [c, f, sf] = await Promise.all([call, fetch, send]);
  clearInterval(pump);
  assert.equal(c, "gone");
  assert.equal(f.ok, false);
  assert.equal(sf.ok, false);
  assert.ok(await until(() => streamEnded), "the stream ended");
  assert.ok(Date.now() - t0 < 10_000, `everything ended promptly (${Date.now() - t0} ms)`);
  assert.ok(await until(() => A.n.peers().length === 0 && B2.peers().length === 0, 15_000)); // a slow runner still works off the 64 MB
  assert.deepEqual(leftovers(A.n), clean); assert.deepEqual(leftovers(B2), clean);
});

test("chaos: four dials to one peer at once - it never looks gone, and a call over a connection dropped as a duplicate ends at once", async () => {
  for (let round = 0; round < 5; round++) {
    const da = testDevice("a"), db = testDevice("b"), seen: number[] = [], goneWhileHere: string[] = [];
    // a layer (LanNode) learns of a peer leaving through connEnded(c, peerGone): a duplicate must never say gone
    class Layer extends PeerNode { protected override connEnded(_c: unknown, peerGone: boolean) { if (peerGone) goneWhileHere.push("gone"); } }
    const A = new Layer({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, onPeers: (ps) => seen.push(ps.length) });
    const B = new PeerNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0 });
    await B.start(); await A.start();
    B.serve("gm-slow", () => true, () => new Promise((r) => setTimeout(() => r(1), 400).unref()));
    assert.ok(await A.connect("127.0.0.1", B.port));
    const t0 = Date.now();
    const call = A.call(db.dev, "gm-slow").then(() => "answered", (e: { code?: string }) => e.code);
    await Promise.all([1, 2, 3, 4].map(() => A.connect("127.0.0.1", B.port)));
    const r = await call;
    assert.ok(r === "answered" || r === "gone", String(r));
    assert.ok(Date.now() - t0 < 3000, `the call ended within ${Date.now() - t0} ms, not at its 30 s timeout`);
    assert.ok(!seen.slice(1).includes(0), `A never reported the peer gone while a connection stayed: ${seen}`);
    assert.deepEqual(goneWhileHere, [], "a layer was told the peer had gone while it was still connected");
    assert.equal(A.peers().length, 1);
    await A.stop(); await B.stop();
  }
});

test("a stream handler that awaits before it listens still gets every byte, and the end after them", async (t) => {
  const A = node("a"), B = node("b");
  await B.n.start();
  t.after(async () => { await A.n.stop(); await B.n.stop(); });
  assert.ok(await A.n.connect("127.0.0.1", B.n.port));
  const got: Buffer[] = []; let ended = false;
  B.n.onStream("gm-late", async (_p, s) => {
    await new Promise((r) => setTimeout(r, 100)); // the data and the end are all in by now
    s.on("data", (d: Buffer) => got.push(d)); s.on("end", () => { ended = true; });
  });
  const s = A.n.openStream(B.d.dev, "gm-late"), big = randomBytes(300_000);
  s.write(big.subarray(0, 1)); s.write(big.subarray(1)); s.end();
  assert.ok(await until(() => ended));
  assert.ok(Buffer.concat(got).equals(big));
});
