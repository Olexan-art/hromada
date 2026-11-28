// Transfer benchmark: two nodes over local TCP, N blocks of packed records from one to the other, each acknowledged.
// Usage: npx tsx bench/transfer.ts <file of JSON lines> [blocks] [window]
// It counts the bytes that cross the socket, so the framing's own cost shows, not only the payload's.
import { readFileSync } from "node:fs";
import { brotliCompressSync } from "node:zlib";
import { ed25519 } from "@noble/curves/ed25519.js";
import { LanNode, type Block } from "../src/crawl.js";
import { b64url } from "../src/util.js";
import { ISSUER_PUB, issue } from "../test/issuer.js";

const file = process.argv[2], N = Number(process.argv[3] || 200), WINDOW = Number(process.argv[4] || 1), RTT = Number(process.argv[5] || 0);
const recs = readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
// a stand-in codec (the protocol does not care what is inside a block): JSON lines, brotli
const blocks: Block[] = [];
for (let i = 0; blocks.length < N; i = (i + 50) % recs.length) blocks.push({ codec: 99, payload: brotliCompressSync(Buffer.from(recs.slice(i, i + 50).map((r) => JSON.stringify(r)).join("\n"))) });
const codec = { caps: ["rp99"], decode: (_b: Block) => Array.from({ length: 50 }, () => ({})) };

function device(name: string) {
  const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
  return { ...issue(name + "@example.test", { dev, kem: b64url(new Uint8Array(32)), name }), devSeed, dev };
}
const a = device("sender"), b = device("receiver");
let got = 0, wire = 0;
const acks = new Map<number, () => void>();
const B = new LanNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0, blocks: codec, onPages: async (_p, _c, r) => { got += r.length; if (RTT) await new Promise((res) => setTimeout(res, RTT)); return true; } });
const A = new LanNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0, blocks: codec, onPagesAck: (_p, _c, batch) => { acks.get(batch)?.(); acks.delete(batch); } });
await B.start(); await A.start();
// count what crosses the wire: wrap the server's sockets
const srv = (B as any).server as import("node:net").Server;
srv.on("connection", (s) => s.on("data", (d: Buffer) => { wire += d.length; }));
if (!(await A.connect("127.0.0.1", B.port))) throw new Error("no connection");
while (!A.peers().length) await new Promise((r) => setTimeout(r, 10));
const dev = A.peers()[0].dev;
const payload = blocks.reduce((n, x) => n + x.payload.length, 0);
wire = 0;
const t0 = performance.now();
let next = 0;
const one = (i: number) => new Promise<void>((res) => { acks.set(i, res); if (!A.sendBlock(dev, 1, i, blocks[i])) throw new Error("not sent"); });
await Promise.all(Array.from({ length: Math.min(WINDOW, N) }, async () => { while (next < N) await one(next++); }));
const ms = performance.now() - t0;
console.log(JSON.stringify({ blocks: N, window: WINDOW, rttMs: RTT, payloadKB: Math.round(payload / 1024), wireKB: Math.round(wire / 1024), overhead: +(wire / payload).toFixed(3), ms: Math.round(ms), MBps: +((payload / 1048576) / (ms / 1000)).toFixed(1), records: got }));
await A.stop(); await B.stop();
