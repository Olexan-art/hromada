// The protocol alone, no disk: two processes (each its own core), one sends 1 MB blocks to the other over TCP on this
// machine, with the window and the cipher the peers agree on.   npx tsx bench/wire.ts [blocks=400] [window=32] [xchacha]
// "xchacha" leaves aead2 out on both sides, for comparison.
import { fork } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { LanNode, type Block } from "../src/index.js";
import { ISSUER_PUB, testDevice } from "../src/testing.js";

const [role, ...rest] = process.argv.slice(2);
const OLD = ["kdf2", "bin1", "rk1", "file1", "hs2", "ph1"];
const codec = { caps: ["rp1"], decode: (_b: Block) => [0] as unknown[] }; // the protocol is measured, not a decoder

if (role === "recv") {
  const xchacha = rest.includes("xchacha");
  const node = new LanNode({ self: () => testDevice("recv"), issuers: [ISSUER_PUB], discoveryPort: 0, blocks: codec, onPages: async () => true, limits: { msgsPerSec: 1e6, burst: 1e6 }, ...(xchacha ? { protocol: OLD } : {}) });
  await node.start();
  process.send!({ port: node.port });
  process.on("message", async () => { await node.stop(); process.exit(0); });
} else {
  const blocks = Number(role || 400), win = Number(rest[0] || 32), xchacha = rest.includes("xchacha");
  const child = fork(fileURLToPath(import.meta.url), ["recv", ...(xchacha ? ["xchacha"] : [])], { execArgv: ["--import", "tsx"] });
  const port = await new Promise<number>((r) => child.once("message", (m: { port: number }) => r(m.port)));
  const node = new LanNode({ self: () => testDevice("send"), issuers: [ISSUER_PUB], discoveryPort: 0, blocks: codec, ...(xchacha ? { protocol: OLD } : {}) });
  await node.start();
  const peer = await node.connect("127.0.0.1", port);
  if (!peer) throw new Error("no connection");
  const payload = randomBytes(1024 * 1024), list: Block[] = Array.from({ length: blocks }, () => ({ codec: 1, payload }));
  const t0 = performance.now();
  const oks = await node.sendBlocks(peer.dev, 1, 0, list, { window: win });
  const s = (performance.now() - t0) / 1000;
  console.log(JSON.stringify({ blocks, window: win, cipher: node.protoOf(peer.dev).includes("aead2") ? "aes-256-gcm (aead2)" : "xchacha20-poly1305 (JS)", ok: oks.filter(Boolean).length, s: +s.toFixed(2), MBps: +(blocks / s).toFixed(0) }));
  await node.stop(); child.send("stop");
}
