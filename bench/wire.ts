// The protocol alone, no disk: two processes (each its own node), one writes 1 MB chunks into a stream (st1) to the other
// over TCP on this machine, with the cipher the peers agree on.   npx tsx bench/wire.ts [megabytes=400] [xchacha]
// "xchacha" leaves aead2 out on both sides, for comparison.
import { fork } from "node:child_process";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { PeerNode } from "../src/index.js";
import { ISSUER_PUB, testDevice } from "../src/testing.js";

const [role, ...rest] = process.argv.slice(2);
const OLD = ["kdf2", "bin1", "rk1", "file1", "hs2", "ph1", "rpc1", "mf1", "st1"];

if (role === "recv") {
  const xchacha = rest.includes("xchacha");
  const me = testDevice("recv"), node = new PeerNode({ self: () => me, issuers: [ISSUER_PUB], discoveryPort: 0, limits: { msgsPerSec: 1e6, burst: 1e6 }, ...(xchacha ? { protocol: OLD } : {}) });
  node.onStream("bench", (_p, s) => { let n = 0; s.on("data", (d: Buffer) => { n += d.length; }); s.on("end", () => process.send!({ got: n})); });
  await node.start();
  process.send!({ port: node.port });
  process.on("message", async (m: unknown) => { if (m === "stop") { await node.stop(); process.exit(0); } });
} else {
  const mb = Number(role || 400), xchacha = rest.includes("xchacha");
  const child = fork(fileURLToPath(import.meta.url), ["recv", ...(xchacha ? ["xchacha"] : [])], { execArgv: ["--import", "tsx"] });
  const port = await new Promise<number>((r) => child.once("message", (m: { port: number }) => r(m.port)));
  const me = testDevice("send"), node = new PeerNode({ self: () => me, issuers: [ISSUER_PUB], discoveryPort: 0, ...(xchacha ? { protocol: OLD } : {}) });
  await node.start();
  const peer = await node.connect("127.0.0.1", port);
  if (!peer) throw new Error("no connection");
  const chunk = randomBytes(1024 * 1024), s = node.openStream(peer.dev, "bench");
  const got = new Promise<number>((r) => child.on("message", (m: { got?: number }) => { if (m.got !== undefined) r(m.got); }));
  const t0 = performance.now();
  for (let i = 0; i < mb; i++) if (!s.write(chunk)) await new Promise((r) => s.once("drain", r));
  s.end();
  const n = await got, sec = (performance.now() - t0) / 1000;
  console.log(JSON.stringify({ megabytes: mb, cipher: node.protoOf(peer.dev).includes("aead2") ? "aes-256-gcm (aead2)" : "xchacha20-poly1305 (JS)", ok: n === mb * 1024 * 1024, s: +sec.toFixed(2), MBps: +(mb / sec).toFixed(0) }));
  await node.stop(); child.send("stop");
}
