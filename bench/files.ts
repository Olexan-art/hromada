// File transfer benchmark: npx tsx bench/files.ts <file> [rttMs] [window] [chunkKB]
// Two nodes on this machine; with rttMs > 0 every byte crosses a local proxy that holds it rttMs/2 each way, as a link
// between countries does. Reports the speed and the bytes that crossed the wire.
import net from "node:net";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { PeerNode as LanNode } from "../src/index.js";
import { b64url } from "../src/util.js";
import { ISSUER_PUB, issue } from "../test/issuer.js";

const [src, rttArg, winArg, chunkArg] = process.argv.slice(2);
const RTT = Number(rttArg || 0), WINDOW = Number(winArg || 8), CHUNK = Number(chunkArg || 256) * 1024;
function device(name: string) {
  const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
  return { ...issue(name + "@example.test", { dev, kem: b64url(new Uint8Array(32)), name }), devSeed, dev };
}
const d = mkdtempSync(join(tmpdir(), "pvf-bench-"));
const B = new LanNode({ self: () => device("receiver"), issuers: [ISSUER_PUB], discoveryPort: 0, onFileOffer: () => join(d, "in.bin") });
const A = new LanNode({ self: () => device("sender"), issuers: [ISSUER_PUB], discoveryPort: 0 });
await B.start(); await A.start();
// the delaying proxy: what comes in goes out rtt/2 later, in order
let wire = 0;
const proxy = net.createServer((client) => {
  const up = net.connect({ host: "127.0.0.1", port: B.port });
  const relay = (from: net.Socket, to: net.Socket, count: boolean) => from.on("data", (b) => { if (count) wire += b.length; if (RTT) setTimeout(() => to.write(b), RTT / 2); else to.write(b); });
  relay(client, up, true); relay(up, client, false);
  client.on("close", () => up.destroy()); up.on("close", () => client.destroy());
  client.on("error", () => {}); up.on("error", () => {});
});
await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
if (!(await A.connect("127.0.0.1", (proxy.address() as net.AddressInfo).port))) throw new Error("no connection");
while (!A.peers().length) await new Promise((r) => setTimeout(r, 10));
const size = statSync(src).size;
wire = 0;
const r = await A.sendFile(A.peers()[0].dev, src, { window: WINDOW, chunk: CHUNK });
console.log(JSON.stringify({ file: src.split(/[\\/]/).pop(), MB: +(size / 1048576).toFixed(1), rttMs: RTT, window: WINDOW, chunkKB: CHUNK / 1024, ok: r.ok, code: r.code, s: +(r.ms / 1000).toFixed(2), MBps: +((size / 1048576) / (r.ms / 1000)).toFixed(1), overhead: +(wire / size).toFixed(3) }));
await A.stop(); await B.stop(); proxy.close(); rmSync(d, { recursive: true, force: true });
