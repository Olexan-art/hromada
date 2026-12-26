// How long a connection takes to open: two nodes over TCP on this machine, from connect() until both sides have proved
// themselves (the work of both sides, in one process). The first one is slower: the code is not warm yet.
//   npx tsx bench/handshake.ts [connections=60]
import { PeerNode } from "../src/index.js";
import { ISSUER_PUB, testDevice } from "../src/testing.js";

const n = Number(process.argv[2] || 60), ms: number[] = [];
const a = testDevice("a"), b = testDevice("b");
const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0 }), B = new PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0 });
await A.start(); await B.start();
for (let i = 0; i < n; i++) {
  const t0 = performance.now();
  if (!(await A.connect("127.0.0.1", B.port))) throw new Error("no connection");
  ms.push(performance.now() - t0);
  A.disconnect(b.dev, "closed");
  while (B.peers().length || A.peers().length) await new Promise((r) => setTimeout(r, 2));
}
const s = [...ms].sort((x, y) => x - y);
console.log(JSON.stringify({ connections: n, firstMs: +ms[0]!.toFixed(1), medianMs: +s[n >> 1]!.toFixed(1), p90Ms: +s[Math.floor(n * 0.9)]!.toFixed(1) }));
await A.stop(); await B.stop();
