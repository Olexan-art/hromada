// Stage 2 of docs/PLAN-P2P.md: two computers meet on a DHT (a private one here, so the test needs no internet; the
// public one with PV_PUBLIC_DHT=1), prove themselves and stream a task's pages back, with no server of ours.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { LanNode } from "../src/crawl.js";
import { SwarmLink } from "../src/swarm.js";
import { b64url } from "../src/util.js";
import { ISSUER_PUB, issue } from "./issuer.js";

const req = createRequire(import.meta.url);
function device(account: string, name: string) {
  const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
  return { ...issue(account, { dev, kem: b64url(new Uint8Array(32)), name }), devSeed, dev };
}
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

test("two computers find each other on a DHT and a task's pages stream back, no server of ours", async (t) => {
  const pub = process.env.PV_PUBLIC_DHT === "1";
  const testnet = pub ? null : await req("hyperdht/testnet")(3, { teardown: t.after.bind(t) });
  const bootstrap = testnet ? testnet.bootstrap : undefined;
  const topic = randomBytes(32); // a topic of its own, so two runs never meet
  const a = device("o@example.test", "desk"), b = device("x@example.test", "far-away");
  const A = new LanNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const B = new LanNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0, onTask: async (_p, task, page) => { for (const u of task.urls) { await wait(5); page({ url: u.url, status: 200 }); } } });
  await A.start(); await B.start();
  const SA = new SwarmLink(A, { bootstrap, topic }), SB = new SwarmLink(B, { bootstrap, topic });
  t.after(async () => { await SA.stop(); await SB.stop(); await A.stop(); await B.stop(); });
  const t0 = Date.now();
  await SB.start(); await SA.start();
  for (let i = 0; i < 300 && !A.peers().length; i++) await wait(100);
  const metMs = Date.now() - t0;
  assert.equal(A.peers().length, 1, "met through the DHT");
  assert.equal(A.peers()[0].dev, b.dev);
  assert.ok(!JSON.stringify(A.peers()).match(/\d+\.\d+\.\d+\.\d+/), "no address in what the add-on knows of a peer");
  const got: string[] = [];
  const end = await A.runTask(b.dev, { id: "t1", origin: "https://example.test", maxRps: 2, urls: Array.from({ length: 30 }, (_, i) => ({ url: `https://example.test/p${i}`, depth: 1 })) }, (r: any) => got.push(r.url));
  assert.equal(end.n, 30);
  assert.equal(got.length, 30);
  console.log(`# met after ${metMs} ms on the ${pub ? "public" : "private"} DHT`);
});
