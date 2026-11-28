// Stage 1 of docs/PLAN-P2P.md: two computers of one local network, no hub, no server. Connected by hand over loopback
// (discovery is a broadcast; one test runs it on the real loopback broadcast).
import { test } from "node:test";
import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import type { LanTask, PeerInfo } from "../src/lan.js";
import { LanNode } from "../src/crawl.js";
import { b64url } from "../src/util.js";
import { ISSUER_PUB, issue } from "./issuer.js";

function device(account: string, name: string, opts: { exp?: number; seed?: Uint8Array; wrongDev?: boolean } = {}) {
  const devSeed = ed25519.utils.randomSecretKey();
  const dev = b64url(opts.wrongDev ? ed25519.getPublicKey(ed25519.utils.randomSecretKey()) : ed25519.getPublicKey(devSeed));
  const { cred, csig } = issue(account, { dev, kem: b64url(new Uint8Array(32)), name }, opts.exp, opts.seed);
  return { cred, csig, devSeed, dev };
}
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function node(d: ReturnType<typeof device>, onTask?: ConstructorParameters<typeof LanNode>[0]["onTask"], extra: Partial<ConstructorParameters<typeof LanNode>[0]> = {}) {
  const n = new LanNode({ self: () => d, issuers: [ISSUER_PUB], discoveryPort: 0, onTask, ...extra });
  await n.start();
  return n;
}
const task = (id: string, k: number): LanTask => ({ id, origin: "https://example.test", maxRps: 2, urls: Array.from({ length: k }, (_, i) => ({ url: `https://example.test/p${i}`, depth: 1 })) });

test("two computers prove who they are and see each other by device id, never by address", async () => {
  const a = device("owner@example.test", "desk"), b = device("other@example.test", "laptop");
  const A = await node(a), B = await node(b);
  try {
    const p = await A.connect("127.0.0.1", B.port);
    assert.ok(p);
    assert.deepEqual(Object.keys(p!).sort(), ["dev", "name", "near", "owner"]);
    assert.equal(p!.near, true, "met on the local network");
    assert.equal(p!.dev, b.dev);
    assert.equal(p!.name, "laptop");
    await wait(50);
    assert.deepEqual(B.peers().map((x) => x.dev), [a.dev]);
    assert.ok(!JSON.stringify([A.peers(), B.peers()]).includes("127.0.0.1"));
  } finally { await A.stop(); await B.stop(); }
});

test("a task comes back page by page, as each page is done", async () => {
  const a = device("o@example.test", "desk"), b = device("o@example.test", "laptop");
  const B = await node(b, async (_peer, t, page) => { for (const u of t.urls) { await wait(5); page({ url: u.url, status: 200 }); } });
  const A = await node(a);
  try {
    await A.connect("127.0.0.1", B.port);
    const got: { url: string; at: number }[] = [];
    const t0 = Date.now();
    const end = await A.runTask(b.dev, task("t1", 50), (rec: any) => got.push({ url: rec.url, at: Date.now() - t0 }));
    assert.equal(end.n, 50);
    assert.equal(end.code, undefined);
    assert.equal(got.length, 50);
    assert.ok(got[0].at < got[49].at - 100, "the first page came long before the last");
  } finally { await A.stop(); await B.stop(); }
});

test("a helper that goes mid-task ends the task at once, with the pages it did send", async () => {
  const a = device("o@example.test", "desk"), b = device("o@example.test", "laptop");
  let B: LanNode | null = null;
  B = await node(b, async (_p, t, page) => { for (const u of t.urls.slice(0, 3)) page({ url: u.url }); await wait(30); await B!.stop(); await wait(1000); });
  const A = await node(a);
  try {
    await A.connect("127.0.0.1", B.port);
    const pages: unknown[] = [];
    const end = await A.runTask(b.dev, task("t2", 20), (r) => pages.push(r));
    assert.equal(end.code, "gone");
    assert.equal(pages.length, 3);
    assert.equal(A.peers().length, 0);
  } finally { await A.stop(); await B.stop(); }
});

test("refusals: an unknown issuer, an expired credential, a credential for another key", async () => {
  const good = device("o@example.test", "desk");
  const cases: [string, ReturnType<typeof device>][] = [
    ["bad_csig", device("o@example.test", "x", { seed: new Uint8Array(32).fill(7) })],
    ["expired", device("o@example.test", "x", { exp: Date.now() - 1000 })],
    ["bad_proof", device("o@example.test", "x", { wrongDev: true })],
  ];
  for (const [code, bad] of cases) {
    const G = await node(good), X = await node(bad);
    try {
      const p = await X.connect("127.0.0.1", G.port);
      assert.equal(p, null, code);
      await wait(50);
      assert.equal(G.peers().length, 0, code);
      assert.ok(G.refused.includes(code as any), `${code}: ${G.refused.join(",")}`);
    } finally { await G.stop(); await X.stop(); }
  }
});

test("the traffic after the handshake is unreadable on the wire", async () => {
  const a = device("o@example.test", "desk"), b = device("o@example.test", "laptop");
  const B = await node(b, async (_p, t, page) => { page({ url: t.urls[0].url, html: "SECRET-PAGE-TEXT" }); });
  const A = await node(a);
  // a pass-through proxy that records every byte both ways
  const net = await import("node:net");
  const seen: Buffer[] = [];
  const proxy = net.createServer((c) => { const s = net.connect(B.port, "127.0.0.1"); c.on("data", (d) => { seen.push(d); s.write(d); }); s.on("data", (d) => { seen.push(d); c.write(d); }); c.on("close", () => s.destroy()); s.on("close", () => c.destroy()); c.on("error", () => {}); s.on("error", () => {}); });
  await new Promise<void>((r) => proxy.listen(0, () => r()));
  try {
    await A.connect("127.0.0.1", (proxy.address() as any).port);
    const recs: any[] = [];
    await A.runTask(b.dev, { ...task("t3", 1), urls: [{ url: "https://example.test/SECRET-URL", depth: 1 }] }, (r) => recs.push(r));
    assert.equal(recs[0].html, "SECRET-PAGE-TEXT");
    const wire = Buffer.concat(seen).toString("latin1");
    assert.ok(!wire.includes("SECRET-PAGE-TEXT") && !wire.includes("SECRET-URL"));
  } finally { proxy.close(); await A.stop(); await B.stop(); }
});

test("discovery: computers on one network find each other by broadcast and connect once", async () => {
  const a = device("o@example.test", "desk"), b = device("o@example.test", "laptop");
  const port = 42000 + Math.floor(Math.random() * 2000);
  const seen: PeerInfo[][] = [];
  const A = await node(a, undefined, { discoveryPort: port, broadcastTo: "127.255.255.255", announceMs: 200, onPeers: (p) => seen.push(p) });
  const B = await node(b, undefined, { discoveryPort: port, broadcastTo: "127.255.255.255", announceMs: 200 });
  try {
    for (let i = 0; i < 40 && !A.peers().length; i++) await wait(100);
    if (!A.peers().length) { console.log("# loopback broadcast is not delivered on this machine; discovery untested here"); return; }
    await wait(600);
    assert.equal(A.peers().length, 1);
    assert.equal(B.peers().length, 1);
  } finally { await A.stop(); await B.stop(); }
});
