// 3.6: the private hello, limits against a flood, and the core node without the crawl layer.
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { PeerNode, type LanOptions } from "../src/index.js";
import { LanNode } from "../src/crawl.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 3000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 5)); return f(); };

/** Two nodes through a TCP proxy that keeps every byte both ways, as a passive observer on the path would. */
async function observed(t: any, a: Partial<LanOptions>, b: Partial<LanOptions>) {
  const da = testDevice("alice-device"), db = testDevice("bob-device");
  const got: unknown[] = [];
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, onPages: async (_p, _c, r) => { got.push(...r); return true; }, ...b });
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a });
  await B.start(); await A.start();
  const seen: Buffer[] = [];
  const proxy = net.createServer((client) => {
    const up = net.connect({ host: "127.0.0.1", port: B.port });
    client.on("data", (d) => { seen.push(d); up.write(d); }); up.on("data", (d) => { seen.push(d); client.write(d); });
    client.on("close", () => up.destroy()); up.on("close", () => client.destroy()); client.on("error", () => {}); up.on("error", () => {});
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
  t.after(async () => { await A.stop(); await B.stop(); proxy.close(); });
  const peer = await A.connect("127.0.0.1", (proxy.address() as net.AddressInfo).port);
  const wire = () => Buffer.concat(seen).toString("latin1");
  return { A, B, da, db, peer, got, wire };
}

test("private hello on both sides: they connect, and no credential, owner or device name crosses the wire in the clear", async (t) => {
  const { A, B, da, db, peer, got, wire } = await observed(t, { privateHello: true, requireProto: ["hs2"] }, { privateHello: true, requireProto: ["hs2"] });
  assert.ok(peer, "connected");
  assert.ok(await until(() => B.peers().length === 1));
  A.sendPages(A.peers()[0].dev, 1, 0, [{ hello: 1 }]);
  assert.ok(await until(() => got.length === 1));
  for (const secret of [da.cred, db.cred, da.dev, db.dev, "alice-device", "bob-device"]) assert.equal(wire().includes(secret), false, "seen on the wire: " + secret.slice(0, 20));
});

test("the older open hello shows the credential to the same observer (what the private hello removes)", async (t) => {
  const { peer, da, wire } = await observed(t, {}, {});
  assert.ok(peer);
  assert.ok(wire().includes(da.cred.slice(0, 40)));
});

test("a private hello meets a current open one: still connected (the private side's credential stays hidden)", async (t) => {
  const { A, peer, da, wire } = await observed(t, { privateHello: true }, {});
  assert.ok(peer);
  assert.equal(A.peers().length, 1);
  assert.equal(wire().includes(da.cred.slice(0, 40)), false, "the private side's credential is not in the clear");
});

test("a private hello and a peer without hs2: refused as old_peer", async (t) => {
  const da = testDevice("a"), db = testDevice("b");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, privateHello: true });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, protocol: ["kdf2", "bin1", "rk1", "file1"] });
  t.after(async () => { await A.stop(); await B.stop(); });
  const [wa, wb] = memoryPair(); A.adopt(wa); B.adopt(wb);
  assert.ok(await until(() => A.refused.includes("old_peer") || B.refused.length > 0));
  assert.equal(A.peers().length, 0);
});

test("stats say how many peers cannot answer a private hello (the count that decides when to turn it on)", async (t) => {
  const da = testDevice("a"), db = testDevice("b"), dc = testDevice("c");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const C = new LanNode({ self: () => dc, issuers: [ISSUER_PUB], discoveryPort: 0, protocol: ["kdf2", "bin1", "rk1", "file1", "hs2"] });
  t.after(async () => { await A.stop(); await B.stop(); await C.stop(); });
  const [w1, w2] = memoryPair(), [w3, w4] = memoryPair();
  A.adopt(w1); B.adopt(w2); A.adopt(w3); C.adopt(w4);
  assert.ok(await until(() => A.peers().length === 2));
  assert.equal(A.stats().noPrivateHello, 1, "C speaks hs2 but not ph1 (a 3.5 peer)");
});

test("limits: unproved connections are capped (in all and per address); a flood of messages ends the connection", async (t) => {
  const db = testDevice("b");
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, limits: { maxPending: 3, perAddress: 2, msgsPerSec: 50, burst: 20 } });
  await B.start(); t.after(() => B.stop());
  // three silent sockets from 127.0.0.1: the third is over the per-address cap
  const socks = await Promise.all([0, 1, 2].map(() => new Promise<net.Socket>((r) => { const s = net.connect({ host: "127.0.0.1", port: B.port }, () => r(s)); s.on("error", () => {}); })));
  t.after(() => { for (const s of socks) s.destroy(); });
  assert.ok(await until(() => B.refused.includes("too_many")));
  // memory wires carry no address: only the total cap applies (2 pending already, so one more fits, the next does not)
  const extra = [memoryPair(), memoryPair()];
  B.adopt(extra[0][1]); assert.equal(B.adopt(extra[1][1]), null, "over the total of 3");
  for (const s of socks) s.destroy();
  await new Promise((r) => setTimeout(r, 50));
  // a proved peer that floods
  const da = testDevice("a");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0 });
  await A.start(); t.after(() => A.stop());
  assert.ok(await A.connect("127.0.0.1", B.port));
  const dev = A.peers()[0].dev;
  for (let i = 0; i < 200; i++) A.sendPages(dev, 1, i, [{ i }]);
  assert.ok(await until(() => B.refused.includes("rate")));
});

test("the core node without the crawl layer: crawl messages are unknown to it (ignored), and an application may define its own", async (t) => {
  const da = testDevice("a"), db = testDevice("b");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const B = new PeerNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const tasks: unknown[] = [];
  B.handle("gm-ping", (m) => typeof m.n === "number", (_p, m) => tasks.push(m.n));
  t.after(async () => { await A.stop(); await B.stop(); });
  const [wa, wb] = memoryPair(); A.adopt(wa); B.adopt(wb);
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  A.sendPages(A.peers()[0].dev, 1, 0, [{ ignored: true }]);
  A.sendMsg(A.peers()[0].dev, "gm-ping", { n: 7 });
  assert.ok(await until(() => tasks.length === 1));
  assert.equal(B.peers().length, 1, "the crawl message did not end anything");
  assert.equal("runTask" in B, false, "no crawl methods on the core node");
});
