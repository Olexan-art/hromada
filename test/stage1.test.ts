// 3.2: timings per node, statistics without addresses, the in-memory wire pair of hromada/testing.
import { test } from "node:test";
import assert from "node:assert/strict";
import { TestNode as LanNode } from "./pages.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 3000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 5)); return f(); };
function joined(a: Partial<import("./pages.js").TestOptions> = {}, b: Partial<import("./pages.js").TestOptions> = {}) {
  const da = testDevice("a"), db = testDevice("b");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, ...b });
  const [wa, wb] = memoryPair();
  A.adopt(wa); B.adopt(wb);
  return { A, B };
}

test("two nodes over a memory wire: they connect, count what went through, and no statistic holds an address", async (t) => {
  const { A, B } = joined({ timings: { rekeyFrames: 5 } }, { onPages: async () => true });
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  const dev = A.peers()[0].dev;
  for (let i = 0; i < 12; i++) A.sendPages(dev, 1, i, [{ i }]);
  assert.ok(await until(() => B.stats().frames.in >= 14));
  const s = A.stats();
  assert.equal(s.peers, 1);
  assert.equal(s.legacyPeers, 0);
  assert.deepEqual(s.opened, { current: 1, legacy: 0 });
  assert.ok(s.rekeys >= 2, `rekeys: ${s.rekeys} (every 5 frames on this node)`);
  assert.ok(B.stats().rekeys >= 2, "the receiver counts the rekeys it followed");
  assert.ok(s.bytes.out > 0 && B.stats().bytes.in > 0);
  assert.ok(!JSON.stringify([s, B.stats()]).match(/\d+\.\d+\.\d+\.\d+|::/), "no address anywhere");
});

test("a 1.x peer is counted as legacy (the telemetry that decides when to refuse 1.x)", async (t) => {
  const { A, B } = joined({ protocol: [] });
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await until(() => B.peers().length === 1));
  assert.equal(B.stats().legacyPeers, 1);
  assert.deepEqual(B.stats().opened, { current: 0, legacy: 1 });
});

test("timings belong to the node: A's short heartbeat and silence limit are A's alone", async (t) => {
  // a beat of 100 ms: the sleep guard (a tick more than two beats late gets 5 s of grace) is not set off by a busy
  // machine's late timers, which it was with 20 ms beats
  const { A, B } = joined({ timings: { pingMs: 100, silentMs: 400 } });
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await until(() => A.peers().length === 1));
  const outB = B.stats().frames.out;
  await new Promise((r) => setTimeout(r, 350));
  assert.ok(A.stats().frames.out >= 2, "A pings every 100 ms");
  assert.equal(B.stats().frames.out, outB, "B keeps its 15 s heartbeat: it sent nothing more");
  // B says nothing for 400 ms: A ends the connection by its own limit; B was never told to shorten anything
  assert.ok(await until(() => A.refused.includes("timeout"), 10_000));
});

test("an application's own message type: checked by its own check, ignored by a peer without it, refused when it does not fit", async (t) => {
  const got: unknown[] = [];
  const { A, B } = joined();
  t.after(async () => { await A.stop(); await B.stop(); });
  B.handle("gm-hello", (m) => typeof m.text === "string" && (m.text as string).length < 100, (_p, m) => got.push(m.text));
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  const dev = A.peers()[0].dev, back = B.peers()[0].dev;
  assert.equal(A.sendMsg(dev, "gm-hello", { text: "hi" }), true);
  assert.ok(await until(() => got.length === 1));
  assert.deepEqual(got, ["hi"]);
  assert.equal(B.sendMsg(back, "gm-hello", { text: "A has no handler" }), true);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(A.peers().length, 1, "a type without a handler is ignored");
  assert.throws(() => A.sendMsg(dev, "rpc", {}), /own/);
  assert.throws(() => B.handle("sopen", () => true, () => {}), /own/);
  assert.throws(() => B.handle("Bad Type", () => true, () => {}), /lower case/);
  A.sendMsg(dev, "gm-hello", { text: 5 });
  assert.ok(await until(() => B.refused.includes("bad_frame")), "a body that does not fit ends the connection");
});
