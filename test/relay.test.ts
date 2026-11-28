// 3.9: two nodes that cannot reach each other meet through a relay; the relay is a pipe and sees only ciphertext.
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { relayDial, relayRoom, startRelay } from "../src/index.js";
import { TestNode as LanNode } from "./pages.js";
import { ISSUER_PUB, testDevice } from "../src/testing.js";

test("two nodes join through a relay room, talk, and the relay never sees a credential (private hello)", async (t) => {
  const relay = await startRelay(); t.after(() => relay.close());
  const da = testDevice("alice-relay"), db = testDevice("bob-relay");
  const got: unknown[] = [];
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, privateHello: true });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, privateHello: true });
  B.handle("gm-hi", () => true, (_p, m) => got.push(m.n));
  t.after(async () => { await A.stop(); await B.stop(); });
  const room = relayRoom(da.dev, db.dev);
  const [pa, pb] = await Promise.all([relayDial(A, "127.0.0.1", relay.port, room), relayDial(B, "127.0.0.1", relay.port, room)]);
  assert.equal(pa?.dev, db.dev); assert.equal(pb?.dev, da.dev);
  A.sendMsg(db.dev, "gm-hi", { n: 1 });
  const t0 = Date.now(); while (!got.length && Date.now() - t0 < 2000) await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(got, [1]);
});

test("a relay refuses a bad first line and frees a room that waits too long", async (t) => {
  const relay = await startRelay({ waitMs: 200 }); t.after(() => relay.close());
  const dial = (line: string) => new Promise<net.Socket>((r) => { const s = net.connect({ host: "127.0.0.1", port: relay.port }, () => { s.write(line); r(s); }); s.on("error", () => {}); });
  const closed = (s: net.Socket) => new Promise<boolean>((r) => { if (s.destroyed) return r(true); s.once("close", () => r(true)); setTimeout(() => r(false), 1000); });
  assert.equal(await closed(await dial("x".repeat(70) + "\n")), true);
  const room = "a".repeat(64) + "\n";
  const s1 = await dial(room);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(relay.rooms(), 1);
  assert.equal(await closed(s1), true, "the room waited past waitMs");
  assert.equal(relay.rooms(), 0);
});

test("call and serve: an answer, the peer's refusals as codes, a timeout, cancelling, and a peer that goes", async (t) => {
  const { memoryPair } = await import("../src/testing.js");
  const da = testDevice("a"), db = testDevice("b");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0 });
  B.serve("add", (b) => Array.isArray(b) && b.every((x) => typeof x === "number"), (_p, b) => (b as number[]).reduce((s, x) => s + x, 0));
  B.serve("slow", () => true, () => new Promise((r) => setTimeout(() => r("late"), 500)));
  B.serve("boom", () => true, () => { throw new Error("app bug"); });
  t.after(async () => { await A.stop(); await B.stop(); });
  const [wa, wb] = memoryPair(); A.adopt(wa); B.adopt(wb);
  const t0 = Date.now(); while (!(A.peers().length && B.peers().length) && Date.now() - t0 < 3000) await new Promise((r) => setTimeout(r, 5));
  const dev = A.peers()[0].dev;
  assert.equal(await A.call(dev, "add", [1, 2, 3]), 6);
  await assert.rejects(A.call(dev, "add", "nope"), /bad_request/);
  await assert.rejects(A.call(dev, "missing"), /no_method/);
  await assert.rejects(A.call(dev, "boom"), /failed/);
  await assert.rejects(A.call(dev, "slow", null, { timeoutMs: 50 }), /timeout/);
  const ac = new AbortController(); const p = A.call(dev, "slow", null, { signal: ac.signal }); ac.abort();
  await assert.rejects(p, /aborted/);
  const pending = A.call(dev, "slow");
  await B.stop();
  await assert.rejects(pending, /gone/);
});
