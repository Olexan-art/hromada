// 5.6.1: a duplicate connection is retired, not ended at once - the calls in flight on it, either way, are answered.
import { test } from "node:test";
import assert from "node:assert/strict";
import { PeerNode } from "../src/index.js";
import { ISSUER_PUB, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 5)); return f(); };

test("5.6.1: calls in flight on a connection that loses the tie to a duplicate are answered, both ways, and it then ends", async () => {
  let replaced = 0;
  for (let round = 0; round < 8; round++) {
    const da = testDevice("a"), db = testDevice("b");
    const A = new PeerNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0 });
    const B = new PeerNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0 });
    await B.start(); await A.start();
    B.serve("gm-slow", () => true, () => new Promise((r) => setTimeout(() => r("from b"), 400).unref()));
    A.serve("gm-slow", () => true, () => new Promise((r) => setTimeout(() => r("from a"), 400).unref()));
    assert.ok(await A.connect("127.0.0.1", B.port));
    assert.ok(await until(() => B.peers().length === 1));
    const first = (A as unknown as { byDev: Map<string, unknown> }).byDev.get(db.dev);
    const ab = A.call(db.dev, "gm-slow").then((x) => x, (e: { code?: string }) => e.code);
    const ba = B.call(da.dev, "gm-slow").then((x) => x, (e: { code?: string }) => e.code);
    await Promise.all([1, 2, 3, 4].map(() => A.connect("127.0.0.1", B.port)));
    if ((A as unknown as { byDev: Map<string, unknown> }).byDev.get(db.dev) !== first) replaced++;
    assert.equal(await ab, "from b", `round ${round}: the call from a`);
    assert.equal(await ba, "from a", `round ${round}: the call from b`);
    // the duplicates end once their calls are answered: one connection is left on each side
    const conns = (n: PeerNode) => (n as unknown as { conns: Set<{ open: boolean }> }).conns.size;
    assert.ok(await until(() => conns(A) === 1 && conns(B) === 1, 5000), `round ${round}: duplicates left open (${conns(A)}, ${conns(B)})`);
    assert.equal(A.peers().length, 1);
    await A.stop(); await B.stop();
  }
  assert.ok(replaced > 0, "in some round the connection the calls went on lost the tie (the case under test)");
});
