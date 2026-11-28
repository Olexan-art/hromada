// 3.5: hs2 - the session keys from Noise XX, bound to both hellos byte for byte, the device keys as Noise static keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import type { TestOptions as LanOptions } from "./pages.js";
import { TestNode as LanNode } from "./pages.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 3000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 5)); return f(); };
function joined(a: Partial<LanOptions> = {}, b: Partial<LanOptions> = {}, da = testDevice("a"), db = testDevice("b")) {
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, ...b });
  const [wa, wb] = memoryPair();
  A.adopt(wa); B.adopt(wb);
  return { A, B };
}

test("two current peers agree on hs2 and talk over the Noise keys", async (t) => {
  const got: unknown[] = [];
  const { A, B } = joined({}, { onPages: async (_p, _c, r) => { got.push(...r); return true; } });
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  const dev = A.peers()[0].dev;
  assert.ok(A.protoOf(dev).includes("hs2"));
  for (let i = 0; i < 5; i++) A.sendPages(dev, 1, i, [{ i }]);
  assert.ok(await until(() => got.length === 5));
});

test("without hs2 on one side, the older proof and kdf2 keys are used, and it still works", async (t) => {
  const got: unknown[] = [];
  const { A, B } = joined({ protocol: ["kdf2", "bin1", "rk1", "file1"] }, { onPages: async (_p, _c, r) => { got.push(...r); return true; } });
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  assert.equal(A.protoOf(A.peers()[0].dev).includes("hs2"), false);
  A.sendPages(A.peers()[0].dev, 1, 0, [{ ok: 1 }]);
  assert.ok(await until(() => got.length === 1));
});

test("a valid credential with another device's key cannot pass: the Noise static key must be the credential's", async (t) => {
  const real = testDevice("real"), thief = testDevice("thief");
  const forged = { ...real, devSeed: thief.devSeed }; // real's credential, thief's key
  const { A, B } = joined({}, {}, forged as typeof real);
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await until(() => B.refused.includes("bad_proof") || A.refused.includes("bad_proof")));
  assert.equal(B.peers().length, 0);
});

test("one space added to a hello on the way breaks the handshake (the hellos are the Noise prologue, byte for byte)", async (t) => {
  const da = testDevice("a"), db = testDevice("b");
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0 });
  await B.start(); await A.start();
  const proxy = net.createServer((client) => {
    const up = net.connect({ host: "127.0.0.1", port: B.port });
    let first = true, buf = Buffer.alloc(0);
    client.on("data", (d) => {
      if (!first) return void up.write(d);
      buf = Buffer.concat([buf, d]); if (buf.length < 4) return; const len = buf.readUInt32BE(0); if (buf.length < 4 + len) return;
      // the same JSON, the same meaning, one byte more
      const body = Buffer.from(buf.subarray(4, 4 + len).toString().replace("{", "{ ")), head = Buffer.alloc(4); head.writeUInt32BE(body.length);
      up.write(Buffer.concat([head, body, buf.subarray(4 + len)])); first = false;
    });
    up.on("data", (d) => client.write(d));
    client.on("close", () => up.destroy()); up.on("close", () => client.destroy()); client.on("error", () => {}); up.on("error", () => {});
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
  t.after(async () => { await A.stop(); await B.stop(); proxy.close(); });
  assert.equal(await A.connect("127.0.0.1", (proxy.address() as net.AddressInfo).port), null);
  assert.ok(await until(() => A.refused.includes("bad_proof") || B.refused.includes("bad_proof") || A.refused.includes("bad_frame") || B.refused.includes("bad_frame")));
  assert.equal(B.peers().length, 0);
});
