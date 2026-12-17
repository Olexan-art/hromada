// 5.7.1: a peer that comes back from another address (it changed network and dialled again) takes its place at once,
// instead of losing the tie to the old connection - dead in real life, though not yet silent long enough to end.
// Here the "move" is a dial from another of this computer's addresses (loopback, then the LAN address, and back):
// each time the new connection must be the one kept, on both sides. Without the rule the tie would keep the newer one
// only half of the time.
import { strict as assert } from "node:assert";
import { mkdtempSync } from "node:fs";
import os, { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createMesh, joinMesh } from "../src/mesh.js";

const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 4000 } } };
const until = async (ok: () => boolean, ms = 5000) => {
  const t0 = Date.now();
  while (!ok()) {
    if (Date.now() - t0 > ms) return false;
    await new Promise((r) => setTimeout(r, 25));
  }
  return true;
};
const lanAddress = () => {
  for (const list of Object.values(os.networkInterfaces())) for (const a of list ?? []) if (a.family === "IPv4" && !a.internal) return a.address;
  return undefined;
};
type Inner = { node: { connect(h: string, p: number): Promise<unknown>; byDev: Map<string, unknown>; remoteOf: WeakMap<object, string> } };
const remoteSeenBy = (m: unknown, dev: string) => {
  const n = (m as Inner).node;
  const c = n.byDev.get(dev);
  return c ? n.remoteOf.get(c as object) : undefined;
};

test("5.7.1 moved: a peer back from another address takes the place of the old connection at once", async (t) => {
  const lan = lanAddress();
  if (!lan) return t.skip("no LAN address on this machine");
  const A = await createMesh({ dir: mkdtempSync(join(tmpdir(), "hromada-moved-a-")), name: "desktop", ...fast });
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: mkdtempSync(join(tmpdir(), "hromada-moved-b-")), name: "laptop", ...fast });
  try {
    assert.ok(await until(() => A.members().some((m) => m.name === "laptop") && !!remoteSeenBy(A, B.dev)), "connected");
    for (const via of [lan, "127.0.0.1", lan, "127.0.0.1"]) {
      if (remoteSeenBy(A, B.dev) === via) continue;
      // 5.8: a connection younger than 5 s that another address replaces is taken for a dial from both sides, not a move
      await new Promise((r) => setTimeout(r, 5200));
      await (B as unknown as Inner).node.connect(via, A.port);
      // the desktop keeps the connection from the new address, and so does the laptop (to the address it dialled)
      assert.ok(await until(() => remoteSeenBy(A, B.dev) === via), `the desktop keeps the laptop's new connection from ${via} (has ${remoteSeenBy(A, B.dev)})`);
      assert.ok(await until(() => remoteSeenBy(B, A.dev) === via), `the laptop keeps its new connection to ${via} (has ${remoteSeenBy(B, A.dev)})`);
      assert.ok(A.members().some((m) => m.name === "laptop"), "and the two stay connected");
    }
  } finally {
    await B.stop();
    await A.stop();
  }
});
