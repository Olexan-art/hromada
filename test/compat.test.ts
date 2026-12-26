// 5.0: the core against older releases, over the core's own features (the crawl-based compatibility test left with the
// crawl layer). Each tag's src is taken from git into .compat/<tag> (ignored) and run beside the current PeerNode: the
// handshake, an application's message type both ways, rpc (3.9+) and streams (4.0+). Skipped where git or the tag is missing
// (a tarball, a shallow clone).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { PeerNode } from "../src/index.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const ROOT = join(import.meta.dirname, "..");
const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };

function extract(tag: string): string | null {
  const dir = join(ROOT, ".compat", tag);
  if (existsSync(join(dir, "src", "index.ts"))) return dir;
  try {
    const files = execFileSync("git", ["-C", ROOT, "ls-tree", "-r", "--name-only", tag, "src"], { encoding: "utf8" }).split("\n").filter((f) => f.endsWith(".ts"));
    for (const f of files) {
      mkdirSync(dirname(join(dir, f)), { recursive: true });
      writeFileSync(join(dir, f), execFileSync("git", ["-C", ROOT, "show", `${tag}:${f}`], { maxBuffer: 16 * 1024 * 1024 }));
    }
    return existsSync(join(dir, "src", "index.ts")) ? dir : null;
  } catch { return null; }
}

for (const tag of ["v3.6.1", "v3.9.0", "v4.0.0", "v4.3.0"]) {
  test(`5.0 and ${tag} meet: handshake, app messages both ways${tag >= "v3.9" ? ", rpc" : ""}${tag >= "v4.0" ? ", streams" : ""}`, async (t) => {
    const dir = extract(tag);
    if (!dir) return t.skip(`git archive ${tag} is not available here`);
    const old = (await import(pathToFileURL(join(dir, "src", "index.ts")).href)) as { PeerNode: typeof PeerNode };
    const a = testDevice("new"), b = testDevice("old");
    const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0 });
    const B = new old.PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0 });
    t.after(async () => { await A.stop(); await B.stop(); });
    const gotA: unknown[] = [], gotB: unknown[] = [];
    A.handle("app-note", (m) => typeof m.n === "number", (_p, m) => gotA.push(m.n));
    B.handle("app-note", (m) => typeof m.n === "number", (_p, m) => gotB.push(m.n));
    const [wa, wb] = memoryPair();
    A.adopt(wa); B.adopt(wb);
    assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1), "connected");
    assert.ok(A.protoOf(b.dev).includes("hs2"), "Noise XX with " + tag);
    assert.equal(A.protoOf(b.dev).includes("lk1"), false, "lk1 is not said by " + tag);
    A.sendMsg(b.dev, "app-note", { n: 1 }); B.sendMsg(a.dev, "app-note", { n: 2 });
    assert.ok(await until(() => gotA.length === 1 && gotB.length === 1));
    assert.deepEqual([gotA, gotB], [[2], [1]]);
    if (tag >= "v3.9") {
      B.serve("twice", (x) => typeof x === "number", (_p, x) => (x as number) * 2);
      A.serve("half", (x) => typeof x === "number", (_p, x) => (x as number) / 2);
      assert.equal(await A.call(b.dev, "twice", 21), 42);
      assert.equal(await B.call(a.dev, "half", 42), 21);
    }
    if (tag >= "v4.0") {
      const chunks: Buffer[] = [];
      B.onStream("echo-in", (_p, s) => { s.on("data", (d: Buffer) => chunks.push(d)); });
      const s = A.openStream(b.dev, "echo-in");
      s.write(Buffer.alloc(300_000, 7)); s.end();
      assert.ok(await until(() => chunks.reduce((n, c) => n + c.length, 0) === 300_000), "300 KB through a stream");
    }
  });
}

test("5.9 and v5.7.2 meet: every kind of handshake, and an old peer that makes 9000 quick calls is slowed down, not cut", async (t) => {
  const dir = extract("v5.7.2");
  if (!dir) return t.skip("git archive v5.7.2 is not available here");
  const old = (await import(pathToFileURL(join(dir, "src", "index.ts")).href)) as { PeerNode: typeof PeerNode };
  const key = new Uint8Array(32).fill(7), psk = { mine: () => key, keys: () => [key], required: true };
  const kinds: Array<Record<string, unknown>> = [{}, { privateHello: true }, { psk }, { protocol: ["kdf2", "bin1", "rk1", "file1"] }, { protocol: [] }];
  for (const o of kinds) for (let i = 0; i < 4; i++) {
    const a = testDevice("new"), b = testDevice("old");
    const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0, ...o }), B = new old.PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0, ...o });
    const [wa, wb] = memoryPair();
    A.adopt(wa); B.adopt(wb); // who starts the Noise handshake is by chance (the challenges): four tries of each kind
    assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1), `${JSON.stringify(Object.keys(o))}: new ${A.refused}, old ${B.refused}`);
    await A.stop(); await B.stop();
  }
  const a = testDevice("new"), b = testDevice("old");
  const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0 }), B = new old.PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0 });
  t.after(async () => { await B.stop(); await A.stop(); });
  await A.start();
  assert.ok(await B.connect("127.0.0.1", A.port));
  assert.ok(await until(() => A.peers().length === 1));
  A.serve("echo", () => true, (_p, x) => x);
  for (let i = 0; i < 9000; i += 20) await Promise.all(Array.from({ length: 20 }, (_, k) => B.call(a.dev, "echo", i + k)));
  assert.deepEqual([A.refused, B.refused, A.peers().length], [[], [], 1]);
  assert.ok(A.stats().slowed > 0);
});
