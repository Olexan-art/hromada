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
