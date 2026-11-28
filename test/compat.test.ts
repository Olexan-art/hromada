// Real older versions against this one: each tag's src/ is taken from git into .compat/<tag>/ (ignored by git), and a
// node of that version and a node of this one connect both ways and exchange pages (and a file, where both have file1).
// Without git or the tags (an installed package), the test says so and skips.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { randomBytes } from "node:crypto";
import { LanNode } from "../src/crawl.js";
import { ISSUER_PUB, testDevice } from "../src/testing.js";

const root = fileURLToPath(new URL("..", import.meta.url));
const TAGS = ["v2.0.0", "v3.0.0", "v3.1.0", "v3.1.1", "v3.4.0", "v3.9.0"];
function checkout(tag: string): string | null {
  try {
    const files = execFileSync("git", ["-C", root, "ls-tree", "--name-only", tag, "src/"], { encoding: "utf8" }).split("\n").filter((f) => f.endsWith(".ts"));
    const out = join(root, ".compat", tag);
    for (const f of files) { mkdirSync(dirname(join(out, f)), { recursive: true }); writeFileSync(join(out, f), execFileSync("git", ["-C", root, "show", `${tag}:${f}`])); }
    return files.length ? join(out, "src", "index.ts") : null;
  } catch { return null; }
}
const until = async (f: () => boolean, ms = 4000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };

for (const tag of TAGS) {
  const entry = checkout(tag);
  test(`${tag} and this version connect both ways and exchange pages`, { skip: entry ? false : `no git or no tag ${tag} here` }, async (t) => {
    const Old = (await import(pathToFileURL(entry!).href)) as { LanNode: typeof LanNode };
    for (const oldDials of [true, false]) {
      const got: unknown[][] = [];
      const dOld = testDevice("old"), dNew = testDevice("new");
      const onPages = async (_p: unknown, _c: number, recs: unknown[]) => { got.push(recs); return true; };
      const o = new Old.LanNode({ self: () => dOld, issuers: [ISSUER_PUB], discoveryPort: 0, onPages } as never);
      const n = new LanNode({ self: () => dNew, issuers: [ISSUER_PUB], discoveryPort: 0, onPages });
      await o.start(); await n.start();
      t.after(async () => { await o.stop(); await n.stop(); });
      if (oldDials) assert.ok(await o.connect("127.0.0.1", n.port), `${tag} dials`); else assert.ok(await n.connect("127.0.0.1", o.port), "this version dials");
      assert.ok(await until(() => o.peers().length === 1 && n.peers().length === 1), "both see the other");
      assert.equal(n.sendPages(n.peers()[0].dev, 7, 0, [{ from: "new" }]), true);
      assert.equal(o.sendPages(o.peers()[0].dev, 7, 1, [{ from: "old" }]), true);
      assert.ok(await until(() => got.length === 2), "pages both ways");
      assert.deepEqual(got.flat().map((r) => (r as { from: string }).from).sort(), ["new", "old"]);
      assert.equal(n.stats().legacyPeers, tag === "v2.0.0" ? 1 : 0, "a 2.0 peer speaks the 1.x protocol");
      await o.stop(); await n.stop();
    }
  });
  if (tag >= "v3.1.0") test(`${tag} sends this version a file, and takes one from it`, { skip: entry ? false : `no tag ${tag}` }, async (t) => {
    const Old = (await import(pathToFileURL(entry!).href)) as { LanNode: typeof LanNode };
    const d = mkdtempSync(join(tmpdir(), "pv-compat-")); t.after(() => rmSync(d, { recursive: true, force: true }));
    const data = randomBytes(700_000); writeFileSync(join(d, "src.bin"), data);
    const dOld = testDevice("old"), dNew = testDevice("new");
    const o = new Old.LanNode({ self: () => dOld, issuers: [ISSUER_PUB], discoveryPort: 0, onFileOffer: () => join(d, "at-old.bin") } as never);
    const n = new LanNode({ self: () => dNew, issuers: [ISSUER_PUB], discoveryPort: 0, onFileOffer: () => join(d, "at-new.bin") });
    await o.start(); await n.start(); t.after(async () => { await o.stop(); await n.stop(); });
    assert.ok(await n.connect("127.0.0.1", o.port));
    assert.ok(await until(() => o.peers().length === 1 && n.peers().length === 1));
    assert.equal((await o.sendFile(o.peers()[0].dev, join(d, "src.bin"), { chunk: 64 * 1024 })).ok, true, `${tag} → this version`);
    assert.ok(readFileSync(join(d, "at-new.bin")).equals(data));
    assert.equal((await n.sendFile(n.peers()[0].dev, join(d, "src.bin"), { chunk: 64 * 1024 })).ok, true, `this version → ${tag}`);
    assert.ok(readFileSync(join(d, "at-old.bin")).equals(data));
  });
}
