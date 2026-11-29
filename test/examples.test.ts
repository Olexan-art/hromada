// The examples in examples/ are programs people copy: each runs to the end with the output it promises. They import the
// package by its name ("hromada/mesh"), so they run against the build in dist/ (npm run build first; CI does).
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dirname, ".."), built = existsSync(join(root, "dist", "mesh.js"));
const run = (file: string) => new Promise<string>((ok, fail) => execFile(process.execPath, [join(root, "examples", file)], { cwd: root, timeout: 60_000 }, (e, out, err) => (e ? fail(new Error(`${file}: ${e.message}\n${err}`)) : ok(out))));
const expect: Record<string, RegExp> = {
  "02-home-gpu-ollama.mjs": /\(mock model\) "Explain P2P in one line" asked by laptop/,
  "03-sync-only-changes.mjs": /first send: {2}5\.00 MB sent\r?\nafter edit: {2}0\.[01]\d MB sent, \d+ of \d+ chunks reused/,
  "04-two-workers-failover.mjs": /took the job and crashed\ndone by worker-[ab]: hromada connects your own\.\.\./,
  "05-build-done-notify.mjs": /\[build-server\] build-done: ok in /,
};

for (const [file, re] of Object.entries(expect)) {
  test(`examples/${file} runs and prints what it promises`, { skip: built ? false : "npm run build first" }, async () => {
    assert.match(await run(file), re);
  });
}
