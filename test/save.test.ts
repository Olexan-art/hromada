// 5.7.2: saving the mesh state never blocks a running mesh, and works where Atomics.wait throws (an Obsidian window).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, renameRetry, sleepSync } from "../src/mesh.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-save-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const invites = (dir: string) => (JSON.parse(readFileSync(join(dir, "mesh.json"), "utf8")) as { invites: unknown[] }).invites.length;

/** Atomics.wait as on a browser-like main thread (an Electron renderer): it throws. */
function likeRenderer(t: { after: (f: () => void) => void }) {
  const wait = Atomics.wait;
  (Atomics as { wait: unknown }).wait = () => { throw new TypeError("Atomics.wait cannot be called in this context"); };
  t.after(() => { (Atomics as { wait: unknown }).wait = wait; });
}

test("sleepSync waits where Atomics.wait throws, and renameRetry tries again there", (t) => {
  likeRenderer(t);
  const t0 = performance.now(); sleepSync(15);
  assert.ok(performance.now() - t0 >= 15, "it waited");
  const err = (code: string) => Object.assign(new Error(code), { code });
  let n = 0; renameRetry(() => { if (++n < 3) throw err("EBUSY"); }, 5, 1);
  assert.equal(n, 3, "the rename was tried again, not cut short by a TypeError");
});

test("a change made while another process holds the state lock is saved once the lock is free, without blocking", async (t) => {
  likeRenderer(t);
  const d = tmp(t), dir = join(d, "a");
  const A = await createMesh({ dir, name: "founder", ...fast }); t.after(() => A.stop());
  const before = invites(dir), lock = join(dir, "mesh.json.lock");
  writeFileSync(lock, "");
  const t0 = performance.now();
  A.createInvite({ addrs: [`127.0.0.1:${A.port}`] });
  assert.ok(performance.now() - t0 < 500, "it did not wait for the lock");
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(invites(dir), before, "not written under another writer's lock");
  unlinkSync(lock);
  assert.ok(await until(() => invites(dir) === before + 1), "written once the lock is free");
});

test("a save still waiting when the mesh stops gets written on stop", async (t) => {
  const d = tmp(t), dir = join(d, "a");
  const A = await createMesh({ dir, name: "founder", ...fast });
  const before = invites(dir), lock = join(dir, "mesh.json.lock");
  writeFileSync(lock, "");
  A.createInvite({ addrs: [`127.0.0.1:${A.port}`] });
  setTimeout(() => unlinkSync(lock), 300);
  await A.stop();
  assert.equal(invites(dir), before + 1);
});
