// 5.6: mesh.onMembers(fn) - any number of listeners for members coming and going.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, joinMesh } from "../src/mesh.js";

test("5.6: onMembers listeners hear a member come and go, can be removed, and a throwing one stops nothing", async () => {
  const tmp = mkdtempSync(join(tmpdir(), "hromada-56-"));
  const a = await createMesh({ dir: join(tmp, "a"), name: "a" });
  const seen1: string[][] = [];
  const seen2: string[][] = [];
  const off1 = a.onMembers((ms) => seen1.push(ms.map((m) => m.credName)));
  a.onMembers(() => {
    throw new Error("a careless listener");
  });
  const off2 = a.onMembers((ms) => seen2.push(ms.map((m) => m.credName)));
  const b = await joinMesh(a.createInvite(), { dir: join(tmp, "b"), name: "b" });
  const t0 = Date.now();
  while (!seen1.some((l) => l.includes("b"))) {
    if (Date.now() - t0 > 15_000) throw new Error("no member event");
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.ok(seen2.some((l) => l.includes("b")), "the second listener heard it too, past the throwing one");
  off1();
  const n1 = seen1.length;
  await b.stop();
  const t1 = Date.now();
  while (!seen2.some((l) => !l.includes("b"))) {
    if (Date.now() - t1 > 15_000) throw new Error("no leave event");
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.equal(seen1.length, n1, "a removed listener hears nothing more");
  off2();
  await a.stop();
  rmSync(tmp, { recursive: true, force: true });
});
