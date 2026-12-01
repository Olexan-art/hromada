// 5.7.2: the founder's state sealed with a password (exportFounder), and the mesh founded again from it (restoreFounder).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, exportFounder, joinMesh, restoreFounder, type Mesh } from "../src/mesh.js";

const until = async (f: () => boolean, ms = 8000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 20)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-founder-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const stopAll = (ms: Mesh[]) => async () => { for (const m of ms) await m.stop().catch(() => {}); };
const PW = "correct horse battery";
const revokedOf = (m: Mesh) => (m as unknown as { st: { revoked: string[] } }).st.revoked;

test("a founder restored from its backup on another computer is the same founder: members come back, it invites again", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast });
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "b", ...fast }); ms.push(B);
  const backup = exportFounder(join(d, "a"), PW);
  assert.match(backup, /^hromada-founder:/);
  assert.ok(!backup.includes(A.dev) && !/issuerSeed|secret/.test(Buffer.from(backup.slice(16), "base64url").toString()), "sealed");
  const dev = A.dev, port = A.port;
  await A.stop(); // the old computer is gone
  restoreFounder(backup, PW, { dir: join(d, "a2") });
  const A2 = await createMesh({ dir: join(d, "a2"), ...fast }); ms.push(A2);
  assert.equal(A2.dev, dev, "the same founder");
  assert.equal(A2.port, port);
  assert.ok(await until(() => A2.members().some((m) => m.dev === B.dev)), "the member is back");
  const C = await joinMesh(A2.createInvite({ addrs: [`127.0.0.1:${A2.port}`] }), { dir: join(d, "c"), name: "c", ...fast }); ms.push(C);
  assert.ok(await until(() => A2.members().some((m) => m.dev === C.dev)), "and it invites again");
});

test("the wrong password, a short one, a damaged backup, a member's state, a folder with a mesh: errors", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "b", ...fast }); ms.push(B);
  const backup = exportFounder(join(d, "a"), PW);
  assert.throws(() => restoreFounder(backup, "wrong password", { dir: join(d, "x") }), (e: { code?: string }) => e.code === "bad_backup");
  assert.throws(() => exportFounder(join(d, "a"), "short"), (e: { code?: string }) => e.code === "weak_password");
  assert.throws(() => restoreFounder(backup.slice(0, -4) + "AAAA", PW, { dir: join(d, "x") }), (e: { code?: string }) => e.code === "bad_backup");
  assert.throws(() => restoreFounder("nonsense", PW, { dir: join(d, "x") }), (e: { code?: string }) => e.code === "bad_backup");
  assert.throws(() => exportFounder(join(d, "b"), PW), (e: { code?: string }) => e.code === "not_founder");
  assert.throws(() => restoreFounder(backup, PW, { dir: join(d, "b") }), (e: { code?: string }) => e.code === "other_mesh");
});

test("a member revoked after the backup stays revoked, and a revocation made by the restored founder reaches the members", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast });
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "b", ...fast }); ms.push(B);
  const C = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "c"), name: "c", ...fast }); ms.push(C);
  const D = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "d"), name: "dd", ...fast }); ms.push(D);
  const backup = exportFounder(join(d, "a"), PW);
  await A.revoke("c"); // after the backup
  assert.ok(await until(() => revokedOf(B).includes(C.dev)), "b heard it");
  await A.stop();
  restoreFounder(backup, PW, { dir: join(d, "a2") });
  const A2 = await createMesh({ dir: join(d, "a2"), ...fast }); ms.push(A2);
  assert.ok(!revokedOf(A2).includes(C.dev), "the backup does not know");
  assert.ok(await until(() => revokedOf(A2).includes(C.dev)), "the restored founder learns it from a member");
  assert.ok(!A2.members().some((m) => m.dev === C.dev));
  assert.ok(await until(() => A2.members().some((m) => m.dev === D.dev)));
  await A2.revoke("dd");
  assert.ok(await until(() => revokedOf(B).includes(D.dev)), "a member takes the restored founder's new list");
});
