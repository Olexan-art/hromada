// 5.7.2: a member's credential that ends at a given time (an invite's `until`), and the founder's renew().
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, joinMesh, type Mesh } from "../src/mesh.js";

const until = async (f: () => boolean, ms = 8000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 20)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-until-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const stopAll = (ms: Mesh[]) => async () => { for (const m of ms) await m.stop().catch(() => {}); };
const credOnDisk = (dir: string) => (JSON.parse(readFileSync(join(dir, "mesh.json"), "utf8")) as { cred: string }).cred;

test("an invite's until: the member's credential ends then, and it is out after", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); ms.push(A);
  const end = Date.now() + 3000;
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`], until: end }), { dir: join(d, "b"), name: "guest", ...fast }); ms.push(B);
  assert.equal(B.expires, Math.floor(end), "the guest knows when it ends");
  assert.equal(A.untilOf("guest"), Math.floor(end));
  assert.ok(await until(() => A.members().some((m) => m.dev === B.dev)));
  assert.ok(await until(() => !A.members().some((m) => m.dev === B.dev)), "out once it ended");
  await new Promise((r) => setTimeout(r, 1500));
  assert.ok(!A.members().some((m) => m.dev === B.dev), "and it does not come back");
  assert.throws(() => A.createInvite({ until: Date.now() - 1 }), /until/);
});

test("renew() while the member is connected: it takes the new end, keeps it on disk, and stays past the old one", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`], until: Date.now() + 4000 }), { dir: join(d, "b"), name: "guest", ...fast }); ms.push(B);
  assert.ok(await until(() => A.members().some((m) => m.dev === B.dev)));
  const later = Date.now() + 3_600_000, old = credOnDisk(join(d, "b"));
  await A.renew("guest", later);
  assert.ok(await until(() => B.expires === Math.floor(later)), "taken");
  assert.notEqual(credOnDisk(join(d, "b")), old, "kept on disk");
  assert.equal(A.untilOf(B.dev), Math.floor(later));
  await new Promise((r) => setTimeout(r, 4500)); // past the old end: the connection made with the old credential ends
  assert.ok(await until(() => A.members().some((m) => m.dev === B.dev)), "back with the new credential");
});

test("renew() while the member is away: given when it connects again (before the old end)", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`], until: Date.now() + 600_000 }), { dir: join(d, "b"), name: "guest", ...fast });
  await B.stop();
  const later = Date.now() + 7_200_000;
  await A.renew("guest", later);
  const B2 = await createMesh({ dir: join(d, "b"), ...fast }); ms.push(B2);
  assert.ok(await until(() => B2.expires === Math.floor(later)), "taken when it came back");
  assert.ok(await until(() => !(JSON.parse(readFileSync(join(d, "a", "mesh.json"), "utf8")) as { renewals?: unknown }).renewals), "and no longer kept by the founder");
});

test("only the founder renews, and only a member it enrolled; a credential from anyone else is refused", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "b", ...fast }); ms.push(B);
  const C = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "c"), name: "c", ...fast }); ms.push(C);
  await assert.rejects(B.renew("c", Date.now() + 60_000), /founded/);
  await assert.rejects(A.renew("founder", Date.now() + 60_000), (e: { code?: string }) => e.code === "refused" || e.code === "no_peer");
  await assert.rejects(A.renew("b", Date.now() - 1), /until/);
  await C.node.connect("127.0.0.1", B.port);
  assert.ok(await until(() => B.node.peers().some((p) => p.dev === C.dev)), "b and c meet");
  // c hands b a credential (its own, validly signed by the founder): refused - not from the founder, not b's
  const own = JSON.parse(readFileSync(join(d, "c", "mesh.json"), "utf8")) as { cred: string; csig: string };
  await assert.rejects(C.node.call(B.dev, "pvm-renew", { creds: [{ cred: own.cred, csig: own.csig }] }), /refused/);
});

test("renew() that cuts the time short: the founder refuses the member from then, though it shows its older credential", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`], until: Date.now() + 3_600_000 }), { dir: join(d, "b"), name: "guest", ...fast });
  const dev = B.dev;
  await B.stop(); // away: it never takes the renewal (or kept a copy of its old state)
  await A.renew("guest", Date.now() + 1500);
  await new Promise((r) => setTimeout(r, 2000));
  const B2 = await createMesh({ dir: join(d, "b"), ...fast }); ms.push(B2);
  assert.ok(B2.expires > Date.now() + 3_000_000, "it still holds the long credential");
  await new Promise((r) => setTimeout(r, 3000));
  assert.ok(!A.members().some((m) => m.dev === dev), "the founder does not take it");
  // and a revoked member's pending renewal is dropped
  const C = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "c"), name: "c", ...fast });
  await C.stop();
  await A.renew("c", Date.now() + 60_000);
  await A.revoke("c");
  const st = JSON.parse(readFileSync(join(d, "a", "mesh.json"), "utf8")) as { renewals?: Record<string, unknown> };
  assert.ok(!st.renewals || !Object.keys(st.renewals).includes(C.dev), "no renewal kept for a revoked member");
});
