// 5.7.2: onEnroll - the owner lets a device in before it gets anything of the mesh.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { createMesh, decodeInvite, joinMesh, type EnrollRequest } from "../src/mesh.js";
import { PeerNode } from "../src/index.js";
import { b64url, canonicalJson, utf8 } from "../src/util.js";

const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-enroll-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const key = () => b64url(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));
/** A guest by hand (to ask twice, or with two keys). */
async function guest(t: { after: (f: () => unknown) => void }, inv: string) {
  const x = decodeInvite(inv), dev = b64url(ed25519.getPublicKey(x.seed)), owner = createHash("sha256").update("pvm-invite:" + dev).digest("hex").slice(0, 32);
  const g = new PeerNode({ self: () => ({ cred: b64url(utf8(canonicalJson({ v: 2, owner, dev, kem: b64url(new Uint8Array(32)), name: "~invite", exp: x.exp }))), csig: b64url(x.csig), devSeed: x.seed }), issuers: [x.issuer], discoveryPort: 0 });
  t.after(() => g.stop()); await g.start();
  return g;
}

test("onEnroll yes: the device joins after the owner answers, waiting past its own timeout while told to", async (t) => {
  const d = tmp(t), asked: EnrollRequest[] = [];
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast, onEnroll: async (g) => { asked.push(g); await sleep(5000); return true; } });
  t.after(() => A.stop());
  let waits = 0;
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`], role: "editor" }), { dir: join(d, "b"), name: "laptop", ...fast, timeoutMs: 3000, onWaiting: () => waits++ });
  t.after(() => B.stop());
  assert.equal(asked.length, 1, "asked once, though the device asked again while waiting");
  assert.equal(asked[0]!.name, "laptop");
  assert.equal(asked[0]!.role, "editor");
  assert.equal(asked[0]!.dev, B.dev);
  assert.ok(waits >= 1, "the device was told to wait");
});

test("onEnroll no: the device gets nothing of the mesh, and the invite is spent", async (t) => {
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast, onEnroll: () => false });
  t.after(() => A.stop());
  const inv = A.createInvite({ addrs: [`127.0.0.1:${A.port}`] });
  await assert.rejects(joinMesh(inv, { dir: join(d, "b"), name: "b", ...fast, timeoutMs: 5000 }), (e: { code?: string }) => e.code === "declined");
  assert.ok(!existsSync(join(d, "b", "mesh.json")), "no state kept");
  await assert.rejects(joinMesh(inv, { dir: join(d, "c"), name: "c", ...fast, timeoutMs: 3000 }), (e: { code?: string }) => e.code !== undefined);
  assert.equal(A.members().length, 0);
});

test("onEnroll that throws, or does not answer in enrollWaitMs: declined", async (t) => {
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast, onEnroll: () => { throw new Error("the app broke"); } });
  t.after(() => A.stop());
  await assert.rejects(joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), ...fast, timeoutMs: 5000 }), (e: { code?: string }) => e.code === "declined");
  const C = await createMesh({ dir: join(d, "c"), name: "founder2", ...fast, enrollWaitMs: 500, onEnroll: () => new Promise<boolean>(() => {}) });
  t.after(() => C.stop());
  await assert.rejects(joinMesh(C.createInvite({ addrs: [`127.0.0.1:${C.port}`] }), { dir: join(d, "e"), ...fast, timeoutMs: 5000 }), (e: { code?: string }) => e.code === "declined");
});

test("while the owner is asked, the same invite asking for another key is refused, and asking again gets the one answer", async (t) => {
  const d = tmp(t);
  let yes: (v: boolean) => void = () => {};
  let calls = 0;
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast, onEnroll: () => { calls++; return new Promise<boolean>((r) => { yes = r; }); } });
  t.after(() => A.stop());
  const g = await guest(t, A.createInvite({ addrs: [`127.0.0.1:${A.port}`] })), k = key();
  assert.ok(await g.connect("127.0.0.1", A.port));
  const first = g.call(A.dev, "pvm-enroll", { dev: k, name: "box" }, { timeoutMs: 10_000 });
  await sleep(200);
  await assert.rejects(g.call(A.dev, "pvm-enroll", { dev: key(), name: "other" }, { timeoutMs: 5000 }), /refused/);
  const second = g.call(A.dev, "pvm-enroll", { dev: k, name: "box" }, { timeoutMs: 10_000 });
  await sleep(200);
  yes(true);
  const [a, b] = (await Promise.all([first, second])) as Array<{ cred: string; secret: string }>;
  assert.equal(a.cred, b.cred, "one credential");
  assert.ok(a.secret);
  assert.equal(calls, 1, "the owner was asked once");
});

test("without onEnroll a device with an invite joins at once (as before)", async (t) => {
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast });
  t.after(() => A.stop());
  const t0 = Date.now();
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), ...fast });
  t.after(() => B.stop());
  assert.ok(Date.now() - t0 < 5000);
});
