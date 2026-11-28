// 5.3.3: joins that lose the founder's answer, Windows renames, callAny without a retry after a timeout, the README.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { createMesh, decodeInvite, joinMesh, renameRetry, type Mesh } from "../src/mesh.js";
import { PeerNode } from "../src/index.js";
import { b64url, canonicalJson, utf8 } from "../src/util.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-533-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
async function guest(t: { after: (f: () => unknown) => void }, inv: string, timings?: { pingMs: number; silentMs: number }) {
  const x = decodeInvite(inv), dev = b64url(ed25519.getPublicKey(x.seed)), owner = createHash("sha256").update("pvm-invite:" + dev).digest("hex").slice(0, 32);
  const g = new PeerNode({ self: () => ({ cred: b64url(utf8(canonicalJson({ v: 2, owner, dev, kem: b64url(new Uint8Array(32)), name: "~invite", exp: x.exp }))), csig: b64url(x.csig), devSeed: x.seed }), issuers: [x.issuer], discoveryPort: 0, ...(timings ? { timings } : {}) });
  t.after(() => g.stop()); await g.start();
  return g;
}
const key = () => b64url(ed25519.getPublicKey(ed25519.utils.randomSecretKey()));

test("enrolment is idempotent for a minute: the same guest and key get the same answer again; another key is refused", async (t) => {
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); t.after(() => A.stop());
  const inv = A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), g = await guest(t, inv), k = key();
  assert.ok(await g.connect("127.0.0.1", A.port));
  const first = (await g.call(A.dev, "pvm-enroll", { dev: k, name: "box" })) as { cred: string };
  // the answer was lost: the guest comes back (a new connection) and asks again with the same key
  await g.stop(); const g2 = await guest(t, inv);
  assert.ok(await g2.connect("127.0.0.1", A.port), "the guest may still connect in the minute after its enrolment");
  const again = (await g2.call(A.dev, "pvm-enroll", { dev: k, name: "box" })) as { cred: string };
  assert.equal(again.cred, first.cred, "the same credential");
  await assert.rejects(g2.call(A.dev, "pvm-enroll", { dev: key(), name: "box2" }), /refused/);
  await assert.rejects(g2.call(A.dev, "other-method", {}), /no_method/, "and it can still do nothing else");
});

test("a founder with a fast heartbeat lets every joiner read its answer (10 joins)", async (t) => {
  const d = tmp(t), heartbeat = { discoveryPort: 0, node: { timings: { pingMs: 20, silentMs: 1000 } } };
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...heartbeat }); t.after(() => A.stop());
  for (let i = 0; i < 10; i++) {
    const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b" + i), name: "m" + i, ...heartbeat, timeoutMs: 8000 });
    await B.stop();
  }
});

test("a join cut between the founder's answer and the joiner's save: the invite is spent, a new one works", async (t) => {
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); t.after(() => A.stop());
  const inv = A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), g = await guest(t, inv);
  assert.ok(await g.connect("127.0.0.1", A.port));
  await g.call(A.dev, "pvm-enroll", { dev: key(), name: "lost" }); // and the joining process dies before it saves anything
  await g.stop();
  await assert.rejects(joinMesh(inv, { dir: join(d, "b"), name: "b", ...fast, timeoutMs: 4000 }), (e: { code?: string }) => e.code === "refused", "a clear refusal, not a hang");
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b2"), name: "b", ...fast }); t.after(() => B.stop());
  assert.ok(await until(() => A.members().some((m) => m.dev === B.dev)));
});

test("callAny({ retryOnTimeout: false }) does not run the call on a second member after a timeout", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const A = await createMesh({ dir: join(d, "a"), ...fast }); ms.push(A);
  let ran = 0, started = 0;
  for (const n of ["w1", "w2"]) {
    const W = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, n), name: n, caps: ["pay"], ...fast }); ms.push(W);
    W.serve("charge", () => true, () => { started++; return n === "w1" ? new Promise(() => {}) : (ran++, "ok"); });
  }
  assert.ok(await until(() => A.members().filter((m) => m.caps.includes("pay")).length === 2));
  // w1 hangs: without a retry the call fails; with one (the default) it may land on w2 - sorted by load, then at random
  const tries = await Promise.allSettled(Array.from({ length: 6 }, () => A.callAny({ cap: "pay" }, "charge", null, { timeoutMs: 200, retryOnTimeout: false })));
  const timeouts = tries.filter((x) => x.status === "rejected").length;
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(started, 6, "each call started on exactly one member");
  assert.equal(ran + timeouts, 6);
  assert.ok(tries.every((x) => x.status === "fulfilled" || /timeout/.test(String((x as PromiseRejectedResult).reason))));
});

test("renameRetry: tries again on EPERM, EBUSY, EACCES (Windows), at once on anything else", () => {
  const err = (code: string) => Object.assign(new Error(code), { code });
  let n = 0; renameRetry(() => { if (++n < 3) throw err("EPERM"); }); assert.equal(n, 3);
  n = 0; assert.throws(() => renameRetry(() => { n++; throw err("ENOENT"); }), /ENOENT/); assert.equal(n, 1);
  n = 0; assert.throws(() => renameRetry(() => { n++; throw err("EBUSY"); }, 5, 1), /EBUSY/); assert.equal(n, 5);
});

test("the README's first example runs as it is", { timeout: 60_000 }, (t) => {
  const d = tmp(t), md = readFileSync(join(import.meta.dirname, "..", "README.md"), "utf8");
  const code = /```ts\n([\s\S]*?)```/.exec(md)![1]!.replace(`from "hromada/mesh"`, `from ${JSON.stringify(pathToFileURL(join(import.meta.dirname, "..", "src", "mesh.ts")).href)}`);
  writeFileSync(join(d, "quickstart.mts"), code);
  const out = execFileSync(process.execPath, ["--import", import.meta.resolve("tsx"), join(d, "quickstart.mts")], { cwd: d, encoding: "utf8", timeout: 50_000 });
  assert.match(out, /from: 'laptop'/);
});
