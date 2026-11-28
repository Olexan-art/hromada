// 5.1: hromada drop - only the chunks the receiver lacks travel; `hromada relay` in the CLI.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { dropReceive, dropSend } from "../src/drop.js";
import { createMesh, joinMesh, type Mesh } from "../src/mesh.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-drop-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };

async function pair(t: { after: (f: () => unknown) => void }, d: string, o: { from?: string[]; idleMs?: number; into?: string } = {}) {
  const ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const A = await createMesh({ dir: join(d, "a"), name: "laptop", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "nas", ...fast }); ms.push(B);
  const got: string[] = [];
  dropReceive(B, { into: join(d, "inbox"), ...o, onFile: (e) => got.push(`${e.name}:${e.ok}${e.code ? ":" + e.code : ""}`) });
  assert.ok(await until(() => A.members().some((m) => m.name === "nas")));
  return { A, B, got, ms };
}

test("drop: the first time the whole file goes; after an edit in the middle only the chunks around it; unchanged, nothing", async (t) => {
  const d = tmp(t), { A, got } = await pair(t, d);
  const src = join(d, "video.bin"), v1 = randomBytes(8 * 1024 * 1024);
  writeFileSync(src, v1);
  const r1 = await dropSend(A, "nas", src);
  assert.equal(r1.reused, 0); assert.equal(r1.sentBytes, v1.length);
  assert.ok(readFileSync(join(d, "inbox", "video.bin")).equals(v1));
  // an edit: 1000 bytes inserted in the middle
  const v2 = Buffer.concat([v1.subarray(0, 4_000_000), randomBytes(1000), v1.subarray(4_000_000)]);
  writeFileSync(src, v2);
  const r2 = await dropSend(A, "nas", src);
  assert.ok(readFileSync(join(d, "inbox", "video.bin")).equals(v2), "the new version, byte for byte");
  assert.ok(r2.reused / r2.chunks > 0.95, `reused ${r2.reused} of ${r2.chunks}`);
  assert.ok(r2.sentBytes < 600 * 1024, `sent ${r2.sentBytes} bytes of ${v2.length}`);
  const r3 = await dropSend(A, "nas", src);
  assert.equal(r3.sentBytes, 0); assert.equal(r3.reused, r3.chunks);
  assert.deepEqual(got, ["video.bin:true", "video.bin:true", "video.bin:true"]);
});

test("drop: a member not in `from` is refused; a bad offer is refused; the name is a name, not a path", async (t) => {
  const d = tmp(t), { A } = await pair(t, d, { from: ["someone-else"] });
  const src = join(d, "x.bin"); writeFileSync(src, randomBytes(1000));
  await assert.rejects(dropSend(A, "nas", src), /refused/);
  const d2 = tmp(t), p = await pair(t, d2);
  const nas = p.A.members().find((m) => m.name === "nas")!.dev;
  await assert.rejects(p.A.call(nas, "pvm-drop-offer", { name: "x", size: 5, sha256: "0".repeat(64), chunks: [[4, "0".repeat(64)]] }), /bad_offer/);
  const s2 = join(d2, "y.bin"); writeFileSync(s2, Buffer.from("hello"));
  const r = await dropSend(p.A, "nas", s2, { name: "../../escape.txt" });
  assert.equal(r.size, 5);
  assert.equal(readFileSync(join(d2, "inbox", "escape.txt"), "utf8"), "hello", "kept inside the folder, under a safe name");
});

test("hromada relay: one command starts a relay", async (t) => {
  const p = spawn(process.execPath, ["--import", "tsx", join(import.meta.dirname, "..", "src", "cli.ts"), "relay", "--port", "0"], { stdio: ["ignore", "ignore", "pipe"] });
  t.after(() => { p.kill(); });
  let err = "";
  p.stderr.on("data", (b: Buffer) => { err += b.toString(); });
  assert.ok(await until(() => /relay on port \d+/.test(err), 15_000), err);
});

const offer = (n: number, name: string) => ({ name, size: n, sha256: "a".repeat(64), chunks: [[n, "b".repeat(64)]] });

test("drop: transfers that never finish free their slot and their part (idle, and a sender that leaves)", async (t) => {
  const { existsSync } = await import("node:fs");
  const d = tmp(t), { A, got, ms } = await pair(t, d, { idleMs: 400 });
  const nas = A.members().find((m) => m.name === "nas")!.dev;
  // two offers and nothing after them: before 5.1 the third was "busy" until a restart
  await A.call(nas, "pvm-drop-offer", offer(10, "one.bin")); await A.call(nas, "pvm-drop-offer", offer(10, "two.bin"));
  await assert.rejects(A.call(nas, "pvm-drop-offer", offer(10, "three.bin")), /busy/);
  assert.ok(existsSync(join(d, "inbox", "one.bin.part")));
  assert.ok(await until(() => got.filter((g) => g.endsWith(":idle")).length === 2, 4000), got.join());
  assert.equal(existsSync(join(d, "inbox", "one.bin.part")), false, "the part is removed");
  await A.call(nas, "pvm-drop-offer", offer(10, "three.bin")); // a slot again
  // a sender that leaves mid-transfer
  await A.stop(); ms.splice(ms.indexOf(A), 1);
  assert.ok(await until(() => got.some((g) => g.startsWith("three.bin") && /:(gone|idle)$/.test(g)), 6000), got.join());
});

test("drop: a symbolic link is refused, so is a second transfer to the same name; a file system error is an answer", async (t) => {
  const { mkdirSync, symlinkSync } = await import("node:fs");
  const d = tmp(t), { A } = await pair(t, d);
  const nas = A.members().find((m) => m.name === "nas")!.dev;
  mkdirSync(join(d, "inbox"), { recursive: true });
  let linked = true;
  try { symlinkSync(join(d, "elsewhere.txt"), join(d, "inbox", "link.bin")); } catch { linked = false; } // Windows without the right
  if (linked) await assert.rejects(A.call(nas, "pvm-drop-offer", offer(10, "link.bin")), /bad_path/);
  await A.call(nas, "pvm-drop-offer", offer(10, "same.bin"));
  await assert.rejects(A.call(nas, "pvm-drop-offer", offer(10, "same.bin")), /busy/);
  const d2 = tmp(t);
  writeFileSync(join(d2, "not-a-folder"), "x");
  const p = await pair(t, d2, { into: join(d2, "not-a-folder", "inbox") });
  const nas2 = p.A.members().find((m) => m.name === "nas")!.dev;
  await assert.rejects(p.A.call(nas2, "pvm-drop-offer", offer(10, "x.bin")), /io/);
  assert.ok(p.B.members().length > 0, "the receiver is still up");
});
