// 5.2, second look before the release: names by credential everywhere, the pin file, the known list, the relay per
// address, and a server that ignores SIGTERM.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { ed25519 } from "@noble/curves/ed25519.js";
import { dropReceive, dropSend } from "../src/drop.js";
import { bridgeMcp, exposeMcp } from "../src/mcp.js";
import { createMesh, joinMesh, type Mesh } from "../src/mesh.js";
import { startRelay } from "../src/relay.js";
import { b64url } from "../src/util.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-r52-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const st = (m: Mesh) => (m as unknown as { st: { known: Record<string, string> } }).st;

async function three(t: { after: (f: () => unknown) => void }) {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const S = await createMesh({ dir: join(d, "s"), name: "server", ...fast }); ms.push(S);
  // mallory first: a lookup by advertised name would find mallory before the real laptop
  const M = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "m"), name: "mallory", ...fast }); ms.push(M);
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  for (const x of [L, M]) x.serve("whoami", () => true, () => x.name);
  M.advertise({ name: "laptop" });
  assert.ok(await until(() => S.members().filter((m) => m.name === "laptop").length === 2), "both say laptop");
  return { d, S, L, M, ms };
}

test("call, callAny and drop address a member by device id or credential name - never by the name it advertises", async (t) => {
  const { d, S, L, M } = await three(t);
  for (let i = 0; i < 3; i++) assert.equal(await S.call("laptop", "whoami"), "laptop");
  assert.equal(await S.callAny({ name: "laptop" }, "whoami"), "laptop");
  assert.equal(S.member("laptop")?.dev, L.dev);
  assert.equal(S.member("laptop")?.credName, "laptop");
  const got: string[] = [];
  dropReceive(L, { into: join(d, "inbox-l"), onFile: (e) => got.push("laptop:" + e.name) });
  dropReceive(M, { into: join(d, "inbox-m"), onFile: (e) => got.push("mallory:" + e.name) });
  const src = join(d, "secret.env"); writeFileSync(src, "API_KEY=1");
  await dropSend(S, "laptop", src);
  assert.deepEqual(got, ["laptop:secret.env"], "the file went to the real laptop");
  void M;
});

test("the pin file: damaged is an error (never 'no pins'), --peer against a pin is refused, odd server names, two bridges at once", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const S = await createMesh({ dir: join(d, "s"), name: "gpu-box", ...fast }); ms.push(S);
  const echo = `process.stdin.on("data", (d) => process.stdout.write(d));`;
  for (const as of ["files", "notes", "toString"]) exposeMcp(S, { as, cmd: process.execPath, args: ["-e", echo] });
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  const once = (server: string, o: { peer?: string } = {}) => { const i = new PassThrough(); const r = bridgeMcp(L, { server, stdin: i, stdout: new PassThrough(), waitMs: 2000, ...o }); i.end("{}\n"); return r; };
  await Promise.all([once("files"), once("notes"), once("toString")]);
  const pins = JSON.parse(readFileSync(join(d, "l", "mcp-pins.json"), "utf8")) as Record<string, string>;
  assert.deepEqual(Object.keys(pins).sort(), ["files", "notes", "toString"], "three bridges at once: three pins");
  await assert.rejects(once("files", { peer: b64url(ed25519.getPublicKey(ed25519.utils.randomSecretKey())) }), /pinned to another device/);
  writeFileSync(join(d, "l", "mcp-pins.json"), "{ half a fi");
  await assert.rejects(once("files"), (e: { code?: string }) => e.code === "bad_state");
});

test("the list of known members comes from the founder only, and only device keys", async (t) => {
  const { L, M } = await three(t);
  await L.node.connect("127.0.0.1", M.port);
  assert.ok(await until(() => L.node.peers().some((p) => p.dev === M.dev)));
  const before = Object.keys(st(L).known).length;
  const fake = Array.from({ length: 200 }, () => b64url(ed25519.getPublicKey(ed25519.utils.randomSecretKey())));
  M.node.sendMsg(L.dev, "pvm-ad", { n: "mallory", c: [], k: [...fake, "not a key", "__proto__"] });
  await new Promise((r) => setTimeout(r, 400));
  assert.ok(Object.keys(st(L).known).length <= before + 1, `known grew from ${before} to ${Object.keys(st(L).known).length}`);
  assert.equal(fake.some((k) => st(L).known[k] !== undefined), false);
});

test("a relay keeps one address to 16 waiting rooms (and 64 clients)", async (t) => {
  const r = await startRelay({ host: "127.0.0.1", perAddress: { rooms: 3, clients: 64 } }); t.after(() => r.close());
  const socks: net.Socket[] = []; t.after(() => { for (const s of socks) s.destroy(); });
  for (let i = 0; i < 6; i++) { const s = net.connect(r.port, "127.0.0.1"); s.on("error", () => {}); socks.push(s); await new Promise((res) => s.once("connect", res)); s.write(i.toString(16).padStart(64, "0") + "\n"); }
  await new Promise((res) => setTimeout(res, 300));
  assert.equal(r.rooms(), 3, "three rooms from this address, the rest closed");
});

test("a session's server that ignores SIGTERM still ends", { timeout: 30_000 }, async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const S = await createMesh({ dir: join(d, "s"), name: "gpu-box", ...fast }); ms.push(S);
  const stubborn = `process.on("SIGTERM", () => {}); setInterval(() => {}, 1000); process.stdin.on("data", (d) => process.stdout.write(JSON.stringify({ pid: process.pid }) + "\\n"));`;
  exposeMcp(S, { as: "files", cmd: process.execPath, args: ["-e", stubborn] });
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  const i = new PassThrough(), o = new PassThrough(); let out = "";
  o.on("data", (b: Buffer) => { out += b; });
  const run = bridgeMcp(L, { server: "files", stdin: i, stdout: o });
  i.write("{}\n");
  assert.ok(await until(() => out.includes("pid")));
  const pid = (JSON.parse(out.split("\n")[0]!) as { pid: number }).pid;
  i.end(); await run;
  const alive = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
  assert.ok(await until(() => !alive(), 12_000), "gone");
});
