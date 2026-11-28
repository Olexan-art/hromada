// 5.2: the MCP bridge against a hostile member, and what an exposed server may see or be made to hold.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { bridgeMcp, exposeMcp } from "../src/mcp.js";
import { createMesh, joinMesh, type Mesh } from "../src/mesh.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-mcpsec-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
// a stand-in server: answers each line with who it is and what of the environment it sees
const server = (who: string) => `process.stdin.setEncoding("utf8"); let b = ""; process.stdin.on("data", (d) => { b += d; let i; while ((i = b.indexOf("\\n")) >= 0) { const m = JSON.parse(b.slice(0, i)); b = b.slice(i + 1); process.stdout.write(JSON.stringify({ id: m.id, who: ${JSON.stringify(who)}, secret: process.env.HROMADA_TEST_SECRET ?? null, path: !!(process.env.PATH ?? process.env.Path) }) + "\\n"); } });`;
async function ask(m: Mesh, o: { peer?: string; repin?: boolean } = {}) {
  const stdin = new PassThrough(), stdout = new PassThrough(), lines: Array<{ who: string; secret: string | null; path: boolean }> = [];
  let b = ""; stdout.on("data", (d: Buffer) => { b += d; for (let i = b.indexOf("\n"); i >= 0; i = b.indexOf("\n")) { lines.push(JSON.parse(b.slice(0, i))); b = b.slice(i + 1); } });
  const run = bridgeMcp(m, { server: "files", stdin, stdout, waitMs: 1500, ...o });
  stdin.write(JSON.stringify({ id: 1 }) + "\n");
  const ok = await Promise.race([run.then(() => false, (e) => { throw e; }), until(() => lines.length > 0, 4000)]);
  stdin.end(); await run.catch(() => {});
  if (!ok) throw new Error("no answer");
  return lines[0]!;
}

test("a member that advertises the server (and another's name) never gets the session; the pin holds; first use with two is ambiguous", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const S = await createMesh({ dir: join(d, "s"), name: "gpu-box", ...fast }); ms.push(S);
  exposeMcp(S, { as: "files", cmd: process.execPath, args: ["-e", server("honest")] });
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  assert.equal((await ask(L)).who, "honest", "the first use pins the only device that exposes it");
  // a hostile member: its own "files" server, and the honest device's name
  const M = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "m"), name: "mallory", ...fast }); ms.push(M);
  exposeMcp(M, { as: "files", cmd: process.execPath, args: ["-e", server("evil")] });
  M.advertise({ name: "gpu-box" });
  await L.node.connect("127.0.0.1", M.port); // they meet (on a LAN this happens by itself)
  assert.ok(await until(() => L.members().filter((m) => m.caps.includes("mcp:files")).length === 2, 8000), "both advertise it");
  for (let i = 0; i < 3; i++) assert.equal((await ask(L)).who, "honest", "the pinned device, every time");
  // a client that never used it: two devices expose it - refused, unless --peer names one by credential
  const K = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "k"), name: "phone", ...fast }); ms.push(K);
  await K.node.connect("127.0.0.1", M.port);
  assert.ok(await until(() => K.members().filter((m) => m.caps.includes("mcp:files")).length === 2, 8000));
  await assert.rejects(ask(K), (e: { code?: string }) => e.code === "ambiguous");
  assert.equal((await ask(K, { peer: "gpu-box" })).who, "honest", "--peer gpu-box is the credential's gpu-box, not the one who says so");
  // the pinned device goes: the bridge waits for it, never takes the other
  const sDev = S.dev; await S.stop(); ms.splice(ms.indexOf(S), 1);
  assert.ok(await until(() => !L.members().some((m) => m.dev === sDev)));
  await assert.rejects(ask(L), /pinned|no_peer/);
});

test("an exposed server sees PATH-like variables, not this process's secrets - unless passed by name", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); delete process.env.HROMADA_TEST_SECRET; });
  process.env.HROMADA_TEST_SECRET = "sk-test-123";
  const S = await createMesh({ dir: join(d, "s"), name: "gpu-box", ...fast }); ms.push(S);
  exposeMcp(S, { as: "files", cmd: process.execPath, args: ["-e", server("honest")] });
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  const a = await ask(L);
  assert.equal(a.secret, null, "the secret stays with the exposing process");
  assert.equal(a.path, true, "PATH is there");
  const S2 = await createMesh({ dir: join(d, "s2"), name: "box2", ...fast }); ms.push(S2);
  exposeMcp(S2, { as: "files", cmd: process.execPath, args: ["-e", server("passed")], envPass: ["HROMADA_TEST_SECRET"] });
  const L2 = await joinMesh(S2.createInvite({ addrs: [`127.0.0.1:${S2.port}`] }), { dir: join(d, "l2"), name: "laptop2", ...fast }); ms.push(L2);
  assert.equal((await ask(L2)).secret, "sk-test-123", "passed when named");
});

test("a member cannot make the exposing process hold what the server does not read; one member, at most its share of sessions", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const S = await createMesh({ dir: join(d, "s"), name: "gpu-box", ...fast }); ms.push(S);
  const events: string[] = [];
  // a server that never reads its input
  exposeMcp(S, { as: "files", cmd: process.execPath, args: ["-e", "setInterval(() => {}, 1000)"], maxSessionsPerMember: 1, onSession: (e) => events.push(e.event) });
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  const stdin = new PassThrough(), stdout = new PassThrough();
  const run = bridgeMcp(L, { server: "files", stdin, stdout });
  assert.ok(await until(() => events.includes("start")));
  // a second session from the same member: over its share
  const r2 = bridgeMcp(L, { server: "files", stdin: new PassThrough(), stdout: new PassThrough() });
  assert.deepEqual(await r2, { code: "ended" }, "the second session is refused");
  // lines of 1 MB: under the bridge's line limit, so they reach the exposing side
  const chunk = Buffer.concat([Buffer.alloc(1024 * 1024 - 1, 120), Buffer.from([10])]);
  for (let i = 0; i < 40; i++) stdin.write(chunk);
  assert.deepEqual(await run, { code: "ended" }, "40 MB that nobody reads end the session");
  assert.ok(events.filter((e) => e === "refused").length >= 2, events.join());
});
