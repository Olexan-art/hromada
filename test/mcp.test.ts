// 4.3: hromada/mcp - a stdio MCP server on one device, used through a bridge on another; identities for processes open at once.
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
// a stand-in MCP server: answers every JSON-RPC line with its id and the process id
const SERVER = `process.stdin.setEncoding("utf8"); let b = ""; process.stdin.on("data", (d) => { b += d; let i; while ((i = b.indexOf("\\n")) >= 0) { const m = JSON.parse(b.slice(0, i)); b = b.slice(i + 1); process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { pid: process.pid, method: m.method, ...(m.method === "tools/list" ? { tools: [] } : {}) } }) + "\\n"); } });`;

function client() {
  const stdin = new PassThrough(), stdout = new PassThrough(), lines: Array<{ id: number; result: { pid: number; method: string } }> = [];
  let b = "";
  stdout.on("data", (d: Buffer) => { b += d.toString(); for (let i = b.indexOf("\n"); i >= 0; i = b.indexOf("\n")) { lines.push(JSON.parse(b.slice(0, i))); b = b.slice(i + 1); } });
  return { stdin, stdout, lines, send: (id: number, method: string) => stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method }) + "\n") };
}

test("an MCP server on one device, used from another through the bridge: requests and answers, the session ends with the client", async (t) => {
  const d = mkdtempSync(join(tmpdir(), "pv-mcp-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  const ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const S = await createMesh({ dir: join(d, "s"), name: "gpu-box", ...fast }); ms.push(S);
  const events: string[] = [];
  exposeMcp(S, { as: "echo", cmd: process.execPath, args: ["-e", SERVER], onSession: (e) => events.push(`${e.event}:${e.member}`) });
  assert.ok(S.caps.includes("mcp:echo"));
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);

  const c = client();
  c.send(1, "initialize"); // written before the bridge has a stream: it waits, nothing is lost
  const run = bridgeMcp(L, { server: "echo", stdin: c.stdin, stdout: c.stdout });
  assert.ok(await until(() => c.lines.length === 1));
  c.send(2, "tools/list"); c.send(3, "tools/call");
  assert.ok(await until(() => c.lines.length === 3));
  assert.deepEqual(c.lines.map((l) => [l.id, l.result.method]), [[1, "initialize"], [2, "tools/list"], [3, "tools/call"]]);
  c.stdin.end();
  assert.deepEqual(await run, { code: "closed" });
  assert.ok(await until(() => events.includes("end:laptop")), events.join());
  assert.equal(events[0], "start:laptop");
});

test("two bridges of one device at once take two identities; an identity held is refused; allow and no_peer", async (t) => {
  const d = mkdtempSync(join(tmpdir(), "pv-mcp-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  const ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const S = await createMesh({ dir: join(d, "s"), name: "gpu-box", ...fast }); ms.push(S);
  exposeMcp(S, { as: "echo", cmd: process.execPath, args: ["-e", SERVER] });
  exposeMcp(S, { as: "private", cmd: process.execPath, args: ["-e", SERVER], allow: ["nobody"] });
  const inv = S.createInvite({ addrs: [`127.0.0.1:${S.port}`] });
  const L1 = await joinMesh(inv, { dir: join(d, "l"), name: "laptop", slot: "auto", ...fast }); ms.push(L1);
  const L2 = await createMesh({ dir: join(d, "l"), slot: "auto", ...fast }); ms.push(L2);
  assert.deepEqual([L1.identity, L2.identity], [0, 1]);
  assert.notEqual(L1.dev, L2.dev);
  await assert.rejects(createMesh({ dir: join(d, "l"), ...fast }), /held by another process/);

  const a = client(), b = client();
  const ra = bridgeMcp(L1, { server: "echo", stdin: a.stdin, stdout: a.stdout });
  const rb = bridgeMcp(L2, { server: "echo", stdin: b.stdin, stdout: b.stdout });
  a.send(1, "a"); b.send(1, "b");
  assert.ok(await until(() => a.lines.length === 1 && b.lines.length === 1));
  assert.notEqual(a.lines[0]!.result.pid, b.lines[0]!.result.pid, "one server process a session");
  assert.ok(await until(() => S.members().length === 2), "both identities stay connected");
  a.stdin.end(); b.stdin.end();
  await Promise.all([ra, rb]);

  const p = client();
  assert.deepEqual(await bridgeMcp(L1, { server: "private", stdin: p.stdin, stdout: p.stdout }), { code: "ended" }, "a member not allowed: the stream is closed");
  await assert.rejects(bridgeMcp(L1, { server: "nothing", waitMs: 200, stdin: new PassThrough(), stdout: new PassThrough() }), /no member exposes/);
});
