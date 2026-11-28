// 5.0: one test per finding of the security review (docs/AUDIT-5.0.md), and the relay -> direct upgrade.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bridgeMcp, exposeMcp, MCP_KIND } from "../src/mcp.js";
import { createMesh, decodeInvite, joinMesh, type Mesh } from "../src/mesh.js";
import { ERROR_HINTS, HromadaError, PeerNode, startRelay } from "../src/index.js";
import { isLocalAddress } from "../src/node.js";
import { renderTop, runTop } from "../src/top.js";
import { b64url, canonicalJson, utf8 } from "../src/util.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-audit-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };
const stopAll = (ms: Mesh[]) => async () => { for (const m of ms) await m.stop(); };
const SERVER = `process.stdin.setEncoding("utf8"); let b = ""; setInterval(() => {}, 1000); process.stdin.on("data", (d) => { b += d; let i; while ((i = b.indexOf("\\n")) >= 0) { const m = JSON.parse(b.slice(0, i)); b = b.slice(i + 1); process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { pid: process.pid } }) + "\\n"); } });`;

test("A1: an invite's guest identity can ask for its credential and nothing else - no exposed MCP server, no other method, no stream", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const S = await createMesh({ dir: join(d, "s"), name: "server", ...fast }); ms.push(S);
  const events: string[] = [];
  exposeMcp(S, { as: "files", cmd: process.execPath, args: ["-e", SERVER], onSession: (e) => events.push(e.event) });
  S.node.serve("raw-method", () => true, () => "secret");
  S.node.onStream("raw-kind", (_p, s) => { s.write(Buffer.from("secret")); });
  const inv = S.createInvite({ addrs: [`127.0.0.1:${S.port}`] });
  // the guest, exactly as joinMesh makes it - anyone holding the invite string can (it carries the seed and the signature)
  const x = decodeInvite(inv);
  const { createHash } = await import("node:crypto");
  const dev = b64url(ed25519.getPublicKey(x.seed)), owner = createHash("sha256").update("pvm-invite:" + dev).digest("hex").slice(0, 32);
  const g = new PeerNode({ self: () => ({ cred: b64url(utf8(canonicalJson({ v: 2, owner, dev, kem: b64url(new Uint8Array(32)), name: "~invite", exp: x.exp }))), csig: b64url(x.csig), devSeed: x.seed }), issuers: [x.issuer], discoveryPort: 0 });
  t.after(() => g.stop()); await g.start();
  assert.ok(await g.connect("127.0.0.1", S.port), "the guest connects (the invite is pending)");
  await assert.rejects(g.call(S.dev, "raw-method", null, { timeoutMs: 2000 }), /no_method/);
  const got: Buffer[] = [];
  for (const kind of [MCP_KIND, "raw-kind"]) {
    const s = g.openStream(S.dev, kind);
    s.on("data", (b: Buffer) => got.push(b));
    if (kind === MCP_KIND) s.write(Buffer.from(JSON.stringify({ mcp: "files" }) + "\n" + JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) + "\n"));
    assert.ok(await until(() => s.ended, 3000), `${kind}: closed at once`);
  }
  await new Promise((r) => setTimeout(r, 300));
  assert.deepEqual(got, [], "nothing came back"); assert.deepEqual(events, [], "no server process was started");
  // pvm-enroll still works for it (the invite is not consumed by the probing above)
  const r = (await g.call(S.dev, "pvm-enroll", { dev: b64url(ed25519.getPublicKey(ed25519.utils.randomSecretKey())), name: "x" })) as { cred?: string };
  assert.equal(typeof r.cred, "string");
});

test("A2: revoking a member revokes every identity it was enrolled with; names are unique; ~ is reserved", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "laptop", ...fast }); ms.push(B);
  const B2 = await createMesh({ dir: join(d, "b"), slot: "auto", ...fast }); ms.push(B2);
  const C = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "c"), name: "laptop", ...fast }); ms.push(C);
  const D = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "d"), name: "~invite", ...fast }); ms.push(D);
  assert.equal(C.name, "laptop-2", "a second laptop gets a name of its own (and its credential holds it)");
  assert.equal(D.name, "invite", "a member cannot take the guest identity's name");
  assert.ok(await until(() => A.members().filter((m) => m.name === "laptop").length === 2), "both identities of B are connected");
  await A.revoke("laptop");
  assert.ok(await until(() => !A.members().some((m) => m.name === "laptop")), "both identities of B are dropped");
  assert.ok(A.members().some((m) => m.name === "laptop-2"), "the other laptop stays");
  await assert.rejects(A.revoke(A.dev), /cannot revoke its own/);
});

test("A3: allow is checked against the credential's name, not the name a member advertises", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const S = await createMesh({ dir: join(d, "s"), name: "server", ...fast }); ms.push(S);
  exposeMcp(S, { as: "files", cmd: process.execPath, args: ["-e", SERVER], allow: ["laptop"] });
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  const M = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "m"), name: "mallory", ...fast }); ms.push(M);
  M.advertise({ name: "laptop" });
  assert.ok(await until(() => S.members().filter((m) => m.name === "laptop").length === 2), "both now call themselves laptop");
  const pm = { stdin: new PassThrough(), stdout: new PassThrough() };
  assert.deepEqual(await bridgeMcp(M, { server: "files", ...pm }), { code: "ended" }, "mallory is refused");
  const pl = { stdin: new PassThrough(), stdout: new PassThrough() }, out: string[] = [];
  pl.stdout.on("data", (b: Buffer) => out.push(b.toString()));
  const run = bridgeMcp(L, { server: "files", ...pl });
  pl.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "x" }) + "\n");
  assert.ok(await until(() => out.join("").includes('"id":1')), "the real laptop is served");
  pl.stdin.end(); await run;
});

test("A4: a session's server is ended with its whole process tree (shell: true), not left running", { timeout: 30_000 }, async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const S = await createMesh({ dir: join(d, "s"), name: "server", ...fast }); ms.push(S);
  const script = join(d, "server.js"); writeFileSync(script, SERVER);
  exposeMcp(S, { as: "files", cmd: `"${process.execPath}" "${script}"` }); // through the shell
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  const p = { stdin: new PassThrough(), stdout: new PassThrough() }, out: string[] = [];
  p.stdout.on("data", (b: Buffer) => out.push(b.toString()));
  const run = bridgeMcp(L, { server: "files", ...p });
  p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "x" }) + "\n");
  assert.ok(await until(() => out.join("").includes("pid")));
  const pid = (JSON.parse(out.join("").split("\n")[0]!) as { result: { pid: number } }).result.pid;
  const alive = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
  assert.ok(alive(), "the server runs (it ignores the end of its input)");
  p.stdin.end(); await run;
  assert.ok(await until(() => !alive(), 8000), "the server itself is gone, not only the shell");
});

test("A5: a used invite stays used after a restart even when a stale copy wrote it back; the state is this user's only", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  let A = await createMesh({ dir: join(d, "a"), name: "founder", ...fast });
  const inv = A.createInvite({ addrs: [`127.0.0.1:${A.port}`] });
  const before = JSON.parse(readFileSync(join(d, "a", "mesh.json"), "utf8")) as { invites: unknown[] };
  ms.push(await joinMesh(inv, { dir: join(d, "b"), ...fast }));
  await A.stop();
  // a process that read the state before the invite was used writes its invite list back
  const now = JSON.parse(readFileSync(join(d, "a", "mesh.json"), "utf8")) as { invites: unknown[]; spent: unknown[] };
  assert.equal(now.spent.length, 1, "the used invite is kept as spent");
  writeFileSync(join(d, "a", "mesh.json"), JSON.stringify({ ...now, invites: before.invites }));
  A = await createMesh({ dir: join(d, "a"), ...fast }); ms.push(A);
  await assert.rejects(joinMesh(inv, { dir: join(d, "c"), ...fast, timeoutMs: 3000 }));
  if (process.platform !== "win32") {
    assert.equal(statSync(join(d, "a", "mesh.json")).mode & 0o077, 0);
    assert.equal(statSync(join(d, "b")).mode & 0o077, 0, "the folder too");
  }
});

test("A6: an identity's lock just made by another process (still empty) is held, not taken over", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), ...fast }); await A.stop();
  writeFileSync(join(d, "a", "slot-0.lock"), "");
  await assert.rejects(createMesh({ dir: join(d, "a"), ...fast }), /held by another process/);
  const B = await createMesh({ dir: join(d, "a"), slot: "auto", ...fast }); ms.push(B);
  assert.equal(B.identity, 1);
});

test("A7: the private beacon is keyed by the mesh's secret, not by the issuer key every invite carries", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), ...fast }); ms.push(A);
  const inv = decodeInvite(A.createInvite());
  const { createHmac } = await import("node:crypto");
  const fromInvite = createHmac("sha256", Buffer.from(inv.issuer)).update(A.dev + "|" + Math.floor(Date.now() / 60_000)).digest("base64url").slice(0, 22);
  const token = (A.node as unknown as { beaconOf(d: string): string }).beaconOf(A.dev);
  assert.notEqual(token, fromInvite, "an invite's holder cannot compute a member's token");
  assert.equal(token.length, 22);
});

test("relay -> direct: a direct connection takes a relayed one's place on both sides; a relayed one never replaces a direct one", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const relay = await startRelay({ host: "127.0.0.1" }); t.after(() => relay.close());
  const r = { relay: { host: "127.0.0.1", port: relay.port }, ...fast };
  const A = await createMesh({ dir: join(d, "a"), name: "a", ...r }); ms.push(A);
  // an invite always carries the founder's own LAN addresses: B forgets them, so it can meet A in the relay only
  await (await joinMesh(A.createInvite({ addrs: [] }), { dir: join(d, "b"), name: "b", ...r })).stop();
  const sf = join(d, "b", "mesh.json"); writeFileSync(sf, JSON.stringify({ ...JSON.parse(readFileSync(sf, "utf8")), addrs: {} }));
  const B = await createMesh({ dir: join(d, "b"), ...r }); ms.push(B);
  const linkOf = (m: Mesh, dev: string) => m.node.links().find((l) => l.dev === dev)?.link;
  assert.ok(await until(() => linkOf(A, B.dev) === "relay" && linkOf(B, A.dev) === "relay", 8000), "through the relay first");
  assert.ok(A.node.protoOf(B.dev).includes("lk1"));
  await B.node.connect("127.0.0.1", A.port);
  assert.ok(await until(() => linkOf(A, B.dev) === "direct" && linkOf(B, A.dev) === "direct"), "direct on both sides");
  await new Promise((res) => setTimeout(res, 500));
  assert.equal(linkOf(A, B.dev), "direct"); assert.equal(A.members().length, 1);
  assert.ok((await A.rtt(B.dev))! >= 0, "a round trip");
});

test("near is a private address; error codes carry advice; top renders and samples", async (t) => {
  assert.deepEqual(["192.168.1.5", "10.0.0.1", "172.20.1.1", "127.0.0.1", "::ffff:192.168.0.2", "fe80::1", "8.8.8.8", "100.64.0.1", "2001:db8::1"].map(isLocalAddress),
    [true, true, true, true, true, true, false, false, false]);
  assert.match(new HromadaError("gone").hint!, /not connected/);
  for (const c of ["gone", "timeout", "refused", "no_peer", "busy", "expired", "bad_invite", "not_founder", "revoked"]) assert.ok(ERROR_HINTS[c], c);
  const text = renderTop({ mesh: "abc", me: "laptop", founder: true }, [{ dev: "AAAAAAAAAAAA", name: "gpu-box", link: "LAN", rttMs: 1.23, inMBs: 12.5, outMBs: 0.1, streams: 2, caps: ["gpu"] }], 0);
  assert.match(text, /> gpu-box\s+AAAAAAAA\s+LAN\s+1\.2\s+12\.50\s+0\.10\s+2\s+gpu/);
  assert.match(text, /r revoke/);
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const A = await createMesh({ dir: join(d, "a"), name: "a", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "b", ...fast }); ms.push(B);
  assert.ok(await until(() => A.members().length === 1));
  const out = new PassThrough(), chunks: string[] = []; out.on("data", (b: Buffer) => chunks.push(b.toString()));
  await runTop(A, { input: new PassThrough(), output: out, onceAfterMs: 500 });
  assert.match(chunks.join(""), /b\s+\S+\s+LAN/);
});

test("A8: a dial that finishes after stop() leaves no connection on the stopped node", async (t) => {
  const { ISSUER_PUB, testDevice } = await import("../src/testing.js");
  const a = testDevice("a"), b = testDevice("b");
  const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0, timings: { pingMs: 100, silentMs: 1000 } });
  const B = new PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0, timings: { pingMs: 100, silentMs: 1000 } });
  t.after(async () => { await A.stop(); await B.stop(); });
  await A.start(); await B.start();
  const dial = B.connect("127.0.0.1", A.port);
  await B.stop();
  assert.equal(await dial, null);
  await new Promise((r) => setTimeout(r, 1500));
  assert.deepEqual([A.peers().length, B.peers().length], [0, 0], "nobody is left connected");
  assert.equal(await B.connect("127.0.0.1", A.port), null, "a stopped node does not dial");
});

test("A9: a leaked invite cannot enroll a key the mesh already knows (renaming that member, tying the holder's keys to it)", async (t) => {
  const d = tmp(t), ms: Mesh[] = []; t.after(stopAll(ms));
  const S = await createMesh({ dir: join(d, "s"), name: "server", ...fast }); ms.push(S);
  const L = await joinMesh(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }), { dir: join(d, "l"), name: "laptop", ...fast }); ms.push(L);
  const x = decodeInvite(S.createInvite({ addrs: [`127.0.0.1:${S.port}`] }));
  const { createHash } = await import("node:crypto");
  const dev = b64url(ed25519.getPublicKey(x.seed)), owner = createHash("sha256").update("pvm-invite:" + dev).digest("hex").slice(0, 32);
  const g = new PeerNode({ self: () => ({ cred: b64url(utf8(canonicalJson({ v: 2, owner, dev, kem: b64url(new Uint8Array(32)), name: "~invite", exp: x.exp }))), csig: b64url(x.csig), devSeed: x.seed }), issuers: [x.issuer], discoveryPort: 0 });
  t.after(() => g.stop()); await g.start();
  assert.ok(await g.connect("127.0.0.1", S.port));
  for (const target of [L.dev, S.dev]) await assert.rejects(g.call(S.dev, "pvm-enroll", { dev: target, name: "evil" }), /refused/);
  assert.ok(await until(() => S.members().some((m) => m.name === "laptop")), "the member keeps its name");
});

test("A10: a man in the middle who cuts hs2 and kdf2 from both clear hellos gets no session: bad_hello, nobody connected", async (t) => {
  const { ISSUER_PUB, memoryPair, testDevice } = await import("../src/testing.js");
  const a = testDevice("a"), b = testDevice("b");
  const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0 });
  const B = new PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0 });
  t.after(async () => { await A.stop(); await B.stop(); });
  const [a1, m1] = memoryPair(), [m2, b1] = memoryPair();
  // the proxy: the first frame each way is the clear hello; it is rewritten without hs2 and kdf2, the rest passes as it is
  const relay = (from: typeof m1, to: typeof m2) => {
    let first = true, buf = Buffer.alloc(0);
    from.on("data", (d: Buffer) => {
      if (!first) return void to.write(d);
      buf = Buffer.concat([buf, d]); if (buf.length < 4 || buf.length < 4 + buf.readUInt32BE(0)) return;
      const len = buf.readUInt32BE(0), h = JSON.parse(buf.subarray(4, 4 + len).toString()) as { x: string[] };
      h.x = h.x.filter((x) => x !== "hs2" && x !== "kdf2");
      const body = Buffer.from(JSON.stringify(h)), head = Buffer.alloc(4); head.writeUInt32BE(body.length);
      first = false; to.write(Buffer.concat([head, body, buf.subarray(4 + len)]));
    });
    from.on("close", () => to.destroy());
  };
  relay(m1, m2); relay(m2, m1);
  A.adopt(a1); B.adopt(b1);
  await new Promise((r) => setTimeout(r, 800));
  assert.deepEqual([A.peers().length, B.peers().length], [0, 0]);
  assert.ok(A.refused.includes("bad_hello") || B.refused.includes("bad_hello"), `refused: ${A.refused} / ${B.refused}`);
});
