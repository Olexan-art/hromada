// 5.3.3: drop's bounded write queue, one finish per transfer, no rename through a link; the rate limit on a monotonic
// clock; one GCM key never past its volume; relays with a token; the command line read once.
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, symlinkSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { dropReceive, dropScan, dropSend } from "../src/drop.js";
import { createMesh, decodeInvite, joinMesh, type Mesh } from "../src/mesh.js";
import { Conn } from "../src/conn.js";
import { relayDial, relayProof, relayRoom, startRelay } from "../src/relay.js";
import { parseArgs, parseHostPort, parsePort } from "../src/args.js";
import { TestNode as LanNode, type TestOptions as LanOptions } from "./pages.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 5000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10)); return f(); };
const fast = { discoveryPort: 0, node: { timings: { pingMs: 200, silentMs: 2000 } } };
const tmp = (t: { after: (f: () => void) => void }) => { const d = mkdtempSync(join(tmpdir(), "hr-a533-")); t.after(() => rmSync(d, { recursive: true, force: true })); return d; };

async function pair(t: { after: (f: () => unknown) => void }, d: string, o: { maxInFlight?: number } = {}) {
  const ms: Mesh[] = []; t.after(async () => { for (const m of ms) await m.stop(); });
  const A = await createMesh({ dir: join(d, "a"), name: "laptop", ...fast }); ms.push(A);
  const B = await joinMesh(A.createInvite({ addrs: [`127.0.0.1:${A.port}`] }), { dir: join(d, "b"), name: "nas", ...fast }); ms.push(B);
  const got: string[] = [];
  dropReceive(B, { into: join(d, "inbox"), ...o, onFile: (e) => got.push(`${e.name}:${e.ok}${e.code ? ":" + e.code : ""}`) });
  assert.ok(await until(() => A.members().some((m) => m.name === "nas")));
  return { A, B, got, nas: A.members().find((m) => m.name === "nas")!.dev };
}

test("drop: chunks waiting for the disk are bounded - past the limit the stream is closed and the transfer is cut", async (t) => {
  const d = tmp(t), { A, got } = await pair(t, d, { maxInFlight: 1000 });
  const src = join(d, "big.bin"); writeFileSync(src, randomBytes(1024 * 1024));
  await assert.rejects(dropSend(A, "nas", src, { timeoutMs: 15_000 }));
  assert.ok(await until(() => got.some((g) => g === "big.bin:false:cut"), 8000), got.join());
  // within the default limit the same file goes
  const d2 = tmp(t), p = await pair(t, d2);
  const src2 = join(d2, "big.bin"); writeFileSync(src2, randomBytes(4 * 1024 * 1024));
  await dropSend(p.A, "nas", src2);
  assert.deepEqual(readFileSync(join(d2, "inbox", "big.bin")), readFileSync(src2));
});

async function offerAgain(A: Mesh, nas: string, src: string, name: string) {
  const s = await dropScan(src);
  return (await A.call(nas, "pvm-drop-offer", { name, size: s.size, sha256: s.sha256, chunks: s.chunks.map((c) => [c.len, c.sha]) })) as { id: number; need: number[] };
}

test("drop: two pvm-drop-done calls with one id - one finishes, the other is busy", async (t) => {
  const d = tmp(t), { A, nas } = await pair(t, d);
  const src = join(d, "f.bin"); writeFileSync(src, randomBytes(300_000));
  await dropSend(A, "nas", src);
  const o = await offerAgain(A, nas, src, "f.bin");
  assert.deepEqual(o.need, [], "every chunk is there already");
  const r = await Promise.allSettled([A.call(nas, "pvm-drop-done", { id: o.id }), A.call(nas, "pvm-drop-done", { id: o.id })]);
  assert.equal(r.filter((x) => x.status === "fulfilled" && (x.value as { ok: boolean }).ok).length, 1, JSON.stringify(r.map((x) => x.status)));
  const no = r.find((x) => x.status === "rejected") as PromiseRejectedResult | undefined;
  assert.ok(no && /busy|refused/.test(String(no.reason?.code ?? no.reason)), "the second is refused");
  assert.deepEqual(readFileSync(join(d, "inbox", "f.bin")), readFileSync(src));
});

test("drop: a symbolic link put at the file while the transfer ran is not renamed over", async (t) => {
  const d = tmp(t), { A, nas, got } = await pair(t, d);
  const src = join(d, "f.bin"), outside = join(d, "outside.txt"); writeFileSync(src, randomBytes(200_000)); writeFileSync(outside, "keep me");
  await dropSend(A, "nas", src);
  const o = await offerAgain(A, nas, src, "f.bin");
  await new Promise((r) => setTimeout(r, 200)); // the chunks it had are copied into the part
  const at = join(d, "inbox", "f.bin");
  unlinkSync(at);
  try { symlinkSync(outside, at); } catch { t.skip("no right to make symbolic links here"); return; }
  const r = (await A.call(nas, "pvm-drop-done", { id: o.id })) as { ok: boolean; code?: string };
  assert.deepEqual(r, { ok: false, code: "bad_path" });
  assert.equal(readFileSync(outside, "utf8"), "keep me");
  assert.ok(got.includes("f.bin:false:bad_path"), got.join());
});

function joined(a: Partial<LanOptions> = {}, b: Partial<LanOptions> = {}) {
  const da = testDevice("a533"), db = testDevice("b533");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, ...b });
  const [wa, wb] = memoryPair();
  A.adopt(wa); B.adopt(wb);
  return { A, B, db };
}

test("the rate limit runs on a monotonic clock: the wall clock set back an hour does not end the connection", async (t) => {
  const { A, B, db } = joined();
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
  const got: unknown[] = [];
  B.handle("gm-n", () => true, (_p, m) => got.push(m.n));
  const real = Date.now, back = real() - 3_600_000;
  Date.now = () => back + (performance.now() % 1000);
  try {
    for (let i = 0; i < 5; i++) A.sendMsg(db.dev, "gm-n", { n: i });
    assert.ok(await until(() => got.length === 5, 3000), `got ${got.length}; B refused ${B.refused.join()}`);
  } finally { Date.now = real; }
  assert.ok(!B.refused.includes("rate"));
  assert.equal(B.peers().length, 1);
});

test("one send key never seals past its volume: with rk1 the key changes, without it the connection ends", async (t) => {
  const saved = Conn.KEY_VOLUME;
  Conn.KEY_VOLUME = 4 * 1024 * 1024;
  t.after(() => { Conn.KEY_VOLUME = saved; });
  const big = "x".repeat(300_000);
  for (const old of [false, true]) {
    const { A, B, db } = joined(old ? { protocol: ["kdf2", "bin1", "file1"] } : {});
    try {
      assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1));
      assert.equal(A.protoOf(db.dev).includes("rk1"), !old);
      for (let i = 0; i < 20 && A.peers().length; i++) { A.sendMsg(db.dev, "gm-big", { big }); await new Promise((r) => setTimeout(r, 5)); }
      if (old) assert.ok(await until(() => A.refused.includes("key_limit") || A.peers().length === 0, 3000), `refused ${A.refused.join()}`);
      else { assert.equal(A.peers().length, 1, "still connected"); assert.ok(A.stats().rekeys >= 1); }
    } finally { await A.stop(); await B.stop(); }
  }
});

test("a relay with a token joins only clients that prove they know it; the token rides in invites", async (t) => {
  const token = "tok_" + "a".repeat(20);
  const relay = await startRelay({ token, waitMs: 2000 }); t.after(() => relay.close());
  const line = (l: string) => new Promise<boolean>((r) => {
    const s = net.connect({ host: "127.0.0.1", port: relay.port }, () => s.write(l));
    s.on("error", () => {}); s.once("close", () => r(true)); setTimeout(() => { s.destroy(); r(false); }, 600);
  });
  const room = "c".repeat(64);
  assert.equal(await line(room + "\n"), true, "no proof: closed");
  assert.equal(await line(`${room} ${relayProof("wrong_" + "b".repeat(20), room)}\n`), true, "a wrong token: closed");
  assert.equal(await line(`${room} ${relayProof(token, room)}\n`), false, "the right one waits for its pair");
  await assert.rejects(startRelay({ token: "short" }), RangeError);
  // two nodes through it
  const da = testDevice("ra533"), db = testDevice("rb533");
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, privateHello: true });
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, privateHello: true });
  t.after(async () => { await A.stop(); await B.stop(); });
  const r2 = relayRoom(da.dev, db.dev);
  const [pa, pb] = await Promise.all([relayDial(A, "127.0.0.1", relay.port, r2, 5000, { token }), relayDial(B, "127.0.0.1", relay.port, r2, 5000, { token })]);
  assert.equal(pa?.dev, db.dev); assert.equal(pb?.dev, da.dev);
  // a relay without a token takes both lines (older clients keep working)
  const open = await startRelay(); t.after(() => open.close());
  const C = new LanNode({ self: () => testDevice("rc533"), issuers: [ISSUER_PUB], discoveryPort: 0, privateHello: true });
  const D = new LanNode({ self: () => testDevice("rd533"), issuers: [ISSUER_PUB], discoveryPort: 0, privateHello: true });
  t.after(async () => { await C.stop(); await D.stop(); });
  const r3 = relayRoom(testDevice("rc533").dev, testDevice("rd533").dev);
  const [pc, pd] = await Promise.all([relayDial(C, "127.0.0.1", open.port, r3, 5000, { token }), relayDial(D, "127.0.0.1", open.port, r3, 5000)]);
  assert.ok(pc && pd);
  // invites
  const d = tmp(t);
  const M = await createMesh({ dir: join(d, "m"), name: "founder", ...fast, relay: { host: "relay.example", port: 41819, token } }); t.after(() => M.stop());
  assert.deepEqual(decodeInvite(M.createInvite()).relay, { host: "relay.example", port: 41819, token });
  const N = await createMesh({ dir: join(d, "n"), name: "founder", ...fast, relay: { host: "relay.example", port: 41819 } }); t.after(() => N.stop());
  assert.deepEqual(decodeInvite(N.createInvite()).relay, { host: "relay.example", port: 41819 }, "without a token as before");
});

test("a join through a relay with a token", async (t) => {
  const token = "join_" + "z".repeat(20);
  const relay = await startRelay({ token }); t.after(() => relay.close());
  const d = tmp(t);
  const A = await createMesh({ dir: join(d, "a"), name: "home", ...fast, relay: { host: "127.0.0.1", port: relay.port, token } }); t.after(() => A.stop());
  const B = await joinMesh(A.createInvite({ addrs: [] }), { dir: join(d, "b"), name: "away", ...fast, relay: { host: "127.0.0.1", port: relay.port, token }, timeoutMs: 20_000 }); t.after(() => B.stop());
  assert.ok(await until(() => A.members().some((m) => m.name === "away"), 15_000));
});

test("the command line: --flag value and --flag=value, a missing value is an error, ports and host:port checked", () => {
  const a = parseArgs(["drop", "send", "f.bin", "--to=nas", "--relay", "h:1", "--dht", "--bogus"]);
  assert.deepEqual(a.positional, ["drop", "send", "f.bin"]);
  assert.equal(a.values.get("to"), "nas"); assert.equal(a.values.get("relay"), "h:1");
  assert.ok(a.switches.has("dht")); assert.deepEqual(a.unknown, ["--bogus"]);
  assert.throws(() => parseArgs(["members", "--relay", "--dht"]), /--relay needs a value/, "before, --dht was read as the relay");
  assert.throws(() => parseArgs(["members", "--relay"]), /needs a value/);
  assert.throws(() => parseArgs(["members", "--relay="]), /needs a value/);
  assert.equal(parseArgs(["expose", "--cmd=--weird"]).values.get("cmd"), "--weird");
  assert.deepEqual(parseHostPort("10.0.0.1:41819", "--relay"), { host: "10.0.0.1", port: 41819 });
  assert.deepEqual(parseHostPort("[::1]:41819", "--relay"), { host: "::1", port: 41819 });
  for (const bad of ["host", ":1", "h:0", "h:65536", "h:12x", "h:"]) assert.throws(() => parseHostPort(bad, "--relay"), /--relay/, bad);
  assert.equal(parsePort("0", "--port", true), 0);
  assert.throws(() => parsePort("0", "--port"));
});
