// 3.1: files of any kind (audio, video, documents) between two computers: offered, decided by the receiver,
// sent in chunks with a window, resumed, checked whole.
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { safeName, type FileMeta, type LanOptions } from "../src/index.js";
import { TestNode as LanNode } from "./pages.js";
import { b64url } from "../src/util.js";
import { ISSUER_PUB, issue } from "./issuer.js";

function device(name: string) {
  const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
  return { ...issue(name + "@example.test", { dev, kem: b64url(new Uint8Array(32)), name }), devSeed, dev };
}
async function pair(t: any, b: Partial<LanOptions>, a: Partial<LanOptions> = {}) {
  const da = device("a"), db = device("b");
  const B = new LanNode({ self: () => db, issuers: [ISSUER_PUB], discoveryPort: 0, ...b });
  const A = new LanNode({ self: () => da, issuers: [ISSUER_PUB], discoveryPort: 0, ...a });
  await B.start(); await A.start();
  t.after(async () => { await A.stop(); await B.stop(); });
  assert.ok(await A.connect("127.0.0.1", B.port));
  while (!A.peers().length || !B.peers().length) await new Promise((r) => setTimeout(r, 5));
  return { A, B, dev: A.peers()[0].dev };
}
const dir = () => mkdtempSync(join(tmpdir(), "pvf-"));

test("a video-like file and a text file arrive byte for byte; the receiver chose where", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  const got: Array<{ meta: FileMeta; ok: boolean }> = [];
  const { A, dev } = await pair(t, { onFileOffer: (_p, m) => join(d, "in-" + safeName(m.name)), onFile: (_p, meta, _path, ok) => got.push({ meta, ok }) });
  for (const [name, data] of [["clip.mp4", randomBytes(5 * 1024 * 1024 + 77)], ["notes.txt", Buffer.from("line\n".repeat(100000))]] as const) {
    writeFileSync(join(d, name), data);
    const r = await A.sendFile(dev, join(d, name), { mime: name.endsWith(".mp4") ? "video/mp4" : "text/plain" });
    assert.equal(r.ok, true, name + " " + r.code);
    assert.ok(readFileSync(join(d, "in-" + name)).equals(data), name);
  }
  assert.deepEqual(got.map((g) => [g.meta.name, g.meta.mime, g.ok]), [["clip.mp4", "video/mp4", true], ["notes.txt", "text/plain", true]]);
});

test("the receiver may refuse; a file over its limit is refused before a byte is sent", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  writeFileSync(join(d, "a.bin"), randomBytes(100_000));
  const { A, dev } = await pair(t, { onFileOffer: () => null });
  assert.deepEqual([(await A.sendFile(dev, join(d, "a.bin"))).ok, (await A.sendFile(dev, join(d, "a.bin"))).code], [false, "refused"]);
  const small = await pair(t, { onFileOffer: () => join(d, "x"), maxFileBytes: 1000 });
  assert.equal((await small.A.sendFile(small.dev, join(d, "a.bin"))).code, "too_large");
});

test("an interrupted file resumes from its own part; a part of another file starts again; a wrong part is caught and removed", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  const data = randomBytes(2 * 1024 * 1024), sha = createHash("sha256").update(data).digest("hex");
  writeFileSync(join(d, "big.bin"), data);
  const note = (size: number, chunk: number, sha256: string, contig = size) => JSON.stringify({ sha256, size, chunk, contig });
  // what an earlier try of this very file left: the part and its note
  writeFileSync(join(d, "in.bin.part"), data.subarray(0, 700 * 1024));
  writeFileSync(join(d, "in.bin.part.json"), note(data.length, 256 * 1024, sha));
  const { A, dev } = await pair(t, { onFileOffer: () => join(d, "in.bin") });
  const r = await A.sendFile(dev, join(d, "big.bin"), { chunk: 256 * 1024 });
  assert.equal(r.ok, true);
  assert.equal(r.resumedFrom, 512 * 1024, "from the last whole chunk");
  assert.equal(r.bytes, data.length - 512 * 1024);
  assert.ok(readFileSync(join(d, "in.bin")).equals(data));
  assert.deepEqual([existsSync(join(d, "in.bin.part")), existsSync(join(d, "in.bin.part.json"))], [false, false], "the part became the file");
  // a part whose note names another file: not resumed, the whole file is sent
  writeFileSync(join(d, "in2.bin.part"), randomBytes(512 * 1024));
  writeFileSync(join(d, "in2.bin.part.json"), note(data.length, 256 * 1024, "0".repeat(64)));
  const p2 = await pair(t, { onFileOffer: () => join(d, "in2.bin") });
  const r2 = await p2.A.sendFile(p2.dev, join(d, "big.bin"), { chunk: 256 * 1024 });
  assert.deepEqual([r2.ok, r2.resumedFrom], [true, 0]);
  assert.ok(readFileSync(join(d, "in2.bin")).equals(data));
  // a part that claims to be this file but is not: the checksum catches it, the part goes, and the next try succeeds
  writeFileSync(join(d, "in3.bin.part"), randomBytes(512 * 1024));
  writeFileSync(join(d, "in3.bin.part.json"), note(data.length, 256 * 1024, sha));
  const p3 = await pair(t, { onFileOffer: () => join(d, "in3.bin") });
  const r3 = await p3.A.sendFile(p3.dev, join(d, "big.bin"), { chunk: 256 * 1024 });
  assert.deepEqual([r3.ok, r3.code], [false, "checksum"]);
  assert.equal(existsSync(join(d, "in3.bin.part")), false);
  assert.equal(existsSync(join(d, "in3.bin")), false, "nothing claims to be the file");
  assert.equal((await p3.A.sendFile(p3.dev, join(d, "big.bin"), { chunk: 256 * 1024 })).ok, true);
});

test("a 1.x peer does not take files: the sender is told so", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  writeFileSync(join(d, "a.bin"), "x");
  const { A, dev } = await pair(t, { protocol: [] });
  assert.equal((await A.sendFile(dev, join(d, "a.bin"))).code, "unsupported");
});

test("names from a sender never become paths", () => {
  assert.equal(safeName("../../etc/passwd"), "passwd");
  assert.equal(safeName("C:\\Windows\\evil.exe"), "evil.exe");
  assert.equal(safeName("..."), "file");
  assert.equal(safeName("пісня 1.mp3"), "_1.mp3");
});

test("a receiver that goes before it answers the offer: the sender hears gone at once, not timeout", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  writeFileSync(join(d, "f.bin"), randomBytes(64 * 1024));
  let B!: LanNode;
  const p = await pair(t, { onFileOffer: () => { void B.stop(); return join(d, "in.bin"); } });
  B = p.B;
  const t0 = Date.now(), r = await p.A.sendFile(p.dev, join(d, "f.bin"));
  assert.equal(r.ok, false);
  assert.equal(r.code, "gone");
  assert.ok(Date.now() - t0 < 5000, `answered in ${Date.now() - t0} ms`);
});
