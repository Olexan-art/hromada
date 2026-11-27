// pvlink 3.1: files of any kind (audio, video, documents) between two computers: offered, decided by the receiver,
// sent in chunks with a window, resumed, checked whole.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { LanNode, safeName, type FileMeta, type LanOptions } from "../src/index.js";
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

test("an interrupted file resumes where it ended; a partial file that is wrong is caught by the checksum", async (t) => {
  const d = dir(); t.after(() => rmSync(d, { recursive: true, force: true }));
  const data = randomBytes(2 * 1024 * 1024);
  writeFileSync(join(d, "big.bin"), data);
  writeFileSync(join(d, "in.bin"), data.subarray(0, 700 * 1024)); // what an earlier try left
  const { A, dev } = await pair(t, { onFileOffer: () => join(d, "in.bin") });
  const r = await A.sendFile(dev, join(d, "big.bin"), { chunk: 256 * 1024 });
  assert.equal(r.ok, true);
  assert.equal(r.resumedFrom, 512 * 1024, "from the last whole chunk");
  assert.equal(r.bytes, data.length - 512 * 1024);
  assert.ok(readFileSync(join(d, "in.bin")).equals(data));
  writeFileSync(join(d, "in2.bin"), randomBytes(512 * 1024)); // a partial file that is not this one
  const p2 = await pair(t, { onFileOffer: () => join(d, "in2.bin") });
  const r2 = await p2.A.sendFile(p2.dev, join(d, "big.bin"), { chunk: 256 * 1024 });
  assert.deepEqual([r2.ok, r2.code], [false, "checksum"]);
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
