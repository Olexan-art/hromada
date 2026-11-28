// 4.0: one file from several peers against a signed manifest (mf1), binary streams (st1), the core as the main export.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import * as pvlink from "../src/index.js";
import { checkManifest, makeManifest, PeerNode } from "../src/index.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const until = async (f: () => boolean, ms = 3000) => { const t0 = Date.now(); while (!f() && Date.now() - t0 < ms) await new Promise((r) => setTimeout(r, 5)); return f(); };
const node = (name: string) => { const d = testDevice(name); return { d, n: new PeerNode({ self: () => d, issuers: [ISSUER_PUB], discoveryPort: 0 }) }; };
const join2 = (a: PeerNode, b: PeerNode) => { const [x, y] = memoryPair(); a.adopt(x); b.adopt(y); };

test("the main export is the core; the crawl layer is pvlink/crawl", () => {
  assert.equal("PeerNode" in pvlink, true);
  assert.equal("LanNode" in pvlink, false);
});

test("a signed manifest: made by the owner, checked, and any change refused", async (t) => {
  const d = mkdtempSync(join(tmpdir(), "pv-mf-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  writeFileSync(join(d, "f.bin"), randomBytes(200_000));
  const owner = testDevice("owner"), m = await makeManifest(join(d, "f.bin"), owner, { chunk: 64 * 1024 });
  assert.equal(m.chunks.length, 4);
  assert.ok(checkManifest(m));
  assert.equal(checkManifest({ ...m, size: m.size + 1 }), false);
  assert.equal(checkManifest({ ...m, chunks: [...m.chunks.slice(0, 3), "0".repeat(64)] }), false);
  assert.equal(checkManifest({ ...m, owner: testDevice("other").dev }), false);
});

test("one file from three peers at once, each chunk checked; a peer sending a wrong chunk is dropped and the file still arrives", async (t) => {
  const d = mkdtempSync(join(tmpdir(), "pv-mf-")); t.after(() => rmSync(d, { recursive: true, force: true }));
  const data = randomBytes(3 * 1024 * 1024 + 123); writeFileSync(join(d, "src.bin"), data);
  const bad = Buffer.from(data); bad.fill(7, 1024 * 1024, 2 * 1024 * 1024); writeFileSync(join(d, "bad.bin"), bad);
  const owner = testDevice("owner"), m = await makeManifest(join(d, "src.bin"), owner, { chunk: 256 * 1024 });
  const F = node("fetcher"), H1 = node("h1"), H2 = node("h2"), H3 = node("liar");
  t.after(async () => { for (const x of [F, H1, H2, H3]) await x.n.stop(); });
  for (const H of [H1, H2, H3]) join2(F.n, H.n);
  assert.ok(await until(() => F.n.peers().length === 3));
  H1.n.share(m, join(d, "src.bin"));
  H2.n.share(m, join(d, "src.bin"), [0, 1, 2, 3, 4, 5]); // has only the first six chunks
  H3.n.share(m, join(d, "bad.bin"));                       // its chunks 4-7 are wrong
  const r = await F.n.fetchFile(m, join(d, "got.bin"), [H1.d.dev, H2.d.dev, H3.d.dev], { window: 2 });
  assert.equal(r.ok, true, r.code);
  assert.ok(readFileSync(join(d, "got.bin")).equals(data));
  assert.ok(Object.keys(r.from).length >= 2, "from more than one peer: " + JSON.stringify(r.from));
  const r2 = await F.n.fetchFile({ ...m, size: 5 }, join(d, "x.bin"), [H1.d.dev]);
  assert.equal(r2.code, "bad_manifest");
});

test("a binary stream: opened to a kind the peer accepts, bytes in order, ended; a kind it does not accept is closed", async (t) => {
  const A = node("a"), B = node("b");
  t.after(async () => { await A.n.stop(); await B.n.stop(); });
  join2(A.n, B.n);
  assert.ok(await until(() => A.n.peers().length === 1 && B.n.peers().length === 1));
  const got: Buffer[] = []; let ended = false;
  B.n.onStream("gm-log", (_p, s) => { s.on("data", (d: Buffer) => got.push(d)); s.on("end", () => { ended = true; }); });
  const s = A.n.openStream(B.d.dev, "gm-log");
  const big = randomBytes(3 * 1024 * 1024 + 5);
  s.write(Buffer.from("hello ")); s.write(big); s.end();
  assert.ok(await until(() => ended));
  assert.ok(Buffer.concat(got).equals(Buffer.concat([Buffer.from("hello "), big])));
  let closed = false;
  const x = A.n.openStream(B.d.dev, "gm-unknown"); x.on("end", () => { closed = true; });
  assert.ok(await until(() => closed), "a kind nobody accepts is closed by the peer");
});
