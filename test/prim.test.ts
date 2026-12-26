// 5.9: the runtime's own crypto against @noble: the same bytes for every primitive of the handshake, the same refusals
// for odd keys, and handshakes between a side that uses one and a side that uses the other. On a runtime that lacks a
// primitive (Electron) NATIVE is @noble for it, and all of this holds trivially.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { ed25519 } from "@noble/curves/ed25519.js";
import { CipherState, NoiseXX } from "../src/noise.js";
import { HAVE, KNOWN, NATIVE, PURE, usePrims, type Prims } from "../src/prim.js";
import { PeerNode } from "../src/index.js";
import { ISSUER_PUB, memoryPair, testDevice } from "../src/testing.js";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const un = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const rnd = (n: number) => new Uint8Array(randomBytes(n));
/** What a call gives, or that it throws. */
const out = (f: () => Uint8Array | boolean) => { try { const r = f(); return typeof r === "boolean" ? String(r) : hex(r); } catch { return "throws"; } };
const until = async (f: () => unknown, ms = 10_000) => { const t0 = Date.now(); while (!f()) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 5)); } return true; };

test("5.9: the known answers the runtime is tried with are @noble's", () => {
  const { K, P, N, AD, M } = KNOWN.input;
  assert.deepEqual([PURE.x25519Pub(K), PURE.x25519Shared(K, P), PURE.seal(K, N, AD, M), PURE.sha256(M), PURE.hmac256(K, M), ed25519.getPublicKey(K), ed25519.sign(M, K)].map(hex),
    [KNOWN.pub, KNOWN.shared, KNOWN.sealed, KNOWN.sha, KNOWN.mac, KNOWN.edPub, KNOWN.edSig]);
});

test("5.9: Node has them all (what is measured as faster is what runs)", (t) => {
  if (process.versions.electron) return t.skip("Electron's crypto lacks some");
  assert.deepEqual(HAVE, { x25519: true, chacha: true, sha256: true, ed25519: true });
});

test("5.9: X25519, ChaCha20-Poly1305, SHA-256, HMAC and Ed25519 verification give the same bytes as @noble", () => {
  for (let i = 0; i < 60; i++) {
    const a = rnd(32), b = rnd(32), n = rnd(12), ad = rnd(i % 40), m = rnd((i * 37) % 700);
    assert.equal(hex(NATIVE.x25519Pub(a)), hex(PURE.x25519Pub(a)));
    const pb = PURE.x25519Pub(b);
    assert.equal(hex(NATIVE.x25519Shared(a, pb)), hex(PURE.x25519Shared(a, pb)));
    assert.equal(hex(NATIVE.x25519Shared(a, rnd(32).fill(i + 9, 0, 1))).length, 64, "any 32 bytes are a public key");
    const ct = NATIVE.seal(a, n, ad, m);
    assert.equal(hex(ct), hex(PURE.seal(a, n, ad, m)));
    assert.equal(hex(PURE.open(a, n, ad, ct)), hex(m)); assert.equal(hex(NATIVE.open(a, n, ad, ct)), hex(m));
    const bad = ct.slice(); bad[i % bad.length]! ^= 0x80;
    assert.deepEqual([out(() => NATIVE.open(a, n, ad, bad)), out(() => PURE.open(a, n, ad, bad))], ["throws", "throws"]);
    assert.equal(hex(NATIVE.sha256(m)), hex(PURE.sha256(m)));
    assert.equal(hex(NATIVE.hmac256(a, m)), hex(PURE.hmac256(a, m)));
    const sig = ed25519.sign(m, a), pub = ed25519.getPublicKey(a), bs = sig.slice(); bs[(i * 7) % 64]! ^= 4;
    assert.deepEqual([NATIVE.ed25519Verify(sig, m, pub), PURE.ed25519Verify(sig, m, pub), NATIVE.ed25519Verify(bs, m, pub), PURE.ed25519Verify(bs, m, pub)], [true, true, false, false]);
  }
  for (const bad of [new Uint8Array(0), rnd(15), rnd(16)]) assert.equal(out(() => NATIVE.open(rnd(32), rnd(12), rnd(1), bad)), "throws");
  // what comes back is an array of its own, so wiping a key wipes nothing else
  const r = NATIVE.hmac256(rnd(32), rnd(5)); assert.ok(r.constructor === Uint8Array && r.buffer.byteLength === r.length);
});

const P25519 = 2n ** 255n - 19n;
const le = (x: bigint) => { const b = new Uint8Array(32); for (let i = 0; i < 32; i++) { b[i] = Number(x & 255n); x >>= 8n; } return b; };
const top = (b: Uint8Array) => { const c = b.slice(); c[31]! |= 0x80; return c; };

test("5.9: odd X25519 public keys: low-order ones are refused, non-canonical ones and a set top bit read, exactly as @noble does", () => {
  const low = [0n, 1n, 325606250916557431795983626356110631294008115727848805560023387167927233504n, 39382357235489614581723060781553021112529911719440698176882885853963445705823n, P25519 - 1n, P25519, P25519 + 1n].map(le);
  const k = rnd(32);
  for (const u of [...low, ...low.map(top)]) {
    assert.equal(out(() => PURE.x25519Shared(k, u)), "throws", "low order: " + hex(u));
    assert.equal(out(() => NATIVE.x25519Shared(k, u)), "throws", "low order: " + hex(u));
    // and the handshake that is given one stops there
    usePrims(NATIVE);
    const R = new NoiseXX(false, k, new Uint8Array(0));
    R.read(u);
    assert.throws(() => R.write(), "a shared secret of zeros never makes a key");
  }
  const odd = [...Array.from({ length: 17 }, (_, i) => le(P25519 + 2n + BigInt(i))), top(le(9n)), top(rnd(32)), le(2n), le(P25519 - 2n), new Uint8Array(32).fill(255)];
  for (const u of odd) assert.equal(out(() => NATIVE.x25519Shared(k, u)), out(() => PURE.x25519Shared(k, u)), hex(u));
  // private keys not clamped, and of zeros; keys of another length
  for (const s of [new Uint8Array(32), new Uint8Array(32).fill(255), le(1n)]) {
    assert.equal(out(() => NATIVE.x25519Pub(s)), out(() => PURE.x25519Pub(s)));
    assert.equal(out(() => NATIVE.x25519Shared(s, le(9n))), out(() => PURE.x25519Shared(s, le(9n))));
  }
  for (const n of [0, 31, 33, 64]) {
    assert.deepEqual([out(() => NATIVE.x25519Shared(k, rnd(n))), out(() => PURE.x25519Shared(k, rnd(n)))], ["throws", "throws"]);
    assert.deepEqual([out(() => NATIVE.x25519Pub(rnd(n))), out(() => PURE.x25519Pub(rnd(n)))], ["throws", "throws"]);
  }
});

test("5.9: odd Ed25519 signatures and keys: the answer is always @noble's", () => {
  const m = rnd(40), sk = rnd(32), pub = ed25519.getPublicKey(sk), sig = ed25519.sign(m, sk);
  const L = 2n ** 252n + 27742317777372353535851937790883648493n;
  const s = BigInt("0x" + hex(sig.slice(32).reverse()));
  const point = (y: bigint, sign = 0) => { const b = le(y); if (sign) b[31]! |= 0x80; return b; };
  const low = ["0100000000000000000000000000000000000000000000000000000000000000", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"].map(un);
  const keys = [pub, ...low, point(P25519), point(P25519 + 1n), point(1n, 1), point(P25519 + 1n, 1), new Uint8Array(32).fill(255)];
  const sigs = [sig, new Uint8Array([...sig.slice(0, 32), ...le(s + L)]), ...keys.map((r) => new Uint8Array([...r, ...new Uint8Array(32)])), new Uint8Array(64), sig.slice(0, 63), new Uint8Array([...sig, 0])];
  let same = 0, yes = 0;
  for (const a of keys) for (const x of sigs) for (const msg of [m, new Uint8Array(0)]) {
    const want = out(() => PURE.ed25519Verify(x, msg, a));
    assert.equal(out(() => NATIVE.ed25519Verify(x, msg, a)), want, `${hex(x)} under ${hex(a)}`);
    same++; if (want === "true") yes++;
  }
  assert.ok(yes > 1 && yes < same, `${yes} of ${same} accepted: both answers were met`);
});

// every published vector, with each side on either implementation
const vectors = [
  { at: [] as number[], init_psks: [], resp_psks: [], ...JSON.parse(readFileSync(new URL("./vectors/noise-xx-25519-chachapoly-sha256.json", import.meta.url), "utf8")) },
  ...(JSON.parse(readFileSync(new URL("./vectors/noise-xxpsk-25519-chachapoly-sha256.json", import.meta.url), "utf8")) as Array<{ protocol_name: string }>).map((v) => ({ ...v, at: [...v.protocol_name.matchAll(/psk(\d)/g)].map((m) => Number(m[1])) })),
] as any[];
const pairs: Array<[string, Prims, Prims]> = [["native-native", NATIVE, NATIVE], ["native-noble", NATIVE, PURE], ["noble-native", PURE, NATIVE], ["noble-noble", PURE, PURE]];
for (const [name, pi, pr] of pairs) {
  test(`5.9: ${vectors.length} Noise vectors, ${name}: every message, the hash and the transport`, (t) => {
    t.after(() => usePrims(NATIVE));
    for (const v of vectors) {
      const psk = (k: string[]) => (v.at.length ? { at: v.at, keys: k.map(un) } : undefined);
      usePrims(pi); const I = new NoiseXX(true, un(v.init_static), un(v.init_prologue), un(v.init_ephemeral), psk(v.init_psks));
      usePrims(pr); const R = new NoiseXX(false, un(v.resp_static), un(v.resp_prologue), un(v.resp_ephemeral), psk(v.resp_psks));
      for (let k = 0; k < 3; k++) {
        const [w, r] = k % 2 === 0 ? [I, R] : [R, I], ct = w.write(un(v.messages[k].payload));
        assert.equal(hex(ct), v.messages[k].ciphertext);
        assert.equal(hex(r.read(ct)), v.messages[k].payload);
      }
      assert.deepEqual([hex(I.done!.hash), hex(I.done!.send), hex(I.done!.recv)], [hex(R.done!.hash), hex(R.done!.recv), hex(R.done!.send)]);
      if (v.handshake_hash) assert.equal(hex(I.done!.hash), v.handshake_hash);
      const s = [new CipherState(I.done!.send, pi), new CipherState(R.done!.send, pr)], o = [new CipherState(R.done!.recv, pr), new CipherState(I.done!.recv, pi)];
      for (let k = 3; k < v.messages.length; k++) {
        const ct = s[k % 2]!.encrypt(new Uint8Array(0), un(v.messages[k].payload));
        assert.equal(hex(ct), v.messages[k].ciphertext);
        assert.equal(hex(o[k % 2]!.decrypt(new Uint8Array(0), ct)), v.messages[k].payload);
      }
    }
  });
}

test("5.9: two nodes, one on the runtime's crypto and one on @noble, meet in every kind of handshake", async (t) => {
  t.after(() => usePrims(NATIVE));
  const key = new Uint8Array(createHash("sha256").update("mesh").digest()), psk = { mine: () => key, keys: () => [key] };
  const kinds: Array<[string, Record<string, unknown>]> = [["hs2", {}], ["private", { privateHello: true }], ["psk", { privateHello: true, psk: { ...psk, required: true } }], ["before hs2", { protocol: ["kdf2", "bin1", "rk1", "file1"] }], ["1.x", { protocol: [] }]];
  // the primitives are chosen process-wide: the turns of the two sides are told apart by which wire is being read
  for (const [kind, o] of kinds) for (let i = 0; i < 4; i++) {
    const a = testDevice("a"), b = testDevice("b");
    const A = new PeerNode({ self: () => a, issuers: [ISSUER_PUB], discoveryPort: 0, ...o }), B = new PeerNode({ self: () => b, issuers: [ISSUER_PUB], discoveryPort: 0, ...o });
    const [wa, wb] = memoryPair();
    const as = (w: any, p: Prims) => { const emit = w.emit.bind(w); w.emit = (...x: unknown[]) => { usePrims(p); return emit(...x); }; };
    as(wa, NATIVE); as(wb, PURE);
    usePrims(NATIVE); A.adopt(wa);
    usePrims(PURE); B.adopt(wb);
    assert.ok(await until(() => A.peers().length === 1 && B.peers().length === 1), `${kind}: A ${A.refused} B ${B.refused}`);
    await A.stop(); await B.stop();
  }
});
