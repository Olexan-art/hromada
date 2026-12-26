// hromada: the handshake's primitives (X25519, ChaCha20-Poly1305, SHA-256, HMAC, Ed25519 verification) from the runtime's
// own crypto (node:crypto) where it has them, and from @noble where it does not (Electron's BoringSSL has no
// ChaCha20-Poly1305 in node:crypto, for one). 5.9. The bytes are the same either way, and so is what is refused:
//
//   - each primitive is tried once at load against a known answer; one that throws or differs stays with @noble;
//   - what the runtime's X25519 or ChaCha20-Poly1305 refuses is asked of @noble again, so a runtime stricter than @noble
//     changes nothing; an all-zero shared secret (a low-order public key) is refused here whatever the runtime says;
//   - a signature the runtime accepts is one @noble accepts too (its ZIP 215 rules take all that RFC 8032's do); one
//     it does not accept is decided by @noble, as before.
//
// test/prim.test.ts holds the two against each other. No key is kept here.
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, verify, type KeyObject } from "node:crypto";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { chacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hmac as nobleHmac } from "@noble/hashes/hmac.js";
import { sha256 as nobleSha256 } from "@noble/hashes/sha2.js";

export interface Prims {
  x25519Pub(priv: Uint8Array): Uint8Array;
  /** Throws for an all-zero result, as @noble does. */
  x25519Shared(priv: Uint8Array, pub: Uint8Array): Uint8Array;
  /** ChaCha20-Poly1305 with the IETF 12-byte nonce; the tag follows the ciphertext. */
  seal(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, pt: Uint8Array): Uint8Array;
  /** Throws when the tag does not verify. */
  open(key: Uint8Array, nonce: Uint8Array, ad: Uint8Array, ct: Uint8Array): Uint8Array;
  sha256(d: Uint8Array): Uint8Array;
  hmac256(key: Uint8Array, d: Uint8Array): Uint8Array;
  ed25519Verify(sig: Uint8Array, msg: Uint8Array, pub: Uint8Array): boolean;
}

/** Everything from @noble: what every version before 5.9 did. */
export const PURE: Prims = {
  x25519Pub: (priv) => x25519.getPublicKey(priv),
  x25519Shared: (priv, pub) => x25519.getSharedSecret(priv, pub),
  seal: (key, nonce, ad, pt) => chacha20poly1305(key, nonce, ad).encrypt(pt),
  open: (key, nonce, ad, ct) => chacha20poly1305(key, nonce, ad).decrypt(ct),
  sha256: (d) => nobleSha256(d),
  hmac256: (key, d) => nobleHmac(nobleSha256, key, d),
  ed25519Verify: (sig, msg, pub) => ed25519.verify(sig, msg, pub),
};

/** A plain array of its own (never a view of a pool, and `slice` copies as everywhere else in the handshake). */
const own = (b: Uint8Array) => new Uint8Array(b);
const PKCS8_X25519 = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_X25519 = Buffer.from("302a300506032b656e032100", "hex"), SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const privKey = (raw: Uint8Array): KeyObject => {
  const der = Buffer.concat([PKCS8_X25519, raw]);
  try { return createPrivateKey({ key: der, format: "der", type: "pkcs8" }); } finally { der.fill(0); }
};
const pubKey = (prefix: Buffer, raw: Uint8Array): KeyObject => createPublicKey({ key: Buffer.concat([prefix, raw]), format: "der", type: "spki" });

const raw: Prims = {
  x25519Pub(priv) {
    const der = createPublicKey(privKey(priv)).export({ format: "der", type: "spki" });
    if (der.length !== SPKI_X25519.length + 32) throw new Error("x25519: unexpected key encoding");
    return own(der.subarray(SPKI_X25519.length));
  },
  x25519Shared: (priv, pub) => own(diffieHellman({ privateKey: privKey(priv), publicKey: pubKey(SPKI_X25519, pub) })),
  seal(key, nonce, ad, pt) {
    const c = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    c.setAAD(ad, { plaintextLength: pt.length });
    const a = c.update(pt), b = c.final();
    return own(Buffer.concat([a, b, c.getAuthTag()]));
  },
  open(key, nonce, ad, ct) {
    const n = ct.length - 16, d = createDecipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
    d.setAAD(ad, { plaintextLength: n });
    d.setAuthTag(ct.subarray(n));
    const a = d.update(ct.subarray(0, n)), b = d.final(); // throws when the tag does not verify
    return own(Buffer.concat([a, b]));
  },
  sha256: (d) => own(createHash("sha256").update(d).digest()),
  hmac256: (key, d) => own(createHmac("sha256", key).update(d).digest()),
  ed25519Verify: (sig, msg, pub) => verify(null, msg, pubKey(SPKI_ED25519, pub), sig),
};

// ---------- which primitives this runtime has ----------

const seq = (n: number, from = 0) => Uint8Array.from({ length: n }, (_, i) => (i + from) & 255);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const works = (f: () => boolean) => { try { return f(); } catch { return false; } };
// known answers (what @noble gives for these inputs; test/prim.test.ts recomputes them)
const K = seq(32, 1), P = seq(32, 65), N = seq(12, 3), AD = seq(20, 9), M = seq(50, 77);
/** @internal exported for the tests */
export const KNOWN = {
  input: { K, P, N, AD, M },
  pub: "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c",
  shared: "4655869c6f56387f6f3faa8e55e940d1b7e8053b10641daf0b33763efcd4a634",
  sealed: "030c16d30c054db50d0a0c2b2f3fb78eea5eae3b37042ff837578c72ba544750421f6c672e315d4ed736baae08cb820eabc8143fcdc2bbfb9c9e675a1a50a6cd482a",
  sha: "a796ff8d33a10260a386d85b1591700937aeb40b9fb5e33e54f6882e781ffcdd",
  mac: "8aa2154ad88e78aaff1dfe8f886d0363e17f312430f8a18de589b0918bbe5050",
  edPub: "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",
  edSig: "ac6cdd25b1e67f6a746d8b3652522c259615aa162a226c82c7e3d2ab4bb728b81f6c346db37bdbc488998bd58782235ec25546b0d418c6dabf94172db7e3bb0e",
};
const unhex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
/** @internal which primitives the runtime's own crypto does here. */
export const HAVE = {
  x25519: works(() => hex(raw.x25519Pub(K)) === KNOWN.pub && hex(raw.x25519Shared(K, P)) === KNOWN.shared),
  chacha: works(() => {
    const ct = raw.seal(K, N, AD, M);
    if (hex(ct) !== KNOWN.sealed || hex(raw.open(K, N, AD, ct)) !== hex(M)) return false;
    ct[0]! ^= 1; // a runtime that lets a wrong tag pass is not used
    return !works(() => { raw.open(K, N, AD, ct); return true; });
  }),
  sha256: works(() => hex(raw.sha256(M)) === KNOWN.sha && hex(raw.hmac256(K, M)) === KNOWN.mac && raw.hmac256(K, new Uint8Array(0)).length === 32),
  ed25519: works(() => {
    const sig = unhex(KNOWN.edSig), pub = unhex(KNOWN.edPub);
    if (!raw.ed25519Verify(sig, M, pub)) return false;
    sig[40]! ^= 1;
    return !works(() => raw.ed25519Verify(sig, M, pub));
  }),
};

const is = (b: Uint8Array, n: number) => b instanceof Uint8Array && b.length === n;
const isZero = (b: Uint8Array) => { let x = 0; for (const v of b) x |= v; return x === 0; };

/** The runtime's own crypto where it works, @noble for the rest and for whatever the runtime refuses. */
export const NATIVE: Prims = {
  x25519Pub(priv) {
    if (HAVE.x25519 && is(priv, 32)) { try { return raw.x25519Pub(priv); } catch { /* @noble decides */ } }
    return PURE.x25519Pub(priv);
  },
  x25519Shared(priv, pub) {
    if (HAVE.x25519 && is(priv, 32) && is(pub, 32)) {
      let s: Uint8Array | null = null;
      try { s = raw.x25519Shared(priv, pub); } catch { /* @noble decides (a low-order key: it throws) */ }
      if (s?.length === 32 && !isZero(s)) return s;
    }
    return PURE.x25519Shared(priv, pub);
  },
  seal(key, nonce, ad, pt) { return HAVE.chacha && is(key, 32) && is(nonce, 12) ? raw.seal(key, nonce, ad, pt) : PURE.seal(key, nonce, ad, pt); },
  open(key, nonce, ad, ct) { return HAVE.chacha && is(key, 32) && is(nonce, 12) && ct.length >= 16 ? raw.open(key, nonce, ad, ct) : PURE.open(key, nonce, ad, ct); },
  sha256(d) { return HAVE.sha256 ? raw.sha256(d) : PURE.sha256(d); },
  hmac256(key, d) { return HAVE.sha256 ? raw.hmac256(key, d) : PURE.hmac256(key, d); },
  ed25519Verify(sig, msg, pub) {
    if (HAVE.ed25519 && is(sig, 64) && is(pub, 32)) { try { if (raw.ed25519Verify(sig, msg, pub)) return true; } catch { /* @noble decides */ } }
    return PURE.ed25519Verify(sig, msg, pub);
  },
};

let current: Prims = NATIVE;
/** The primitives in use. */
export const prims = (): Prims => current;
/** @internal for the tests: the primitives connections and handshakes made from now on use. */
export function usePrims(p: Prims) { current = p; }
