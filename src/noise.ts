// hromada: the Noise XX handshake (Noise_XX_25519_ChaChaPoly_SHA256, noiseprotocol.org, revision 34), checked against the
// cacophony test vectors (test/noise.test.ts). The primitives come from prim.ts (node:crypto, or the audited @noble ones);
// no state outside the object.
//
//   -> e
//   <- e, ee, s, es
//   -> s, se
import { x25519 } from "@noble/curves/ed25519.js";
import { prims, type Prims } from "./prim.js";
import { concat, utf8 } from "./util.js";

export const NOISE_XX = "Noise_XX_25519_ChaChaPoly_SHA256";
const DHLEN = 32, TAGLEN = 16;

function hkdf2({ hmac256: hmac }: Prims, ck: Uint8Array, ikm: Uint8Array): [Uint8Array, Uint8Array] {
  const temp = hmac(ck, ikm), o1 = hmac(temp, new Uint8Array([1]));
  return [o1, hmac(temp, concat(o1, new Uint8Array([2])))];
}
function hkdf3({ hmac256: hmac }: Prims, ck: Uint8Array, ikm: Uint8Array): [Uint8Array, Uint8Array, Uint8Array] {
  const temp = hmac(ck, ikm), o1 = hmac(temp, new Uint8Array([1])), o2 = hmac(temp, concat(o1, new Uint8Array([2])));
  return [o1, o2, hmac(temp, concat(o2, new Uint8Array([3])))];
}

/**
 * 5.1: pre-shared keys (the Noise spec's psk modifier, section 9): `at` the positions (0: the start of message 1; n: the
 * end of message n), `keys` one 32-byte key for each, in that order. hromada uses psk0 (hs3): the responder checks the
 * initiator holds the key on message 1, before it sends anything about itself.
 */
export interface NoisePsk { at: readonly number[]; keys: readonly Uint8Array[] }
/**
 * 5.1 (hs3): the tag a private hello carries to say which pre-shared key it uses, without naming it: HMAC of the key and
 * the hello's own challenge, so it differs on every connection and links no two of them. The responder finds the key by
 * computing it for each key it knows.
 */
export const pskTag = (key: Uint8Array, ch: Uint8Array): string => Buffer.from(prims().hmac256(key, concat(utf8("pv-lan/1 hs3 id"), ch))).subarray(0, 16).toString("base64url");
export const noiseName = (psk?: NoisePsk) => (psk?.at.length ? `Noise_XX${psk.at.map((a) => "psk" + a).join("+")}_25519_ChaChaPoly_SHA256` : NOISE_XX);

/** A Noise CipherState: ChaChaPoly with the IETF nonce (4 zero bytes, then the 64-bit counter, little-endian). */
export class CipherState {
  private n = 0n;
  constructor(private k: Uint8Array | null = null, private p: Prims = prims()) {}
  get hasKey() { return this.k !== null; }
  setKey(k: Uint8Array) { this.k = k; this.n = 0n; }
  private nonce() { const b = new Uint8Array(12); new DataView(b.buffer).setBigUint64(4, this.n, true); return b; }
  encrypt(ad: Uint8Array, pt: Uint8Array): Uint8Array {
    if (!this.k) return pt;
    const ct = this.p.seal(this.k, this.nonce(), ad, pt); this.n++; return ct;
  }
  decrypt(ad: Uint8Array, ct: Uint8Array): Uint8Array {
    if (!this.k) return ct;
    const pt = this.p.open(this.k, this.nonce(), ad, ct); this.n++; return pt;
  }
}

class Symmetric {
  ck: Uint8Array; h: Uint8Array; cs: CipherState;
  constructor(name: string, private p: Prims) { this.cs = new CipherState(null, p); const b = utf8(name); this.h = b.length <= 32 ? concat(b, new Uint8Array(32 - b.length)) : p.sha256(b); this.ck = this.h; }
  mixHash(d: Uint8Array) { this.h = this.p.sha256(concat(this.h, d)); }
  mixKey(ikm: Uint8Array) { const [ck, k] = hkdf2(this.p, this.ck, ikm); this.ck = ck; this.cs.setKey(k); }
  mixKeyAndHash(ikm: Uint8Array) { const [ck, h, k] = hkdf3(this.p, this.ck, ikm); this.ck = ck; this.mixHash(h); this.cs.setKey(k); }
  encryptAndHash(pt: Uint8Array) { const ct = this.cs.encrypt(this.h, pt); this.mixHash(ct); return ct; }
  decryptAndHash(ct: Uint8Array) { const pt = this.cs.decrypt(this.h, ct); this.mixHash(ct); return pt; }
  split(): [Uint8Array, Uint8Array] { return hkdf2(this.p, this.ck, new Uint8Array(0)); }
}

/** The keys a finished handshake gives: what this side sends with and receives with, the remote static key, the hash. */
export interface NoiseDone { send: Uint8Array; recv: Uint8Array; remoteStatic: Uint8Array; hash: Uint8Array }

/**
 * One side of a Noise XX handshake. `write` and `read` take turns (the initiator writes first); after the third message
 * `done` holds the keys. Any failure throws (a tag that does not verify, a short message): the caller ends the connection.
 */
export class NoiseXX {
  private ss: Symmetric;
  private pskUsed = 0;
  private e: Uint8Array; private ePub: Uint8Array;
  private sPub: Uint8Array;
  private re: Uint8Array | null = null;
  private rs: Uint8Array | null = null;
  private step = 0;
  private readonly p = prims();
  done: NoiseDone | null = null;
  constructor(readonly initiator: boolean, private s: Uint8Array, prologue: Uint8Array, e?: Uint8Array, private psk?: NoisePsk) {
    this.ss = new Symmetric(noiseName(psk), this.p);
    this.sPub = this.p.x25519Pub(s);
    this.e = e ?? x25519.utils.randomSecretKey(); this.ePub = this.p.x25519Pub(this.e);
    this.ss.mixHash(prologue);
  }
  private dh(priv: Uint8Array, pub: Uint8Array) { return this.p.x25519Shared(priv, pub); }
  /** A psk token at this position, if the pattern has one. */
  private pskAt(pos: number) {
    if (!this.psk?.at.includes(pos)) return;
    const k = this.psk.keys[this.pskUsed++];
    if (k?.length !== 32) throw new Error("noise: a 32-byte psk is needed");
    this.ss.mixKeyAndHash(k);
  }
  /** An e token: MixHash, and in a psk handshake MixKey too (spec section 9.2). */
  private eToken(pub: Uint8Array) { this.ss.mixHash(pub); if (this.psk?.at.length) this.ss.mixKey(pub); }
  /** Is it this side's turn to write? */
  /** The peer's static key once a message has carried it (message 2 for the initiator, 3 for the responder). */
  get remoteStatic(): Uint8Array | null { return this.rs; }
  /** How many messages this side has read. */
  get reads(): number { return this.initiator ? Math.floor(this.step / 2) : Math.ceil(this.step / 2); }
  get writes() { return this.done === null && (this.step % 2 === 0) === this.initiator; }

  write(payload: Uint8Array = new Uint8Array(0)): Uint8Array {
    if (!this.writes) throw new Error("noise: not this side's turn");
    const ss = this.ss;
    let out: Uint8Array;
    if (this.step === 0) { this.pskAt(0); this.eToken(this.ePub); this.pskAt(1); out = concat(this.ePub, ss.encryptAndHash(payload)); }
    else if (this.step === 1) {
      this.eToken(this.ePub); ss.mixKey(this.dh(this.e, this.re!));
      const s = ss.encryptAndHash(this.sPub); ss.mixKey(this.dh(this.s, this.re!));
      this.pskAt(2);
      out = concat(this.ePub, s, ss.encryptAndHash(payload));
    } else {
      const s = ss.encryptAndHash(this.sPub); ss.mixKey(this.dh(this.s, this.re!));
      this.pskAt(3);
      out = concat(s, ss.encryptAndHash(payload));
    }
    this.next();
    return out;
  }

  read(msg: Uint8Array): Uint8Array {
    if (this.writes || this.done) throw new Error("noise: not this side's turn to read");
    const ss = this.ss;
    let payload: Uint8Array;
    if (this.step === 0) {
      if (msg.length < DHLEN) throw new Error("noise: short message");
      this.pskAt(0); this.re = msg.slice(0, DHLEN); this.eToken(this.re); this.pskAt(1); payload = ss.decryptAndHash(msg.subarray(DHLEN));
    } else if (this.step === 1) {
      if (msg.length < DHLEN + DHLEN + TAGLEN + TAGLEN) throw new Error("noise: short message");
      this.re = msg.slice(0, DHLEN); this.eToken(this.re); ss.mixKey(this.dh(this.e, this.re));
      this.rs = ss.decryptAndHash(msg.subarray(DHLEN, DHLEN * 2 + TAGLEN)); ss.mixKey(this.dh(this.e, this.rs));
      this.pskAt(2);
      payload = ss.decryptAndHash(msg.subarray(DHLEN * 2 + TAGLEN));
    } else {
      if (msg.length < DHLEN + TAGLEN + TAGLEN) throw new Error("noise: short message");
      this.rs = ss.decryptAndHash(msg.subarray(0, DHLEN + TAGLEN)); ss.mixKey(this.dh(this.e, this.rs));
      this.pskAt(3);
      payload = ss.decryptAndHash(msg.subarray(DHLEN + TAGLEN));
    }
    this.next();
    return payload;
  }

  private next() {
    this.step++;
    if (this.step < 3) return;
    const [c1, c2] = this.ss.split();
    this.done = { send: this.initiator ? c1 : c2, recv: this.initiator ? c2 : c1, remoteStatic: this.rs!, hash: this.ss.h };
  }
}
