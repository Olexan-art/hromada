// hromada: one connection - framing, the handshake, the encrypted channel, rekeying, and the work budget per turn.
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { b64url, concat, fromB64url, fromUtf8, utf8 } from "./util.js";
import { createCipheriv, createDecipheriv } from "node:crypto";
import { NoiseXX, pskTag } from "./noise.js";
import { prims } from "./prim.js";
import { CORE_CHECKS, isObj, verdictOf, xList } from "./checks.js";
import { checkPeerCred, devOf } from "./cred.js";
import { BUDGET_MS, HANDSHAKE_MS, LAN_PROTO, MAX_FRAME, MAX_HELLO_FRAME, PROTO_CAPS, TAG, timingsOf, type Block, type BlockCodec, type FileMeta, type LanCode, type LanSelf, type LinkType, type PeerInfo, type Timings } from "./proto.js";

// ---------- one connection ----------

/** 5.8: from this size on a binary frame is bulk data: not counted against msgsPerSec. */
const BULK_FRAME = 4096;
/**
 * 5.9: a peer over msgsPerSec is slowed down, not disconnected: once its burst is used, nothing more is taken from its
 * connection until 50 ms' worth of messages has come back. The peer sees an ordinary slow reader (TCP back pressure).
 */
const SLOW_BATCH_S = 0.05;
/**
 * 5.9: what is let through is a little less than the limit (97 % of the rate, 95 % of the burst): one before 5.9 counts the
 * answers with the same limit and ends the connection past it, so they must not come to it at the very edge.
 */
const SLOW_RATE = 0.97, SLOW_KEEP = 0.05;
/** 5.9: what may wait for a slowed peer on a transport that cannot be paused; past it the connection ends (`rate`). */
const SLOW_MAX_BYTES = 32 * 1024 * 1024, SLOW_MAX_PARTS = 65_536;

/** What a connection needs of its transport: a TCP socket and a Hyperswarm stream both are one. */
export interface Wire {
  write(b: Uint8Array): unknown;
  destroy(): unknown;
  /** 3.7: read backpressure, when the transport has it (a TCP socket and a Hyperswarm stream do) */
  pause?(): unknown;
  resume?(): unknown;
  /** 3.8: one write for a frame's parts, when the transport has it */
  cork?(): unknown;
  uncork?(): unknown;
  /** 5.8: bytes written and not sent yet, when the transport tells (stop() lets them go out) */
  readonly writableLength?: number;
  on(ev: "data", f: (d: Buffer) => void): unknown;
  on(ev: "close" | "error" | "drain", f: (e?: unknown) => void): unknown;
  setNoDelay?(v: boolean): unknown;
}

export type Msg = { t: "hi"; caps?: string[]; x?: string[] } | { t: "rk" } | { t: "fileOffer"; f: FileMeta } | { t: "fileReply"; id: number; ok: boolean; have?: number; code?: string } | { t: "fileAck"; id: number; i: number } | { t: "fileEnd"; id: number } | { t: "fileDone"; id: number; ok: boolean } | { t: "ping" } | { t: "bye" } | { t: "rpc"; id: number; m: string; b?: unknown } | { t: "rpcr"; id: number; ok: boolean; b?: unknown; code?: string } | { t: "cget"; id: number; f: string; i: number } | { t: "cnone"; id: number } | { t: "sopen"; id: number; s: string } | { t: "sclose"; id: number } | AppMsg;
/** A layer's or an application's message (its type registered with `register`/`handle`). */
export type AppMsg = { t: string; [k: string]: unknown };

/** 3.6: what the node gives a connection beyond the basics. */
/** aead2's nonce: 4 zero bytes, then the frame counter (big-endian), as the 24-byte one ends with it. */
const nonce12 = (n: bigint) => { const b = Buffer.alloc(12); b.writeBigUInt64BE(n, 4); return b; };

export interface ConnExtras {
  custom?: (t: string) => ((m: Record<string, unknown>) => boolean) | undefined;
  maxFrame?: number; msgsPerSec?: number; burst?: number; privateHello?: boolean;
  isRevoked?: (peer: PeerInfo) => boolean;
  /** 5.1 (hs3): the pre-shared key this side uses, how a responder finds the one a peer uses, and whether one is required. */
  psk?: ConnPsk;
}
/** 5.1 (hs3): see LanOptions.psk. */
export interface ConnPsk { mine: Uint8Array | null; lookup: (tag: string, ch: Uint8Array) => Uint8Array | null; required: boolean }

export class Conn {
  peer: PeerInfo | null = null;
  /** What the other side said it decodes (0.4.21). */
  caps: string[] = [];
  near = false;
  /** 5.0: how this connection reached the peer (see LinkType; set by whoever adopted the transport). */
  link: LinkType = "other";
  /** 5.0: when the connection opened (ms), for a panel. */
  openedAt = 0;
  /** What the other side's protocol adds (PROTO_CAPS it said in "hi"). */
  proto: string[] = [];
  /** 3.0: received bytes as the chunks they came in, read without copying the whole buffer at each chunk. */
  private parts: Uint8Array[] = [];
  private have = 0;
  private peerX: string[] = [];
  private sendKeyAt = 0;
  private waiters: Array<() => void> = [];
  private blocked = false;
  onBlock: (c: Conn, tag: number, seq: number, b: Block) => void = () => {};
  onFileChunk: (c: Conn, id: number, index: number, data: Uint8Array) => void = () => {};
  /** 4.0: binary frames of type 3 and up (chunks of a shared file, stream data), for the node's services. */
  onBinary: (c: Conn, type: number, pt: Uint8Array) => void = () => {};
  /** 4.0: a binary frame of a service: 0x01 | type | head | data. */
  sendBinary(type: number, head: Uint8Array, data: Uint8Array) {
    if (!this.sendKey || this.ended) return;
    this.rekeyIfDue(2 + head.length + data.length);
    const h = new Uint8Array(2 + head.length); h[0] = 0x01; h[1] = type; h.set(head, 2);
    this.sealParts([h, data]);
  }
  /**
   * A file chunk as a binary frame: 0x01 | type 2 | transfer id u32 | chunk index u32 | data (only to a file1 peer).
   * 3.1.1: chunks wait in a queue and are sealed at most 8 ms of work per turn of the event loop (a 1 MB chunk takes
   * about 8 ms to encrypt in JS; sixteen sealed in one go held every timer back for over 100 ms).
   */
  sendFileChunk(id: number, index: number, data: Uint8Array) {
    if (!this.sendKey || this.ended) return;
    if (this.native && !this.outQ.length) { this.sealChunk(id, index, data); return; }
    this.outQ.push([id, index, data]);
    if (!this.outLater) { this.outLater = true; setImmediate(() => this.flushOut()); }
  }
  private sealChunk(id: number, index: number, data: Uint8Array) {
    this.rekeyIfDue(10 + data.length);
    const head = new Uint8Array(10), v = new DataView(head.buffer);
    head[0] = 0x01; head[1] = 2; v.setUint32(2, id >>> 0); v.setUint32(6, index >>> 0);
    this.sealParts([head, data]);
  }
  private outQ: Array<[number, number, Uint8Array]> = [];
  private outLater = false;
  private flushOut() {
    this.outLater = false;
    const t0 = performance.now();
    while (this.outQ.length && !this.ended && this.sendKey) {
      if (performance.now() - t0 > BUDGET_MS) { this.outLater = true; setImmediate(() => this.flushOut()); return; }
      const [id, index, data] = this.outQ.shift()!;
      this.sealChunk(id, index, data);
    }
    if (this.ended) this.outQ.length = 0;
  }
  private sendKey: Uint8Array | null = null;
  private recvKey: Uint8Array | null = null;
  private sendN = 0n;
  private recvN = 0n;
  private eph = x25519.utils.randomSecretKey();
  private ephPub = prims().x25519Pub(this.eph);
  private ch = randomBytes(32);
  private peerHello: { eph: Uint8Array; ch: Uint8Array; devPub: Uint8Array; peer: PeerInfo } | null = null;
  private proved = false;
  private ready = false;
  private ended = false;
  private hsTimer: ReturnType<typeof setTimeout>;
  /** 0.4.17: a computer whose lid closed sends nothing and says nothing; 45 s of silence ends the connection. */
  private lastRx = performance.now(); // 5.4: monotonic, as every wait measured here
  private beat: ReturnType<typeof setInterval> | null = null;
  onReady: (c: Conn) => void = () => {};
  onMsg: (c: Conn, m: Msg) => void = () => {};
  onEnd: (c: Conn, code: LanCode) => void = () => {};

  private custom: (t: string) => ((m: Record<string, unknown>) => boolean) | undefined;
  private maxFrame: number;
  /** 3.6: messages a second, a token bucket: `burst` at once, refilled at `rate` a second; past it the peer waits (5.9). */
  private slowed: ReturnType<typeof setTimeout> | null = null;
  private refill() {
    const now = performance.now();
    this.tokens = Math.min(this.burst, this.tokens + (Math.max(0, now - this.tokensAt) / 1000) * this.rate * SLOW_RATE); this.tokensAt = now;
  }
  /**
   * 5.9: past the limit nothing is read until there is room again. It ended the connection before: a program that made a
   * few thousand quick calls in a row lost its peer, and read `gone` ("not connected") instead of the cause. What waits
   * here stays bounded: the socket is not read meanwhile, and a transport that cannot be paused has a cap.
   */
  private slowDown() {
    if (this.slowed || this.ended) return;
    if (!(this.rate > 0)) return this.end("rate"); // nothing would ever come back
    this.stat.slowed++;
    const want = Math.min(this.burst, Math.floor(this.burst * SLOW_KEEP) + Math.max(1, this.rate * SLOW_BATCH_S));
    this.sock.pause?.();
    // at most a day at a time: setTimeout takes no more than 2^31 ms
    this.slowed = setTimeout(() => {
      this.slowed = null;
      this.lastRx = Math.max(this.lastRx, performance.now()); // not reading was not the peer's silence
      if (this.ended) return;
      this.flow();
      this.pump();
    }, Math.min(86_400_000, Math.max(1, Math.ceil(((want - this.tokens) / (this.rate * SLOW_RATE)) * 1000))));
  }
  /** 5.9: reads from the socket again, unless something still holds it. */
  private flow() { if (!this.paused && !this.holds && !this.slowed && !this.ended) this.sock.resume?.(); }
  private rate: number; private tokens: number; private burst: number; private tokensAt = performance.now(); // 5.4: monotonic (a clock set back by NTP stopped the refill)
  /** 3.6: this side opened with a private hello (no credential in the clear); `privateFlow`: this connection runs one. */
  private myPrivate: boolean;
  private privateFlow = false;
  private isRevoked?: (peer: PeerInfo) => boolean;
  private psk: ConnPsk | null;
  /** 3.7: the peer's credential expiry (ms): checked with every heartbeat, not only at the handshake. */
  private peerExp = Infinity;
  /** 3.7.1 (aead2, both said it): frames sealed with node:crypto's AES-256-GCM (12-byte nonce from the counter, unique per key). */
  private native = false;
  private paused = false;
  /**
   * 5.5: services that cannot keep up (drop's disk) hold the connection: nothing more is read from the socket or taken
   * from what has come, so the peer's writes wait (TCP backpressure: its write() says false, it waits for drain) instead
   * of piling up here. The silence limit does not count while held (this side is not reading the peer's pings).
   */
  private holds = 0;
  hold() { if (this.holds++ === 0) this.sock.pause?.(); }
  release() {
    if (this.holds === 0 || --this.holds > 0 || this.ended) return;
    this.lastRx = Math.max(this.lastRx, performance.now()); // the time held was not silence
    this.flow();
    this.pump();
  }
  /**
   * 3.7: one key that both sides compute the same for this connection (their two challenges, sorted): when two
   * connections to one peer open at once, both sides keep the one with the smaller key and close the other.
   */
  get tieKey(): string {
    const a = Buffer.from(this.ch).toString("hex"), b = Buffer.from(this.peerHello?.ch ?? this.peerCh).toString("hex");
    return a < b ? a + b : b + a;
  }
  private gotHello = false;
  constructor(private sock: Wire, private me: LanSelf, private issuers: Uint8Array[], private now: () => number, private codec: BlockCodec | null = null, private mine: readonly string[] = PROTO_CAPS, private need: readonly string[] = [], private tm: Timings = timingsOf(), x: ConnExtras = {}) {
    this.custom = x.custom ?? (() => undefined);
    this.maxFrame = x.maxFrame ?? MAX_FRAME;
    this.rate = x.msgsPerSec ?? 2000; this.burst = Math.max(1, x.burst ?? 4000); this.tokens = this.burst;
    this.psk = x.psk ?? null;
    this.myPrivate = (!!x.privateHello || !!this.psk?.required) && mine.includes("hs2");
    this.isRevoked = x.isRevoked;
    sock.setNoDelay?.(true);
    this.hsTimer = setTimeout(() => this.end("timeout"), HANDSHAKE_MS);
    sock.on("data", (d) => this.data(new Uint8Array(d.buffer, d.byteOffset, d.byteLength)));
    sock.on("close", () => this.end("closed"));
    sock.on("error", () => this.end("closed")); // the error names the address: it is not passed on
    sock.on("drain", () => { this.blocked = false; const w = this.waiters.splice(0); for (const f of w) f(); });
    // x: what this side adds; an older peer ignores the field and both sides fall back to the version it knows
    // 3.6, a private hello: no credential, no key - a peer learns who this is only inside Noise (hs2 required of the peer)
    this.myHello = utf8(JSON.stringify(this.myPrivate
      ? { p: "pv-lan", v: LAN_PROTO, ch: b64url(this.ch), x: [...this.mine], priv: 1, ...(this.psk?.mine && this.mine.includes("hs3") ? { pk: pskTag(this.psk.mine, this.ch) } : {}) }
      : { p: "pv-lan", v: LAN_PROTO, cred: me.cred, csig: me.csig, eph: b64url(this.ephPub), ch: b64url(this.ch), x: [...this.mine] }));
    this.frame(this.myHello);
  }

  /** 3.2: what went through this connection (the node adds them up in stats()). */
  stat = { rxFrames: 0, rxBytes: 0, txFrames: 0, txBytes: 0, rekeys: 0, /** 5.9: times the peer was slowed down (msgsPerSec) */ slowed: 0 };
  private frame(payload: Uint8Array) { this.frameParts([payload]); }
  /**
   * 3.8: a frame from its parts without joining them: the length, then each part, corked into one write where the
   * transport can (a 1 MB chunk is no longer copied three times on its way out).
   */
  private frameParts(parts: Uint8Array[]) {
    if (this.ended) return;
    let len = 0; for (const p of parts) len += p.length;
    this.stat.txFrames++; this.stat.txBytes += 4 + len;
    const head = Buffer.allocUnsafe(4); head.writeUInt32BE(len, 0);
    this.sock.cork?.();
    let blocked = this.sock.write(head) === false;
    for (const p of parts) if (this.sock.write(p) === false) blocked = true;
    this.sock.uncork?.();
    if (blocked) this.blocked = true;
  }
  private sentUnderKey = 0;
  /**
   * 5.4: the most bytes sealed under one send key (16 GiB). With rk1 the key changes before it; a peer without rk1
   * cannot change it, so the connection ends ("key_limit") instead of going on under one AES-GCM key. Tests lower it.
   */
  static KEY_VOLUME = 16 * 1024 ** 3;
  /** 5.4.1: room left under the old key for the "rk" message itself. */
  static readonly REKEY_ROOM = 64;
  /** 3.0: resolves when the socket has taken what was written (backpressure); at once when it is not behind. */
  get isBlocked() { return this.blocked; }
  drained(): Promise<void> { return this.blocked && !this.ended ? new Promise((r) => this.waiters.push(r)) : Promise.resolve(); }
  private nonce(n: bigint): Uint8Array { const b = new Uint8Array(24); new DataView(b.buffer).setBigUint64(16, n); return b; }

  send(m: Msg) {
    if (!this.sendKey || this.ended) return;
    const pt = utf8(JSON.stringify(m)); // 5.4.1: made first - a body JSON cannot hold throws before anything changes
    this.rekeyIfDue(pt.length);
    this.seal(pt);
  }
  private seal(pt: Uint8Array) { this.sealParts([pt]); }
  /** The plaintext as parts (a small head and a large body): with aead2 each is encrypted and written as it is. */
  private sealParts(parts: Uint8Array[]) {
    if (this.ended) return;
    let n = 0; for (const p of parts) n += p.length;
    if (this.sentUnderKey + n > Conn.KEY_VOLUME && !this.proto.includes("rk1")) return this.end("key_limit");
    this.sentUnderKey += n;
    if (!this.native) return this.frame(xchacha20poly1305(this.sendKey!, this.nonce(this.sendN++)).encrypt(parts.length === 1 ? parts[0]! : concat(...parts)));
    const c = createCipheriv("aes-256-gcm", this.sendKey!, nonce12(this.sendN++), { authTagLength: 16 });
    const out = parts.map((p) => c.update(p)); c.final(); // GCM's final gives no bytes
    out.push(c.getAuthTag());
    this.frameParts(out);
  }
  private unseal(f: Uint8Array): Uint8Array {
    if (!this.native) return xchacha20poly1305(this.recvKey!, this.nonce(this.recvN++)).decrypt(f);
    if (f.length < 16) throw new Error("short frame");
    const d = createDecipheriv("aes-256-gcm", this.recvKey!, nonce12(this.recvN++), { authTagLength: 16 });
    d.setAuthTag(f.subarray(f.length - 16));
    const pt = d.update(f.subarray(0, f.length - 16));
    d.final(); // throws when the tag does not verify; gives no bytes for GCM
    return pt;
  }
  /** Both sides decide from the hellos (confirmed under the key in hi) whether the frames are aead2. */
  private keysReady(send: Uint8Array, recv: Uint8Array) {
    this.sendKey = send; this.recvKey = recv;
    this.native = this.peerX.includes("aead2") && this.mine.includes("aead2");
  }
  /** A packed block as a binary frame: 0x01 | type 1 | tag u32 | seq u32 | codec u8 | payload (only to a bin1 peer; a layer names what tag and seq mean). */
  sendBin(tag: number, seq: number, b: Block) {
    if (!this.sendKey || this.ended) return;
    this.rekeyIfDue(11 + b.payload.length);
    const head = new Uint8Array(11), v = new DataView(head.buffer);
    head[0] = 0x01; head[1] = 1; v.setUint32(2, tag >>> 0); v.setUint32(6, seq >>> 0); head[10] = b.codec & 0xff;
    this.sealParts([head, b.payload]);
  }
  /** rk1: after REKEY_FRAMES frames or REKEY_MS, "rk" goes under the old key and the next frames under a key derived from it. */
  /** 5.4.1: `next` - the size of the frame about to be sealed: the key changes before that frame would take it past its volume. */
  private rekeyIfDue(next = 0) {
    if (!this.ready || !this.proto.includes("rk1")) return;
    // 3.8: also after 16 GiB under one key (AES-GCM's safe volume is far above it; at 500 MB/s five minutes is 150 GB)
    if (this.sendN < this.tm.rekeyFrames && performance.now() - this.sendKeyAt < this.tm.rekeyMs && this.sentUnderKey + next + Conn.REKEY_ROOM < Conn.KEY_VOLUME) return;
    this.seal(utf8(JSON.stringify({ t: "rk" })));
    this.stat.rekeys++;
    const old = this.sendKey!;
    this.sendKey = hkdf(sha256, old, undefined, utf8(TAG + " rekey"), 32); old.fill(0); // 3.7: an old key does not stay in memory
    this.sendN = 0n; this.sendKeyAt = performance.now(); this.sentUnderKey = 0;
  }

  private data(d: Uint8Array) {
    this.parts.push(d); this.have += d.length;
    // 3.7: a peer that sends faster than this side reads is held at the socket (32 MB waiting at most), not in memory
    if (!this.paused && this.have > 32 * 1024 * 1024 && this.sock.pause) { this.paused = true; this.sock.pause(); }
    if (this.slowed && !this.sock.pause && (this.have > SLOW_MAX_BYTES || this.parts.length - this.ph > SLOW_MAX_PARTS)) return this.end("rate");
    this.pump();
  }
  private pumping = false;
  private later = false;
  /**
   * Reads the frames that have come. 3.1.1: whatever a frame holds, an exception in reading it ends this connection,
   * never the process; and after 8 ms of work (a 1 MB frame takes about 8 ms to decrypt in JS) the rest waits for the
   * next turn of the event loop, so sixteen frames in one burst no longer stop every other peer's heartbeat.
   */
  private pump() {
    if (this.pumping) return;
    this.pumping = true;
    try {
      const t0 = performance.now();
      while (this.have >= 4 && !this.ended && !this.holds && !this.slowed) {
        const h = this.peek(4), len = new DataView(h.buffer, h.byteOffset, 4).getUint32(0);
        if (len > (this.proved ? this.maxFrame : MAX_HELLO_FRAME)) return this.end("too_large");
        if (this.have < 4 + len) return;
        if (performance.now() - t0 > BUDGET_MS) { if (!this.later) { this.later = true; setImmediate(() => { this.later = false; this.pump(); }); } return; }
        this.take(4);
        this.stat.rxFrames++; this.stat.rxBytes += 4 + len;
        this.handle(this.take(len));
      }
    } catch { this.end("bad_frame"); } finally {
      this.pumping = false;
      if (this.paused && this.have < 8 * 1024 * 1024 && !this.ended) { this.paused = false; this.flow(); }
    }
  }
  /** 4.2: the first unread chunk's index (a head that moves instead of shift(), which copies the whole queue each time). */
  private ph = 0;
  private headDone() { this.ph++; if (this.ph > 32 && this.ph * 2 > this.parts.length) { this.parts = this.parts.slice(this.ph); this.ph = 0; } }
  private peek(n: number): Uint8Array {
    const first = this.parts[this.ph]!;
    if (first.length >= n) return first.subarray(0, n);
    const out = new Uint8Array(n); let o = 0;
    for (let j = this.ph; j < this.parts.length && o < n; j++) { const p = this.parts[j]!, k = Math.min(p.length, n - o); out.set(p.subarray(0, k), o); o += k; }
    return out;
  }
  private take(n: number): Uint8Array {
    const first = this.parts[this.ph]!;
    if (first.length >= n) { const out = first.subarray(0, n); if (first.length === n) this.headDone(); else this.parts[this.ph] = first.subarray(n); this.have -= n; return out; }
    const out = new Uint8Array(n); let o = 0;
    while (o < n) { const p = this.parts[this.ph]!, k = Math.min(p.length, n - o); out.set(p.subarray(0, k), o); o += k; if (k === p.length) this.headDone(); else this.parts[this.ph] = p.subarray(k); }
    this.have -= n; return out;
  }

  private handle(f: Uint8Array) {
    if (!this.gotHello) return this.hello(f);
    if (!this.proved) return this.pskTry ? this.pskFirst(f) : this.noise ? this.noiseStep(f) : this.proof(f);
    let pt: Uint8Array, m: Msg;
    try { pt = this.unseal(f); } catch { return this.end("bad_frame"); }
    this.lastRx = performance.now();
    // 3.6: messages are counted; 5.9: a peer over the limit waits after this one (it was disconnected)
    this.refill();
    // 5.8: not counted: a large binary frame (a stream, a file). What bounds those is the transport's back pressure - a
    // fast link carries more than msgsPerSec of them, and a steady copy over it was cut as a flood
    if (!(pt[0] === 0x01 && pt.length >= BULK_FRAME) && --this.tokens < 1 + Math.floor(this.burst * SLOW_KEEP)) this.slowDown();
    if (pt[0] === 0x01) {
      // binary frames only once the connection is open; a type this version does not know is a newer peer's: ignored
      if (!this.ready || pt.length < 2) return this.end("bad_frame");
      if (pt[1] === 2) {
        if (!this.proto.includes("file1") || pt.length < 10) return this.end("bad_frame");
        const w = new DataView(pt.buffer, pt.byteOffset, 10);
        return this.onFileChunk(this, w.getUint32(2), w.getUint32(6), pt.subarray(10));
      }
      if (pt[1] >= 3) return this.onBinary(this, pt[1], pt);
      if (pt[1] !== 1) return;
      // bin1: only a peer that said it sends binary frames may
      if (!this.proto.includes("bin1") || pt.length < 11) return this.end("bad_frame");
      const v = new DataView(pt.buffer, pt.byteOffset, 11);
      return this.onBlock(this, v.getUint32(2), v.getUint32(6), { codec: pt[10], payload: Buffer.from(pt.buffer, pt.byteOffset + 11, pt.length - 11) });
    }
    let raw: unknown;
    try { raw = JSON.parse(fromUtf8(pt)); } catch { return this.end("bad_frame"); }
    const verdict = verdictOf(raw, CORE_CHECKS);
    if (verdict === "bad") return this.end("bad_frame");
    if (verdict === "unknown") {
      // an application's own message type (LanNode.handle) is checked by its own check; any other is a newer peer's: ignored
      const own = this.ready ? this.custom((raw as { t: string }).t) : undefined;
      if (!own) return;
      let fits = false; try { fits = own(raw as Record<string, unknown>); } catch { fits = false; }
      if (!fits) return this.end("bad_frame");
      return this.onMsg(this, raw as Msg);
    }
    m = raw as Msg;
    if (m.t === "ping") return;
    if ((m.t as string) === "bye") return this.end("closed");
    if (m.t === "rk") {
      this.stat.rekeys++;
      if (!this.ready || !this.proto.includes("rk1")) return this.end("bad_frame");
      const old = this.recvKey!;
      this.recvKey = hkdf(sha256, old, undefined, utf8(TAG + " rekey"), 32); this.recvN = 0n; old.fill(0);
      return;
    }
    if (!this.ready) {
      if (m.t !== "hi") return this.end("bad_frame");
      // 3.1.1: the additions said in the clear hello must be the ones said again here, under the key: a hello whose list
      // was cut on the way (to talk this side down to the 1.x keys) does not survive this comparison
      const saidX = xList(m.x);
      if (saidX.join("\u0001") !== this.peerX.join("\u0001")) return this.end("bad_hello");
      this.ready = true;
      // 0.4.21: what the other side can decode (block codecs); an older version says nothing
      this.caps = Array.isArray(m.caps) ? m.caps.filter((x) => typeof x === "string").slice(0, 16) : [];
      // 3.0: what both sides add (a peer that said nothing gets the 1.x protocol)
      this.proto = this.mine.filter((x) => saidX.includes(x));
      if (this.need.some((x) => !this.proto.includes(x))) { this.ready = false; return this.end("old_peer"); }
      this.sendKeyAt = performance.now();
      clearTimeout(this.hsTimer);
      if (this.isRevoked && this.peerHello && this.isRevoked(this.peerHello.peer)) { this.ready = false; return this.end("revoked"); }
      let lastTick = performance.now();
      this.beat = setInterval(() => {
        // 4.1: a gap of more than two beats means this computer slept (a closed lid): the peer gets five seconds to answer a
        // ping before the silence counts, instead of being dropped on the first tick after waking
        const now = performance.now();
        if (now - lastTick > 2 * this.tm.pingMs) this.lastRx = Math.max(this.lastRx, now - this.tm.silentMs + 5000);
        lastTick = now;
        if (this.holds || this.slowed) this.lastRx = now; // 5.5: held by a service: not reading is not silence
        if (now - this.lastRx > this.tm.silentMs) return this.end("timeout");
        // 3.7: a credential that expired, or was revoked, during the connection ends it
        if (this.now() >= this.peerExp) return this.end("expired");
        if (this.peer && this.isRevoked) { let r = false; try { r = this.isRevoked(this.peer); } catch { r = false; } if (r) return this.end("revoked"); }
        this.send({ t: "ping" });
      }, this.tm.pingMs);
      this.peer = { ...this.peerHello!.peer, near: this.near };
      return this.onReady(this);
    }
    this.onMsg(this, m);
  }

  private hello(f: Uint8Array) {
    let parsed: unknown;
    try { parsed = JSON.parse(fromUtf8(f)); } catch { return this.end("bad_hello"); }
    if (!isObj(parsed)) return this.end("bad_hello");
    const h = parsed as { p?: unknown; v?: unknown; cred?: unknown; csig?: unknown; eph?: unknown; ch?: unknown; x?: unknown; priv?: unknown };
    this.gotHello = true;
    if (h.priv === 1 || this.myPrivate) return this.privateHello(f, h);
    if (h.p !== "pv-lan" || h.v !== LAN_PROTO || typeof h.cred !== "string" || typeof h.csig !== "string" || typeof h.eph !== "string" || typeof h.ch !== "string") return this.end("bad_hello");
    const r = checkPeerCred(h.cred, h.csig, this.issuers, this.now());
    if ("code" in r) return this.end(r.code);
    let eph: Uint8Array, ch: Uint8Array;
    try { eph = fromB64url(h.eph); ch = fromB64url(h.ch); } catch { return this.end("bad_hello"); }
    if (eph.length !== 32 || ch.length !== 32) return this.end("bad_hello");
    this.peerX = xList(h.x);
    if (r.peer.dev === devOf(this.me)) return this.end("self");
    this.peerHello = { eph, ch, devPub: r.devPub, peer: r.peer }; this.peerExp = r.exp;
    // hs2 (both said it): the keys come from a Noise XX handshake whose prologue is both hellos, byte for byte - a hello
    // altered on the way breaks it - with the device keys as the static keys (X25519 forms of the credentials' Ed25519
    // keys); the side whose challenge sorts first starts. The proof and kdf2 below are the older peers' way.
    if (this.peerX.includes("hs2") && this.mine.includes("hs2")) {
      const order = Buffer.compare(Buffer.from(this.ch), Buffer.from(ch));
      if (order === 0) return this.end("bad_hello");
      const initiator = order < 0, theirs = f.slice();
      const prologue = concat(utf8(TAG + " hs2"), initiator ? this.myHello : theirs, initiator ? theirs : this.myHello);
      this.noise = new NoiseXX(initiator, ed25519.utils.toMontgomerySecret(this.me.devSeed), prologue);
      if (initiator) this.frame(this.noise.write());
      return;
    }
    // proof of the device key: a signature over both sides' fresh keys and the other side's challenge
    const proof = ed25519.sign(sha256(concat(utf8(TAG + " proof"), this.ephPub, eph, ch)), this.me.devSeed);
    this.frame(utf8(JSON.stringify({ sig: b64url(proof) })));
  }

  /**
   * 3.6: a private hello on either side - the peer's credential comes inside Noise (the payloads of messages 2 and 3),
   * never in the clear. Both must speak hs2; a peer that does not is refused (`old_peer`).
   */
  private privateHello(f: Uint8Array, h: { p?: unknown; v?: unknown; ch?: unknown; x?: unknown; pk?: unknown }) {
    if (h.p !== "pv-lan" || h.v !== LAN_PROTO || typeof h.ch !== "string") return this.end("bad_hello");
    let ch: Uint8Array;
    try { ch = fromB64url(h.ch); } catch { return this.end("bad_hello"); }
    if (ch.length !== 32) return this.end("bad_hello");
    this.peerX = xList(h.x);
    if (!this.peerX.includes("hs2") || !this.mine.includes("hs2")) return this.end("old_peer");
    const order = Buffer.compare(Buffer.from(this.ch), Buffer.from(ch));
    if (order === 0) return this.end("bad_hello");
    this.privateFlow = true; this.peerCh = ch;
    const initiator = order < 0, theirs = f.slice();
    // 5.1 (hs3, both said it): Noise XXpsk0 with the key the initiator's tag names - the responder checks the initiator
    // holds it on message 1, before it writes anything about itself; someone without the key learns nothing (a node that
    // requires a key refuses every other private flow: an active prober no longer gets its credential)
    // which key: the initiator takes the one the responder's tag names when it holds it (a founder answering an invite's
    // guest takes the invite's key), else its own; the responder tries the key the initiator's tag names and its own on
    // message 1, which psk0 authenticates - a key that does not fit fails there, before the responder writes anything
    const both = !!this.psk && this.mine.includes("hs3") && this.peerX.includes("hs3");
    if (!both && this.psk?.required) return this.end("old_peer");
    const seed = ed25519.utils.toMontgomerySecret(this.me.devSeed), pk = typeof h.pk === "string" && h.pk.length <= 64 ? h.pk : "";
    const prologue = concat(utf8(TAG + (both ? " hs3 private" : " hs2 private")), initiator ? this.myHello : theirs, initiator ? theirs : this.myHello);
    if (!both) { this.noise = new NoiseXX(initiator, seed, prologue); if (initiator) this.frame(this.noise.write()); return; }
    const named = pk ? this.psk!.lookup(pk, ch) : null;
    if (initiator) {
      const key = named ?? this.psk!.mine;
      if (!key) return this.end("bad_psk");
      this.noise = new NoiseXX(true, seed, prologue, undefined, { at: [0], keys: [key] });
      this.frame(this.noise.write());
      return;
    }
    const candidates = [named, this.psk!.mine].filter((k, i, a): k is Uint8Array => !!k && a.findIndex((x) => x && Buffer.compare(Buffer.from(x), Buffer.from(k)) === 0) === i);
    if (!candidates.length) return this.end("bad_psk");
    this.pskTry = { seed, prologue, candidates };
  }
  /** 5.1 (hs3, the responder): the keys to try on message 1, until it comes. */
  private pskTry: { seed: Uint8Array; prologue: Uint8Array; candidates: Uint8Array[] } | null = null;
  private pskFirst(f: Uint8Array) {
    const t = this.pskTry!; this.pskTry = null;
    for (const key of t.candidates) {
      const n = new NoiseXX(false, t.seed, t.prologue, undefined, { at: [0], keys: [key] });
      let payload: Uint8Array;
      try { payload = n.read(f); } catch { continue; }
      this.noise = n;
      return this.noiseAfter(n, payload);
    }
    return this.end("bad_psk");
  }
  private peerCh: Uint8Array = new Uint8Array(0);
  /** A private flow: the peer's credential, read from a Noise payload; null when it holds, else the refusal. */
  private takeCred(payload: Uint8Array): LanCode | null {
    let c: unknown;
    try { c = JSON.parse(fromUtf8(payload)); } catch { return "bad_cred"; }
    if (!isObj(c) || typeof c.cred !== "string" || typeof c.csig !== "string") return "bad_cred";
    const r = checkPeerCred(c.cred, c.csig, this.issuers, this.now());
    if ("code" in r) return r.code;
    if (r.peer.dev === devOf(this.me)) return "self";
    this.peerHello = { eph: new Uint8Array(32), ch: this.peerCh, devPub: r.devPub, peer: r.peer }; this.peerExp = r.exp;
    return null;
  }
  private noise: NoiseXX | null = null;
  private myHello: Uint8Array = new Uint8Array(0);
  /** hs2: one Noise message in, the answer out; at the end, the peer's static key must be its credential's device key. */
  private noiseStep(f: Uint8Array) {
    const n = this.noise!;
    let payload: Uint8Array;
    try { payload = n.read(f); } catch { return this.end("bad_proof"); }
    return this.noiseAfter(n, payload);
  }
  /** What follows a Noise message read: the checks, this side's answer, and the keys at the end. */
  private noiseAfter(n: NoiseXX, payload: Uint8Array) {
    // 3.8: message 1 (the initiator's first) carries no payload
    if (!n.initiator && n.reads === 1 && payload.length) return this.end("bad_proof");
    if (this.privateFlow && payload.length) { const code = this.takeCred(payload); if (code) return this.end(code); }
    // 3.8: the peer's Noise static key must be its credential's device key BEFORE this side answers - in a private flow
    // the answer carries this side's credential, and an active man in the middle who sent someone else's valid
    // credential with his own key would otherwise have received it before the check at the end
    if (this.peerHello && n.remoteStatic && Buffer.compare(Buffer.from(n.remoteStatic), Buffer.from(ed25519.utils.toMontgomery(this.peerHello.devPub))) !== 0) return this.end("bad_proof");
    if (this.privateFlow && n.writes && !this.peerHello && n.remoteStatic) return this.end("bad_cred");
    // in a private flow, this side's credential goes in its Noise payload (message 2 or 3), after the peer's was checked
    try { if (n.writes) this.frame(n.write(this.privateFlow ? utf8(JSON.stringify({ cred: this.me.cred, csig: this.me.csig })) : undefined)); } catch { return this.end("bad_proof"); }
    if (!n.done) return;
    if (!this.peerHello) return this.end("bad_cred");
    const expected = ed25519.utils.toMontgomery(this.peerHello!.devPub);
    if (Buffer.compare(Buffer.from(n.done.remoteStatic), Buffer.from(expected)) !== 0) return this.end("bad_proof");
    this.keysReady(n.done.send, n.done.recv);
    this.noise = null;
    this.proved = true;
    this.send({ t: "hi", caps: [...(this.codec?.caps ?? [])], x: [...this.mine] });
  }

  private proof(f: Uint8Array) {
    const ph = this.peerHello!;
    let sig: Uint8Array;
    try { sig = fromB64url(JSON.parse(fromUtf8(f)).sig); } catch { return this.end("bad_proof"); }
    let ok = false;
    try { ok = prims().ed25519Verify(sig, sha256(concat(utf8(TAG + " proof"), ph.eph, this.ephPub, this.ch)), ph.devPub); } catch { ok = false; }
    if (!ok) return this.end("bad_proof");
    const shared = prims().x25519Shared(this.eph, ph.eph);
    const [lo, hi] = Buffer.compare(Buffer.from(this.ephPub), Buffer.from(ph.eph)) < 0 ? [this.ephPub, ph.eph] : [ph.eph, this.ephPub];
    const mineFirst = lo === this.ephPub;
    // kdf2 (both sides said it): the keys bound to the whole handshake - both fresh keys, both challenges, both devices -
    // so a key agreed with one device can never be taken for a session with another
    const myDev = ed25519.getPublicKey(this.me.devSeed);
    const kdf2 = this.peerX.includes("kdf2") && this.mine.includes("kdf2");
    const salt = kdf2
      ? sha256(mineFirst ? concat(lo, hi, this.ch, ph.ch, myDev, ph.devPub) : concat(lo, hi, ph.ch, this.ch, ph.devPub, myDev))
      : sha256(concat(lo, hi));
    const keys = hkdf(sha256, shared, salt, utf8(TAG + (kdf2 ? " keys/2" : " keys")), 64);
    this.keysReady(mineFirst ? keys.slice(0, 32) : keys.slice(32), mineFirst ? keys.slice(32) : keys.slice(0, 32));
    this.proved = true;
    // the last step: each side says so in the encrypted channel, so neither treats as open a connection the other refused
    this.send({ t: "hi", caps: [...(this.codec?.caps ?? [])], x: [...this.mine] });
  }

  /** 5.8: resolves when the transport has sent what was written to it (one that does not tell how much waits: at once), or
   * after `ms`. */
  async flushed(ms: number): Promise<void> {
    const t0 = performance.now();
    while (!this.ended && this.sock.writableLength && performance.now() - t0 < ms) await new Promise((r) => setTimeout(r, 10));
  }
  end(code: LanCode) {
    if (this.ended) return;
    this.ended = true;
    for (const w of this.waiters.splice(0)) w(); // 4.0: whoever waited for the socket to drain is not left waiting
    clearTimeout(this.hsTimer);
    if (this.beat) clearInterval(this.beat);
    if (this.slowed) { clearTimeout(this.slowed); this.slowed = null; }
    this.sock.destroy();
    this.onEnd(this, code);
  }
  get open() { return !this.ended && this.ready; }
  /** 5.7.1: how long nothing has come in on this connection (ms); a live peer pings every `pingMs`. */
  get silentMs() { return performance.now() - this.lastRx; }
  /** 5.7.1: this connection's ping interval (ms). */
  get pingMs() { return this.tm.pingMs; }
}

