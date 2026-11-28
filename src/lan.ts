// Nodes find each other (a local broadcast, or any Wire a transport hands over), prove who they are with the credential
// an issuer signed for them and the device key that credential names, and talk encrypted from then on. The wire
// protocol is described in PROTOCOL.md.
//
// Addresses: a peer's address lives in its socket and nowhere else. Peers are known by device id; no event, error,
// status, statistic or log line this module produces carries an address.
import dgram from "node:dgram";
import { lstat, open, rename, rm, statfs, writeFile, readFile, type FileHandle } from "node:fs/promises";
import { dirname } from "node:path";
import { createHash } from "node:crypto";
import net from "node:net";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { b64url, concat, fromB64url, fromUtf8, utf8 } from "./util.js";
/** A packed block of records as it travels (`codec` names the format; the protocol does not read the payload). */
export interface Block { codec: number; payload: Buffer }
/** How this side packs records: what it decodes (said in "hi") and how. Without it, pages travel as plain records. */
export interface BlockCodec { caps: readonly string[]; decode: (b: Block) => unknown[] }

export const LAN_PROTO = 1;
/** The local network's meeting port: announcements only (version, device id, a TCP port). */
export const LAN_DISCOVERY_PORT = 41817;
const MAX_FRAME = 16 * 1024 * 1024;
/** pvlink 3.0: before a peer has proved who it is, a frame is a hello or a proof: a few KB, never 16 MB held for a stranger. */
const MAX_HELLO_FRAME = 16 * 1024;
/** pvlink 3.0: a direction's key moves on (one-way) after this many frames or this long; an old key cannot read what follows. */
export let REKEY_FRAMES = 100_000n, REKEY_MS = 5 * 60_000;
/** @deprecated since 3.2: pass `timings` in LanOptions (this changes the default of every node in the process). */
export function rekeyTimings(t: { frames?: number; ms?: number }) { if (t.frames) REKEY_FRAMES = BigInt(t.frames); if (t.ms) REKEY_MS = t.ms; }
/**
 * What this version of the protocol adds, said in the hello and in "hi" (an older peer says nothing and gets none of it):
 *  kdf2 - the session keys bound to the whole handshake (both devices, both challenges), not only the fresh keys
 *  bin1 - packed blocks as binary frames (no base64, no JSON around them)
 *  rk1  - keys renewed during a long connection
 *  file1 - files of any kind (audio, video, documents) in chunks, resumable, checked whole at the end
 */
export const PROTO_CAPS = ["kdf2", "bin1", "rk1", "file1"] as const;
/** pvlink 3.1: a file offered to this computer: what the sender says it is. The name is the sender's word, never a path. */
export interface FileMeta { id: number; name: string; mime: string; size: number; sha256: string; chunk: number }
/** What a file transfer came to. */
export interface FileResult { ok: boolean; code?: string; bytes: number; resumedFrom: number; ms: number }
const MAX_FILE_CHUNK = 1024 * 1024;
/** 3.1.1: the most crypto work one connection does in one turn of the event loop before it lets others run. */
const BUDGET_MS = 8;
const HANDSHAKE_MS = 10_000;
const TAG = "pv-lan/1";
export let PING_MS = 15_000;
export let PEER_SILENT_MS = 45_000;
/** @deprecated since 3.2: pass `timings` in LanOptions (this changes the default of every node in the process). */
export function lanTimings(t: { pingMs?: number; silentMs?: number }) { if (t.pingMs) PING_MS = t.pingMs; if (t.silentMs) PEER_SILENT_MS = t.silentMs; }

/** 3.2: a node's own timings (tests shorten them; two nodes in one process no longer share them). */
export interface LanTimings { pingMs?: number; silentMs?: number; rekeyFrames?: number; rekeyMs?: number }
type Timings = { pingMs: number; silentMs: number; rekeyFrames: bigint; rekeyMs: number };
const timingsOf = (t: LanTimings = {}): Timings => ({ pingMs: t.pingMs ?? PING_MS, silentMs: t.silentMs ?? PEER_SILENT_MS, rekeyFrames: t.rekeyFrames != null ? BigInt(t.rekeyFrames) : REKEY_FRAMES, rekeyMs: t.rekeyMs ?? REKEY_MS });
/** 3.2: what a node has done, for a panel or telemetry: counts only, never an address. */
export interface LanStats {
  peers: number;
  /** open connections to peers without kdf2 (the 1.x protocol), and every connection opened, by the same split */
  legacyPeers: number;
  opened: { current: number; legacy: number };
  frames: { in: number; out: number };
  bytes: { in: number; out: number };
  rekeys: number;
  refused: Partial<Record<LanCode, number>>;
}

/** This computer's credential exactly as issued, the issuer's signature, and the device's Ed25519 seed. */
export interface LanSelf { cred: string; csig: string; devSeed: Uint8Array }
/** A verified peer, as the application knows it: never by address. */
export interface PeerInfo { dev: string; owner: string; name: string; /** on this local network (it shares the address): a flag, never the address */ near?: boolean; /** 0.4.18: an install not signed in (its credential says so): it takes part at a minimal share */ anon?: boolean }
export interface LanTask { id: string; /** the crawl it is for (stage 3: a broken-off task joins that crawl's copy) */ crawlId?: number; origin: string; urls: { url: string; depth: number }[]; maxRps: number; profile?: unknown; robotsTxt?: string }
export interface TaskEnd { n: number; code?: string }

export interface LanOptions {
  self: () => LanSelf | null;
  /** The issuers' Ed25519 public keys: a peer's credential must be signed by one of them. */
  issuers: Uint8Array[];
  now?: () => number;
  /** 0 turns discovery off (tests connect by hand). */
  discoveryPort?: number;
  broadcastTo?: string;
  announceMs?: number;
  /** A helper's work: run the task, hand each page to `page`, resolve when done. */
  onTask?: (peer: PeerInfo, task: LanTask, page: (rec: unknown) => void, signal: AbortSignal) => Promise<void>;
  /** Stage 3: a crawl's copy from its computer, pages for one of this computer's crawls, and their answer. */
  onKeep?: (peer: PeerInfo, copy: CrawlCopy) => void;
  /** 0.4.20: the crawl has ended there; its copy is not needed any more. */
  onUnkeep?: (peer: PeerInfo, crawlId: number) => void;
  /** The codec for packed blocks of pages (GLLmolfar: recpack). */
  blocks?: BlockCodec;
  /** What this side adds to the 1.x protocol (default PROTO_CAPS; [] behaves as 1.x: tests of older peers). */
  protocol?: readonly string[];
  onPages?: (peer: PeerInfo, crawlId: number, recs: unknown[]) => Promise<boolean>;
  onPagesAck?: (peer: PeerInfo, crawlId: number, batch: number, ok: boolean) => void;
  onPeers?: (peers: PeerInfo[]) => void;
  /**
   * pvlink 3.1: a file offered by a peer. Return the path to write it to (this computer decides it: the sender's name is
   * only a hint, see safeName), or null to refuse. 3.1.1: the file is written to `<path>.part` and renamed to `path` only
   * once its size and SHA-256 match; an interrupted transfer of the same file (same SHA-256, size and chunk) resumes from
   * that part. An existing file at `path` is refused (`exists`) unless the answer is `{ path, overwrite: true }`; a
   * symbolic link is refused (`bad_path`), and so is a file the disk has no room for (`no_space`).
   */
  onFileOffer?: (peer: PeerInfo, meta: FileMeta) => string | { path: string; overwrite?: boolean } | null;
  /** The file has arrived whole and its SHA-256 matches (ok, and it is at `path`), or it did not (nothing is left). */
  onFile?: (peer: PeerInfo, meta: FileMeta, path: string, ok: boolean) => void;
  /** The largest file accepted, in bytes (20 GB). */
  maxFileBytes?: number;
  /** 3.1.1: files coming in at once, from one peer and in all (4 and 16); more are refused as `busy`. */
  maxFilesPerPeer?: number;
  maxFiles?: number;
  /**
   * 3.1.1: protocol additions a peer must have (for instance ["kdf2", "rk1"] once every peer is new enough); a peer
   * without them is refused as `old_peer`. Default: none, so 1.x peers still connect.
   */
  requireProto?: readonly string[];
  /** 3.2: heartbeat and rekey timings for this node (defaults: 15 s ping, 45 s silence, rekey every 100 000 frames or 5 min). */
  timings?: LanTimings;
}

/** A file name from a sender, made safe to use as a name (never a path): letters, digits, dot, dash, underscore. */
export function safeName(name: string): string {
  const n = String(name).split(/[\\/]/).pop()!.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "").slice(0, 120);
  return n || "file";
}

/** 3.2: the codes a file transfer ends with (FileResult.code); a newer peer may answer a code not listed here. */
export type FileCode = "gone" | "unsupported" | "io" | "timeout" | "refused" | "too_large" | "bad_offer" | "exists" | "bad_path" | "no_space" | "busy" | "duplicate" | "checksum";
/** 3.2: the codes a task ends with (TaskEnd.code). */
export type TaskCode = "gone" | "stalled" | "busy" | "failed" | "refused" | "duplicate";
/** 3.2: what pvlink throws (rarely: most outcomes are codes in results); `code` is stable, the message is not. */
export class PvlinkError extends Error {
  constructor(readonly code: string, message?: string) { super(message ?? code); this.name = "PvlinkError"; }
}

/** Why a connection was refused or ended: codes only, never an address. */
export type LanCode = "bad_hello" | "bad_cred" | "bad_csig" | "expired" | "bad_proof" | "self" | "duplicate" | "timeout" | "closed" | "too_large" | "bad_frame" | "old_peer";

// ---------- 3.1.1: every message checked at the edge ----------
// A peer with a valid credential is still a stranger's program: before a message reaches this module's logic or the
// app, its type's shape is checked. An unknown type is ignored (a newer peer's message); a known type with a body that
// does not fit ends the connection (bad_frame). Limits are generous: they stop nonsense, not real crawls.
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const isId = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isU32 = (v: unknown) => isId(v) && (v as number) <= 0xffffffff;
const isStr = (v: unknown, max: number) => typeof v === "string" && v.length <= max;
const optStr = (v: unknown, max: number) => v === undefined || isStr(v, max);
const isUrlItem = (v: unknown) => isObj(v) && isStr(v.url, 8192) && isId(v.depth);
const MAX_LIST = 1_000_000;
export const MSG_CHECKS: Record<string, (m: Record<string, unknown>) => boolean> = {
  hi: (m) => (m.caps === undefined || Array.isArray(m.caps)) && (m.x === undefined || Array.isArray(m.x)),
  ping: () => true,
  rk: () => true,
  fileOffer: (m) => isObj(m.f),
  fileReply: (m) => isU32(m.id) && typeof m.ok === "boolean" && (m.have === undefined || isId(m.have)) && optStr(m.code, 64),
  fileAck: (m) => isU32(m.id) && isU32(m.i),
  fileEnd: (m) => isU32(m.id),
  fileDone: (m) => isU32(m.id) && typeof m.ok === "boolean",
  pagesZ: (m) => isId(m.crawlId) && isId(m.batch) && isId(m.codec) && (m.codec as number) < 256 && typeof m.z === "string",
  keep: (m) => { const c = m.copy; return isObj(c) && isId(c.crawlId) && isStr(c.origin, 8192) && Array.isArray(c.queue) && c.queue.length <= MAX_LIST && c.queue.every(isUrlItem) && Array.isArray(c.done) && c.done.length <= MAX_LIST && c.done.every((u) => isStr(u, 8192)) && isId(c.remaining) && typeof c.maxRps === "number" && Number.isFinite(c.maxRps) && typeof c.at === "number"; },
  unkeep: (m) => isId(m.crawlId),
  pages: (m) => isId(m.crawlId) && isId(m.batch) && Array.isArray(m.recs) && m.recs.length <= MAX_LIST,
  pagesAck: (m) => isId(m.crawlId) && isId(m.batch) && typeof m.ok === "boolean",
  task: (m) => { const t = m.task; return isObj(t) && isStr(t.id, 200) && (t.id as string).length > 0 && (t.crawlId === undefined || isId(t.crawlId)) && isStr(t.origin, 8192) && Array.isArray(t.urls) && t.urls.length <= 100_000 && t.urls.every(isUrlItem) && typeof t.maxRps === "number" && Number.isFinite(t.maxRps) && t.maxRps >= 0 && optStr(t.robotsTxt, 2 * 1024 * 1024); },
  page: (m) => isStr(m.id, 200) && "rec" in m,
  end: (m) => isStr(m.id, 200) && isId(m.n) && optStr(m.code, 64),
  cancel: (m) => isStr(m.id, 200),
};
/** A message's verdict: "ok", "unknown" (ignored) or "bad" (the connection ends). */
export function checkMsg(m: unknown): "ok" | "unknown" | "bad" {
  if (!isObj(m) || typeof m.t !== "string") return "bad";
  const f = Object.hasOwn(MSG_CHECKS, m.t) ? MSG_CHECKS[m.t] : undefined;
  if (!f) return "unknown";
  try { return f(m) ? "ok" : "bad"; } catch { return "bad"; }
}
/** An app callback that throws must not take the node down with it. */
function safely<T>(f: () => T, fallback: T): T { try { return f(); } catch { return fallback; } }
const xList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").slice(0, 16) : []);

// ---------- credentials ----------

export function checkPeerCred(cred: string, csig: string, issuers: Uint8Array[], now: number): { peer: PeerInfo; devPub: Uint8Array } | { code: LanCode } {
  let bytes: Uint8Array, sig: Uint8Array;
  try { bytes = fromB64url(cred); sig = fromB64url(csig); } catch { return { code: "bad_cred" }; }
  if (bytes.length > 8192) return { code: "bad_cred" };
  let parsed: unknown;
  try { parsed = JSON.parse(fromUtf8(bytes)); } catch { return { code: "bad_cred" }; }
  if (!isObj(parsed)) return { code: "bad_cred" };
  const c = parsed as { v?: unknown; owner?: unknown; dev?: unknown; exp?: unknown; name?: unknown; anon?: unknown };
  if (c.v !== 2 || typeof c.owner !== "string" || !/^[0-9a-f]{32}$/.test(c.owner) || typeof c.dev !== "string" || typeof c.exp !== "number" || !Number.isFinite(c.exp)) return { code: "bad_cred" };
  let devPub: Uint8Array;
  try { devPub = fromB64url(c.dev); } catch { return { code: "bad_cred" }; }
  if (devPub.length !== 32) return { code: "bad_cred" };
  if (!issuers.some((pub) => { try { return ed25519.verify(sig, bytes, pub); } catch { return false; } })) return { code: "bad_csig" };
  const exp = c.exp < 1e11 ? c.exp * 1000 : c.exp;
  if (exp <= now) return { code: "expired" };
  return { peer: { dev: b64url(devPub), owner: c.owner, name: typeof c.name === "string" ? c.name.slice(0, 80) : "", ...(c.anon === true ? { anon: true } : {}) }, devPub };
}
const devOf = (s: LanSelf): string => { try { const c: unknown = JSON.parse(fromUtf8(fromB64url(s.cred))); return isObj(c) && typeof c.dev === "string" ? c.dev : ""; } catch { return ""; } };

// ---------- one connection ----------

/** What a connection needs of its transport: a TCP socket and a Hyperswarm stream both are one. */
export interface Wire {
  write(b: Uint8Array): unknown;
  destroy(): unknown;
  on(ev: "data", f: (d: Buffer) => void): unknown;
  on(ev: "close" | "error" | "drain", f: (e?: unknown) => void): unknown;
  setNoDelay?(v: boolean): unknown;
}

/** Stage 3: a running crawl's state, held by its helpers so they carry it on when its computer goes (docs/PLAN-P2P.md). */
export interface CrawlCopy { crawlId: number; origin: string; queue: { url: string; depth: number }[]; done: string[]; remaining: number; maxRps: number; at: number }

type Msg = { t: "hi"; caps?: string[]; x?: string[] } | { t: "rk" } | { t: "fileOffer"; f: FileMeta } | { t: "fileReply"; id: number; ok: boolean; have?: number; code?: string } | { t: "fileAck"; id: number; i: number } | { t: "fileEnd"; id: number } | { t: "fileDone"; id: number; ok: boolean } | { t: "pagesZ"; crawlId: number; batch: number; codec: number; z: string } | { t: "ping" } | { t: "keep"; copy: CrawlCopy } | { t: "unkeep"; crawlId: number } | { t: "pages"; crawlId: number; batch: number; recs: unknown[] } | { t: "pagesAck"; crawlId: number; batch: number; ok: boolean } | { t: "task"; task: LanTask } | { t: "page"; id: string; rec: unknown } | { t: "end"; id: string; n: number; code?: string } | { t: "cancel"; id: string };

class Conn {
  peer: PeerInfo | null = null;
  /** What the other side said it decodes (0.4.21). */
  caps: string[] = [];
  near = false;
  /** What the other side's protocol adds (PROTO_CAPS it said in "hi"). */
  proto: string[] = [];
  /** pvlink 3.0: received bytes as the chunks they came in, read without copying the whole buffer at each chunk. */
  private parts: Uint8Array[] = [];
  private have = 0;
  private peerX: string[] = [];
  private sendKeyAt = 0;
  private waiters: Array<() => void> = [];
  private blocked = false;
  onBlock: (c: Conn, crawlId: number, batch: number, b: Block) => void = () => {};
  onFileChunk: (c: Conn, id: number, index: number, data: Uint8Array) => void = () => {};
  /**
   * A file chunk as a binary frame: 0x01 | type 2 | transfer id u32 | chunk index u32 | data (only to a file1 peer).
   * 3.1.1: chunks wait in a queue and are sealed at most 8 ms of work per turn of the event loop (a 1 MB chunk takes
   * about 8 ms to encrypt in JS; sixteen sealed in one go held every timer back for over 100 ms).
   */
  sendFileChunk(id: number, index: number, data: Uint8Array) {
    if (!this.sendKey || this.ended) return;
    this.outQ.push([id, index, data]);
    if (!this.outLater) { this.outLater = true; setImmediate(() => this.flushOut()); }
  }
  private outQ: Array<[number, number, Uint8Array]> = [];
  private outLater = false;
  private flushOut() {
    this.outLater = false;
    const t0 = performance.now();
    while (this.outQ.length && !this.ended && this.sendKey) {
      if (performance.now() - t0 > BUDGET_MS) { this.outLater = true; setImmediate(() => this.flushOut()); return; }
      const [id, index, data] = this.outQ.shift()!;
      this.rekeyIfDue();
      const head = new Uint8Array(10), v = new DataView(head.buffer);
      head[0] = 0x01; head[1] = 2; v.setUint32(2, id >>> 0); v.setUint32(6, index >>> 0);
      this.seal(concat(head, data));
    }
    if (this.ended) this.outQ.length = 0;
  }
  private sendKey: Uint8Array | null = null;
  private recvKey: Uint8Array | null = null;
  private sendN = 0n;
  private recvN = 0n;
  private eph = x25519.utils.randomSecretKey();
  private ephPub = x25519.getPublicKey(this.eph);
  private ch = randomBytes(32);
  private peerHello: { eph: Uint8Array; ch: Uint8Array; devPub: Uint8Array; peer: PeerInfo } | null = null;
  private proved = false;
  private ready = false;
  private ended = false;
  private hsTimer: ReturnType<typeof setTimeout>;
  /** 0.4.17: a computer whose lid closed sends nothing and says nothing; 45 s of silence ends the connection. */
  private lastRx = Date.now();
  private beat: ReturnType<typeof setInterval> | null = null;
  onReady: (c: Conn) => void = () => {};
  onMsg: (c: Conn, m: Msg) => void = () => {};
  onEnd: (c: Conn, code: LanCode) => void = () => {};

  constructor(private sock: Wire, private me: LanSelf, private issuers: Uint8Array[], private now: () => number, private codec: BlockCodec | null = null, private mine: readonly string[] = PROTO_CAPS, private need: readonly string[] = [], private tm: Timings = timingsOf()) {
    sock.setNoDelay?.(true);
    this.hsTimer = setTimeout(() => this.end("timeout"), HANDSHAKE_MS);
    sock.on("data", (d) => this.data(new Uint8Array(d.buffer, d.byteOffset, d.byteLength)));
    sock.on("close", () => this.end("closed"));
    sock.on("error", () => this.end("closed")); // the error names the address: it is not passed on
    sock.on("drain", () => { this.blocked = false; const w = this.waiters.splice(0); for (const f of w) f(); });
    // x: what this side adds; an older peer ignores the field and both sides fall back to the version it knows
    this.frame(utf8(JSON.stringify({ p: "pv-lan", v: LAN_PROTO, cred: me.cred, csig: me.csig, eph: b64url(this.ephPub), ch: b64url(this.ch), x: [...this.mine] })));
  }

  /** 3.2: what went through this connection (the node adds them up in stats()). */
  stat = { rxFrames: 0, rxBytes: 0, txFrames: 0, txBytes: 0, rekeys: 0 };
  private frame(payload: Uint8Array) {
    if (this.ended) return;
    this.stat.txFrames++; this.stat.txBytes += 4 + payload.length;
    const head = new Uint8Array(4);
    new DataView(head.buffer).setUint32(0, payload.length);
    if (this.sock.write(concat(head, payload)) === false) this.blocked = true;
  }
  /** pvlink 3.0: resolves when the socket has taken what was written (backpressure); at once when it is not behind. */
  drained(): Promise<void> { return this.blocked && !this.ended ? new Promise((r) => this.waiters.push(r)) : Promise.resolve(); }
  private nonce(n: bigint): Uint8Array { const b = new Uint8Array(24); new DataView(b.buffer).setBigUint64(16, n); return b; }

  send(m: Msg) {
    if (!this.sendKey || this.ended) return;
    this.rekeyIfDue();
    this.seal(utf8(JSON.stringify(m)));
  }
  private seal(pt: Uint8Array) { this.frame(xchacha20poly1305(this.sendKey!, this.nonce(this.sendN++)).encrypt(pt)); }
  /** A packed block as a binary frame: 0x01 | type 1 | crawl id u32 | batch u32 | codec u8 | payload (only to a bin1 peer). */
  sendBin(crawlId: number, batch: number, b: Block) {
    if (!this.sendKey || this.ended) return;
    this.rekeyIfDue();
    const head = new Uint8Array(11), v = new DataView(head.buffer);
    head[0] = 0x01; head[1] = 1; v.setUint32(2, crawlId >>> 0); v.setUint32(6, batch >>> 0); head[10] = b.codec & 0xff;
    this.seal(concat(head, b.payload));
  }
  /** rk1: after REKEY_FRAMES frames or REKEY_MS, "rk" goes under the old key and the next frames under a key derived from it. */
  private rekeyIfDue() {
    if (!this.ready || !this.proto.includes("rk1")) return;
    if (this.sendN < this.tm.rekeyFrames && Date.now() - this.sendKeyAt < this.tm.rekeyMs) return;
    this.seal(utf8(JSON.stringify({ t: "rk" })));
    this.stat.rekeys++;
    this.sendKey = hkdf(sha256, this.sendKey!, undefined, utf8(TAG + " rekey"), 32);
    this.sendN = 0n; this.sendKeyAt = Date.now();
  }

  private data(d: Uint8Array) {
    this.parts.push(d); this.have += d.length;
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
      while (this.have >= 4 && !this.ended) {
        const h = this.peek(4), len = new DataView(h.buffer, h.byteOffset, 4).getUint32(0);
        if (len > (this.proved ? MAX_FRAME : MAX_HELLO_FRAME)) return this.end("too_large");
        if (this.have < 4 + len) return;
        if (performance.now() - t0 > BUDGET_MS) { if (!this.later) { this.later = true; setImmediate(() => { this.later = false; this.pump(); }); } return; }
        this.take(4);
        this.stat.rxFrames++; this.stat.rxBytes += 4 + len;
        this.handle(this.take(len));
      }
    } catch { this.end("bad_frame"); } finally { this.pumping = false; }
  }
  private peek(n: number): Uint8Array {
    if (this.parts[0].length >= n) return this.parts[0].subarray(0, n);
    const out = new Uint8Array(n); let o = 0;
    for (const p of this.parts) { const k = Math.min(p.length, n - o); out.set(p.subarray(0, k), o); o += k; if (o === n) break; }
    return out;
  }
  private take(n: number): Uint8Array {
    if (this.parts[0].length >= n) { const p = this.parts[0], out = p.slice(0, n); if (p.length === n) this.parts.shift(); else this.parts[0] = p.subarray(n); this.have -= n; return out; }
    const out = new Uint8Array(n); let o = 0;
    while (o < n) { const p = this.parts[0], k = Math.min(p.length, n - o); out.set(p.subarray(0, k), o); o += k; if (k === p.length) this.parts.shift(); else this.parts[0] = p.subarray(k); }
    this.have -= n; return out;
  }

  private handle(f: Uint8Array) {
    if (!this.peerHello) return this.hello(f);
    if (!this.proved) return this.proof(f);
    let pt: Uint8Array, m: Msg;
    try { pt = xchacha20poly1305(this.recvKey!, this.nonce(this.recvN++)).decrypt(f); } catch { return this.end("bad_frame"); }
    this.lastRx = Date.now();
    if (pt[0] === 0x01) {
      // binary frames only once the connection is open; a type this version does not know is a newer peer's: ignored
      if (!this.ready || pt.length < 2) return this.end("bad_frame");
      if (pt[1] === 2) {
        if (!this.proto.includes("file1") || pt.length < 10) return this.end("bad_frame");
        const w = new DataView(pt.buffer, pt.byteOffset, 10);
        return this.onFileChunk(this, w.getUint32(2), w.getUint32(6), pt.subarray(10));
      }
      if (pt[1] !== 1) return;
      // bin1: only a peer that said it sends binary frames may
      if (!this.proto.includes("bin1") || pt.length < 11) return this.end("bad_frame");
      const v = new DataView(pt.buffer, pt.byteOffset, 11);
      return this.onBlock(this, v.getUint32(2), v.getUint32(6), { codec: pt[10], payload: Buffer.from(pt.buffer, pt.byteOffset + 11, pt.length - 11) });
    }
    let raw: unknown;
    try { raw = JSON.parse(fromUtf8(pt)); } catch { return this.end("bad_frame"); }
    const verdict = checkMsg(raw);
    if (verdict === "bad") return this.end("bad_frame");
    if (verdict === "unknown") return; // a newer peer's message type
    m = raw as Msg;
    if (m.t === "ping") return;
    if (m.t === "rk") {
      this.stat.rekeys++;
      if (!this.ready || !this.proto.includes("rk1")) return this.end("bad_frame");
      this.recvKey = hkdf(sha256, this.recvKey!, undefined, utf8(TAG + " rekey"), 32); this.recvN = 0n;
      return;
    }
    if (!this.ready) {
      if (m.t !== "hi") return this.end("bad_frame");
      // 3.1.1: the additions said in the clear hello must be the ones said again here, under the key: a hello whose list
      // was cut on the way (to talk this side down to the 1.x keys) does not survive this comparison
      const saidX = xList(m.x);
      if (saidX.join("\u0001") !== this.peerX.join("\u0001")) return this.end("bad_hello");
      this.ready = true;
      // 0.4.21: what the other side can decode (compressed page blocks); an older version says nothing and gets plain records
      this.caps = Array.isArray(m.caps) ? m.caps.filter((x) => typeof x === "string").slice(0, 16) : [];
      // pvlink 3.0: what both sides add (a peer that said nothing gets the 1.x protocol)
      this.proto = this.mine.filter((x) => saidX.includes(x));
      if (this.need.some((x) => !this.proto.includes(x))) { this.ready = false; return this.end("old_peer"); }
      this.sendKeyAt = Date.now();
      clearTimeout(this.hsTimer);
      this.beat = setInterval(() => { if (Date.now() - this.lastRx > this.tm.silentMs) this.end("timeout"); else this.send({ t: "ping" }); }, this.tm.pingMs);
      this.peer = { ...this.peerHello!.peer, near: this.near };
      return this.onReady(this);
    }
    this.onMsg(this, m);
  }

  private hello(f: Uint8Array) {
    let parsed: unknown;
    try { parsed = JSON.parse(fromUtf8(f)); } catch { return this.end("bad_hello"); }
    if (!isObj(parsed)) return this.end("bad_hello");
    const h = parsed as { p?: unknown; v?: unknown; cred?: unknown; csig?: unknown; eph?: unknown; ch?: unknown; x?: unknown };
    if (h.p !== "pv-lan" || h.v !== LAN_PROTO || typeof h.cred !== "string" || typeof h.csig !== "string" || typeof h.eph !== "string" || typeof h.ch !== "string") return this.end("bad_hello");
    const r = checkPeerCred(h.cred, h.csig, this.issuers, this.now());
    if ("code" in r) return this.end(r.code);
    let eph: Uint8Array, ch: Uint8Array;
    try { eph = fromB64url(h.eph); ch = fromB64url(h.ch); } catch { return this.end("bad_hello"); }
    if (eph.length !== 32 || ch.length !== 32) return this.end("bad_hello");
    this.peerX = xList(h.x);
    if (r.peer.dev === devOf(this.me)) return this.end("self");
    this.peerHello = { eph, ch, devPub: r.devPub, peer: r.peer };
    // proof of the device key: a signature over both sides' fresh keys and the other side's challenge
    const proof = ed25519.sign(sha256(concat(utf8(TAG + " proof"), this.ephPub, eph, ch)), this.me.devSeed);
    this.frame(utf8(JSON.stringify({ sig: b64url(proof) })));
  }

  private proof(f: Uint8Array) {
    const ph = this.peerHello!;
    let sig: Uint8Array;
    try { sig = fromB64url(JSON.parse(fromUtf8(f)).sig); } catch { return this.end("bad_proof"); }
    let ok = false;
    try { ok = ed25519.verify(sig, sha256(concat(utf8(TAG + " proof"), ph.eph, this.ephPub, this.ch)), ph.devPub); } catch { ok = false; }
    if (!ok) return this.end("bad_proof");
    const shared = x25519.getSharedSecret(this.eph, ph.eph);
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
    this.sendKey = mineFirst ? keys.slice(0, 32) : keys.slice(32);
    this.recvKey = mineFirst ? keys.slice(32) : keys.slice(0, 32);
    this.proved = true;
    // the last step: each side says so in the encrypted channel, so neither treats as open a connection the other refused
    this.send({ t: "hi", caps: [...(this.codec?.caps ?? [])], x: [...this.mine] });
  }

  end(code: LanCode) {
    if (this.ended) return;
    this.ended = true;
    clearTimeout(this.hsTimer);
    if (this.beat) clearInterval(this.beat);
    this.sock.destroy();
    this.onEnd(this, code);
  }
  get open() { return !this.ended && this.ready; }
}

// ---------- the node ----------

/** The answers a file transfer waits for (fileReply, fileAck, fileDone), as checked by checkMsg. */
type FileWaitMsg = { t: string; ok?: boolean; code?: string; have?: number; id?: number; i?: number };
interface Running { conn: Conn; onPage: (rec: unknown) => void; resolve: (e: TaskEnd) => void; n: number }
/** A file coming in: written to `part` (with `side` naming the file), renamed to `path` when it checks out. */
interface Incoming { conn: Conn; meta: FileMeta; path: string; part: string; side: string; fh: FileHandle | null; overwrite: boolean; writes: Set<Promise<void>>; bad: boolean; hash: ReturnType<typeof createHash>; hashedTo: number; inOrder: boolean }

export class LanNode {
  private server: net.Server | null = null;
  private udp: dgram.Socket | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private conns = new Set<Conn>();
  private byDev = new Map<string, Conn>();
  private dialing = new Set<string>();
  private running = new Map<string, Running>();
  private serving = new Map<string, AbortController>();
  port = 0;
  /** The last refusals, by code, for the panel and the tests: never with an address. */
  refused: LanCode[] = [];
  private totals = { rxFrames: 0, rxBytes: 0, txFrames: 0, txBytes: 0, rekeys: 0 };
  private opened = { current: 0, legacy: 0 };
  private refusedBy: Partial<Record<LanCode, number>> = {};
  private now: () => number;

  constructor(private o: LanOptions) { this.now = o.now ?? Date.now; }

  async start(): Promise<void> {
    this.server = net.createServer((s) => this.adopt(s, true));
    await new Promise<void>((r) => this.server!.listen(0, () => r()));
    this.port = (this.server.address() as net.AddressInfo).port;
    const dport = this.o.discoveryPort ?? LAN_DISCOVERY_PORT;
    if (dport) {
      const u = dgram.createSocket({ type: "udp4", reuseAddr: true });
      this.udp = u;
      u.on("error", () => {}); // a busy port or no network: this computer simply is not found this way
      u.on("message", (msg, rinfo) => this.heard(msg, rinfo.address));
      await new Promise<void>((r) => u.bind(dport, () => { try { u.setBroadcast(true); } catch { /* no broadcast here */ } r(); }));
      const announce = () => {
        const me = this.o.self(); if (!me) return;
        const m = Buffer.from(JSON.stringify({ p: "pv-lan", v: LAN_PROTO, d: devOf(me), port: this.port }));
        u.send(m, dport, this.o.broadcastTo ?? "255.255.255.255", () => {});
      };
      announce();
      this.timer = setInterval(announce, this.o.announceMs ?? 3000);
    }
  }

  /** An announcement: connect to a computer not yet connected (the one with the lower id dials, so one connection results). */
  private heard(msg: Buffer, host: string) {
    let parsed: unknown; try { parsed = JSON.parse(msg.toString()); } catch { return; }
    const me = this.o.self();
    if (!isObj(parsed)) return;
    const a = parsed as { p?: unknown; v?: unknown; d?: unknown; port?: unknown };
    if (!me || a.p !== "pv-lan" || a.v !== LAN_PROTO || typeof a.d !== "string" || !Number.isInteger(a.port)) return;
    const mine = devOf(me);
    if (a.d === mine || this.byDev.has(a.d) || this.dialing.has(a.d) || !(mine < a.d)) return;
    const d = a.d as string, port = a.port as number;
    this.dialing.add(d);
    this.connect(host, port).finally(() => this.dialing.delete(d));
  }

  /** Connects to a computer by address (discovery and tests): resolves with the peer once both sides have proved themselves. */
  connect(host: string, port: number): Promise<PeerInfo | null> {
    return new Promise((resolve) => {
      const s = net.connect({ host, port });
      s.once("error", () => resolve(null));
      s.once("connect", () => { const c = this.adopt(s, true); if (!c) return resolve(null); const ready = c.onReady; c.onReady = (x) => { ready(x); resolve(x.peer); }; const end = c.onEnd; c.onEnd = (x, code) => { end(x, code); resolve(null); }; });
    });
  }

  /** A connection from any transport (the local network, Hyperswarm): the same handshake runs over it. */
  adopt(s: Wire, near = false): Conn | null {
    const me = this.o.self();
    if (!me) { s.destroy(); return null; }
    const c = new Conn(s, me, this.o.issuers, this.now, this.o.blocks ?? null, this.o.protocol ?? PROTO_CAPS, this.o.requireProto ?? [], timingsOf(this.o.timings));
    c.near = near;
    this.conns.add(c);
    c.onReady = (x) => {
      const dev = x.peer!.dev;
      if (this.byDev.get(dev)?.open) return x.end("duplicate");
      this.byDev.set(dev, x);
      if (x.proto.includes("kdf2")) this.opened.current++; else this.opened.legacy++;
      safely(() => this.o.onPeers?.(this.peers()), undefined);
    };
    c.onMsg = (x, m) => this.msg(x, m);
    c.onBlock = (x, crawlId, batch, b) => this.block(x, crawlId, batch, b);
    c.onFileChunk = (x, id, i, data) => this.fileChunk(x, id, i, data);
    c.onEnd = (x, code) => {
      this.conns.delete(x);
      if (code !== "closed" && code !== "duplicate") { this.refused.push(code); if (this.refused.length > 20) this.refused.shift(); this.refusedBy[code] = (this.refusedBy[code] ?? 0) + 1; }
      for (const k of Object.keys(this.totals) as Array<keyof typeof this.totals>) this.totals[k] += x.stat[k];
      if (x.peer && this.byDev.get(x.peer.dev) === x) { this.byDev.delete(x.peer.dev); safely(() => this.o.onPeers?.(this.peers()), undefined); }
      // the creator's side: a task out with this helper ends now, so its addresses go back at once
      for (const [id, r] of this.running) if (r.conn === x) { this.running.delete(id); safely(() => r.resolve({ n: r.n, code: "gone" }), undefined); }
      for (const [id, a] of this.serving) if (id.startsWith(x.peer?.dev + "|")) { a.abort(); this.serving.delete(id); }
      for (const [k, r] of this.incoming) if (r.conn === x) { void r.fh?.close().catch(() => {}); this.incoming.delete(k); }
      // 3.1.1: whatever waited on this peer is answered now, not after its timeout
      if (x.peer && !this.byDev.has(x.peer.dev)) {
        const pre = x.peer.dev + "|";
        for (const [k, w] of this.fileWaits) if (k.startsWith(pre)) { this.fileWaits.delete(k); w(null); }
        for (const [k, a] of this.acks) if (k.startsWith(pre)) { this.acks.delete(k); a(false); }
      }
    };
    return c;
  }

  /** A packed block that came as a binary frame: decoded and handed on like any batch of pages, then acknowledged. */
  private block(c: Conn, crawlId: number, batch: number, b: Block) {
    let recs: unknown[] = [];
    try { const r = this.o.blocks ? this.o.blocks.decode(b) : []; recs = Array.isArray(r) ? r : []; } catch { recs = []; }
    if (!recs.length) { c.send({ t: "pagesAck", crawlId, batch, ok: false }); return; }
    this.msg(c, { t: "pages", crawlId, batch, recs });
  }

  // ---------- pvlink 3.1: files ----------
  // 3.1.1: every file operation is asynchronous (a 20 GB checksum no longer stops the heartbeat of every other peer), the
  // file goes to <path>.part with <path>.part.json naming which file it is, and only a part of the same file is resumed;
  // the part becomes <path> by rename once its size and SHA-256 match. Every file system error is an answer, not a crash.
  private incoming = new Map<string, Incoming>();
  private fileWaits = new Map<string, (m: FileWaitMsg | null) => void>();
  private nextFileId = 1;
  private fileMsg(c: Conn, m: Msg): boolean {
    const dev = c.peer!.dev;
    if (m.t === "fileOffer") { const id = Number((m.f as { id?: unknown }).id); void this.fileOffer(c, m.f).catch(() => c.send({ t: "fileReply", id, ok: false, code: "io" })); return true; }
    if (m.t === "fileEnd") { void this.fileEnd(c, m.id).catch(() => c.send({ t: "fileDone", id: m.id, ok: false })); return true; }
    if (m.t === "fileReply" || m.t === "fileDone") { const w = this.fileWaits.get(dev + "|" + m.t + "|" + m.id); if (w) { this.fileWaits.delete(dev + "|" + m.t + "|" + m.id); w(m); } return true; }
    if (m.t === "fileAck") { const w = this.fileWaits.get(dev + "|ack|" + m.id + "|" + m.i); if (w) { this.fileWaits.delete(dev + "|ack|" + m.id + "|" + m.i); w(m); } return true; }
    return false;
  }
  private async fileOffer(c: Conn, f: FileMeta) {
    const dev = c.peer!.dev, max = this.o.maxFileBytes ?? 20 * 1024 ** 3, id = Number(f.id);
    const reply = (ok: boolean, extra: { have?: number; code?: string }) => c.send({ t: "fileReply", id, ok, ...extra });
    const ok = isU32(f.id) && Number.isSafeInteger(f.size) && f.size >= 0 && f.size <= max && Number.isInteger(f.chunk) && f.chunk > 0 && f.chunk <= MAX_FILE_CHUNK && /^[0-9a-f]{64}$/.test(String(f.sha256));
    if (!ok) return reply(false, { code: Number.isSafeInteger(f.size) && f.size > max ? "too_large" : "bad_offer" });
    const key = dev + "|" + id;
    if (this.incoming.has(key)) return reply(false, { code: "duplicate" });
    let fromPeer = 0; for (const r of this.incoming.values()) if (r.conn === c) fromPeer++;
    if (fromPeer >= (this.o.maxFilesPerPeer ?? 4) || this.incoming.size >= (this.o.maxFiles ?? 16)) return reply(false, { code: "busy" });
    const meta: FileMeta = { id, name: String(f.name ?? "").slice(0, 300), mime: String(f.mime ?? "").slice(0, 100), size: f.size, sha256: f.sha256, chunk: f.chunk };
    const ans = safely(() => this.o.onFileOffer?.(c.peer!, meta) ?? null, null);
    const path = typeof ans === "string" ? ans : ans && typeof ans.path === "string" ? ans.path : null;
    if (!path) return reply(false, { code: "refused" });
    const entry: Incoming = { conn: c, meta, path, part: path + ".part", side: path + ".part.json", fh: null, overwrite: typeof ans === "object" && !!ans?.overwrite, writes: new Set(), bad: false, hash: createHash("sha256"), hashedTo: 0, inOrder: true };
    this.incoming.set(key, entry); // the slot is taken before the first await, so two offers cannot race for it
    const refuse = (code: string) => Object.assign(new Error(code), { pv: code });
    try {
      const st = await lstat(path).catch(() => null);
      if (st && (st.isSymbolicLink() || !st.isFile())) throw refuse("bad_path");
      if (st && !entry.overwrite) throw refuse("exists");
      const pst = await lstat(entry.part).catch(() => null);
      if (pst && (pst.isSymbolicLink() || !pst.isFile())) throw refuse("bad_path");
      // a part is resumed only when its note names this very file (SHA-256, size, chunk); anything else starts again
      let have = 0;
      if (pst) {
        const s = await readFile(entry.side, "utf8").then((t) => JSON.parse(t) as Partial<FileMeta>, () => null);
        if (s && s.sha256 === meta.sha256 && s.size === meta.size && s.chunk === meta.chunk) have = Math.min(Math.floor(pst.size / meta.chunk) * meta.chunk, meta.size);
      }
      const fsx = await statfs(dirname(path)).catch(() => null);
      if (fsx && Number(fsx.bavail) * Number(fsx.bsize) < meta.size - have) throw refuse("no_space");
      const fh = await open(entry.part, pst ? "r+" : "w+");
      try { await fh.truncate(have); await writeFile(entry.side, JSON.stringify({ sha256: meta.sha256, size: meta.size, chunk: meta.chunk })); }
      catch (e) { await fh.close().catch(() => {}); throw e; }
      // the SHA-256 runs as the chunks come (they come in order on one connection), from the part already there
      const buf = Buffer.alloc(Math.min(have, 1024 * 1024));
      for (let at = 0; at < have;) { const { bytesRead } = await fh.read(buf, 0, Math.min(buf.length, have - at), at); if (!bytesRead) break; entry.hash.update(buf.subarray(0, bytesRead)); at += bytesRead; entry.hashedTo = at; }
      if (!c.open || this.incoming.get(key) !== entry) { await fh.close().catch(() => {}); return; }
      entry.fh = fh;
      reply(true, { have });
    } catch (e) {
      if (this.incoming.get(key) === entry) this.incoming.delete(key);
      reply(false, { code: (e as { pv?: string }).pv ?? "io" });
    }
  }
  private async fileEnd(c: Conn, id: number) {
    const key = c.peer!.dev + "|" + id, r = this.incoming.get(key);
    if (!r || r.conn !== c || !r.fh) { c.send({ t: "fileDone", id, ok: false }); return; }
    this.incoming.delete(key);
    await Promise.all([...r.writes]);
    // against the checksum the sender gave: the running SHA-256 when every chunk came in order, else the whole part read
    // back (in steps: the event loop keeps turning)
    let ok = !r.bad;
    try {
      if (ok && r.inOrder && r.hashedTo === r.meta.size) ok = r.hash.digest("hex") === r.meta.sha256 && (await r.fh.stat()).size === r.meta.size;
      else if (ok) {
        const h = createHash("sha256"), buf = Buffer.alloc(1024 * 1024);
        let size = 0;
        for (;;) { const { bytesRead } = await r.fh.read(buf, 0, buf.length, size); if (!bytesRead) break; h.update(buf.subarray(0, bytesRead)); size += bytesRead; }
        ok = size === r.meta.size && h.digest("hex") === r.meta.sha256;
      }
    } finally { await r.fh.close().catch(() => {}); }
    if (ok) {
      const st = await lstat(r.path).catch(() => null); // the destination may have appeared meanwhile
      if (st && (!r.overwrite || st.isSymbolicLink() || !st.isFile())) ok = false;
      else ok = await rename(r.part, r.path).then(() => true, () => false);
    }
    // a part that did not match is not a part of this file: it goes, so the next try starts clean
    if (!ok) await rm(r.part, { force: true }).catch(() => {});
    await rm(r.side, { force: true }).catch(() => {});
    c.send({ t: "fileDone", id, ok });
    safely(() => this.o.onFile?.(c.peer!, r.meta, r.path, ok), undefined);
  }
  private fileChunk(c: Conn, id: number, i: number, data: Uint8Array) {
    const key = c.peer!.dev + "|" + id, r = this.incoming.get(key);
    if (!r || r.conn !== c || !r.fh) return;
    const at = i * r.meta.chunk;
    if (at + data.length > r.meta.size || data.length > r.meta.chunk) { this.incoming.delete(key); void r.fh.close().catch(() => {}); return; }
    if (r.inOrder && at === r.hashedTo) { r.hash.update(data); r.hashedTo += data.length; } else r.inOrder = false;
    const p: Promise<void> = r.fh.write(data, 0, data.length, at).then(
      () => { c.send({ t: "fileAck", id, i }); },
      () => { r.bad = true; }, // a disk error: no ack (the sender stops), and the end check fails
    );
    r.writes.add(p); void p.finally(() => r.writes.delete(p));
  }
  private waitFile(key: string, ms: number): Promise<FileWaitMsg | null> {
    return new Promise((res) => { const t = setTimeout(() => { this.fileWaits.delete(key); res(null); }, ms); this.fileWaits.set(key, (m) => { clearTimeout(t); res(m); }); });
  }
  /**
   * pvlink 3.1: a file of any kind to a peer that takes files (file1): offered first (the peer decides where it goes, or
   * refuses), then sent in chunks with `window` in flight, each acknowledged, resumed where an earlier try ended, and
   * checked whole by the peer at the end.
   */
  async sendFile(dev: string, src: string, o: { name?: string; mime?: string; chunk?: number; window?: number; timeoutMs?: number } = {}): Promise<FileResult> {
    const t0 = Date.now(), c = this.byDev.get(dev), timeout = o.timeoutMs ?? 30_000;
    const done = (ok: boolean, code?: string, bytes = 0, resumedFrom = 0): FileResult => ({ ok, ...(code ? { code } : {}), bytes, resumedFrom, ms: Date.now() - t0 });
    if (!c?.open) return done(false, "gone");
    if (!c.proto.includes("file1")) return done(false, "unsupported");
    const chunk = Math.min(MAX_FILE_CHUNK, Math.max(16 * 1024, o.chunk ?? MAX_FILE_CHUNK));
    let fh: FileHandle;
    try { fh = await open(src, "r"); } catch { return done(false, "io"); }
    try {
      const size = (await fh.stat()).size, h = createHash("sha256"), buf = Buffer.alloc(chunk);
      for (let at = 0; ;) { const { bytesRead } = await fh.read(buf, 0, chunk, at); if (!bytesRead) break; h.update(buf.subarray(0, bytesRead)); at += bytesRead; }
      const id = this.nextFileId++ >>> 0;
      const meta: FileMeta = { id, name: o.name ?? src.split(/[\\/]/).pop()!, mime: o.mime ?? "application/octet-stream", size, sha256: h.digest("hex"), chunk };
      const reply = this.waitFile(dev + "|fileReply|" + id, timeout);
      c.send({ t: "fileOffer", f: meta });
      const r = await reply;
      if (!r) return done(false, "timeout");
      if (!r.ok) return done(false, r.code || "refused");
      const total = Math.ceil(size / chunk), from = Math.min(total, Math.floor((Number(r.have) || 0) / chunk)), win = Math.max(1, o.window ?? 16);
      let next = from, failed = false, sent = 0;
      const one = async (i: number) => {
        const data = Buffer.alloc(Math.min(chunk, size - i * chunk));
        const { bytesRead } = await fh.read(data, 0, data.length, i * chunk);
        if (bytesRead !== data.length) { failed = true; return; } // the file changed under us
        const ack = this.waitFile(dev + "|ack|" + id + "|" + i, timeout);
        c.sendFileChunk(id, i, data);
        if (!(await ack)) { failed = true; return; }
        sent += data.length;
        await c.drained();
      };
      await Promise.all(Array.from({ length: Math.min(win, Math.max(0, total - from)) }, async () => { while (!failed && next < total && c.open) await one(next++); }));
      if (failed || !c.open) return done(false, c.open ? "timeout" : "gone", sent, from * chunk);
      const fin = this.waitFile(dev + "|fileDone|" + id, timeout);
      c.send({ t: "fileEnd", id });
      const d = await fin;
      return done(!!d?.ok, d ? (d.ok ? undefined : "checksum") : c.open ? "timeout" : "gone", sent, from * chunk);
    } finally { await fh.close().catch(() => {}); }
  }

  private msg(c: Conn, m: Msg) {
    // the shape of every message was checked in Conn (checkMsg); here an app callback that throws is caught
    if (m.t.startsWith("file") && this.fileMsg(c, m)) return;
    const peer = c.peer!;
    if (m.t === "unkeep") { const id = m.crawlId; safely(() => this.o.onUnkeep?.(peer, id), undefined); return; }
    if (m.t === "keep") { const copy = m.copy; safely(() => this.o.onKeep?.(peer, copy), undefined); return; }
    if (m.t === "pagesZ") {
      let recs: unknown[] = [];
      try { if (m.z.length < 48 * 1024 * 1024) { const r = this.o.blocks ? this.o.blocks.decode({ codec: m.codec, payload: Buffer.from(m.z, "base64") }) : []; recs = Array.isArray(r) ? r : []; } } catch { recs = []; }
      if (!recs.length) { c.send({ t: "pagesAck", crawlId: m.crawlId, batch: m.batch, ok: false }); return; }
      m = { t: "pages", crawlId: m.crawlId, batch: m.batch, recs };
    }
    if (m.t === "pages") {
      const { crawlId, batch, recs } = m;
      const p = this.o.onPages ? safely(() => Promise.resolve(this.o.onPages!(peer, crawlId, recs)), Promise.resolve(false)) : Promise.resolve(false);
      void p.catch(() => false).then((ok) => c.send({ t: "pagesAck", crawlId, batch, ok: !!ok }));
      return;
    }
    if (m.t === "pagesAck") {
      const k = peer.dev + "|" + m.crawlId + "#" + m.batch, a = this.acks.get(k);
      this.acks.delete(k); a?.(m.ok);
      safely(() => this.o.onPagesAck?.(peer, m.crawlId, m.batch, m.ok), undefined); return;
    }
    // 3.1.1: a task is known by its peer and its id together (two peers may use the same id)
    if (m.t === "page") { const r = this.running.get(peer.dev + "|" + m.id); if (r && r.conn === c) { r.n++; safely(() => r.onPage(m.rec), undefined); } return; }
    if (m.t === "end") { const k = peer.dev + "|" + m.id, r = this.running.get(k); if (r && r.conn === c) { this.running.delete(k); safely(() => r.resolve({ n: m.n, code: m.code }), undefined); } return; }
    if (m.t === "cancel") { const k = peer.dev + "|" + m.id; this.serving.get(k)?.abort(); this.serving.delete(k); return; }
    if (m.t === "task") {
      const t = m.task, k = peer.dev + "|" + t.id;
      if (!this.o.onTask) return c.send({ t: "end", id: t.id, n: 0, code: "refused" });
      if (this.serving.has(k)) return c.send({ t: "end", id: t.id, n: 0, code: "duplicate" });
      const ac = new AbortController();
      this.serving.set(k, ac);
      let n = 0;
      const page = (rec: unknown) => { if (!ac.signal.aborted) { n++; c.send({ t: "page", id: t.id, rec }); } };
      const fail = (e: unknown) => c.send({ t: "end", id: t.id, n, code: /busy/.test(String((e as { detail?: unknown; message?: unknown } | null)?.detail ?? (e as { message?: unknown } | null)?.message ?? "")) ? "busy" : "failed" });
      let run: Promise<void>;
      try { run = Promise.resolve(this.o.onTask(peer, t, page, ac.signal)); } catch (e) { run = Promise.reject(e); }
      run.then(() => c.send({ t: "end", id: t.id, n }), fail).finally(() => { if (this.serving.get(k) === ac) this.serving.delete(k); });
    }
  }

  /** 3.2: counts of what this node has done since it started (the open connections included). */
  stats(): LanStats {
    const t = { ...this.totals }, open = [...this.byDev.values()].filter((c) => c.open);
    for (const c of this.conns) for (const k of Object.keys(t) as Array<keyof typeof t>) t[k] += c.stat[k];
    return { peers: open.length, legacyPeers: open.filter((c) => !c.proto.includes("kdf2")).length, opened: { ...this.opened },
      frames: { in: t.rxFrames, out: t.txFrames }, bytes: { in: t.rxBytes, out: t.txBytes }, rekeys: t.rekeys, refused: { ...this.refusedBy } };
  }
  peers(): PeerInfo[] { return [...this.byDev.values()].filter((c) => c.open).map((c) => ({ ...c.peer! })); }

  /** Sends a task to a connected helper; `onPage` gets each page as it comes; resolves when the helper ends it or goes. */
  runTask(dev: string, task: LanTask, onPage: (rec: unknown) => void): Promise<TaskEnd> {
    const c = this.byDev.get(dev);
    if (!c?.open) return Promise.resolve({ n: 0, code: "gone" });
    // 3.1.1: one task per id and peer at a time; a second with the same id is answered at once, never overwrites the first
    const k = dev + "|" + task.id;
    if (this.running.has(k)) return Promise.resolve({ n: 0, code: "duplicate" });
    return new Promise((resolve) => {
      this.running.set(k, { conn: c, onPage, resolve, n: 0 });
      c.send({ t: "task", task });
    });
  }
  cancel(dev: string, id: string) { this.byDev.get(dev)?.send({ t: "cancel", id }); }
  /** 0.4.19: stops waiting for a task (the helper is told to cancel it); its runTask resolves now as `stalled`. */
  abandon(dev: string, id: string) { const k = dev + "|" + id, r = this.running.get(k); if (!r) return; this.running.delete(k); this.cancel(dev, id); r.resolve({ n: r.n, code: "stalled" }); }
  /** Stage 3: sends a crawl's copy, or a batch of pages kept for it, to a connected computer. */
  sendUnkeep(dev: string, crawlId: number): boolean { const c = this.byDev.get(dev); if (!c?.open) return false; c.send({ t: "unkeep", crawlId }); return true; }
  sendKeep(dev: string, copy: CrawlCopy): boolean { const c = this.byDev.get(dev); if (!c?.open) return false; c.send({ t: "keep", copy }); return true; }
  /** 0.4.21: a compressed block as it is kept, to a peer that decodes it (see codecFor); false when it cannot be sent. */
  sendBlock(dev: string, crawlId: number, batch: number, b: Block): boolean {
    const c = this.byDev.get(dev); if (!c?.open) return false;
    if (c.proto.includes("bin1")) c.sendBin(crawlId, batch, b); else c.send({ t: "pagesZ", crawlId, batch, codec: b.codec, z: b.payload.toString("base64") });
    return true;
  }
  private acks = new Map<string, (ok: boolean) => void>();
  /**
   * pvlink 3.0: a run of blocks to a peer, `window` of them in flight at once (one at a time waited a round trip per
   * block: 0.6 MB/s at 50 ms; eight in flight, 4.3 MB/s), each acknowledged; the socket's backpressure is respected.
   * `plain` turns a block into records for a peer that does not decode its codec. Resolves with each block's answer.
   */
  async sendBlocks(dev: string, crawlId: number, first: number, blocks: Block[], o: { window?: number; timeoutMs?: number; plain?: (b: Block) => unknown[] | null } = {}): Promise<boolean[]> {
    const out = new Array<boolean>(blocks.length).fill(false), win = Math.max(1, o.window ?? 32);
    let next = 0;
    const one = async (i: number): Promise<void> => {
      const c = this.byDev.get(dev); if (!c?.open) return;
      const batch = first + i, k = dev + "|" + crawlId + "#" + batch, b = blocks[i];
      const ok = await new Promise<boolean>((res) => {
        const t = setTimeout(() => { this.acks.delete(k); res(false); }, o.timeoutMs ?? 30_000);
        this.acks.set(k, (v) => { clearTimeout(t); res(v); });
        // plain: records for a peer that cannot decode this block's codec; null sends the block as it is (a block that
        // cannot be turned into records is not sent: its answer is false)
        let recs: unknown[] | null = null, broken = false;
        try { recs = o.plain ? o.plain(b) : null; } catch { broken = true; }
        const sent = !broken && (recs ? this.sendPages(dev, crawlId, batch, recs) : this.sendBlock(dev, crawlId, batch, b));
        if (!sent) { clearTimeout(t); this.acks.delete(k); res(false); }
      });
      out[i] = ok;
      await c.drained();
    };
    await Promise.all(Array.from({ length: Math.min(win, blocks.length) }, async () => { while (next < blocks.length) await one(next++); }));
    return out;
  }
  /** The protocol additions a connected peer shares with this one (PROTO_CAPS). */
  protoOf(dev: string): string[] { return this.byDev.get(dev)?.proto ?? []; }
  capsOf(dev: string): string[] { return this.byDev.get(dev)?.caps ?? []; }
  sendPages(dev: string, crawlId: number, batch: number, recs: unknown[]): boolean { const c = this.byDev.get(dev); if (!c?.open) return false; c.send({ t: "pages", crawlId, batch, recs }); return true; }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    for (const c of this.conns) c.end("closed");
    this.udp?.close(); this.udp = null;
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
    this.server = null;
  }
}
