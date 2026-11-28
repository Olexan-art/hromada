// pvlink: the protocol's constants, options, result and error types, and the timings (shared by every module).
import { createCipheriv } from "node:crypto";
import type { CrawlCopy } from "./conn.js";

/** A packed block of records as it travels (`codec` names the format; the protocol does not read the payload). */
export interface Block { codec: number; payload: Buffer }
/** How this side packs records: what it decodes (said in "hi") and how. Without it, pages travel as plain records. */
export interface BlockCodec { caps: readonly string[]; decode: (b: Block) => unknown[] }

export const LAN_PROTO = 1;
/** The local network's meeting port: announcements only (version, device id, a TCP port). */
export const LAN_DISCOVERY_PORT = 41817;
export const MAX_FRAME = 16 * 1024 * 1024;
/** pvlink 3.0: before a peer has proved who it is, a frame is a hello or a proof: a few KB, never 16 MB held for a stranger. */
export const MAX_HELLO_FRAME = 16 * 1024;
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
 *  aead2 - frames sealed with AES-256-GCM from node:crypto (12-byte nonce from the counter), many times faster than the JS
 *          XChaCha (3.7.1; 3.7.0 used ChaCha20-Poly1305, which Electron's BoringSSL does not have)
 *  mf1  - a file fetched from several peers at once, checked chunk by chunk against a signed manifest (4.0)
 *  st1  - binary streams between two peers (4.0)
 *  rpc1 - call / serve: a request and its answer, with a timeout and cancelling (3.9)
 *  ph1  - this side answers a private hello (3.6); counted in stats() to know when privateHello can be turned on
 *  hs2  - the keys from a Noise XX handshake (Noise_XX_25519_ChaChaPoly_SHA256) bound to both hellos (3.5)
 */
/** 3.7.1: aead2 is said only where AES-256-GCM really works here (it does in Node and in Electron's BoringSSL). */
export const AEAD2 = (() => { try { const k = Buffer.alloc(32), n = Buffer.alloc(12), c = createCipheriv("aes-256-gcm", k, n); c.update(Buffer.from([1])); c.final(); c.getAuthTag(); return true; } catch { return false; } })();
export const PROTO_CAPS: readonly string[] = ["kdf2", "bin1", "rk1", "file1", "hs2", "ph1", "rpc1", "mf1", "st1", ...(AEAD2 ? ["aead2"] : [])];
/** pvlink 3.1: a file offered to this computer: what the sender says it is. The name is the sender's word, never a path. */
export interface FileMeta { id: number; name: string; mime: string; size: number; sha256: string; chunk: number }
/** What a file transfer came to. */
export interface FileResult { ok: boolean; code?: string; bytes: number; resumedFrom: number; ms: number }
export const MAX_FILE_CHUNK = 1024 * 1024;
/** 3.1.1: the most crypto work one connection does in one turn of the event loop before it lets others run. */
export const BUDGET_MS = 8;
export const HANDSHAKE_MS = 10_000;
export const TAG = "pv-lan/1";
export let PING_MS = 15_000;
export let PEER_SILENT_MS = 45_000;
/** @deprecated since 3.2: pass `timings` in LanOptions (this changes the default of every node in the process). */
export function lanTimings(t: { pingMs?: number; silentMs?: number }) { if (t.pingMs) PING_MS = t.pingMs; if (t.silentMs) PEER_SILENT_MS = t.silentMs; }

/** 3.6: limits against a flood. */
export interface LanLimits {
  /** connections not yet proved, at once (32) */
  maxPending?: number;
  /** of those, from one address, when the transport gives one (4) */
  perAddress?: number;
  /** messages a second from one proved peer (2000), and the burst allowed (4000); past it the connection ends (`rate`) */
  msgsPerSec?: number;
  burst?: number;
  /** the largest frame after the handshake, in bytes (16 MiB) */
  maxFrame?: number;
}
/** 3.2: a node's own timings (tests shorten them; two nodes in one process no longer share them). */
export interface LanTimings { pingMs?: number; silentMs?: number; rekeyFrames?: number; rekeyMs?: number }
export type Timings = { pingMs: number; silentMs: number; rekeyFrames: bigint; rekeyMs: number };
export const timingsOf = (t: LanTimings = {}): Timings => ({ pingMs: t.pingMs ?? PING_MS, silentMs: t.silentMs ?? PEER_SILENT_MS, rekeyFrames: t.rekeyFrames != null ? BigInt(t.rekeyFrames) : REKEY_FRAMES, rekeyMs: t.rekeyMs ?? REKEY_MS });
/** 3.2: what a node has done, for a panel or telemetry: counts only, never an address. */
export interface LanStats {
  peers: number;
  /** open connections to peers without kdf2 (the 1.x protocol), and every connection opened, by the same split */
  legacyPeers: number;
  /** 3.6.1: open connections to peers that cannot answer a private hello (no ph1): privateHello waits until this is 0 */
  noPrivateHello: number;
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
  /** 4.3: the TCP port to listen on (a busy one falls back to any free port); default: any free port. */
  listenPort?: number;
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
  /** 3.6: limits against a flood (defaults in parentheses). */
  limits?: LanLimits;
  /**
   * 3.6: open with a private hello - no credential in the clear; peers learn who this is inside Noise (hs2). Only for
   * when every peer is 3.6 or later: an older peer cannot answer it. Pair it with `requireProto: ["hs2"]`.
   */
  privateHello?: boolean;
  /** 3.7: a credential the application has revoked: refused at the handshake and checked again with every heartbeat (`revoked`). */
  isRevoked?: (peer: PeerInfo) => boolean;
  /** 3.8: dial a peer this node dialled again when it goes, with a growing wait (1 s doubling to 60 s). */
  reconnect?: boolean | { maxDelayMs?: number };
  /** 4.1: LAN announcements carry a token that changes every minute instead of the device id. */
  privateBeacon?: boolean;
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
export type LanCode = "bad_hello" | "bad_cred" | "bad_csig" | "expired" | "bad_proof" | "self" | "duplicate" | "timeout" | "closed" | "too_large" | "bad_frame" | "old_peer" | "too_many" | "rate" | "revoked";

