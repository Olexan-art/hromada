// hromada: the protocol's constants, options, result and error types, and the timings (shared by every module).
import { createCipheriv } from "node:crypto";

/** A packed block of records as it travels (`codec` names the format; the protocol does not read the payload). */
export interface Block { codec: number; payload: Buffer }
/** How this side packs records: what it decodes (said in "hi") and how. A layer that sends blocks of records uses it. */
export interface BlockCodec { caps: readonly string[]; decode: (b: Block) => unknown[] }

export const LAN_PROTO = 1;
/** The local network's meeting port: announcements only (version, device id, a TCP port). */
export const LAN_DISCOVERY_PORT = 41817;
export const MAX_FRAME = 16 * 1024 * 1024;
/** 3.0: before a peer has proved who it is, a frame is a hello or a proof: a few KB, never 16 MB held for a stranger. */
export const MAX_HELLO_FRAME = 16 * 1024;
/** 3.0: a direction's key moves on (one-way) after this many frames or this long; an old key cannot read what follows. */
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
export const PROTO_CAPS: readonly string[] = ["kdf2", "bin1", "rk1", "file1", "hs2", "ph1", "rpc1", "mf1", "st1", ...(AEAD2 ? ["aead2"] : []), "lk1"];
/**
 * 5.0: how a connection reached the peer. Both ends of one connection see the same kind, so with `lk1` (both said it) two
 * connections to one peer are ranked the same way on both sides: direct before DHT before anything else before relay.
 */
export type LinkType = "direct" | "dht" | "relay" | "other";
export const LINK_RANK: Record<LinkType, number> = { direct: 3, dht: 2, other: 1, relay: 0 };
/** 3.1: a file offered to this computer: what the sender says it is. The name is the sender's word, never a path. */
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
  /** messages a second from one proved peer (2000), and the burst allowed (4000); past it the peer is
   * slowed down: nothing more is read from it until there is room again (5.9; its connection ended with `rate` before) */
  msgsPerSec?: number;
  burst?: number;
  /** the largest frame after the handshake, in bytes (16 MiB) */
  maxFrame?: number;
  /** 5.4.1: rpc handlers one peer may have running at once (64); past it a call is answered `busy` */
  maxConcurrentCalls?: number;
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
  /** 5.9: times a peer was slowed down for sending more messages than `limits.msgsPerSec` */
  slowed: number;
  refused: Partial<Record<LanCode, number>>;
}

/** This computer's credential exactly as issued, the issuer's signature, and the device's Ed25519 seed. */
export interface LanSelf { cred: string; csig: string; devSeed: Uint8Array }
/** A verified peer, as the application knows it: never by address. */
export interface PeerInfo { dev: string; owner: string; name: string; /** on this local network (it shares the address): a flag, never the address */ near?: boolean; /** 0.4.18: an install not signed in (its credential says so): it takes part at a minimal share */ anon?: boolean }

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
  /** The codec for packed blocks of records a layer sends (binary block frames, bin1); its caps are said in "hi". */
  blocks?: BlockCodec;
  /** What this side adds to the 1.x protocol (default PROTO_CAPS; [] behaves as 1.x: tests of older peers). */
  protocol?: readonly string[];
  onPeers?: (peers: PeerInfo[]) => void;
  /**
   * 3.1: a file offered by a peer. Return the path to write it to (this computer decides it: the sender's name is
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
  /**
   * 5.0: the key of the private beacon's token (default: the issuers' public keys, which anyone who saw an invite holds).
   * Give a secret every member shares (hromada/mesh uses the mesh's secret), so only members can link a token to a device.
   */
  beaconKey?: Uint8Array;
  /**
   * 5.0: a peer for which this returns a list may only call those rpc methods: its streams, shared-file requests, file
   * offers and application messages are refused or ignored. hromada/mesh uses it for an invite's guest identity.
   */
  restrict?: (peer: PeerInfo) => readonly string[] | null;
  /**
   * 5.1 (hs3): a pre-shared key for the private hello - Noise XXpsk0, so a peer without the key learns nothing, not even
   * this node's credential. `mine`: the key this node uses when it starts a handshake; `keys`: every key it accepts (its
   * own included). `required`: refuse peers that do not use one (only once every peer is 5.1 or later); it implies
   * privateHello. hromada/mesh sets this from the mesh's secret (`hideIdentity`).
   */
  psk?: { mine: () => Uint8Array | null; keys: () => readonly Uint8Array[]; required?: boolean };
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
/** What hromada throws (rarely: most outcomes are codes in results); `code` is stable, the message is not. */
export class HromadaError extends Error {
  constructor(readonly code: string, message?: string) { super(message ?? code); this.name = "HromadaError"; }
  /** 5.0: what to do about it, in one sentence (undefined for a code without advice). */
  get hint(): string | undefined { return ERROR_HINTS[this.code]; }
}
/**
 * 5.0: every code hromada throws or ends a connection with, and what to do about it. The codes are stable; the advice may
 * get better. Shown by the `hromada` command after the message.
 */
export const ERROR_HINTS: Readonly<Record<string, string>> = {
  gone: "The peer is not connected (or went mid-call). Check that it runs, then retry; callAny moves on by itself.",
  timeout: "No answer in time. The peer may be busy or asleep: retry, or pass a larger timeoutMs.",
  aborted: "Your AbortSignal fired. Nothing to fix.",
  unsupported: "The peer runs a version without this feature. Update hromada on that computer.",
  no_method: "The peer serves no such method. Check the name, and that serve() ran before the call.",
  bad_request: "The peer's check() refused the body. Send what its check expects.",
  failed: "The peer's handler threw. Look at the peer's own logs.",
  refused: "The other side said no (a used, expired or unknown invite; not the founder; not on the allow list).",
  no_peer: "No connected member has that cap or name. Check `hromada members` and the cap you advertise.",
  busy: "Everything of that kind is taken. For a mesh folder: a running process holds every identity, pass slot: \"auto\" or stop it. For a call or a file: the peer is at its limit, try again in a moment.",
  bad_invite: "That is not a whole hromada:// invite. Copy the full line again.",
  expired: "The invite (or credential) has expired. Ask the founder for a new one: `hromada invite`.",
  other_mesh: "This folder already holds another mesh. Use another --dir to join a second mesh.",
  not_founder: "Only the computer that founded the mesh can invite or revoke. Run the command there.",
  not_main: "Invites come from the main process. Use createInviteOffline (the `hromada invite` command) instead.",
  no_mesh: "No mesh in that folder yet. Run `hromada init` first (or pass the right --dir).",
  no_port: "Open the mesh once first (`hromada init`), so its port is known for the invite.",
  no_slot: "This device has no identity with that number. Use 0, or slot: \"auto\".",
  bad_ttl: "A ttl is a number with ms, s, m, h or d, for example \"10m\".",
  bad_addr: "An invite address is IPv4 a.b.c.d:port. For a host name or IPv6, run a relay (hromada/relay) and pass --relay.",
  ambiguous: "Two devices carry that name. Use the device id (hromada members and top show it).",
  io: "A file could not be written or read on the other side (no room, no rights, a folder that is a file). Check the receiver.",
  bad_path: "The receiver refused the path: a symbolic link, or a name it will not write. Use a plain file name.",
  bad_offer: "The offer did not add up (sizes, chunk list). Send the file again with the current version.",
  checksum: "The file arrived but did not match its SHA-256. Send it again; if it repeats, the file changed while it was read.",
  too_large: "Larger than the receiver takes (maxBytes / maxFileBytes).",
  missing: "Not every chunk arrived (the stream was cut). Send it again: only what is missing travels.",
  bad_psk: "The peer uses a pre-shared key this node does not know: it belongs to another mesh, or its invite is used or expired.",
  key_limit: "The connection sealed 16 GiB under one key and the peer cannot change keys (no rk1: an old version): it ends and reconnects. Update the peer.",
  bad_name: "Names are letters, digits, dot, dash and underscore (40 at most).",
  bad_type: "Message types, methods and stream kinds are lower case letters, digits and dashes (2-41).",
  taken: "That name is already in use here. Pick another.",
  ended: "The stream has ended. Open a new one.",
  bad_state: "mesh.json is damaged. Restore it from a backup, or remove the folder and join again.",
  no_topic: "SwarmLink needs a 32-byte topic: swarmTopic(name) or privateTopic(name, secret).",
  bad_cred: "The peer's credential is malformed. It must be issued by your issuer (createMesh/joinMesh do it for you).",
  bad_csig: "The peer's credential was signed by an issuer you do not trust: it belongs to another mesh.",
  bad_proof: "The handshake failed: the peer does not hold the key its credential names, or a man in the middle.",
  old_peer: "The peer lacks a protocol addition you require (requireProto / privateHello). Update it.",
  revoked: "The founder revoked this device. It needs a new invite to come back.",
  too_many: "Too many unproved connections at once. Raise limits.maxPending if this is legitimate.",
  rate: "More messages a second than allowed (limits.msgsPerSec, limits.burst). Since 5.9 a peer is slowed down instead; only a transport that cannot be paused still ends.",
};
/** @deprecated the name before 5.0: HromadaError */
export const PvlinkError = HromadaError;
export type PvlinkError = HromadaError;

/** Why a connection was refused or ended: codes only, never an address. */
export type LanCode = "bad_hello" | "bad_cred" | "bad_csig" | "expired" | "bad_proof" | "self" | "duplicate" | "timeout" | "closed" | "too_large" | "bad_frame" | "old_peer" | "too_many" | "rate" | "revoked" | "bad_psk" | "key_limit";

