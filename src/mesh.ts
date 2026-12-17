// hromada/mesh (4.3): a mesh in three lines - no keys to make, no credentials to sign by hand.
//
//   const mesh = await createMesh({ dir: "./mesh-a", name: "laptop" });       // the first device founds the mesh
//   const invite = mesh.createInvite({ ttl: "10m" });                         // one short string (or a QR code)
//   const other = await joinMesh(invite, { dir: "./mesh-b", name: "gpu-box" });  // on the other computer
//
// The founding device holds the mesh's issuer key; an invite carries a one-time guest identity with a credential that
// lives as long as the invite. The guest connects over the usual handshake (Noise XX), asks for a credential of its own
// for a key it made itself, and from then on is a member like any other. A used or expired invite is refused, and a
// guest identity may do nothing but ask for that credential.
//
// Members find each other on the local network (discovery), at the founder's addresses from the invite, through an
// optional relay (both sides wait in a room named by their two device ids and the mesh's secret), and optionally on the
// public DHT (a private topic). Addresses are passed between members only with `nat` (5.7).
//
// Members are addressed by name and by what they can do: `advertise({ caps: ["gpu"] })`, then `callAny({ cap: "gpu" },
// "infer", body)` - the least busy member with that cap is called, and the next one if it goes or times out.
import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes, scryptSync } from "node:crypto";
import { chmodSync, closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { isObj } from "./checks.js";
import { checkPeerCred, devOf } from "./cred.js";
import { PeerNode } from "./node.js";
import { HromadaError, type LanOptions, type LanSelf, type PeerInfo } from "./proto.js";
import { relayDial, relayRoom, RELAY_TOKEN } from "./relay.js";
import { type NatStatus, PortMap } from "./nat.js";
import type { SwarmOptions } from "./swarm.js";
import { b64url, canonicalJson, fromB64url, fromUtf8, utf8 } from "./util.js";

const INVITE_NAME = "~invite";
const PREFIX = "hromada://";
/** invites made by 4.3 (named pvlink then) are read too */
const OLD_PREFIX = "pvlink://";
const ZERO_KEM = b64url(new Uint8Array(32));
const MAX_KNOWN = 256;
/** 5.0: the most revocations a signed list carries (the newest). */
const MAX_REVOKED = 4096;
/** Identities a device holds: the main one and seven more, for processes of one computer that are open at once. */
export const MESH_SLOTS = 8;

export interface MeshOptions {
  /** Where this device keeps its keys and what it knows of the mesh (mesh.json, readable by this user only). */
  dir: string;
  /** This device's name in the mesh (asked once; kept). */
  name?: string;
  /** What this device can do, said to every member (`advertise` changes it). */
  caps?: string[];
  /** The TCP port to listen on (kept from the first start, so an invite's addresses stay good). */
  port?: number;
  /** LAN discovery's UDP port; 0 turns it off. */
  discoveryPort?: number;
  /** A hromada relay both sides can reach (see hromada/relay): members that cannot reach each other meet there. */
  relay?: { host: string; port: number; /** 5.4: the relay's token (see hromada/relay); it goes into invites too */ token?: string };
  /**
   * 5.7: reachable from the internet with nothing in between: this device asks its own router to forward its port (UPnP,
   * else NAT-PMP) and learns the public address; members tell each other where they can be reached and dial those
   * addresses while they are apart; an invite carries the public address. `location`: a router's description URL
   * (tests). Only this device and its router talk - no server.
   */
  nat?: boolean | {
    location?: string;
    label?: string;
    /** 5.7.1: addresses this device can be reached at that the router does not tell - a dynamic DNS name with the port
     * forwarded to this device ("office.example.org:41820"): told to the members, dialled while apart. */
    announce?: string[];
  };
  /** Also meet on the public DHT (needs the optional `hyperswarm`), with its options. */
  dht?: boolean | SwarmOptions;
  /** How long a credential issued to a member lasts (365 days). */
  credentialDays?: number;
  /**
   * 5.7.2, founder only: asked before a device that holds a valid invite gets its credential and the mesh's secret - true
   * lets it in. Until it answers, the device is told to wait (`pvm-enroll-wait`; a device before 5.7.2 gives up after
   * 15 s). False, a throw or no answer in `enrollWaitMs` refuses it with `declined`, and that invite is spent.
   * Without it, any device with a valid invite is let in at once (as before).
   */
  onEnroll?: (guest: EnrollRequest) => boolean | Promise<boolean>;
  /** 5.7.2: how long onEnroll may take (90 s). */
  enrollWaitMs?: number;
  /** Members that came or went. */
  onMembers?: (members: MeshMember[]) => void;
  /** Anything else for the node underneath (limits, timings...). */
  node?: Partial<LanOptions>;
  /**
   * Which of this device's identities to use (0, the main one, by default): two processes of one computer open at once
   * need two (with one, each connection of one would replace the other's). "auto" takes the first one no process holds.
   * Only the main one listens on the kept port, keeps the state and lets invited devices in.
   */
  slot?: number | "auto";
  /**
   * 5.1: hide who this device is from anyone outside the mesh - the private hello with a pre-shared key from the mesh's
   * secret (hs3, Noise XXpsk0): a stranger who connects learns nothing, not even the credential. Peers without it are
   * refused, so turn it on once every member runs 5.1 or later. Set on the founder, it is kept and given to members
   * that join afterwards.
   */
  hideIdentity?: boolean;
}

/** 5.1: the mesh's pre-shared key (hs3), from its secret; an invite's own, from the invite's seed. */
const meshPsk = (secret: string) => new Uint8Array(hkdfSync("sha256", Buffer.from(secret, "hex"), Buffer.alloc(0), "hromada mesh psk", 32));
const invitePsk = (seed: Uint8Array) => new Uint8Array(hkdfSync("sha256", seed, Buffer.alloc(0), "hromada invite psk", 32));

/**
 * A connected member. `name` is what it advertises about itself (for display: any member can set any name); `credName`
 * (5.2) is the name in its credential, signed by the founder and unique in the mesh - the one to address or trust it by.
 */
export interface MeshMember { dev: string; name: string; credName: string; caps: string[]; role?: string; near?: boolean }
/** 5.7.2: a device asking to join with a valid invite (MeshOptions.onEnroll). */
export interface EnrollRequest {
  /** The name it asked for (the founder may add "-2"). */
  name: string;
  /** The device id it will have in the mesh. */
  dev: string;
  /** The invite's own id (the guest identity), and the role it carries. */
  invite: string;
  role?: string;
  /** How it is connected: "lan", "direct", "relay"... */
  link?: string;
}

interface MeshState {
  v: 1;
  mesh: string;
  secret: string;
  issuers: string[];
  issuerSeed?: string;
  founder: string;
  devSeed: string;
  cred: string;
  csig: string;
  name: string;
  role?: string;
  caps: string[];
  port?: number;
  /** device id -> "host:port" list: only the founder's, from the invite */
  addrs: Record<string, string[]>;
  /** members met (device id -> name): relay rooms are kept for those */
  known: Record<string, string>;
  invites: Array<{ dev: string; role?: string; exp: number; /** 5.1: the invite's pre-shared key (hs3), base64url */ psk?: string; /** 5.7.2: the member's credential ends then */ until?: number }>;
  /** 5.7.2, founder: a member's main identity -> when its credential ends (one given with an `until`, or renewed) */
  until?: Record<string, number>;
  /** 5.7.2, founder: renewed credentials not yet taken by the member (identity -> credential), given when it connects */
  renewals?: Record<string, { cred: string; csig: string }>;
  /** 5.1: the mesh hides its members' identities (hs3 required) */
  hide?: boolean;
  revoked: string[];
  /** the identities after the main one (MESH_SLOTS - 1) */
  slots?: Array<{ devSeed: string; cred: string; csig: string }>;
  /** 5.0, founder: a member's main identity -> the other identities enrolled with it (revoked together) */
  groups?: Record<string, string[]>;
  /** 5.0, founder: invites used, until they would have expired (another process that saved a stale copy cannot bring one back) */
  spent?: Array<{ dev: string; exp: number }>;
  /** 5.0: the founder-signed revocation list (base64url body and signature) and its number, newest kept */
  revSigned?: { b: string; s: string };
  revSeq?: number;
}

const ownerOfMesh = (mesh: string) => createHash("sha256").update("pvm:" + mesh).digest("hex").slice(0, 32);
const guestOwner = (dev: string) => createHash("sha256").update("pvm-invite:" + dev).digest("hex").slice(0, 32);
const cleanName = (s: unknown, fallback: string) => (typeof s === "string" ? [...s].filter((ch) => ch.charCodeAt(0) > 31 && ch.charCodeAt(0) !== 127).join("").trim().slice(0, 64) : "") || fallback;
/** 5.0: a member's name never starts with "~" (the guest identity's "~invite" is reserved). */
const memberName = (s: unknown, fallback: string) => cleanName(s, fallback).replace(/^~+/, "").trim() || fallback;
const isKey = (d: unknown): d is string => { if (typeof d !== "string" || d.length > 64) return false; try { return fromB64url(d).length === 32; } catch { return false; } };
const cleanCaps = (a: unknown): string[] => (Array.isArray(a) ? [...new Set(a.filter((x): x is string => typeof x === "string" && /^[a-z0-9][a-z0-9._:-]{0,39}$/i.test(x)))].slice(0, 32) : []);

function signCred(seed: Uint8Array, body: Record<string, unknown>) {
  const bytes = utf8(canonicalJson(body));
  return { cred: b64url(bytes), csig: b64url(ed25519.sign(bytes, seed)) };
}

/** "10m", "2h", "30s", "1d" or milliseconds. */
export function parseTtl(t: string | number | undefined, fallback = 10 * 60_000): number {
  if (t === undefined) return fallback;
  if (typeof t === "number") return t > 0 ? t : fallback;
  const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?$/.exec(t.trim());
  if (!m) throw new HromadaError("bad_ttl", `ttl ${t}: a number and ms, s, m, h or d`);
  return Math.round(Number(m[1]) * { ms: 1, s: 1000, m: 60_000, h: 3_600_000, d: 86_400_000 }[(m[2] ?? "ms") as "ms"]);
}

// ---------- the invite: version, issuer, founder, guest seed, guest signature, expiry, addresses, relay ----------

interface Invite { issuer: Uint8Array; founder: Uint8Array; seed: Uint8Array; csig: Uint8Array; exp: number; addrs: string[]; relay?: { host: string; port: number; token?: string } }

function guestCred(seed: Uint8Array, exp: number) {
  const dev = b64url(ed25519.getPublicKey(seed));
  return { dev, body: { v: 2, owner: guestOwner(dev), dev, kem: ZERO_KEM, name: INVITE_NAME, exp } };
}

function encodeInvite(x: Invite): string {
  const ip4 = x.addrs.map((a) => { const [h, p] = a.split(":"); return [...h!.split(".").map(Number), Number(p) >> 8, Number(p) & 255]; }).slice(0, 8);
  // 5.4: host:port#token for a relay with a token (an older hromada cannot read such an invite)
  const relay = x.relay ? utf8(`${x.relay.host}:${x.relay.port}${x.relay.token ? "#" + x.relay.token : ""}`) : new Uint8Array(0);
  if (relay.length > 255) throw new RangeError("the relay's address and token are too long for an invite");
  const out = new Uint8Array(1 + 32 + 32 + 32 + 64 + 4 + 1 + ip4.length * 6 + 1 + relay.length);
  let o = 0;
  out[o++] = 1;
  for (const b of [x.issuer, x.founder, x.seed, x.csig]) { out.set(b, o); o += b.length; }
  new DataView(out.buffer).setUint32(o, Math.floor(x.exp / 1000)); o += 4;
  out[o++] = ip4.length;
  for (const a of ip4) { out.set(a, o); o += 6; }
  out[o++] = relay.length; out.set(relay, o);
  return PREFIX + b64url(out);
}

/** Reads an invite (it is not checked here: the founder checks it when the guest comes). */
export function decodeInvite(s: string): Invite {
  const bad = () => new HromadaError("bad_invite", "not a hromada invite");
  const pre = typeof s !== "string" ? "" : s.startsWith(PREFIX) ? PREFIX : s.startsWith(OLD_PREFIX) ? OLD_PREFIX : "";
  if (!pre) throw bad();
  let b: Uint8Array; try { b = fromB64url(s.slice(pre.length).trim()); } catch { throw bad(); }
  if (b.length < 167 || b[0] !== 1) throw bad();
  let o = 1;
  const take = (n: number) => { const x = b.subarray(o, o + n); o += n; return x; };
  const issuer = take(32), founder = take(32), seed = take(32), csig = take(64);
  const exp = new DataView(b.buffer, b.byteOffset).getUint32(o) * 1000; o += 4;
  const n = b[o++]!; if (o + n * 6 + 1 > b.length) throw bad();
  const addrs: string[] = [];
  for (let i = 0; i < n; i++) { const a = take(6); addrs.push(`${a[0]}.${a[1]}.${a[2]}.${a[3]}:${(a[4]! << 8) | a[5]!}`); }
  const rl = b[o++]!; if (o + rl !== b.length) throw bad();
  let relay: Invite["relay"];
  if (rl) {
    const all = new TextDecoder().decode(take(rl)), h = all.indexOf("#"), r = h < 0 ? all : all.slice(0, h), token = h < 0 ? undefined : all.slice(h + 1), i = r.lastIndexOf(":");
    relay = { host: r.slice(0, i), port: Number(r.slice(i + 1)), ...(token !== undefined ? { token } : {}) };
    if (!relay.host || !(relay.port > 0 && relay.port < 65536) || (token !== undefined && !RELAY_TOKEN.test(token))) throw bad();
  }
  return { issuer, founder, seed, csig, exp, addrs, ...(relay ? { relay } : {}) };
}

/** This computer's IPv4 addresses that are not loopback (an invite's addresses). */
function localAddrs(): string[] {
  const out: string[] = [];
  for (const list of Object.values(os.networkInterfaces())) for (const a of list ?? []) if (a.family === "IPv4" && !a.internal) out.push(a.address);
  return out;
}

// ---------- state ----------

function load(dir: string): MeshState | null {
  const f = join(dir, "mesh.json");
  if (!existsSync(f)) return null;
  const s: unknown = JSON.parse(readFileSync(f, "utf8"));
  if (!isObj(s) || s.v !== 1 || typeof s.mesh !== "string" || typeof s.devSeed !== "string") throw new HromadaError("bad_state", `${f}: not a mesh state`);
  return s as unknown as MeshState;
}
/**
 * 5.4: a rename tried again (5 times, 20 ms apart) when Windows answers EPERM, EBUSY or EACCES - another process (an
 * antivirus, a reader) holding mesh.json for a moment. persist() swallowed the error and the state stayed in memory only.
 * @internal exported for the tests
 */
export function renameRetry(rename: () => void, tries = 5, waitMs = 20) {
  for (let i = 1; ; i++) {
    try { rename(); return; } catch (e) {
      const code = (e as { code?: string }).code;
      if (i >= tries || (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES")) throw e;
      sleepSync(waitMs);
    }
  }
}
/**
 * 5.7.2: a short wait that blocks. Atomics.wait throws on a browser-like main thread (an Electron renderer: an Obsidian
 * plugin - "Atomics.wait cannot be called in this context"), which made the retries above throw at once; there the wait
 * is a spin instead. Kept for the few milliseconds of a retry; a running Mesh does not block at all (persist below).
 * @internal exported for the tests
 */
export function sleepSync(ms: number) {
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); return; } catch { /* a renderer's main thread */ }
  const end = performance.now() + ms;
  while (performance.now() < end) { /* waiting */ }
}
function save(dir: string, s: MeshState, tries = 5) {
  // 5.0: the folder is this user's only (0700) and the file 0600 every time - a leftover .tmp kept the mode it had
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const f = join(dir, "mesh.json"), tmp = f + ".tmp";
  try { unlinkSync(tmp); } catch { /* none */ }
  writeFileSync(tmp, JSON.stringify(s, null, 1), { mode: 0o600 });
  renameRetry(() => renameSync(tmp, f), tries);
  if (process.platform !== "win32") try { chmodSync(f, 0o600); } catch { /* best effort */ }
}

/**
 * 5.0: one writer of mesh.json at a time across processes (the serving process and a CLI making an invite): a lock file
 * made exclusively, waited for up to 3 s; one older than 10 s is a crashed writer's and is taken over. 5.7.2: waitMs 0
 * does not wait at all (a running Mesh tries again later instead).
 */
function withStateLock<T>(dir: string, f: () => T, waitMs = 3000): T {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const p = join(dir, "mesh.json.lock"), t0 = Date.now();
  for (;;) {
    try { closeSync(openSync(p, "wx", 0o600)); break; } catch (e) {
      if ((e as { code?: string }).code !== "EEXIST") throw e;
      try { if (Date.now() - statSync(p).mtimeMs > 10_000) { unlinkSync(p); continue; } } catch { continue; }
      if (Date.now() - t0 >= waitMs) throw new HromadaError("busy", `${p}: another process is writing the mesh state`);
      sleepSync(20);
    }
  }
  try { return f(); } finally { try { unlinkSync(p); } catch { /* gone */ } }
}
/** 5.0: the used invites of two copies of the state, without the ones past their expiry. */
const mergeSpent = (a: MeshState["spent"] = [], b: MeshState["spent"] = []) => {
  const now = Date.now(), m = new Map<string, number>();
  for (const x of [...a, ...b]) if (x && typeof x.dev === "string" && typeof x.exp === "number" && x.exp > now) m.set(x.dev, x.exp);
  return [...m].map(([dev, exp]) => ({ dev, exp }));
};

/** Adds an invite to a founder's state and returns it (the state is saved by the caller). */
function makeInvite(st: MeshState, port: number, o: { ttl?: string | number; role?: string; addrs?: string[]; relay?: { host: string; port: number; token?: string }; until?: number }): { invite: string; dev: string } {
  if (!st.issuerSeed) throw new HromadaError("not_founder", "only the device that founded the mesh can invite");
  if (o.until !== undefined && !(Number.isFinite(o.until) && o.until > Date.now())) throw new HromadaError("bad_until", "until: a time to come (milliseconds since 1970)");
  const exp = Math.floor((Date.now() + parseTtl(o.ttl)) / 1000) * 1000, seed = ed25519.utils.randomSecretKey();
  const g = guestCred(seed, exp), sig = ed25519.sign(utf8(canonicalJson(g.body)), fromB64url(st.issuerSeed));
  st.invites.push({ dev: g.dev, exp, psk: b64url(invitePsk(seed)), ...(o.role ? { role: cleanName(o.role, "") } : {}), ...(o.until !== undefined ? { until: Math.floor(o.until) } : {}) });
  // 5.0: an address the invite cannot carry (a host name, IPv6, a port out of range) is an error, not silently left out
  const ip4 = /^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/;
  const fits = (a: string) => ip4.test(a) && a.split(/[.:]/).slice(0, 4).every((x) => Number(x) <= 255) && Number(a.split(":")[1]) > 0 && Number(a.split(":")[1]) < 65536;
  for (const a of o.addrs ?? []) if (!fits(a)) throw new HromadaError("bad_addr", `${a}: an invite carries IPv4 addresses as a.b.c.d:port (for a host name, use a relay)`);
  const addrs = [...(o.addrs ?? []), ...localAddrs().map((h) => `${h}:${port}`)].filter(fits);
  const founder = ed25519.getPublicKey(fromB64url(st.devSeed));
  return { dev: g.dev, invite: encodeInvite({ issuer: fromB64url(st.issuers[0]!), founder, seed, csig: sig, exp, addrs, ...(o.relay ? { relay: o.relay } : {}) }) };
}

/**
 * An invite made without opening the mesh - for a CLI, while another process (the one that serves) holds it open: that
 * process picks the invite up from the folder. The mesh must have been opened once (its port is known).
 */
export function createInviteOffline(o: { dir: string; ttl?: string | number; role?: string; addrs?: string[]; relay?: { host: string; port: number; token?: string }; until?: number }): string {
  if (!load(o.dir)) throw new HromadaError("no_mesh", `no mesh in ${o.dir}`);
  // 5.0: read, add and write under the state lock, so a serving process's save in between is not undone
  return withStateLock(o.dir, () => {
    const st = load(o.dir)!;
    if (!st.port) throw new HromadaError("no_port", "open the mesh once first (its port goes into the invite)");
    const r = makeInvite(st, st.port, o);
    save(o.dir, st);
    return r.invite;
  });
}

/** Takes identity `n`'s lock in `dir` (a file holding this process id); a lock whose process has gone is taken over. */
function lockSlot(dir: string, n: number): string | null {
  const p = join(dir, `slot-${n}.lock`);
  for (let k = 0; k < 2; k++) {
    try { const fd = openSync(p, "wx", 0o600); writeFileSync(fd, String(process.pid)); closeSync(fd); return p; } catch (e) {
      if ((e as { code?: string }).code !== "EEXIST") return null;
      let pid = 0; try { pid = Number(readFileSync(p, "utf8")); } catch { return null; }
      // 5.0: an empty lock is one another process has just made and not yet written its id to: it is held, not stale
      // (taken as stale before, two processes could both hold one identity); only an old empty one is a crash's
      if (!(pid > 0)) { let old = false; try { old = Date.now() - statSync(p).mtimeMs > 10_000; } catch { /* gone */ } if (!old) return null; }
      let alive = pid > 0 && pid !== process.pid;
      if (alive) { try { process.kill(pid, 0); } catch (x) { alive = (x as { code?: string }).code === "EPERM"; } }
      if (alive || pid === process.pid) return null;
      try { unlinkSync(p); } catch { return null; }
    }
  }
  return null;
}

// ---------- the mesh ----------

export class Mesh {
  readonly node: PeerNode;
  private ads = new Map<string, { name: string; caps: string[]; role?: string }>();
  private busy = new Map<string, number>();
  private lobbies = new Set<string>();
  private swarm: { stop(): Promise<void> } | null = null;
  /** 5.7: the port mapping on the router (nat), and the dialling of members that are apart. */
  private portMap: PortMap | null = null;
  private redial: ReturnType<typeof setInterval> | null = null;
  private alive = false;
  private saveLater: ReturnType<typeof setTimeout> | undefined;
  private dirty = false; // 5.7.2: a change not on disk yet
  private quit = new AbortController();
  private used = new Set<string>();
  /**
   * 5.4: guests enrolled in the last minute, with what they were given. Their connection is not cut by the heartbeat's
   * revocation check while the answer is still on its way (on Windows the reset dropped an answer not yet read: the joiner
   * saw "gone" and the invite was spent), and the same guest asking again for the same key gets the same answer.
   */
  private enrolled = new Map<string, { dev: string; at: number; answer: Record<string, unknown>; /** 5.4: the invite's pre-shared key: the guest comes back with it under hideIdentity */ psk?: string }>();
  private recentlyEnrolled(guest: string) { const e = this.enrolled.get(guest); return !!e && Date.now() - e.at < 60_000; }
  /** 5.4: the guests enrolled in the last minute (they may come back for an answer they did not get). */
  private freshEnrolled() { return [...this.enrolled].filter(([g]) => this.recentlyEnrolled(g)); }
  /** 5.7.2: guests waiting for onEnroll (by invite id): the key they asked for and the answer to come. */
  private approving = new Map<string, { dev: string; ok: Promise<boolean> }>();
  private tick: ReturnType<typeof setInterval> | null = null;
  private self: LanSelf;

  private constructor(private st: MeshState, private o: MeshOptions, private slot = 0, private lock = "") {
    const id = slot === 0 ? st : st.slots?.[slot - 1];
    if (!id) throw new HromadaError("no_slot", `this device has no identity ${slot}`);
    this.self = { cred: id.cred, csig: id.csig, devSeed: fromB64url(id.devSeed) };
    this.node = new PeerNode({
      privateBeacon: true,
      reconnect: true,
      // 5.2: the private hello by default: the credential never travels in the clear (peers from 3.6 on answer it)
      privateHello: true,
      // 5.1 (hideIdentity): hs3 with the mesh's key, and the keys of the invites still open (their guests join with them)
      ...((o.hideIdentity ?? st.hide) ? { privateHello: true, psk: { mine: () => meshPsk(this.st.secret), keys: () => { this.syncForKeys(); return [meshPsk(this.st.secret), ...this.st.invites.filter((i) => i.psk && i.exp > Date.now() && !this.used.has(i.dev)).map((i) => fromB64url(i.psk!)), ...this.freshEnrolled().filter(([, e]) => e.psk).map(([, e]) => fromB64url(e.psk!))]; }, required: true } } : {}),
      ...o.node,
      self: () => this.self,
      issuers: st.issuers.map(fromB64url),
      // 5.0: the beacon keyed by the mesh's secret, not by the issuer's public key every invite carries
      beaconKey: o.node?.beaconKey ?? Buffer.from(st.secret, "hex"),
      // 5.0: an invite's guest identity may ask for its credential and nothing else (no streams, files or other methods)
      restrict: (p) => (p.name === INVITE_NAME ? ["pvm-enroll"] : o.node?.restrict?.(p) ?? null),
      ...(o.discoveryPort !== undefined ? { discoveryPort: o.discoveryPort } : {}),
      listenPort: slot === 0 ? o.port ?? st.port ?? 0 : 0,
      isRevoked: (p) => this.st.revoked.includes(p.dev) || (p.name === INVITE_NAME && !this.pendingInvite(p.dev) && !this.recentlyEnrolled(p.dev)) || this.pastUntil(p.dev) || !!o.node?.isRevoked?.(p),
      onPeers: (ps) => { this.peersChanged(ps); o.node?.onPeers?.(ps); },
    });
    this.node.handle("pvm-ad", (m) => typeof m.n === "string" && Array.isArray(m.c) && Array.isArray(m.k) && (m.rv === undefined || Array.isArray(m.rv)), (p, m) => this.heardAd(p, m));
    this.node.serve("pvm-enroll", (b) => isObj(b) && isKey(b.dev), (p, b) => this.enroll(p, b as { dev: string; name?: string }));
    // 5.0: a round trip, for a panel (a member before 5.0 answers no_method, which times the trip as well)
    this.node.serve("pvm-rtt", () => true, () => null);
    // 5.7.2: a credential the founder renewed (another end): taken for this identity, kept, used from the next connection
    this.node.serve("pvm-renew", (b) => isObj(b) && Array.isArray(b.creds) && b.creds.length > 0 && b.creds.length <= MESH_SLOTS, (p, b) => this.takeRenewal(p, b as { creds: unknown[] }));
    // 5.0: a revocation made in another process of the founder's computer (hromada top beside hromada mcp expose)
    this.node.serve("pvm-revoke", (b) => isObj(b) && typeof b.dev === "string", (p, b) => {
      if (this.slot !== 0 || !this.ownDevs().includes(p.dev)) throw new HromadaError("refused");
      return this.revoke((b as { dev: string }).dev);
    });
  }
  /**
   * 5.1: before a handshake needs the invites' keys, the ones another process wrote (the `hromada invite` command beside a
   * serving one) are read in when the state file has changed, by the founder's main process.
   */
  private keysSyncedAt = -1;
  private syncForKeys() {
    if (this.slot !== 0 || !this.st.issuerSeed) return;
    let at = 0; try { at = statSync(join(this.o.dir, "mesh.json")).mtimeMs; } catch { return; }
    if (at === this.keysSyncedAt) return; // read again only when the file changed (a stat, not a read, per handshake)
    this.keysSyncedAt = at;
    try { this.syncInvites(); } catch { this.keysSyncedAt = -1; /* a half-written file: the next handshake */ }
  }
  /** This device's identities (the main one and the slots). */
  private ownDevs(): string[] { return [devOf(this.st), ...(this.st.slots ?? []).map((s) => devOf(s))]; }

  /** Opens the mesh kept in `dir`, or founds a new one there. */
  static async open(o: MeshOptions): Promise<Mesh> {
    let st = load(o.dir);
    if (!st) {
      const issuerSeed = ed25519.utils.randomSecretKey(), devSeed = ed25519.utils.randomSecretKey(), mesh = randomBytes(8).toString("hex");
      const dev = b64url(ed25519.getPublicKey(devSeed)), name = memberName(o.name, os.hostname());
      st = {
        v: 1, mesh, secret: randomBytes(32).toString("hex"), issuers: [b64url(ed25519.getPublicKey(issuerSeed))], issuerSeed: b64url(issuerSeed),
        founder: dev, devSeed: b64url(devSeed), ...signCred(issuerSeed, { v: 2, owner: ownerOfMesh(mesh), dev, kem: ZERO_KEM, name, exp: Date.now() + 100 * 365 * 86_400_000 }),
        name, caps: cleanCaps(o.caps), addrs: {}, known: {}, invites: [], revoked: [],
      };
      st.slots = Array.from({ length: MESH_SLOTS - 1 }, () => {
        const sd = ed25519.utils.randomSecretKey(), d = b64url(ed25519.getPublicKey(sd));
        return { devSeed: b64url(sd), ...signCred(issuerSeed, { v: 2, owner: ownerOfMesh(mesh), dev: d, kem: ZERO_KEM, name, exp: Date.now() + 100 * 365 * 86_400_000 }) };
      });
      save(o.dir, st);
    } else if (o.caps) st.caps = cleanCaps(o.caps);
    if (o.hideIdentity !== undefined && st.issuerSeed && st.hide !== o.hideIdentity) { st.hide = o.hideIdentity; save(o.dir, st); }
    else if (o.hideIdentity !== undefined && !st.issuerSeed) st.hide = o.hideIdentity;
    const n = (st.slots?.length ?? 0) + 1;
    const order = o.slot === "auto" ? Array.from({ length: n }, (_, i) => i) : [o.slot ?? 0];
    let slot = -1, lock: string | null = null;
    for (const i of order) { if (i < 0 || i >= n) continue; lock = lockSlot(o.dir, i); if (lock) { slot = i; break; } }
    if (!lock) throw new HromadaError("busy", o.slot === "auto" ? `every identity in ${o.dir} is held by a process` : `identity ${o.slot ?? 0} in ${o.dir} is held by another process (slot: "auto" takes a free one)`);
    const m = new Mesh(st, o, slot, lock);
    try { await m.start(); } catch (e) { m.unlock(); throw e; }
    return m;
  }

  get id() { return this.st.mesh; }
  /** 5.2: the folder this mesh is kept in (hromada/mcp keeps its pins there). */
  get dir() { return this.o.dir; }
  get dev() { return devOf(this.self); }
  /** 5.7.2: when this device's credential ends (ms since 1970): after it, a new invite, or the founder's renew(). */
  get expires(): number {
    try { const c = JSON.parse(fromUtf8(fromB64url(this.self.cred))) as { exp?: unknown }; return typeof c.exp === "number" ? (c.exp < 1e11 ? c.exp * 1000 : c.exp) : 0; } catch { return 0; }
  }
  get name() { return this.st.name; }
  get role() { return this.st.role; }
  get isFounder() { return !!this.st.issuerSeed; }
  /** What this device says it can do. */
  get caps(): string[] { return [...this.st.caps]; }
  get port() { return this.node.port; }
  /** Which of this device's identities this process holds (0: the main one). */
  get identity() { return this.slot; }
  private unlock() { if (this.lock) { try { unlinkSync(this.lock); } catch { /* gone already */ } this.lock = ""; } }

  private async start() {
    this.alive = true;
    await this.node.start();
    if (this.slot === 0 && this.st.port !== this.node.port) { this.st.port = this.node.port; this.persist(); }
    // 5.0: a founder whose state comes from 4.3 signs the revocations it already has, so they travel member to member
    if (this.slot === 0 && this.st.issuerSeed && this.st.revoked.length && !this.st.revSigned) { this.signRevocations(); this.persist(); }
    // a second process of this computer: the main one listens on the kept port
    if (this.slot !== 0 && this.st.port) void this.node.connect("127.0.0.1", this.st.port);
    // the founder at its addresses, staggered (5.5): the next when one fails or is slow, two at most at once (they are often
    // one computer's several addresses; dialled all at once, every one that answered was a duplicate connection)
    for (const [dev, list] of Object.entries(this.st.addrs)) if (dev !== this.dev) {
      // 2 s between starts: a handshake on a busy machine fits in it (a second dial to the same computer would be a duplicate
      // connection, and a stream on the one closed is lost); a silent address costs 2 s instead of 10
      void dialStaggered(list, (h, p, ms) => this.node.connect(h, p, ms), { done: () => !this.alive || this.node.peers().some((p) => p.dev === dev), until: Date.now() + 60_000, gapMs: 2000 });
    }
    if (this.o.dht) {
      const { SwarmLink, privateTopic } = await import("./swarm.js");
      const s = new SwarmLink(this.node, { ...(typeof this.o.dht === "object" ? this.o.dht : {}), topic: privateTopic("pvm:" + this.st.mesh, this.st.secret) });
      // 5.8: not waited for: with no internet the first lookup takes 16 s, and the relay and the router wait behind it
      this.swarm = s;
      void s.start().catch(() => { if (this.swarm === s) this.swarm = null; /* no hyperswarm here: the other ways still work */ });
    }
    this.lobbyAll();
    if (this.slot === 0 && this.o.nat) await this.startNat();
    // the founder looks for invites another process made (a CLI beside a serving process), for their relay rooms
    if (this.slot === 0 && this.st.issuerSeed && this.o.relay) {
      // a browser-like host (an Electron renderer: an Obsidian plugin) gives a number with no unref()
      this.tick = setInterval(() => this.syncInvites(), 2000);
      this.tick.unref?.();
    }
  }

  async stop() {
    this.alive = false;
    if (this.tick) clearInterval(this.tick);
    if (this.redial) clearInterval(this.redial);
    await this.portMap?.stop();
    this.quit.abort();
    await this.swarm?.stop();
    await this.node.stop();
    await this.flushSave();
    this.unlock();
  }

  // ---------- 5.7: reachable from the internet ----------

  /** 5.7.1: the addresses a member told it can be reached at from outside (newest first), dialled while apart. */
  addrsOf(dev: string): string[] {
    return [...(this.st.addrs[dev] ?? [])];
  }

  /** Where this device can be reached from outside its network now: the router's public address, global IPv6. */
  reachable(): NatStatus | undefined {
    return this.portMap?.status();
  }

  private publicAddrs(): string[] {
    const st = this.portMap?.status();
    const announce = typeof this.o.nat === "object" ? (this.o.nat.announce ?? []) : [];
    return [...new Set([...(st?.external ? [st.external] : []), ...announce.filter((a) => typeof a === "string" && a.length <= 255 && a.includes(":")), ...(st?.ipv6 ?? [])])];
  }

  /** 5.7.1: tells every member online where this device can be reached now (its public address changed). */
  private pushAddrs() {
    const addrs = this.publicAddrs();
    if (!addrs.length) return;
    for (const p of this.node.peers()) if (p.name !== INVITE_NAME) this.node.sendMsg(p.dev, "pvm-addrs", { addrs });
  }

  private keepAddrs(dev: string, list: unknown) {
    const got = Array.isArray(list) ? list.filter((a): a is string => typeof a === "string" && a.length <= 255 && a.includes(":")).slice(0, 8) : [];
    if (!got.length) return;
    const before = JSON.stringify(this.st.addrs[dev] ?? []);
    // the newest first: they are dialled in this order
    this.st.addrs[dev] = [...new Set([...got, ...(this.st.addrs[dev] ?? [])])].slice(0, 8);
    if (JSON.stringify(this.st.addrs[dev]) !== before) this.persist();
  }

  /**
   * 5.7.1: back at once after a wake or a change of network (Wi-Fi to a hotspot, another office): asks the router again
   * (on a new network it is another one), tells the members the new address, dials the members that are apart at the
   * addresses they told, and waits for them at the relay. Without it this happens by itself within 30 s.
   */
  async reconnectNow(): Promise<void> {
    if (!this.alive) return;
    // connections that went out of an address this computer no longer has are dead: ended now, dialled again below
    this.node.dropStale();
    if (this.portMap) await this.portMap.refresh().catch(() => undefined);
    this.pushAddrs();
    this.dialApart();
    this.lobbyAll();
  }

  private async startNat() {
    const nat = typeof this.o.nat === "object" ? this.o.nat : {};
    this.portMap = new PortMap(this.node.port, { ...(nat.location ? { location: nat.location } : {}), label: nat.label ?? `hromada ${this.name}`, changed: () => this.pushAddrs() });
    // 5.7.1: a member that tells a new address (its router answered late, its provider changed it)
    this.node.handle("pvm-addrs", (m) => Array.isArray(m.addrs), (p, m) => {
      if (p.name === INVITE_NAME || !this.members().some((x) => x.dev === p.dev)) return;
      this.keepAddrs(p.dev, m.addrs);
    });
    // members ask each other where they can be reached (only members: never an invite holder)
    this.node.serve("pvm-addrs", () => true, (p) => {
      if (p.name === INVITE_NAME || !this.members().some((m) => m.dev === p.dev)) throw new HromadaError("refused");
      return { addrs: this.publicAddrs() };
    });
    await this.portMap.start().catch(() => undefined);
    // members that are apart are dialled at the addresses they told, every 30 s
    this.redial = setInterval(() => this.dialApart(), 30_000);
    this.redial.unref?.();
  }

  /** A member just connected: ask where it can be reached from outside, and keep it for when the two are apart. */
  private askAddrs(dev: string, tries = 3) {
    if (!this.o.nat) return;
    // and this device's own, to it at once (it may not ask: an older one, or one still enrolling)
    const mine = this.publicAddrs();
    if (mine.length) this.node.sendMsg(dev, "pvm-addrs", { addrs: mine });
    void this.node
      .call(dev, "pvm-addrs", {}, { timeoutMs: 5000 })
      .then((r) => this.keepAddrs(dev, isObj(r) ? r.addrs : undefined))
      .catch(() => {
        // refused while it was still enrolling, or a moment's gap: asked again a little later
        if (tries > 1 && this.alive) setTimeout(() => this.askAddrs(dev, tries - 1), 3000).unref?.();
      });
  }

  private dialApart() {
    if (!this.alive) return;
    const here = new Set(this.node.peers().map((p) => p.dev));
    for (const [dev, list] of Object.entries(this.st.addrs)) {
      if (dev === this.dev || here.has(dev) || this.st.revoked.includes(dev)) continue;
      // "a.b.c.d:port" or "[v6]:port": the last colon splits; the brackets go before dialling
      void dialStaggered(list, (h, p, ms) => this.node.connect(h.replace(/^\[|\]$/g, ""), p, ms), { done: () => !this.alive || this.node.peers().some((x) => x.dev === dev), until: Date.now() + 25_000, gapMs: 2000 });
    }
  }

  // ---------- invites ----------

  /** Invites another process wrote to the folder (createInviteOffline) join this one's; used and expired ones leave. */
  private syncInvites() {
    const now = Date.now(), seen = new Set(this.st.invites.map((i) => i.dev));
    let disk: MeshState | null = null;
    try { disk = load(this.o.dir); } catch { /* a half-written file: next time */ }
    // 5.0: used invites are kept in the state until they would have expired, so a stale copy another process wrote back
    // cannot make one usable again (they were kept in memory only, and lost with a restart)
    this.st.spent = mergeSpent(this.st.spent, disk?.spent);
    for (const s of this.st.spent) this.used.add(s.dev);
    for (const i of disk?.invites ?? []) if (!seen.has(i.dev) && !this.used.has(i.dev)) { this.st.invites.push(i); if (i.exp > now) this.lobby(i.dev, ""); }
    this.st.invites = this.st.invites.filter((i) => i.exp > now && !this.used.has(i.dev));
  }
  /** Saves the state, keeping invites another process added meanwhile (under the state lock: 5.0). */
  private persist() {
    if (this.slot !== 0) return;
    this.dirty = true;
    if (this.saveLater) return; // a retry is already waiting: it saves this change too
    if (!this.saveNow()) this.retrySave(100);
  }
  /**
   * 5.7.2: one try that never blocks - the lock taken only if free, the rename tried once. Before, a busy lock or a
   * rename Windows refused waited (Atomics.wait, which throws in an Obsidian window) and the change was kept in memory
   * only until the next one.
   */
  private saveNow(): boolean {
    try { withStateLock(this.o.dir, () => { if (this.st.issuerSeed) this.syncInvites(); save(this.o.dir, this.st, 1); }, 0); this.dirty = false; return true; }
    catch { return false; }
  }
  /** 5.7.2: tries again later, waiting twice as long each time (up to 2 s), for as long as the mesh is open. */
  private retrySave(ms: number) {
    this.saveLater = setTimeout(() => {
      this.saveLater = undefined;
      if (!this.saveNow() && this.alive) this.retrySave(Math.min(ms * 2, 2000));
    }, ms);
    this.saveLater.unref?.();
  }
  /** 5.7.2: on stop, a save still waiting gets a few more tries (up to 3 s), without blocking. */
  private async flushSave() {
    clearTimeout(this.saveLater);
    this.saveLater = undefined;
    if (this.dirty) for (const t0 = Date.now(); !this.saveNow() && Date.now() - t0 < 3000; ) await new Promise((r) => setTimeout(r, 50));
  }

  private pendingInvite(dev: string) {
    const now = Date.now();
    if (this.used.has(dev) || this.st.spent?.some((s) => s.dev === dev)) return undefined; // 5.0: used is used, in any process
    this.st.invites = this.st.invites.filter((i) => i.exp > now);
    let inv = this.st.invites.find((i) => i.dev === dev);
    if (!inv && this.slot === 0 && this.st.issuerSeed && !this.used.has(dev)) { this.syncInvites(); inv = this.st.invites.find((i) => i.dev === dev); }
    return inv;
  }

  /**
   * One string that lets one device join, until it is used or `ttl` passes ("10m" by default). Only the device that founded
   * the mesh can make one. `role` is told to the device that joins; `addrs` adds "host:port" addresses (a public one).
   */
  createInvite(o: { ttl?: string | number; role?: string; addrs?: string[]; /** 5.7.2: the member's credential ends then (ms since 1970); renew() moves it */ until?: number } = {}): string {
    if (this.slot !== 0) throw new HromadaError("not_main", "invites are made by the main process (or createInviteOffline)");
    // 5.7: the public address the router gave (an invite carries IPv4 ones), so a device elsewhere can join directly
    const pub = (this.portMap?.status().external ? [this.portMap.status().external!] : []).filter((a) => !(o.addrs ?? []).includes(a));
    const r = makeInvite(this.st, this.node.port, { ...o, ...(pub.length ? { addrs: [...(o.addrs ?? []), ...pub] } : {}), ...(this.o.relay ? { relay: this.o.relay } : {}) });
    this.persist();
    this.lobby(r.dev, "");
    return r.invite;
  }

  private async enroll(p: PeerInfo, b: { dev: string; name?: string; more?: unknown }) {
    // 5.4: the same guest, the same key, within the minute: the answer it may not have received, again
    const done = () => { const e = p.name === INVITE_NAME ? this.enrolled.get(p.dev) : undefined; return e && this.recentlyEnrolled(p.dev) ? e : undefined; };
    let again = done();
    if (again) { if (again.dev !== b.dev) throw new HromadaError("refused"); return again.answer; }
    // 5.0: a key the mesh knows already (a member, one of its identities, the founder's) is not enrolled again: a leaked invite
    // could otherwise rename that member and tie the holder's keys to it
    // (the same set for the main key and the other identities: a slot of another member or of the founder in `more` would
    // have been grouped with the holder's key, and revoking the holder would have revoked them)
    const valid = () => {
      const inv = p.name === INVITE_NAME && this.slot === 0 ? this.pendingInvite(p.dev) : undefined;
      if (!inv || !this.st.issuerSeed || !isKey(b.dev) || this.knownKeys().has(b.dev)) throw new HromadaError("refused");
      return inv;
    };
    let inv = valid();
    // 5.7.2: the owner says yes first; nothing about the mesh (its credential, its secret) is given before that
    if (this.o.onEnroll) {
      let a = this.approving.get(inv.dev);
      if (a && a.dev !== b.dev) throw new HromadaError("refused"); // the same invite asking for another key meanwhile
      if (!a) { a = { dev: b.dev, ok: this.approve(p, inv, b) }; this.approving.set(inv.dev, a); }
      if (!(await a.ok)) throw new HromadaError("declined");
      again = done(); // a second request of the same guest, answered while this one waited
      if (again) { if (again.dev !== b.dev) throw new HromadaError("refused"); return again.answer; }
      inv = valid(); // still open after the wait (not revoked, not expired, the key not taken meanwhile)
    }
    const taken = this.knownKeys();
    const more = Array.isArray(b.more) ? [...new Set(b.more.filter(isKey))].filter((d) => d !== b.dev && !taken.has(d)).slice(0, MESH_SLOTS - 1) : [];
    this.used.add(inv.dev); // used: the guest identity is refused from now on
    this.st.spent = mergeSpent(this.st.spent, [{ dev: inv.dev, exp: inv.exp }]);
    this.st.invites = this.st.invites.filter((i) => i !== inv);
    // 5.0: names are unique in the mesh as the founder knows it (a second "laptop" is "laptop-2"): `allow` lists may name members
    const names = new Set(Object.entries(this.st.known).filter(([d]) => d !== b.dev).map(([, n]) => n).concat(this.st.name));
    const base = memberName(b.name, "device");
    let name = base; for (let k = 2; names.has(name); k++) name = `${base.slice(0, 60)}-${k}`;
    this.st.known[b.dev] = name;
    this.st.groups = { ...this.st.groups, [b.dev]: more };
    this.persist();
    setImmediate(() => this.broadcastAd()); // the others learn of the new member (by device id: a relay room for it)
    let exp = Date.now() + (this.o.credentialDays ?? 365) * 86_400_000;
    const seed = fromB64url(this.st.issuerSeed!); // valid() checked it
    if (inv.until !== undefined) { exp = Math.min(exp, inv.until); this.st.until = { ...this.st.until, [b.dev]: exp }; this.persist(); }
    const c = signCred(seed, { v: 2, owner: ownerOfMesh(this.st.mesh), dev: b.dev, kem: ZERO_KEM, name, exp });
    const extra = more.map((d) => signCred(seed, { v: 2, owner: ownerOfMesh(this.st.mesh), dev: d, kem: ZERO_KEM, name, exp }));
    const answer = { ...c, more: extra, name, ...(this.st.hide ? { hide: true } : {}), mesh: this.st.mesh, secret: this.st.secret, founder: this.dev, founderName: this.st.name, ...(inv.role ? { role: inv.role } : {}) };
    for (const [g, e] of this.enrolled) if (Date.now() - e.at >= 60_000) this.enrolled.delete(g);
    this.enrolled.set(inv.dev, { dev: b.dev, at: Date.now(), answer, ...(inv.psk ? { psk: inv.psk } : {}) });
    return answer;
  }

  /**
   * 5.7.2: asks onEnroll, telling the guest to wait every 5 s meanwhile (`pvm-enroll-wait`: a guest from 5.7.2 on waits
   * on). No, a throw, no answer in enrollWaitMs or the mesh stopping: refused, and the invite is spent.
   */
  private async approve(p: PeerInfo, inv: MeshState["invites"][number], b: { dev: string; name?: string }): Promise<boolean> {
    const wait = () => void this.node.call(p.dev, "pvm-enroll-wait", null, { timeoutMs: 4000 }).catch(() => { /* a guest before 5.7.2, or gone */ });
    wait();
    const every = setInterval(wait, 5000);
    every.unref?.();
    let cap: ReturnType<typeof setTimeout> | undefined;
    try {
      const link = this.node.links().find((l) => l.dev === p.dev)?.link;
      const asked = Promise.resolve().then(() => this.o.onEnroll!({ name: memberName(b.name, "device"), dev: b.dev, invite: inv.dev, ...(inv.role ? { role: inv.role } : {}), ...(link ? { link } : {}) }));
      const ok = await Promise.race([asked.then((v) => v === true, () => false), new Promise<boolean>((r) => { cap = setTimeout(() => r(false), this.o.enrollWaitMs ?? 90_000); cap.unref?.(); })]);
      if (!ok || !this.alive) {
        this.used.add(inv.dev);
        this.st.spent = mergeSpent(this.st.spent, [{ dev: inv.dev, exp: inv.exp }]);
        this.st.invites = this.st.invites.filter((i) => i.dev !== inv.dev);
        this.persist();
        return false;
      }
      return true;
    } finally {
      clearInterval(every);
      clearTimeout(cap);
      this.approving.delete(inv.dev);
    }
  }

  /**
   * Founder only: a member that may not come back (told to every member it meets). `target` is a device id or a member's
   * name. 5.0: every identity the member was enrolled with goes too (before, its seven other identities stayed valid);
   * from another process of the founder's computer the main process is asked to do it.
   */
  async revoke(target: string): Promise<void> {
    if (!this.st.issuerSeed) throw new HromadaError("not_founder", "only the device that founded the mesh can revoke");
    const dev = this.resolve(target);
    if (this.ownDevs().includes(dev)) throw new HromadaError("refused", "the founder cannot revoke its own identities");
    if (this.slot !== 0) { await this.node.call(devOf(this.st), "pvm-revoke", { dev }, { timeoutMs: 10_000 }); return; }
    const main = this.st.groups?.[dev] ? dev : Object.entries(this.st.groups ?? {}).find(([, l]) => l.includes(dev))?.[0];
    const own = new Set(this.ownDevs());
    const all = [...new Set([dev, ...(main ? [main, ...(this.st.groups?.[main] ?? [])] : [])])].filter((d) => !own.has(d));
    this.applyRevoked(all);
    this.signRevocations();
    this.persist();
    this.broadcastAd();
  }

  /**
   * 5.0: a revoke target as a device id: a device id the mesh knows, or a name - the name in a credential (what the founder
   * assigned, kept in `known`, or a connected peer's credential), never the name a member advertises about itself, which
   * any member can set to another's. A name two different devices carry is refused as ambiguous.
   */
  /**
   * 5.7.2, founder only: moves when a member's credential ends (every identity it was enrolled with) - later to extend
   * it, sooner to cut it short. The member gets the new one now if connected, else when it next connects (before the old
   * one ends; after that only a new invite brings it back). Its open connections end at the old time and come back with
   * the new credential. Cut short: the founder refuses the member from the new end on, whatever credential it shows;
   * the other members know only the credential and take an older one until it ends - to shut a member out of the whole
   * mesh at once, revoke() it. renew() is first of all for extending.
   */
  async renew(target: string, until: number): Promise<void> {
    if (!this.st.issuerSeed) throw new HromadaError("not_founder", "only the device that founded the mesh can renew");
    if (this.slot !== 0) throw new HromadaError("not_main", "renewals are made by the main process");
    if (!(Number.isFinite(until) && until > Date.now())) throw new HromadaError("bad_until", "until: a time to come (milliseconds since 1970)");
    const main = this.mainOf(this.resolve(target));
    if (this.ownDevs().includes(main) || this.st.revoked.includes(main)) throw new HromadaError("refused", "not a member that can be renewed");
    const name = this.st.known[main];
    if (name === undefined) throw new HromadaError("no_peer", "this device was not enrolled here");
    const seed = fromB64url(this.st.issuerSeed), owner = ownerOfMesh(this.st.mesh), exp = Math.floor(until), all = [main, ...(this.st.groups?.[main] ?? [])];
    const renewals = { ...this.st.renewals };
    for (const d of all) renewals[d] = signCred(seed, { v: 2, owner, dev: d, kem: ZERO_KEM, name, exp });
    this.st.renewals = renewals;
    this.st.until = { ...this.st.until, [main]: exp };
    this.persist();
    const on = all.find((d) => this.node.peers().some((p) => p.dev === d));
    if (on) await this.giveRenewal(on);
  }
  /** 5.7.2, founder: when a member's credential ends, for one enrolled with an `until` (or renewed); undefined otherwise. */
  untilOf(target: string): number | undefined {
    return this.st.until?.[this.mainOf(this.resolve(target))];
  }
  /**
   * 5.7.2, founder: the member's end (its `until`, as renew() last set it) has passed. The founder refuses it from
   * then - at the handshake and on the next heartbeat of an open connection - even when it shows an older credential
   * that ends later (a member that never took a renewal that cut its time short).
   */
  private pastUntil(dev: string): boolean {
    if (!this.st.issuerSeed || this.slot !== 0 || !this.st.until) return false;
    const end = this.st.until[this.mainOf(dev)];
    return end !== undefined && Date.now() >= end;
  }
  /** A member's main identity, from any of its identities. */
  private mainOf(dev: string): string {
    return this.st.groups?.[dev] ? dev : Object.entries(this.st.groups ?? {}).find(([, l]) => l.includes(dev))?.[0] ?? dev;
  }
  private giving = new Set<string>();
  /**
   * 5.7.2, founder: the renewed credentials of every identity of the member, to whichever of them is connected (they
   * share one state on its computer); forgotten here once it has kept them.
   */
  private async giveRenewal(dev: string) {
    const main = this.mainOf(dev), group = [main, ...(this.st.groups?.[main] ?? [])];
    const creds = group.map((d) => this.st.renewals?.[d]).filter((c): c is { cred: string; csig: string } => !!c);
    if (!creds.length || this.giving.has(main)) return;
    this.giving.add(main);
    try {
      await this.node.call(dev, "pvm-renew", { creds }, { timeoutMs: 10_000 });
      const rest = { ...this.st.renewals };
      for (const d of group) if (creds.includes(rest[d]!)) delete rest[d]; // not one renewed again meanwhile
      this.st.renewals = Object.keys(rest).length ? rest : undefined;
      this.persist();
    } catch { /* not now: when it next connects */ } finally { this.giving.delete(main); }
  }
  /**
   * 5.7.2, member: renewed credentials from the founder, each for one of this device's identities (checked: signed by
   * the mesh's issuer, this mesh's, for a key held here); kept on disk, and this process's own used from now on.
   */
  private takeRenewal(p: PeerInfo, b: { creds: unknown[] }) {
    if (p.dev !== this.st.founder) throw new HromadaError("refused");
    const issuers = this.st.issuers.map(fromB64url), owner = ownerOfMesh(this.st.mesh), now = Date.now();
    const got = new Map<string, { cred: string; csig: string }>();
    for (const c of b.creds) {
      if (!isObj(c) || typeof c.cred !== "string" || typeof c.csig !== "string") throw new HromadaError("refused");
      const r = checkPeerCred(c.cred, c.csig, issuers, now);
      if ("code" in r || r.peer.owner !== owner) throw new HromadaError("refused");
      got.set(r.peer.dev, { cred: c.cred, csig: c.csig });
    }
    const apply = (s: MeshState) => {
      const mine = got.get(devOf(s));
      if (mine) { s.cred = mine.cred; s.csig = mine.csig; }
      for (const sl of s.slots ?? []) { const c = got.get(devOf(sl)); if (c) { sl.cred = c.cred; sl.csig = c.csig; } }
    };
    const held = new Set([devOf(this.st), ...(this.st.slots ?? []).map((x) => devOf(x))]);
    if (![...got.keys()].every((d) => held.has(d))) throw new HromadaError("refused"); // only keys this device holds
    // under the state lock: another process of this device may save meanwhile; not kept: "busy", given again next time
    try { withStateLock(this.o.dir, () => { const disk = load(this.o.dir); if (disk) { apply(disk); save(this.o.dir, disk, 1); } }, 0); }
    catch { throw new HromadaError("busy"); }
    apply(this.st);
    const own = got.get(this.dev);
    if (own) this.self = { ...this.self, cred: own.cred, csig: own.csig };
    return true;
  }

  private resolve(target: string): string {
    if (this.knownKeys().has(target) || this.node.peers().some((p) => p.dev === target)) return target;
    const groupOf = (d: string) => (this.st.groups?.[d] ? d : Object.entries(this.st.groups ?? {}).find(([, l]) => l.includes(d))?.[0] ?? d);
    const hits = new Set([
      ...Object.entries(this.st.known).filter(([, n]) => n === target).map(([d]) => groupOf(d)),
      ...this.node.peers().filter((p) => p.name === target && p.name !== INVITE_NAME).map((p) => groupOf(p.dev)),
    ]);
    if (hits.size > 1) throw new HromadaError("ambiguous", `${hits.size} devices are called ${target}: revoke by device id`);
    const [only] = hits;
    if (!only) throw new HromadaError("no_peer", `no member is called ${target}`);
    return only;
  }

  /** 5.0: every key this mesh knows of: members met, their other identities, revoked ones, this device's own. */
  private knownKeys(): Set<string> {
    return new Set([...Object.keys(this.st.known), ...this.st.revoked, ...this.ownDevs(), ...Object.keys(this.st.groups ?? {}), ...Object.values(this.st.groups ?? {}).flat()]);
  }

  /** 5.0: devices revoked: kept, forgotten as members, and disconnected now (not at the next heartbeat, up to 15 s later). */
  private applyRevoked(devs: readonly string[]): boolean {
    let changed = false;
    for (const d of devs) {
      if (typeof d !== "string" || d === this.dev) continue;
      if (!this.st.revoked.includes(d)) { this.st.revoked.push(d); changed = true; }
      if (this.st.renewals?.[d]) { const rest = { ...this.st.renewals }; delete rest[d]; this.st.renewals = Object.keys(rest).length ? rest : undefined; changed = true; }
      if (this.st.known[d] !== undefined) { delete this.st.known[d]; changed = true; }
      this.node.disconnect(d, "revoked");
    }
    return changed;
  }

  /**
   * 5.0: the founder signs its revocation list with the mesh's issuer key - `{ v: 1, mesh, seq, revoked }` - and every
   * member passes the latest one on in its own ads, so a revocation reaches members that never meet the founder again.
   * Members before 5.0 ignore the field (they still take the founder's plain list, `rv`).
   */
  private signRevocations() {
    if (!this.st.issuerSeed) return;
    const seq = (this.st.revSeq ?? 0) + 1;
    const body = utf8(canonicalJson({ v: 1, mesh: this.st.mesh, seq, revoked: this.st.revoked.slice(-MAX_REVOKED) }));
    this.st.revSeq = seq;
    this.st.revSigned = { b: b64url(body), s: b64url(ed25519.sign(body, fromB64url(this.st.issuerSeed))) };
  }

  /** 5.0: a signed revocation list heard from any member: checked against the issuer, newer than the one kept, applied. */
  private heardRevocations(rl: unknown): boolean {
    if (!isObj(rl) || typeof rl.b !== "string" || typeof rl.s !== "string" || rl.b.length > 400_000) return false;
    let body: Uint8Array, sig: Uint8Array;
    try { body = fromB64url(rl.b); sig = fromB64url(rl.s); } catch { return false; }
    if (!this.st.issuers.some((k) => { try { return ed25519.verify(sig, body, fromB64url(k)); } catch { return false; } })) return false;
    let x: unknown; try { x = JSON.parse(new TextDecoder().decode(body)); } catch { return false; }
    if (!isObj(x) || x.v !== 1 || x.mesh !== this.st.mesh || !Number.isSafeInteger(x.seq) || !Array.isArray(x.revoked)) return false;
    // 5.7.2: a founder restored from a backup (restoreFounder) may hold an older list than its members: it takes what it
    // lacks from any list it signed, and signs one above both - so a member revoked after the backup stays revoked, and
    // a revocation made now is not below the members' number
    if (this.st.issuerSeed && this.slot === 0) {
      if (rl.b === this.st.revSigned?.b) return false;
      const grew = this.applyRevoked((x.revoked as unknown[]).filter((d): d is string => typeof d === "string" && d.length < 64));
      if ((x.seq as number) < (this.st.revSeq ?? 0) && !grew) return false;
      this.st.revSeq = Math.max(this.st.revSeq ?? 0, x.seq as number);
      this.signRevocations();
      return true;
    }
    if ((x.seq as number) <= (this.st.revSeq ?? 0)) return false;
    this.st.revSeq = x.seq as number; this.st.revSigned = { b: rl.b, s: rl.s };
    this.applyRevoked((x.revoked as unknown[]).filter((d): d is string => typeof d === "string" && d.length < 64));
    return true;
  }

  /** 5.0: the round trip to a connected member in milliseconds, or null when it does not answer within 3 s. */
  async rtt(dev: string): Promise<number | null> {
    const t0 = performance.now();
    try { await this.node.call(dev, "pvm-rtt", null, { timeoutMs: 3000 }); } catch (e) {
      if ((e as { code?: string }).code !== "no_method") return null;
    }
    return performance.now() - t0;
  }

  // ---------- members, names and caps ----------

  /** Says this device's name and caps to every member (and keeps them). */
  advertise(a: { name?: string; caps?: string[] }) {
    if (a.name !== undefined) this.st.name = memberName(a.name, this.st.name);
    if (a.caps !== undefined) this.st.caps = cleanCaps(a.caps);
    this.persist();
    this.broadcastAd();
  }

  /** Members connected now, with what they said they can do. */
  members(): MeshMember[] {
    return this.node.peers().filter((p) => p.name !== INVITE_NAME).map((p) => {
      const ad = this.ads.get(p.dev);
      return { dev: p.dev, name: ad?.name ?? p.name, credName: p.name, caps: ad?.caps ?? [], ...(ad?.role ? { role: ad.role } : {}), ...(p.near ? { near: true } : {}) };
    });
  }

  private adBody(ask = false) {
    return { ...(ask ? { q: 1 } : {}), n: this.st.name, c: this.st.caps, k: Object.keys(this.st.known).slice(0, MAX_KNOWN), ...(this.st.role ? { r: this.st.role } : {}), ...(this.isFounder ? { rv: this.st.revoked } : {}), ...(this.st.revSigned ? { rl: this.st.revSigned } : {}) };
  }
  private broadcastAd() { for (const p of this.node.peers()) if (p.name !== INVITE_NAME) this.node.sendMsg(p.dev, "pvm-ad", this.adBody()); }

  private heardAd(p: PeerInfo, m: Record<string, unknown>) {
    if (p.name === INVITE_NAME) return;
    // an ad that asks for ours (sent before theirs had come, whatever the order the two connections saw): answer it
    if (m.q === 1) this.node.sendMsg(p.dev, "pvm-ad", this.adBody());
    this.ads.set(p.dev, { name: cleanName(m.n, p.name), caps: cleanCaps(m.c), ...(typeof m.r === "string" ? { role: cleanName(m.r, "") } : {}) });
    let changed = false;
    if (this.st.known[p.dev] === undefined) { this.st.known[p.dev] = p.name; changed = true; }
    // 5.2: the list of members is taken from the founder only, and only device keys: any member could fill it with 256
    // made-up ids, pushing real ones out and keeping this device waiting in 256 relay rooms
    if (p.dev === this.st.founder) for (const d of m.k as unknown[]) if (isKey(d) && d !== this.dev && this.st.known[d] === undefined && Object.keys(this.st.known).length < MAX_KNOWN && !this.st.revoked.includes(d)) { this.st.known[d] = ""; changed = true; }
    // revocations count only from the founder
    if (p.dev === this.st.founder && Array.isArray(m.rv) && this.applyRevoked(m.rv.filter((d): d is string => typeof d === "string" && d.length < 64))) changed = true;
    // 5.0: the founder-signed list, from any member (it travels member to member)
    if (m.rl !== undefined && this.heardRevocations(m.rl)) changed = true;
    if (changed) { this.persist(); this.broadcastAd(); }
    this.lobbyAll();
    this.membersChanged();
  }

  /** 5.8: the connection (its start) each member was told this one's ad over. */
  private told = new Map<string, number>();
  private peersChanged(ps: PeerInfo[]) {
    if (this.st.renewals) for (const p of ps) if (this.st.renewals[p.dev]) void this.giveRenewal(p.dev);
    // once per connection: one that replaced a duplicate carries none of what went over the old one (5.8: not to every
    // member at every change - in a mesh of ten, one coming and going cost 206 messages)
    const since = new Map(this.node.links().map((l) => [l.dev, l.since]));
    for (const p of ps) if (p.name !== INVITE_NAME) {
      if (!this.ads.has(p.dev)) this.askAddrs(p.dev);
      const at = since.get(p.dev);
      if (at !== undefined && this.told.get(p.dev) === at && this.ads.has(p.dev)) continue;
      if (at !== undefined) this.told.set(p.dev, at);
      this.node.sendMsg(p.dev, "pvm-ad", this.adBody(!this.ads.has(p.dev)));
    }
    for (const dev of [...this.ads.keys()]) if (!ps.some((p) => p.dev === dev)) { this.ads.delete(dev); this.told.delete(dev); }
    this.lobbyAll();
    this.membersChanged();
  }

  private memberListeners = new Set<(members: MeshMember[]) => void>();
  private membersChanged() {
    const list = this.members();
    this.o.onMembers?.(list);
    for (const fn of this.memberListeners) {
      try {
        fn(list);
      } catch {
        // a listener's mistake is its own: the mesh goes on
      }
    }
  }

  /**
   * 5.6: calls `fn` with the members whenever one comes or goes (as the `onMembers` option does, but any number of
   * listeners, added and removed at any time - for libraries built on a mesh someone else opened). Returns a function
   * that removes the listener.
   */
  onMembers(fn: (members: MeshMember[]) => void): () => void {
    this.memberListeners.add(fn);
    return () => this.memberListeners.delete(fn);
  }

  // ---------- the relay: a room for every member met and not connected ----------

  private lobbyAll() {
    for (const dev of Object.keys(this.st.known)) this.lobby(dev, this.st.secret);
    // 5.4: a guest enrolled in the last minute may come back through the relay for the answer it lost
    for (const [g] of this.freshEnrolled()) this.lobby(g, "");
  }

  private lobby(dev: string, secret: string) {
    const r = this.o.relay;
    if (!r || !this.alive || dev === this.dev || this.lobbies.has(dev)) return;
    this.lobbies.add(dev);
    void (async () => {
      let wait = 1000;
      try {
        while (this.alive && !this.node.peers().some((p) => p.dev === dev) && (secret ? this.st.known[dev] !== undefined : !!this.pendingInvite(dev) || this.recentlyEnrolled(dev))) {
          const t0 = Date.now();
          const got = await relayDial(this.node, r.host, r.port, relayRoom(this.dev, dev, secret), 65_000, { signal: this.quit.signal, ...(r.token ? { token: r.token } : {}) });
          if (got) break;
          // the room timed out (a minute's wait): try again at once; an error: wait longer each time, up to 30 s
          wait = Date.now() - t0 > 50_000 ? 1000 : Math.min(30_000, wait * 2);
          await new Promise((res) => setTimeout(res, wait).unref?.());
        }
      } finally { this.lobbies.delete(dev); }
    })();
  }

  // ---------- calls ----------

  /** Serves a method to members (a guest identity is refused). */
  serve(method: string, check: (body: unknown) => boolean, fn: (member: MeshMember, body: unknown) => unknown) {
    this.node.serve(method, check, (p, b) => {
      if (p.name === INVITE_NAME) throw new HromadaError("refused");
      return fn(this.members().find((m) => m.dev === p.dev) ?? { dev: p.dev, name: p.name, credName: p.name, caps: [] }, b);
    });
  }

  /** Calls a member by device id or by name. */
  /**
   * 5.2: the connected member a target names: its device id, or the name in its credential (several devices with one
   * credential name are the identities of one device; the least busy is taken). Never by an advertised name.
   */
  member(target: string): MeshMember | undefined {
    const all = this.members(), byDev = all.find((m) => m.dev === target);
    if (byDev) return byDev;
    return all.filter((m) => m.credName === target).sort((a, b) => (this.busy.get(a.dev) ?? 0) - (this.busy.get(b.dev) ?? 0))[0];
  }

  call(target: string, method: string, body: unknown = null, o: { timeoutMs?: number; signal?: AbortSignal } = {}): Promise<unknown> {
    // 5.2: a device id, or the name in a credential - never the name a member advertises, which another can take
    const m = this.member(target);
    if (!m) return Promise.reject(new HromadaError("gone"));
    return this.counted(m.dev, () => this.node.call(m.dev, method, body, o));
  }

  private async counted<T>(dev: string, f: () => Promise<T>): Promise<T> {
    this.busy.set(dev, (this.busy.get(dev) ?? 0) + 1);
    try { return await f(); } finally { const n = (this.busy.get(dev) ?? 1) - 1; if (n) this.busy.set(dev, n); else this.busy.delete(dev); }
  }

  /**
   * Calls any member that has `cap` (or the name `name`): the least busy first; when it goes, times out or has no such
   * method, the next one. Waits up to `waitMs` (5 s) for such a member to be connected. Rejects `no_peer` when none is.
   */
  async callAny(sel: { cap?: string; name?: string }, method: string, body: unknown = null, o: { timeoutMs?: number; waitMs?: number; signal?: AbortSignal; /** 5.4: try the next member after a timeout (true). A call that timed out may still have run on the member that did not answer in time - at least once, not exactly once: pass false for a call that must not run twice (a payment, a write, a message sent). */ retryOnTimeout?: boolean; /** 5.4: try the next member when the connection to one drops during the call (true). The member may have run the call and dropped before its answer came: pass false, with retryOnTimeout false, for no second member once a request went out. Neither makes a call exactly once - only an idempotency key the application checks does (or call() to one device). */ retryOnGone?: boolean } = {}): Promise<unknown> {
    const fits = (m: MeshMember) => (sel.cap === undefined || m.caps.includes(sel.cap)) && (sel.name === undefined || m.credName === sel.name || m.dev === sel.name);
    const tried = new Set<string>(), t0 = Date.now(), waitMs = o.waitMs ?? 5000;
    let last: unknown = null;
    for (;;) {
      if (o.signal?.aborted) throw new HromadaError("aborted");
      const c = this.members().filter((m) => fits(m) && !tried.has(m.dev)).sort((a, b) => (this.busy.get(a.dev) ?? 0) - (this.busy.get(b.dev) ?? 0) || Math.random() - 0.5);
      if (!c.length) {
        if (Date.now() - t0 >= waitMs) throw last ?? new HromadaError("no_peer", `no member with ${sel.cap ? "cap " + sel.cap : "name " + sel.name}`);
        await new Promise((r) => setTimeout(r, 50));
        continue;
      }
      const m = c[0]!;
      tried.add(m.dev);
      try { return await this.counted(m.dev, () => this.node.call(m.dev, method, body, o)); } catch (e) {
        const code = (e as { code?: string }).code;
        if (code !== "gone" && code !== "timeout" && code !== "no_method" && code !== "unsupported") throw e;
        if (code === "timeout" && o.retryOnTimeout === false) throw e;
        if (code === "gone" && o.retryOnGone === false) throw e;
        last = e;
      }
    }
  }
}

/**
 * 5.5: addresses dialled staggered (as "happy eyeballs"): the next one starts when the one before fails or has not
 * answered within `gapMs` (250 ms; joinMesh 500 ms, a member opening 2 s), two at most at once, until `done()` or `until`. One at a time, an address that took
 * TCP and said nothing held the others back for its whole limit (10 s); all at once, every address that answered was a
 * duplicate connection.
 * @internal exported for the tests
 */
export async function dialStaggered(addrs: readonly string[], dial: (host: string, port: number, ms: number) => Promise<unknown>, o: { done: () => boolean; until: number; gapMs?: number; max?: number }): Promise<void> {
  const gap = o.gapMs ?? 250, max = o.max ?? 2, queue = [...new Set(addrs)];
  let running = 0;
  await new Promise<void>((finish) => {
    let wake: ReturnType<typeof setTimeout> | undefined;
    // the deadline, even while a dial still hangs. 5.7.1: it ends the wait by itself - a timer may fire a moment before
    // Date.now() reaches `until` (seen on Node 24), and a check of the clock then kept waiting for the hanging dial
    let due = false;
    const end = setTimeout(() => { due = true; check(); }, Math.max(0, o.until - Date.now()));
    const check = () => { if (due || o.done() || Date.now() >= o.until || (!queue.length && !running)) { clearTimeout(wake); clearTimeout(end); finish(); return true; } return false; };
    const next = () => {
      if (check() || !queue.length || running >= max) return;
      const a = queue.shift()!, i = a.lastIndexOf(":");
      running++;
      void dial(a.slice(0, i), Number(a.slice(i + 1)), Math.max(1, Math.min(10_000, o.until - Date.now()))).catch(() => null).then(() => { running--; next(); check(); });
      clearTimeout(wake);
      wake = setTimeout(next, gap); // no answer yet: the next address too
    };
    next();
  });
}

/** Opens the mesh kept in `o.dir`, or founds a new one there (this device holds its issuer key and can invite). */
export function createMesh(o: MeshOptions): Promise<Mesh> { return Mesh.open(o); }

const FOUNDER_PREFIX = "hromada-founder:";
const FOUNDER_AAD = utf8("hromada-founder/1");
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const founderKey = (password: string, salt: Uint8Array) => {
  if (typeof password !== "string" || [...password].length < 8) throw new HromadaError("weak_password", "a password of 8 characters or more");
  return scryptSync(password.normalize("NFC"), salt, 32, SCRYPT);
};

/**
 * 5.7.2: the founder's whole state (its issuer key, the mesh's secret, the members it enrolled, the revocations) as one
 * string sealed with a password (scrypt, AES-256-GCM) - kept somewhere other than this computer, to found the mesh again
 * when this one is lost (`restoreFounder`). Anyone with the string and the password can let devices into the mesh.
 * Read from `dir` (the founder's main state); a process holding the mesh open may save meanwhile, which is fine.
 */
export function exportFounder(dir: string, password: string): string {
  const st = load(dir);
  if (!st?.issuerSeed) throw new HromadaError("not_founder", "only the device that founded the mesh holds its issuer key");
  const salt = randomBytes(16), iv = randomBytes(12), c = createCipheriv("aes-256-gcm", founderKey(password, salt), iv);
  c.setAAD(FOUNDER_AAD);
  const ct = Buffer.concat([c.update(utf8(JSON.stringify(st))), c.final()]);
  return FOUNDER_PREFIX + b64url(utf8(JSON.stringify({ v: 1, salt: b64url(salt), iv: b64url(iv), ct: b64url(ct), tag: b64url(c.getAuthTag()) })));
}

/**
 * 5.7.2: founds the mesh again in `dir` (empty of a mesh) from exportFounder's string, on this computer: open it with
 * createMesh after. It is the same founder (the same device id), so only one may run - restore when the old one is gone.
 * Revocations made after the backup come back from the members (the founder takes them from the lists they pass on).
 */
export function restoreFounder(backup: string, password: string, o: { dir: string }): void {
  if (load(o.dir)) throw new HromadaError("other_mesh", `${o.dir} already holds a mesh`);
  const bad = () => new HromadaError("bad_backup", "not a founder backup, or the wrong password");
  if (typeof backup !== "string" || !backup.trim().startsWith(FOUNDER_PREFIX)) throw bad();
  let box: Record<string, unknown>;
  try { box = JSON.parse(fromUtf8(fromB64url(backup.trim().slice(FOUNDER_PREFIX.length)))) as Record<string, unknown>; } catch { throw bad(); }
  if (!isObj(box) || box.v !== 1 || [box.salt, box.iv, box.ct, box.tag].some((x) => typeof x !== "string")) throw bad();
  let st: MeshState;
  try {
    const d = createDecipheriv("aes-256-gcm", founderKey(password, fromB64url(box.salt as string)), fromB64url(box.iv as string));
    d.setAAD(FOUNDER_AAD);
    d.setAuthTag(fromB64url(box.tag as string));
    st = JSON.parse(fromUtf8(Buffer.concat([d.update(fromB64url(box.ct as string)), d.final()]))) as MeshState;
  } catch (e) { if (e instanceof HromadaError) throw e; throw bad(); }
  if (!isObj(st) || st.v !== 1 || typeof st.issuerSeed !== "string" || typeof st.mesh !== "string") throw bad();
  withStateLock(o.dir, () => save(o.dir, st));
}

/**
 * Joins a mesh with an invite: connects to the founder (at the invite's addresses, on the local network, or through its
 * relay), gets a credential for a key made here, keeps it in `o.dir`, and opens the mesh. A `dir` that already holds
 * that mesh simply opens it.
 */
export async function joinMesh(invite: string, o: MeshOptions & { timeoutMs?: number; /** 5.7.2: the founder asked its owner and this device waits (called every few seconds) */ onWaiting?: () => void }): Promise<Mesh> {
  const x = decodeInvite(invite);
  const had = load(o.dir);
  if (had) {
    if (had.issuers.includes(b64url(x.issuer))) return Mesh.open(o);
    throw new HromadaError("other_mesh", `${o.dir} already holds another mesh`);
  }
  if (x.exp <= Date.now()) throw new HromadaError("expired", "the invite has expired");
  const g = guestCred(x.seed, x.exp), founder = b64url(x.founder);
  const guest: LanSelf = { cred: b64url(utf8(canonicalJson(g.body))), csig: b64url(x.csig), devSeed: x.seed };
  // 5.1: the guest opens with a private hello and the invite's own pre-shared key: a founder that hides its members' identities
  // takes it (hs3); any other answers the private hello as before (hs2)
  const gk = invitePsk(x.seed);
  const n = new PeerNode({ self: () => guest, issuers: [x.issuer], discoveryPort: o.discoveryPort ?? undefined, privateBeacon: true, privateHello: true, psk: { mine: () => gk, keys: () => [gk] }, ...(o.node?.timings ? { timings: o.node.timings } : {}) });
  // 5.7.2: a founder whose owner is asked (onEnroll) says so every 5 s: the wait goes on past timeoutMs while it does
  // ... but never past a ceiling: timeoutMs or 2 minutes, whichever is longer (a founder telling it to wait forever)
  const ceiling = Date.now() + Math.max(o.timeoutMs ?? 60_000, 120_000);
  let deadline = Date.now() + (o.timeoutMs ?? 60_000), told = 0;
  n.serve("pvm-enroll-wait", () => true, (p) => {
    if (p.dev !== founder) throw new HromadaError("refused");
    told = Date.now();
    deadline = Math.min(ceiling, Math.max(deadline, told + 20_000));
    try { o.onWaiting?.(); } catch { /* the app's */ }
    return true;
  });
  const waiting = () => Date.now() - told < 12_000;
  await n.start();
  try {
    const here = () => n.peers().some((p) => p.dev === founder);
    // the founder at the invite's addresses, through its relay, or on the local network (discovery), within `ms`
    const reach = async (ms: number) => {
      const until = Date.now() + ms;
      // 5.4.1: each address gets what is left of the budget (10 s at most), the handshake included; 5.5: staggered
      await dialStaggered(x.addrs, (h, p, ms) => n.connect(h, p, ms), { done: here, until, gapMs: 500 });
      if (!here() && x.relay && Date.now() < until) await relayDial(n, x.relay.host, x.relay.port, relayRoom(g.dev, founder, ""), Math.max(1000, until - Date.now()), x.relay.token ? { token: x.relay.token } : {});
      while (!here() && Date.now() < until) await new Promise((res) => setTimeout(res, 100));
    };
    await reach(deadline - Date.now());
    if (!here()) throw new HromadaError("gone", "the founder could not be reached");
    const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
    const extraSeeds = Array.from({ length: MESH_SLOTS - 1 }, () => ed25519.utils.randomSecretKey());
    const asked = memberName(o.name, os.hostname());
    // 5.4: if the connection drops between the request and the answer, reach the founder again and ask again with the
    // same key - the founder gives the same answer to the same guest and key for a minute
    // 5.4.1: within what is left of timeoutMs (15 s at most)
    const left = () => { const ms = deadline - Date.now(); if (ms <= 0) throw new HromadaError("timeout", "joining took longer than timeoutMs"); return ms; };
    const ask1 = () => n.call(founder, "pvm-enroll", { dev, name: asked, more: extraSeeds.map((x) => b64url(ed25519.getPublicKey(x))) }, { timeoutMs: Math.min(15_000, left()) });
    // 5.7.2: no answer yet while the founder says to wait: ask again (it is the same request, answered once)
    const ask = async (): Promise<unknown> => { for (;;) { try { return await ask1(); } catch (e) { if ((e as { code?: string }).code === "timeout" && waiting() && Date.now() < ceiling) continue; throw e; } } };
    let r: Record<string, unknown>;
    try { r = (await ask()) as Record<string, unknown>; } catch (e) {
      if ((e as { code?: string }).code !== "gone") throw e;
      await reach(Math.min(20_000, left()));
      if (!here()) throw e;
      r = (await ask()) as Record<string, unknown>;
    }
    if (!isObj(r) || typeof r.cred !== "string" || typeof r.csig !== "string" || typeof r.mesh !== "string" || typeof r.secret !== "string") throw new HromadaError("refused", "the founder's answer is not a credential");
    // 5.0: the name the founder gave (it differs when another member had the one asked for); the credential holds it
    const name = typeof r.name === "string" && r.name ? memberName(r.name, asked) : asked;
    const st: MeshState = {
      v: 1, mesh: r.mesh, secret: r.secret, issuers: [b64url(x.issuer)], founder, devSeed: b64url(devSeed), cred: r.cred, csig: r.csig, name,
      ...(typeof r.role === "string" && r.role ? { role: r.role } : {}),
      ...(r.hide === true ? { hide: true } : {}),
      caps: cleanCaps(o.caps), addrs: x.addrs.length ? { [founder]: x.addrs } : {}, known: { [founder]: cleanName(r.founderName, "") }, invites: [], revoked: [],
    };
    const more = Array.isArray(r.more) ? r.more : [];
    st.slots = extraSeeds.map((sd, i) => ({ sd, c: more[i] as { cred?: unknown; csig?: unknown } | undefined })).filter((x) => typeof x.c?.cred === "string" && typeof x.c?.csig === "string").map((x) => ({ devSeed: b64url(x.sd), cred: x.c!.cred as string, csig: x.c!.csig as string }));
    save(o.dir, st);
  } finally { await n.stop(); }
  return Mesh.open(o);
}
