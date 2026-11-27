// Stage 1 of docs/PLAN-P2P.md (owner, 2026-11-27): computers on one local network help each other directly, with no
// hub and no server. A computer announces itself on the local network; another connects to it over TCP; both prove who
// they are with the credential an issuer signed for them and the device key that credential names; everything after
// that is encrypted. The creator of a crawl sends tasks; the helper streams each page back as soon as it has it.
//
// Addresses (the owner: "hide the IPs, make them hard to find"): a peer's address lives in its socket and nowhere else.
// Peers are known by device id; no event, error, status or log line this module produces carries an address.
import dgram from "node:dgram";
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
const HANDSHAKE_MS = 10_000;
const TAG = "pv-lan/1";
export let PING_MS = 15_000;
export let PEER_SILENT_MS = 45_000;
/** Tests shorten the heartbeat. */
export function lanTimings(t: { pingMs?: number; silentMs?: number }) { if (t.pingMs) PING_MS = t.pingMs; if (t.silentMs) PEER_SILENT_MS = t.silentMs; }

/** This computer's credential exactly as issued, the issuer's signature, and the device's Ed25519 seed. */
export interface LanSelf { cred: string; csig: string; devSeed: Uint8Array }
/** A verified peer, as the rest of the add-on knows it: never by address. */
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
  onPages?: (peer: PeerInfo, crawlId: number, recs: unknown[]) => Promise<boolean>;
  onPagesAck?: (peer: PeerInfo, crawlId: number, batch: number, ok: boolean) => void;
  onPeers?: (peers: PeerInfo[]) => void;
}

/** Why a connection was refused or ended: codes only, never an address. */
export type LanCode = "bad_hello" | "bad_cred" | "bad_csig" | "expired" | "bad_proof" | "self" | "duplicate" | "timeout" | "closed" | "too_large" | "bad_frame";

// ---------- credentials ----------

export function checkPeerCred(cred: string, csig: string, issuers: Uint8Array[], now: number): { peer: PeerInfo; devPub: Uint8Array } | { code: LanCode } {
  let bytes: Uint8Array, sig: Uint8Array;
  try { bytes = fromB64url(cred); sig = fromB64url(csig); } catch { return { code: "bad_cred" }; }
  if (bytes.length > 8192) return { code: "bad_cred" };
  let c: any;
  try { c = JSON.parse(fromUtf8(bytes)); } catch { return { code: "bad_cred" }; }
  if (!c || c.v !== 2 || typeof c.owner !== "string" || !/^[0-9a-f]{32}$/.test(c.owner) || typeof c.dev !== "string" || typeof c.exp !== "number") return { code: "bad_cred" };
  let devPub: Uint8Array;
  try { devPub = fromB64url(c.dev); } catch { return { code: "bad_cred" }; }
  if (devPub.length !== 32) return { code: "bad_cred" };
  if (!issuers.some((pub) => { try { return ed25519.verify(sig, bytes, pub); } catch { return false; } })) return { code: "bad_csig" };
  const exp = c.exp < 1e11 ? c.exp * 1000 : c.exp;
  if (exp <= now) return { code: "expired" };
  return { peer: { dev: b64url(devPub), owner: c.owner, name: typeof c.name === "string" ? c.name.slice(0, 80) : "", ...(c.anon === true ? { anon: true } : {}) }, devPub };
}
const devOf = (s: LanSelf): string => { try { return JSON.parse(fromUtf8(fromB64url(s.cred))).dev ?? ""; } catch { return ""; } };

// ---------- one connection ----------

/** What a connection needs of its transport: a TCP socket and a Hyperswarm stream both are one. */
export interface Wire {
  write(b: Uint8Array): unknown;
  destroy(): unknown;
  on(ev: "data", f: (d: Buffer) => void): unknown;
  on(ev: "close" | "error", f: (e?: unknown) => void): unknown;
  setNoDelay?(v: boolean): unknown;
}

/** Stage 3: a running crawl's state, held by its helpers so they carry it on when its computer goes (docs/PLAN-P2P.md). */
export interface CrawlCopy { crawlId: number; origin: string; queue: { url: string; depth: number }[]; done: string[]; remaining: number; maxRps: number; at: number }

type Msg = { t: "hi"; caps?: string[] } | { t: "pagesZ"; crawlId: number; batch: number; codec: number; z: string } | { t: "ping" } | { t: "keep"; copy: CrawlCopy } | { t: "unkeep"; crawlId: number } | { t: "pages"; crawlId: number; batch: number; recs: unknown[] } | { t: "pagesAck"; crawlId: number; batch: number; ok: boolean } | { t: "task"; task: LanTask } | { t: "page"; id: string; rec: unknown } | { t: "end"; id: string; n: number; code?: string } | { t: "cancel"; id: string };

class Conn {
  peer: PeerInfo | null = null;
  /** What the other side said it decodes (0.4.21). */
  caps: string[] = [];
  near = false;
  private buf: Uint8Array = new Uint8Array(0);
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

  constructor(private sock: Wire, private me: LanSelf, private issuers: Uint8Array[], private now: () => number, private codec: BlockCodec | null = null) {
    sock.setNoDelay?.(true);
    this.hsTimer = setTimeout(() => this.end("timeout"), HANDSHAKE_MS);
    sock.on("data", (d) => this.data(new Uint8Array(d.buffer, d.byteOffset, d.byteLength)));
    sock.on("close", () => this.end("closed"));
    sock.on("error", () => this.end("closed")); // the error names the address: it is not passed on
    this.frame(utf8(JSON.stringify({ p: "pv-lan", v: LAN_PROTO, cred: me.cred, csig: me.csig, eph: b64url(this.ephPub), ch: b64url(this.ch) })));
  }

  private frame(payload: Uint8Array) {
    if (this.ended) return;
    const head = new Uint8Array(4);
    new DataView(head.buffer).setUint32(0, payload.length);
    this.sock.write(concat(head, payload));
  }
  private nonce(n: bigint): Uint8Array { const b = new Uint8Array(24); new DataView(b.buffer).setBigUint64(16, n); return b; }

  send(m: Msg) {
    if (!this.sendKey || this.ended) return;
    this.frame(xchacha20poly1305(this.sendKey, this.nonce(this.sendN++)).encrypt(utf8(JSON.stringify(m))));
  }

  private data(d: Uint8Array) {
    this.buf = this.buf.length ? concat(this.buf, d) : d;
    while (this.buf.length >= 4 && !this.ended) {
      const len = new DataView(this.buf.buffer, this.buf.byteOffset, 4).getUint32(0);
      if (len > MAX_FRAME) return this.end("too_large");
      if (this.buf.length < 4 + len) return;
      const f = this.buf.slice(4, 4 + len);
      this.buf = this.buf.slice(4 + len);
      this.handle(f);
    }
  }

  private handle(f: Uint8Array) {
    if (!this.peerHello) return this.hello(f);
    if (!this.proved) return this.proof(f);
    let m: Msg;
    try { m = JSON.parse(fromUtf8(xchacha20poly1305(this.recvKey!, this.nonce(this.recvN++)).decrypt(f))); } catch { return this.end("bad_frame"); }
    this.lastRx = Date.now();
    if (m.t === "ping") return;
    if (!this.ready) {
      if (m.t !== "hi") return this.end("bad_frame");
      this.ready = true;
      // 0.4.21: what the other side can decode (compressed page blocks); an older version says nothing and gets plain records
      this.caps = Array.isArray(m.caps) ? m.caps.filter((x) => typeof x === "string").slice(0, 16) : [];
      clearTimeout(this.hsTimer);
      this.beat = setInterval(() => { if (Date.now() - this.lastRx > PEER_SILENT_MS) this.end("timeout"); else this.send({ t: "ping" }); }, PING_MS);
      this.peer = { ...this.peerHello!.peer, near: this.near };
      return this.onReady(this);
    }
    this.onMsg(this, m);
  }

  private hello(f: Uint8Array) {
    let h: any;
    try { h = JSON.parse(fromUtf8(f)); } catch { return this.end("bad_hello"); }
    if (!h || h.p !== "pv-lan" || h.v !== LAN_PROTO || typeof h.cred !== "string" || typeof h.csig !== "string" || typeof h.eph !== "string" || typeof h.ch !== "string") return this.end("bad_hello");
    const r = checkPeerCred(h.cred, h.csig, this.issuers, this.now());
    if ("code" in r) return this.end(r.code);
    let eph: Uint8Array, ch: Uint8Array;
    try { eph = fromB64url(h.eph); ch = fromB64url(h.ch); } catch { return this.end("bad_hello"); }
    if (eph.length !== 32 || ch.length !== 32) return this.end("bad_hello");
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
    const keys = hkdf(sha256, shared, sha256(concat(lo, hi)), utf8(TAG + " keys"), 64);
    const mineFirst = lo === this.ephPub;
    this.sendKey = mineFirst ? keys.slice(0, 32) : keys.slice(32);
    this.recvKey = mineFirst ? keys.slice(32) : keys.slice(0, 32);
    this.proved = true;
    // the last step: each side says so in the encrypted channel, so neither treats as open a connection the other refused
    this.send({ t: "hi", caps: [...(this.codec?.caps ?? [])] });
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

interface Running { conn: Conn; onPage: (rec: unknown) => void; resolve: (e: TaskEnd) => void; n: number }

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
    let a: any; try { a = JSON.parse(msg.toString()); } catch { return; }
    const me = this.o.self();
    if (!me || !a || a.p !== "pv-lan" || a.v !== LAN_PROTO || typeof a.d !== "string" || !Number.isInteger(a.port)) return;
    const mine = devOf(me);
    if (a.d === mine || this.byDev.has(a.d) || this.dialing.has(a.d) || !(mine < a.d)) return;
    this.dialing.add(a.d);
    this.connect(host, a.port).finally(() => this.dialing.delete(a.d));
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
    const c = new Conn(s, me, this.o.issuers, this.now, this.o.blocks ?? null);
    c.near = near;
    this.conns.add(c);
    c.onReady = (x) => {
      const dev = x.peer!.dev;
      if (this.byDev.get(dev)?.open) return x.end("duplicate");
      this.byDev.set(dev, x);
      this.o.onPeers?.(this.peers());
    };
    c.onMsg = (x, m) => this.msg(x, m);
    c.onEnd = (x, code) => {
      this.conns.delete(x);
      if (code !== "closed" && code !== "duplicate") { this.refused.push(code); if (this.refused.length > 20) this.refused.shift(); }
      if (x.peer && this.byDev.get(x.peer.dev) === x) { this.byDev.delete(x.peer.dev); this.o.onPeers?.(this.peers()); }
      // the creator's side: a task out with this helper ends now, so its addresses go back at once
      for (const [id, r] of this.running) if (r.conn === x) { this.running.delete(id); r.resolve({ n: r.n, code: "gone" }); }
      for (const [id, a] of this.serving) if (id.startsWith(x.peer?.dev + "|")) { a.abort(); this.serving.delete(id); }
    };
    return c;
  }

  private msg(c: Conn, m: Msg) {
    if (m.t === "unkeep") { if (Number.isInteger(m.crawlId)) this.o.onUnkeep?.(c.peer!, m.crawlId); return; }
    if (m.t === "keep") { if (m.copy && Array.isArray(m.copy.queue) && Array.isArray(m.copy.done)) this.o.onKeep?.(c.peer!, m.copy); return; }
    if (m.t === "pagesZ") {
      let recs: unknown[] = [];
      try { if (typeof m.z === "string" && m.z.length < 48 * 1024 * 1024) recs = this.o.blocks ? this.o.blocks.decode({ codec: Number(m.codec), payload: Buffer.from(m.z, "base64") }) : []; } catch { recs = []; }
      if (!recs.length) { c.send({ t: "pagesAck", crawlId: m.crawlId, batch: m.batch, ok: false }); return; }
      m = { t: "pages", crawlId: m.crawlId, batch: m.batch, recs };
    }
    if (m.t === "pages") { const p = this.o.onPages ? this.o.onPages(c.peer!, Number(m.crawlId), Array.isArray(m.recs) ? m.recs : []) : Promise.resolve(false); void p.catch(() => false).then((ok) => c.send({ t: "pagesAck", crawlId: m.crawlId, batch: m.batch, ok })); return; }
    if (m.t === "pagesAck") { this.o.onPagesAck?.(c.peer!, Number(m.crawlId), Number(m.batch), !!m.ok); return; }
    if (m.t === "page") { const r = this.running.get(m.id); if (r && r.conn === c) { r.n++; r.onPage(m.rec); } return; }
    if (m.t === "end") { const r = this.running.get(m.id); if (r && r.conn === c) { this.running.delete(m.id); r.resolve({ n: m.n, code: m.code }); } return; }
    if (m.t === "cancel") { const k = c.peer!.dev + "|" + m.id; this.serving.get(k)?.abort(); this.serving.delete(k); return; }
    if (m.t === "task") {
      const t = m.task;
      if (!t || typeof t.id !== "string" || !Array.isArray(t.urls) || !this.o.onTask) return c.send({ t: "end", id: String(t?.id ?? ""), n: 0, code: "refused" });
      const k = c.peer!.dev + "|" + t.id, ac = new AbortController();
      this.serving.set(k, ac);
      let n = 0;
      this.o.onTask(c.peer!, t, (rec) => { if (!ac.signal.aborted) { n++; c.send({ t: "page", id: t.id, rec }); } }, ac.signal)
        .then(() => c.send({ t: "end", id: t.id, n }), (e) => c.send({ t: "end", id: t.id, n, code: /busy/.test(String(e?.detail ?? e?.message ?? "")) ? "busy" : "failed" }))
        .finally(() => this.serving.delete(k));
    }
  }

  peers(): PeerInfo[] { return [...this.byDev.values()].filter((c) => c.open).map((c) => ({ ...c.peer! })); }

  /** Sends a task to a connected helper; `onPage` gets each page as it comes; resolves when the helper ends it or goes. */
  runTask(dev: string, task: LanTask, onPage: (rec: unknown) => void): Promise<TaskEnd> {
    const c = this.byDev.get(dev);
    if (!c || !c.open) return Promise.resolve({ n: 0, code: "gone" });
    return new Promise((resolve) => {
      this.running.set(task.id, { conn: c, onPage, resolve, n: 0 });
      c.send({ t: "task", task });
    });
  }
  cancel(dev: string, id: string) { this.byDev.get(dev)?.send({ t: "cancel", id }); }
  /** 0.4.19: stops waiting for a task (the helper is told to cancel it); its runTask resolves now as `stalled`. */
  abandon(dev: string, id: string) { const r = this.running.get(id); if (!r) return; this.running.delete(id); this.cancel(dev, id); r.resolve({ n: r.n, code: "stalled" }); }
  /** Stage 3: sends a crawl's copy, or a batch of pages kept for it, to a connected computer. */
  sendUnkeep(dev: string, crawlId: number): boolean { const c = this.byDev.get(dev); if (!c || !c.open) return false; c.send({ t: "unkeep", crawlId }); return true; }
  sendKeep(dev: string, copy: CrawlCopy): boolean { const c = this.byDev.get(dev); if (!c || !c.open) return false; c.send({ t: "keep", copy }); return true; }
  /** 0.4.21: a compressed block as it is kept, to a peer that decodes it (see codecFor); false when it cannot be sent. */
  sendBlock(dev: string, crawlId: number, batch: number, b: Block): boolean { const c = this.byDev.get(dev); if (!c || !c.open) return false; c.send({ t: "pagesZ", crawlId, batch, codec: b.codec, z: b.payload.toString("base64") }); return true; }
  capsOf(dev: string): string[] { return this.byDev.get(dev)?.caps ?? []; }
  sendPages(dev: string, crawlId: number, batch: number, recs: unknown[]): boolean { const c = this.byDev.get(dev); if (!c || !c.open) return false; c.send({ t: "pages", crawlId, batch, recs }); return true; }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    for (const c of this.conns) c.end("closed");
    this.udp?.close(); this.udp = null;
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
    this.server = null;
  }
}
