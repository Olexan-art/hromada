// hromada: the core node - discovery on the local network, connections from any transport, limits, an application's own
// message types, files, statistics. An application's protocol is a layer on top of it (a subclass that registers its own
// message types, or handle/sendMsg).
//
// Addresses: a peer's address lives in its socket and nowhere else. Peers are known by device id; no event, error,
// status, statistic or log line this module produces carries an address.
import dgram from "node:dgram";
import os from "node:os";
import { createHmac } from "node:crypto";
import net from "node:net";
import { CORE_CHECKS, isObj, isU32, safely } from "./checks.js";
import { devOf } from "./cred.js";
import { Conn, type Msg, type Wire } from "./conn.js";
import { pskTag } from "./noise.js";
import { FileService } from "./files.js";
import { SwarmFiles, type FileManifest, type SwarmFetchResult } from "./swarmfile.js";
import { type PvStream, Streams } from "./stream.js";
import { HromadaError, LAN_DISCOVERY_PORT, LAN_PROTO, LINK_RANK, PROTO_CAPS, timingsOf, type Block, type FileResult, type LanCode, type LanOptions, type LanStats, type LinkType, type PeerInfo } from "./proto.js";

/** 5.6.1: how long a duplicate connection stays for what is in flight on it (see retire). */
const RETIRE_MS = 500, RETIRE_MAX_MS = 10_000;
/** 5.8: how old a connection must be for another address to mean that the peer moved. Two peers that dial each other at
 * once see different addresses too (two network adapters, a NAT, IPv4 and IPv6): each side then kept another of the two
 * connections, and both ended. */
const MOVED_AGE_MS = 5000;

/** 5.0: one connected peer as a panel shows it: how it is reached and what went through the connection. Never an address. */
export interface PeerLink { dev: string; name: string; link: LinkType; near: boolean; since: number; bytesIn: number; bytesOut: number; streams: number; proto: string[] }

type Handler = { check: (m: Record<string, unknown>) => boolean; on: (peer: PeerInfo, m: Record<string, unknown>, c: Conn) => void; layer: boolean };

export class PeerNode {
  private server: net.Server | null = null;
  private udp: dgram.Socket | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  protected conns = new Set<Conn>();
  protected byDev = new Map<string, Conn>();
  /** 5.7.1: the local address each connection went out of (a TCP socket's), to drop it when that address is gone. */
  private localOf = new WeakMap<Conn, string>();
  /** 5.7.1: the address of the other end of each connection (a TCP socket's), to see a peer come back from elsewhere. */
  private remoteOf = new WeakMap<Conn, string>();
  private dialing = new Set<string>();
  /** Connections not yet open, by the address they came from (kept here only, to cap them; never reported). */
  private pendingBy = new Map<string, number>();
  port = 0;
  /** The last refusals, by code, for the panel and the tests: never with an address. */
  refused: LanCode[] = [];
  private totals = { rxFrames: 0, rxBytes: 0, txFrames: 0, txBytes: 0, rekeys: 0, slowed: 0 };
  private opened = { current: 0, legacy: 0 };
  private refusedBy: Partial<Record<LanCode, number>> = {};
  protected now: () => number;
  private files: FileService;
  private handlers = new Map<string, Handler>();

  private swarm = new SwarmFiles((dev) => this.connOf(dev));
  private streams = new Streams((dev) => this.connOf(dev), () => { const me = this.o.self(); return me ? devOf(me) : ""; });
  /** 4.0 (mf1): serves a file's chunks to peers that ask (all, or only `have` of a partial file). */
  share(m: FileManifest, path: string, have?: Iterable<number>) { this.swarm.share(m, path, have); }
  unshare(sha256: string) { this.swarm.unshare(sha256); }
  /** 4.0 (mf1): one file from several connected peers at once, every chunk checked against the signed manifest. */
  fetchFile(m: FileManifest, dest: string, peers: string[], o?: { window?: number; timeoutMs?: number }): Promise<SwarmFetchResult> { return this.swarm.fetch(m, dest, peers, o); }
  /** 4.0 (st1): a binary stream to a connected peer, of a kind its `onStream` accepts. */
  openStream(dev: string, kind: string): PvStream { return this.streams.open(dev, kind); }
  /** 4.0 (st1): accepts streams of a kind; the handler gets each one as it opens. */
  onStream(kind: string, handler: (peer: PeerInfo, s: PvStream) => void) { this.streams.accept(kind, handler); }
  constructor(protected o: LanOptions) {
    this.files = new FileService(o, (dev) => this.byDev.get(dev));
    this.now = o.now ?? Date.now;
  }

  /**
   * 3.4: an application's own message type - the layer above hromada. `check` decides whether a message's body fits (a
   * body that does not ends the connection, as for the library's own types); `on` gets the ones that fit. A peer that has no
   * handler for the type ignores it, so a new type never breaks an older peer. Names: lower case, digits and dashes;
   * prefix them with your application's (for instance "myapp-"). The library's own types, and types already taken, cannot be.
   */
  handle(type: string, check: (m: Record<string, unknown>) => boolean, on: (peer: PeerInfo, m: Record<string, unknown>) => void) {
    if (!/^[a-z][a-z0-9-]{1,40}$/.test(type)) throw new HromadaError("bad_type", `message type ${type}: lower case letters, digits and dashes`);
    this.register(type, check, (p, m) => on(p, m), false);
  }
  /** For a layer built into a subclass: its handler also gets the connection. */
  protected register(type: string, check: Handler["check"], on: Handler["on"], layer = true) {
    if (Object.hasOwn(CORE_CHECKS, type) || this.handlers.has(type)) throw new HromadaError("taken", `message type ${type} is the library's own or taken`);
    this.handlers.set(type, { check, on, layer });
  }
  /** 3.4: sends an application message (see handle) to a connected peer; false when the peer is not connected. */
  sendMsg(dev: string, type: string, body: Record<string, unknown> = {}): boolean {
    if (Object.hasOwn(CORE_CHECKS, type) || this.handlers.get(type)?.layer) throw new HromadaError("taken", `message type ${type} is the library's own: use its own method`);
    const c = this.byDev.get(dev); if (!c?.open) return false;
    c.send({ ...body, t: type } as unknown as Msg); return true;
  }

  async start(): Promise<void> {
    this.alive = true; this.stopped = false;
    this.server = net.createServer((s) => this.adopt(s, isLocalAddress(s.remoteAddress ?? ""), s.remoteAddress ?? "", "direct"));
    const srv = this.server, want = this.o.listenPort ?? 0;
    await new Promise<void>((r) => { const busy = () => srv.listen(0, () => r()); srv.once("error", busy); srv.listen(want, () => { srv.off("error", busy); r(); }); });
    srv.on("error", () => {}); // 5.8: one connection that could not be taken (out of handles) must not end the program
    this.port = (this.server.address() as net.AddressInfo).port;
    const dport = this.o.discoveryPort ?? LAN_DISCOVERY_PORT;
    if (dport) await this.startDiscovery(dport);
  }

  /**
   * 5.0: LAN discovery on `port` (announcements every 3 s, peers heard are dialled), for a node started without it
   * (`discoveryPort: 0`) - for instance once a relayed connection is up. Does nothing when discovery already runs.
   */
  async startDiscovery(port: number = LAN_DISCOVERY_PORT): Promise<void> {
    if (this.udp || !this.alive || !port) return;
    const dport = port;
    {
      const u = dgram.createSocket({ type: "udp4", reuseAddr: true });
      this.udp = u;
      u.on("error", () => {}); // a busy port or no network: this computer simply is not found this way
      u.on("message", (msg, rinfo) => this.heard(msg, rinfo.address));
      // 5.8: a port that cannot be had (Windows keeps ranges of them for Hyper-V and WSL) or a stop() meanwhile: no
      // discovery, and start() goes on - it waited for ever for a bind that had failed
      const bound = await new Promise<boolean>((r) => {
        u.once("error", () => r(false));
        u.once("close", () => r(false));
        u.bind(dport, () => { try { u.setBroadcast(true); } catch { /* no broadcast here */ } r(true); });
      });
      if (!bound || this.udp !== u) {
        if (this.udp === u) this.udp = null;
        try { u.close(); } catch { /* closed already */ }
        return;
      }
      const announce = () => {
        const me = this.o.self(); if (!me) return;
        const m = Buffer.from(JSON.stringify({ p: "pv-lan", v: LAN_PROTO, d: this.beaconOf(devOf(me)), port: this.port }));
        // 4.1: to every real IPv4 subnet's broadcast address as well (with a VPN, Docker or WSL up, 255.255.255.255 often
        // leaves through a virtual adapter and two laptops on one Wi-Fi never hear each other)
        for (const to of this.o.broadcastTo ? [this.o.broadcastTo] : broadcastAddresses()) u.send(m, dport, to, () => {});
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
    // 3.7: a port that is a port, and at most 16 dials at once (an announcement is unauthenticated: anyone can send one)
    if (!me || a.p !== "pv-lan" || a.v !== LAN_PROTO || typeof a.d !== "string" || a.d.length > 64 || !Number.isInteger(a.port) || (a.port as number) < 1 || (a.port as number) > 65535 || this.dialing.size >= 16) return;
    const mine = this.beaconOf(devOf(me));
    if (a.d === mine || this.dialing.has(a.d) || !(mine < a.d)) return;
    // 5.0: a peer already connected directly is not dialled again; one connected only through a relay or the DHT is
    // (the direct connection then takes the other's place, see onReady). With a private beacon the token is matched
    // against the connected peers' tokens (the same key on both sides: hromada/mesh uses the mesh's secret); before,
    // a member was dialled again at every announcement, three seconds apart, and each dial ended as a duplicate.
    const known = this.byDev.get(a.d) ?? [...this.byDev.values()].find((c) => c.open && c.peer && this.beaconOf(c.peer.dev) === a.d);
    if (known?.open && known.link === "direct") return;
    const d = a.d as string, port = a.port as number;
    this.dialing.add(d);
    this.connect(host, port).finally(() => this.dialing.delete(d));
  }

  /** Connects to a computer by address (discovery and tests): resolves with the peer once both sides have proved themselves. */
  connect(host: string, port: number, /** 5.4.1: the whole dial, the handshake included, at most this long (else 10 s to connect, then the handshake's own limit) */ timeoutMs?: number): Promise<PeerInfo | null> {
    return new Promise((resolve) => {
      if (this.stopped) return resolve(null);
      let s: net.Socket;
      try { s = net.connect({ host, port }); } catch { return resolve(null); }
      // 3.7: a dial that hangs gives up after 10 s
      const t = setTimeout(() => { s.destroy(); resolve(null); }, timeoutMs ?? 10_000);
      s.once("error", () => { clearTimeout(t); resolve(null); });
      s.once("connect", () => {
        if (timeoutMs === undefined) clearTimeout(t); // with a limit, it holds through the handshake (a socket that takes TCP and says nothing)
        const c = this.adopt(s, isLocalAddress(host), "", "direct"); if (!c) { clearTimeout(t); return resolve(null); }
        const ready = c.onReady; c.onReady = (x) => { ready(x); clearTimeout(t); if (x.peer && this.o.reconnect && this.alive) this.remember(x.peer.dev, host, port); resolve(x.peer); };
        const end = c.onEnd; c.onEnd = (x, code) => { end(x, code); clearTimeout(t); resolve(null); };
      });
    });
  }

  private refuse(code: LanCode) { this.refused.push(code); if (this.refused.length > 20) this.refused.shift(); this.refusedBy[code] = (this.refusedBy[code] ?? 0) + 1; }

  /**
   * A connection from any transport (the local network, Hyperswarm): the same handshake runs over it. 3.6: at most
   * `limits.maxPending` connections may be unproved at once (32), and `limits.perAddress` from one address (4) when the
   * transport gives one; more are closed at once (`too_many`).
   */
  adopt(s: Wire, near = false, from = "", link: LinkType = near ? "direct" : "other"): Conn | null {
    const me = this.o.self();
    // 5.0: nothing is adopted once the node has stopped - a dial that finished after stop() left a live, proved connection
    // on a stopped node (pinging, and serving its methods and streams) for as long as the process ran
    if (!me || this.stopped) { s.destroy(); return null; }
    const L = this.o.limits ?? {};
    let pending = 0; for (const c of this.conns) if (!c.open) pending++;
    if (pending >= (L.maxPending ?? 32) || (from && (this.pendingBy.get(from) ?? 0) >= (L.perAddress ?? 4))) { s.destroy(); this.refuse("too_many"); return null; }
    if (from) this.pendingBy.set(from, (this.pendingBy.get(from) ?? 0) + 1);
    let counted = !!from;
    const release = () => { if (!counted) return; counted = false; const n = (this.pendingBy.get(from) ?? 1) - 1; if (n > 0) this.pendingBy.set(from, n); else this.pendingBy.delete(from); };
    // 5.1 (hs3): said only by a node that has a pre-shared key
    const psk = this.o.psk, mine = psk ? [...(this.o.protocol ?? PROTO_CAPS), "hs3"] : (this.o.protocol ?? PROTO_CAPS);
    const c = new Conn(s, me, this.o.issuers, this.now, this.o.blocks ?? null, mine, this.o.requireProto ?? [], timingsOf(this.o.timings),
      { custom: (t) => this.handlers.get(t)?.check, maxFrame: L.maxFrame, msgsPerSec: L.msgsPerSec, burst: L.burst, privateHello: this.o.privateHello, isRevoked: this.o.isRevoked,
        ...(psk ? { psk: { mine: safely(() => psk.mine(), null), lookup: (tag, ch) => safely(() => psk.keys(), [] as readonly Uint8Array[]).find((k) => pskTag(k, ch) === tag) ?? null, required: !!psk.required } } : {}) });
    c.near = near; c.link = link;
    const local = (s as { localAddress?: string }).localAddress;
    if (typeof local === "string") this.localOf.set(c, local.replace(/^::ffff:/, ""));
    const remote = (s as { remoteAddress?: string }).remoteAddress;
    if (typeof remote === "string") this.remoteOf.set(c, remote.replace(/^::ffff:/, ""));
    this.conns.add(c);
    c.onReady = (x) => {
      release();
      x.openedAt = Date.now();
      const dev = x.peer!.dev;
      const old = this.byDev.get(dev);
      if (old?.open) {
        // 3.7: two connections to one peer (both dialled at once): both sides keep the one with the smaller tie key, so
        // they never each close a different one and lose both. 5.0 (lk1 on both): first the better link - a direct
        // connection takes a relayed one's place - which both sides see alike, as both ends of a connection are one kind
        const ranked = old.proto.includes("lk1") && x.proto.includes("lk1") && LINK_RANK[old.link] !== LINK_RANK[x.link];
        // 5.7.1: an old connection silent for over two pings is dead (the peer changed network and dialled again): the new
        // one takes its place whatever the tie says - kept, the dead one would hold the peer until its silence ran out
        const dead = old.silentMs > 2 * old.pingMs + 1000;
        // and one that comes from another address than the old one (the peer moved: another network, another router)
        // takes the place at once - unless it is a worse kind of link (a relay for a direct one), which waits for the old
        // one to be dead
        const was = this.remoteOf.get(old), now = this.remoteOf.get(x);
        const moved = Date.now() - old.openedAt > MOVED_AGE_MS && !!was && !!now && was !== now && !(ranked && LINK_RANK[old.link] > LINK_RANK[x.link]);
        if (!dead && !moved && (ranked ? LINK_RANK[old.link] > LINK_RANK[x.link] : old.tieKey <= x.tieKey)) return this.retire(x);
        // 4.3: the new one takes its place before the old one ends - ended first, the peer looked gone for a moment: its
        // calls were rejected `gone`, onPeers said it had left, and a reconnecting node dialled again (one more duplicate)
        this.byDev.set(dev, x); this.retire(old);
      }
      this.byDev.set(dev, x);
      if (x.proto.includes("kdf2")) this.opened.current++; else this.opened.legacy++;
      safely(() => this.o.onPeers?.(this.peers()), undefined);
    };
    c.onMsg = (x, m) => this.msg(x, m);
    // 5.0: a restricted peer's binary frames (blocks, file chunks, shared-file chunks, stream data) are dropped as its
    // JSON messages are - a layer's blockFrame would otherwise take them
    c.onBlock = (x, tag, seq, b) => { if (!this.restricted(x)) this.blockFrame(x, tag, seq, b); };
    c.onFileChunk = (x, id, i, data) => { if (!this.restricted(x)) this.files.chunk(x, id, i, data); };
    c.onBinary = (x, type, pt) => {
      if (pt.length < 6 || this.restricted(x)) return;
      const id = new DataView(pt.buffer, pt.byteOffset, 6).getUint32(2);
      if (type === 3 && x.proto.includes("mf1")) this.swarm.data(x, id, pt.subarray(6));
      else if (type === 4 && x.proto.includes("st1")) this.streams.data(x, id, pt.subarray(6));
    };
    c.onEnd = (x, code) => {
      release();
      this.conns.delete(x);
      if (code !== "closed" && code !== "duplicate") this.refuse(code);
      for (const k of Object.keys(this.totals) as Array<keyof typeof this.totals>) this.totals[k] += x.stat[k];
      this.retiring.delete(x);
      if (x.peer && this.byDev.get(x.peer.dev) === x) {
        this.byDev.delete(x.peer.dev);
        // 5.6.1: the one kept ended while a duplicate was still being retired: that one is open, so it takes the place back
        const back = [...this.retiring].find((r) => r.open && r.peer?.dev === x.peer!.dev);
        if (back) { this.retiring.delete(back); this.byDev.set(x.peer.dev, back); }
        else safely(() => this.o.onPeers?.(this.peers()), undefined);
      }
      const gone = !!x.peer && !this.byDev.has(x.peer.dev);
      this.files.connEnded(x, gone);
      this.swarm.connEnded(x); this.streams.connEnded(x);
      // 4.3: the calls that went over this connection (not only when the peer is gone: one that replaced a duplicate never
      // carries their answers, and they waited out their timeout)
      for (const [k, cx] of this.callOn) if (cx === x) { this.callOn.delete(k); const w = this.calls.get(k); if (w) { this.calls.delete(k); w(null); } }
      if (gone && x.peer) { this.redialLater(x.peer.dev); for (const f of this.goneListeners) safely(() => f(x.peer!.dev), undefined); }
      this.connEnded(x, gone);
    };
    return c;
  }

  /**
   * 5.6.1: a duplicate (two connections to one peer, see onReady) is retired, not ended at once. New calls already go over
   * the one kept; calls on this one in either direction finish first - ended at once, the calls in flight on it were
   * rejected `gone` while the peer was still there (both ends dial at once, one starts a call on the connection that loses
   * the tie). It ends once nothing is in flight and RETIRE_MS has passed (a request already on its way lands), or at
   * RETIRE_MAX_MS whatever is left. Both sides retire the same connection; nothing on the wire changes.
   */
  private readonly retiring = new Set<Conn>();
  private readonly serving = new Map<Conn, number>();
  private retire(x: Conn) {
    this.retiring.add(x);
    const t0 = Date.now();
    let lastBusy = t0;
    const check = () => {
      if (!x.open || !this.retiring.has(x)) return;
      // 5.8: a stream or a file runs to its end on the connection it began on, for as long as that one is alive: cut
      // after half a second, a stream looked finished to its reader and a file failed, with the peer connected all along
      const work = x.silentMs < 2 * x.pingMs + 1000 && (this.streams.uses(x) || this.files.uses(x) || this.swarm.uses(x) || this.connBusy(x));
      const busy = work || (this.serving.get(x) ?? 0) > 0 || [...this.callOn.values()].includes(x);
      // 5.8: half a second of nothing after the last work, not after the start: the end of a stream (its last bytes,
      // its close) was still on its way when the side that wrote it ended the connection, and the reader saw a cut
      if (busy) lastBusy = Date.now();
      if ((!busy && Date.now() - lastBusy >= RETIRE_MS) || (!work && Date.now() - t0 >= RETIRE_MAX_MS) || this.stopped) x.end("duplicate");
      else setTimeout(check, 50).unref?.();
    };
    setTimeout(check, RETIRE_MS).unref?.();
  }

  /** 5.8, for a layer: whether work of its own runs on this connection (a duplicate being retired waits for it). */
  protected connBusy(_c: Conn): boolean { return false; }
  /** For a layer: a connection ended (`peerGone`: no other connection to that peer is open). */
  protected connEnded(_c: Conn, _peerGone: boolean) {}
  private goneListeners = new Set<(dev: string) => void>();
  /** 5.8: told when a peer left (no connection to it is open) - a transport may then look for it again. Returns the
   * remover. */
  onGone(f: (dev: string) => void): () => void { this.goneListeners.add(f); return () => this.goneListeners.delete(f); }
  /** For a layer: a binary block frame (bin1). The core has no use for blocks. */
  protected blockFrame(_c: Conn, _tag: number, _seq: number, _b: Block) {}
  /** The connection to a device, when one is open. */
  protected connOf(dev: string): Conn | undefined { const c = this.byDev.get(dev); return c?.open ? c : undefined; }

  /** 5.0: the methods a restricted peer may call, or null for a peer without restriction (a restrict that throws restricts to none). */
  private only(c: Conn): readonly string[] | null { return this.o.restrict && c.peer ? safely(() => this.o.restrict!(c.peer!), [] as readonly string[]) : null; }
  private restricted(c: Conn): boolean { return this.only(c) !== null; }

  /**
   * 5.0: ends every connection to a device now, with `code` (for instance after the application revoked it, instead of
   * waiting for the next heartbeat's isRevoked check, up to 15 s).
   */
  disconnect(dev: string, code: LanCode = "revoked"): number {
    let n = 0;
    for (const c of [...this.conns]) if (c.peer?.dev === dev) { c.end(code); n++; }
    return n;
  }

  private msg(c: Conn, m: Msg) {
    // the shape of every message was checked in Conn; here a callback that throws is caught
    // 5.0: a restricted peer (an invite's guest) may call the methods it is given and nothing else
    const only = this.only(c);
    if (only) {
      const x = m as unknown as { t: string; id?: unknown; m?: string; f?: { id?: unknown } };
      if (x.t === "rpc" && only.includes(x.m!)) { void this.answer(c, m as unknown as { id: number; m: string; b?: unknown }); return; }
      if (x.t === "rpc") { c.send({ t: "rpcr", id: x.id, ok: false, code: "no_method" } as unknown as Msg); return; }
      if (x.t === "rpcr") { /* an answer to a call this side made: below */ }
      else if (x.t === "sopen") { c.send({ t: "sclose", id: x.id } as unknown as Msg); return; }
      else if (x.t === "cget") { c.send({ t: "cnone", id: x.id } as unknown as Msg); return; }
      else if (x.t === "fileOffer") { if (isU32(x.f?.id)) c.send({ t: "fileReply", id: x.f!.id as number, ok: false, code: "refused" }); return; }
      else return;
    }
    const own = this.handlers.get(m.t);
    if (own) { const peer = c.peer!; safely(() => own.on(peer, m as unknown as Record<string, unknown>, c), undefined); return; }
    if (m.t.startsWith("file")) { this.files.handle(c, m); return; }
    if (this.swarm.handle(c, m) || this.streams.handle(c, m)) return;
    if ((m.t as string) === "rpc") { void this.answer(c, m as unknown as { id: number; m: string; b?: unknown }); return; }
    if ((m.t as string) === "rpcr") { const r = m as unknown as { id: number; ok: boolean; b?: unknown; code?: string }, k = c.peer!.dev + "|" + r.id, w = this.calls.get(k); if (w) { this.calls.delete(k); w(r); } }
  }

  // ---------- 3.9: call and serve (rpc1) ----------
  private methods = new Map<string, { check: (b: unknown) => boolean; fn: (peer: PeerInfo, body: unknown) => unknown }>();
  private calls = new Map<string, (r: { ok: boolean; b?: unknown; code?: string } | null) => void>();
  private callOn = new Map<string, Conn>();
  private nextCall = 1;
  /**
   * Serves a method: `check` decides whether a request's body fits (one that does not is answered `bad_request`), `fn`
   * gives the answer (a value or a promise; a throw is answered `failed`). Names: lower case, digits and dashes.
   */
  serve(method: string, check: (body: unknown) => boolean, fn: (peer: PeerInfo, body: unknown) => unknown) {
    if (!/^[a-z][a-z0-9-]{1,40}$/.test(method)) throw new HromadaError("bad_type", `method ${method}: lower case letters, digits and dashes`);
    this.methods.set(method, { check, fn });
  }
  /** 5.4.1: handlers running for each peer now (see LanLimits.maxConcurrentCalls). */
  private running = new Map<string, number>();
  private async answer(c: Conn, m: { id: number; m: string; b?: unknown }) {
    const s = this.methods.get(m.m), reply = (r: { ok: boolean; b?: unknown; code?: string }) => c.send({ t: "rpcr", id: m.id, ...r } as unknown as Msg);
    if (!s) return reply({ ok: false, code: "no_method" });
    let fits = false; try { fits = s.check(m.b); } catch { fits = false; }
    if (!fits) return reply({ ok: false, code: "bad_request" });
    // 5.4.1: one peer cannot start more than maxConcurrentCalls handlers at once (64): past it the answer is "busy"
    const dev = c.peer!.dev, now = this.running.get(dev) ?? 0;
    if (now >= (this.o.limits?.maxConcurrentCalls ?? 64)) return reply({ ok: false, code: "busy" });
    this.running.set(dev, now + 1);
    this.serving.set(c, (this.serving.get(c) ?? 0) + 1); // 5.6.1: a duplicate being retired waits for this answer
    // 5.0: a HromadaError's code goes back as it is (refused, busy...); anything else thrown is "failed" (no message leaks)
    try { reply({ ok: true, b: await s.fn(c.peer!, m.b) }); } catch (e) { reply({ ok: false, code: e instanceof HromadaError && /^[a-z_]{1,32}$/.test(e.code) ? e.code : "failed" }); }
    finally {
      const n = (this.running.get(dev) ?? 1) - 1; if (n > 0) this.running.set(dev, n); else this.running.delete(dev);
      const k = (this.serving.get(c) ?? 1) - 1; if (k > 0) this.serving.set(c, k); else this.serving.delete(c);
    }
  }
  /**
   * Calls a method on a connected peer and resolves with its answer. Rejects with a HromadaError: `gone` (not connected, or
   * it went), `unsupported` (a peer before 3.9), `timeout` (30 s by default), `aborted` (the signal), or the peer's own code
   * (`no_method`, `bad_request`, `failed`).
   */
  call(dev: string, method: string, body: unknown = null, o: { timeoutMs?: number; signal?: AbortSignal } = {}): Promise<unknown> {
    const c = this.byDev.get(dev);
    if (!c?.open) return Promise.reject(new HromadaError("gone"));
    if (!c.proto.includes("rpc1")) return Promise.reject(new HromadaError("unsupported"));
    if (o.signal?.aborted) return Promise.reject(new HromadaError("aborted"));
    const id = this.nextCall++ >>> 0, k = dev + "|" + id;
    return new Promise((resolve, reject) => {
      const done = (r: { ok: boolean; b?: unknown; code?: string } | null, code?: string) => {
        clearTimeout(t); o.signal?.removeEventListener("abort", onAbort); this.calls.delete(k); this.callOn.delete(k);
        if (r?.ok) resolve(r.b); else reject(new HromadaError(code ?? r?.code ?? "gone"));
      };
      const onAbort = () => done(null, "aborted");
      const t = setTimeout(() => done(null, "timeout"), o.timeoutMs ?? 30_000);
      o.signal?.addEventListener("abort", onAbort, { once: true });
      this.calls.set(k, (r) => done(r)); this.callOn.set(k, c);
      // 5.4.1: a body JSON cannot hold (a BigInt, a cycle) throws here: its timer and entries go now, not at the timeout
      try { c.send({ t: "rpc", id, m: method, b: body } as unknown as Msg); } catch (e) {
        clearTimeout(t); o.signal?.removeEventListener("abort", onAbort); this.calls.delete(k); this.callOn.delete(k);
        reject(e);
      }
    });
  }

  /** 3.2: counts of what this node has done since it started (the open connections included). */
  stats(): LanStats {
    const t = { ...this.totals }, open = [...this.byDev.values()].filter((c) => c.open);
    for (const c of this.conns) for (const k of Object.keys(t) as Array<keyof typeof t>) t[k] += c.stat[k];
    return { peers: open.length, legacyPeers: open.filter((c) => !c.proto.includes("kdf2")).length, noPrivateHello: open.filter((c) => !c.proto.includes("ph1")).length, opened: { ...this.opened },
      frames: { in: t.rxFrames, out: t.txFrames }, bytes: { in: t.rxBytes, out: t.txBytes }, rekeys: t.rekeys, slowed: t.slowed, refused: { ...this.refusedBy } };
  }
  /** 3.1: a file of any kind to a peer that takes files (file1); see FileService.sendFile. */
  sendFile(dev: string, src: string, o?: Parameters<FileService["sendFile"]>[2]): Promise<FileResult> { return this.files.sendFile(dev, src, o); }
  peers(): PeerInfo[] { return [...this.byDev.values()].filter((c) => c.open).map((c) => ({ ...c.peer! })); }
  /** 5.0: every connected peer with how it is reached and the bytes so far (for a panel such as `hromada top`). */
  links(): PeerLink[] {
    return [...this.byDev.values()].filter((c) => c.open).map((c) => ({ dev: c.peer!.dev, name: c.peer!.name, link: c.link, near: c.near, since: c.openedAt,
      bytesIn: c.stat.rxBytes, bytesOut: c.stat.txBytes, streams: this.streams.count(c.peer!.dev), proto: [...c.proto] }));
  }
  /** The protocol additions a connected peer shares with this one (PROTO_CAPS). */
  protoOf(dev: string): string[] { return this.byDev.get(dev)?.proto ?? []; }
  capsOf(dev: string): string[] { return this.byDev.get(dev)?.caps ?? []; }

  /**
   * 3.8 (`reconnect`): a peer this node dialled is remembered (in memory, never reported), and when it goes it is dialled
   * again - after 1 s, then twice as long each time up to `reconnect.maxDelayMs` (60 s) - until it is back, `forget(dev)`
   * is called, or the node stops. For a computer whose lid closes and opens, or a network that comes and goes.
   */
  private remembered = new Map<string, { host: string; port: number; delay: number; timer: ReturnType<typeof setTimeout> | null }>();
  private alive = false;
  /** 5.0: stop() was called: no connection is adopted or dialled any more (start() clears it). */
  private stopped = false;
  private remember(dev: string, host: string, port: number) {
    const r = this.remembered.get(dev);
    if (r?.timer) clearTimeout(r.timer);
    this.remembered.set(dev, { host, port, delay: 1000, timer: null });
  }
  private redialLater(dev: string) {
    const r = this.remembered.get(dev); if (!r || !this.alive || r.timer) return;
    const max = typeof this.o.reconnect === "object" ? this.o.reconnect.maxDelayMs ?? 60_000 : 60_000;
    r.timer = setTimeout(async () => {
      r.timer = null;
      if (!this.alive || this.remembered.get(dev) !== r || this.byDev.get(dev)?.open) return;
      const back = await this.connect(r.host, r.port);
      if (back?.dev === dev) { r.delay = 1000; return; }
      r.delay = Math.min(r.delay * 2, max);
      this.redialLater(dev);
    }, r.delay);
  }
  /**
   * 5.7.1: after a change of network (Wi-Fi to a hotspot, a cable pulled, a wake elsewhere) the connections that went out
   * of an address this computer no longer has are dead, though they would look alive until their silence runs out:
   * ended now, so the peers can be dialled again at once. Returns how many were ended.
   */
  dropStale(): number {
    const here = new Set<string>(["127.0.0.1", "::1"]);
    for (const list of Object.values(os.networkInterfaces())) for (const a of list ?? []) here.add(a.address.replace(/%.*$/, ""));
    let n = 0;
    for (const c of new Set(this.byDev.values())) {
      const local = this.localOf.get(c);
      if (local && !here.has(local.replace(/%.*$/, ""))) {
        c.end("timeout");
        n++;
      }
    }
    return n;
  }

  /** 3.8: stop dialling a remembered peer again. */
  forget(dev: string) { const r = this.remembered.get(dev); if (r?.timer) clearTimeout(r.timer); this.remembered.delete(dev); }
  /** 3.8: the devices this node would dial again if they went (never their addresses). */
  rememberedPeers(): string[] { return [...this.remembered.keys()]; }

  /**
   * 4.1 (`privateBeacon`): the announcement names not the device but a token that changes every minute, HMAC-SHA256 of the
   * device id with the minute, keyed by the issuers' keys - only members can tell a token is a member's, and nobody can
   * follow one device from minute to minute. Older peers read it as a device id and still dial.
   */
  private beaconOf(dev: string): string {
    if (!this.o.privateBeacon) return dev;
    const key = this.o.beaconKey ? Buffer.from(this.o.beaconKey) : Buffer.concat(this.o.issuers.map((k) => Buffer.from(k)));
    return createHmac("sha256", key).update(dev + "|" + Math.floor(this.now() / 60_000)).digest("base64url").slice(0, 22);
  }

  /** Ends every connection. 5.8: what was written before goes out first, for `flushMs` at most. */
  async stop(flushMs = 2000): Promise<void> {
    this.stopped = true;
    this.streams.flush();
    // 4.1: a "bye" first, so peers end in-flight work at once instead of waiting for the socket to close or time out
    for (const c of this.conns) if (c.open) c.send({ t: "bye" } as unknown as Msg);
    this.alive = false;
    for (const r of this.remembered.values()) if (r.timer) clearTimeout(r.timer);
    this.remembered.clear();
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await Promise.all([...this.conns].map((c) => (c.open ? c.flushed(flushMs) : undefined)));
    for (const c of this.conns) c.end("closed");
    this.udp?.close(); this.udp = null;
    await new Promise<void>((r) => (this.server ? this.server.close(() => r()) : r()));
    this.server = null;
  }
}

/** 4.1: the broadcast address of every IPv4 interface that is up and not internal, and the limited broadcast. */
export function broadcastAddresses(): string[] {
  const out = new Set<string>(["255.255.255.255"]);
  for (const list of Object.values(os.networkInterfaces())) for (const i of list ?? []) {
    if (i.family !== "IPv4" || i.internal || !i.netmask) continue;
    const a = i.address.split(".").map(Number), m = i.netmask.split(".").map(Number);
    if (a.length !== 4 || m.length !== 4) continue;
    out.add(a.map((x, k) => (x | (~m[k]! & 255)) & 255).join("."));
  }
  return [...out];
}

/**
 * 5.0: whether an address is on a local network (private, link-local or loopback): a peer's `near` flag. Before, every
 * TCP connection was `near`, a founder reached at its public address included. The address itself is never kept.
 */
export function isLocalAddress(a: string): boolean {
  const v4 = a.startsWith("::ffff:") ? a.slice(7) : a;
  const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(v4);
  if (m) { const x = Number(m[1]), y = Number(m[2]); return x === 10 || x === 127 || (x === 172 && y >= 16 && y <= 31) || (x === 192 && y === 168) || (x === 169 && y === 254); }
  const l = a.toLowerCase();
  return l === "::1" || l === "localhost" || /^f[cd]/.test(l) || /^fe[89ab]/.test(l);
}
