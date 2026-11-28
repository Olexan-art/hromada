// Nodes find each other (a local broadcast, or any Wire a transport hands over), prove who they are with the credential
// an issuer signed for them and the device key that credential names, and talk encrypted from then on. The wire
// protocol is described in PROTOCOL.md.
//
// Addresses: a peer's address lives in its socket and nowhere else. Peers are known by device id; no event, error,
// status, statistic or log line this module produces carries an address.
import dgram from "node:dgram";
import net from "node:net";
import { isObj, MSG_CHECKS, safely } from "./checks.js";
import { devOf } from "./cred.js";
import { Conn, type CrawlCopy, type Msg, type Wire } from "./conn.js";
import { FileService } from "./files.js";
import { PvlinkError, LAN_DISCOVERY_PORT, LAN_PROTO, PROTO_CAPS, timingsOf, type Block, type FileResult, type LanCode, type LanOptions, type LanStats, type LanTask, type PeerInfo, type TaskEnd } from "./proto.js";

// The public names, as before the split into modules (index.ts exports this file).
export { LAN_DISCOVERY_PORT, LAN_PROTO, PEER_SILENT_MS, PING_MS, PROTO_CAPS, PvlinkError, REKEY_FRAMES, REKEY_MS, lanTimings, rekeyTimings, safeName } from "./proto.js";
export type { Block, BlockCodec, FileCode, FileMeta, FileResult, LanCode, LanOptions, LanSelf, LanStats, LanTask, LanTimings, PeerInfo, TaskCode, TaskEnd } from "./proto.js";
export { MSG_CHECKS, checkMsg } from "./checks.js";
export { checkPeerCred } from "./cred.js";
export type { CrawlCopy, Wire } from "./conn.js";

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
  private totals = { rxFrames: 0, rxBytes: 0, txFrames: 0, txBytes: 0, rekeys: 0 };
  private opened = { current: 0, legacy: 0 };
  private refusedBy: Partial<Record<LanCode, number>> = {};
  private now: () => number;

  private files: FileService;
  private handlers = new Map<string, { check: (m: Record<string, unknown>) => boolean; on: (peer: PeerInfo, m: Record<string, unknown>) => void }>();
  /**
   * 3.4: an application's own message type - the layer above pvlink. `check` decides whether a message's body fits (a
   * body that does not ends the connection, as for pvlink's own types); `on` gets the ones that fit. A peer that has no
   * handler for the type ignores it, so a new type never breaks an older peer. Names: lower case, digits and dashes;
   * prefix them with your application's (GLLmolfar: "gm-"). pvlink's own types cannot be taken.
   */
  handle(type: string, check: (m: Record<string, unknown>) => boolean, on: (peer: PeerInfo, m: Record<string, unknown>) => void) {
    if (!/^[a-z][a-z0-9-]{1,40}$/.test(type)) throw new PvlinkError("bad_type", `message type ${type}: lower case letters, digits and dashes`);
    if (Object.hasOwn(MSG_CHECKS, type)) throw new PvlinkError("taken", `message type ${type} is pvlink's own`);
    this.handlers.set(type, { check, on });
  }
  /** 3.4: sends an application message (see handle) to a connected peer; false when the peer is not connected. */
  sendMsg(dev: string, type: string, body: Record<string, unknown> = {}): boolean {
    if (Object.hasOwn(MSG_CHECKS, type)) throw new PvlinkError("taken", `message type ${type} is pvlink's own: use its own method`);
    const c = this.byDev.get(dev); if (!c?.open) return false;
    c.send({ ...body, t: type } as unknown as Msg); return true;
  }
  constructor(private o: LanOptions) {
    this.files = new FileService(o, (dev) => this.byDev.get(dev)); this.now = o.now ?? Date.now; }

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
    const c = new Conn(s, me, this.o.issuers, this.now, this.o.blocks ?? null, this.o.protocol ?? PROTO_CAPS, this.o.requireProto ?? [], timingsOf(this.o.timings), (t) => this.handlers.get(t)?.check);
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
    c.onFileChunk = (x, id, i, data) => this.files.chunk(x, id, i, data);
    c.onEnd = (x, code) => {
      this.conns.delete(x);
      if (code !== "closed" && code !== "duplicate") { this.refused.push(code); if (this.refused.length > 20) this.refused.shift(); this.refusedBy[code] = (this.refusedBy[code] ?? 0) + 1; }
      for (const k of Object.keys(this.totals) as Array<keyof typeof this.totals>) this.totals[k] += x.stat[k];
      if (x.peer && this.byDev.get(x.peer.dev) === x) { this.byDev.delete(x.peer.dev); safely(() => this.o.onPeers?.(this.peers()), undefined); }
      // the creator's side: a task out with this helper ends now, so its addresses go back at once
      for (const [id, r] of this.running) if (r.conn === x) { this.running.delete(id); safely(() => r.resolve({ n: r.n, code: "gone" }), undefined); }
      for (const [id, a] of this.serving) if (id.startsWith(x.peer?.dev + "|")) { a.abort(); this.serving.delete(id); }
      this.files.connEnded(x, !!x.peer && !this.byDev.has(x.peer.dev));
      // 3.1.1: whatever waited on this peer is answered now, not after its timeout
      if (x.peer && !this.byDev.has(x.peer.dev)) {
        const pre = x.peer.dev + "|";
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


  private msg(c: Conn, m: Msg) {
    const own = this.handlers.get(m.t);
    if (own) { const peer = c.peer!; safely(() => own.on(peer, m as unknown as Record<string, unknown>), undefined); return; }
    // the shape of every message was checked in Conn (checkMsg); here an app callback that throws is caught
    if (m.t.startsWith("file") && this.files.handle(c, m)) return;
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
  /** pvlink 3.1: a file of any kind to a peer that takes files (file1); see FileService.sendFile. */
  sendFile(dev: string, src: string, o?: Parameters<FileService["sendFile"]>[2]): Promise<FileResult> { return this.files.sendFile(dev, src, o); }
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

