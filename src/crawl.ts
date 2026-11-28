// pvlink: GLLmolfar's crawl layer on the core node - tasks for helpers and the pages they bring back, a crawl's standby
// copy (keep, unkeep), and pages handed back after a takeover, as plain records or packed blocks. It uses only what any
// application layer uses (register, the connection's send and binary block frames), so it can move into the
// application once its API holds; until then LanNode is the node GLLmolfar runs.
import { CORE_CHECKS, isId, isObj, isStr, isUrlItem, MAX_LIST, optStr, safely, verdictOf, type Check } from "./checks.js";
import type { Conn, CrawlCopy } from "./conn.js";
import { PeerNode } from "./node.js";
import type { Block, LanOptions, LanTask, PeerInfo, TaskEnd } from "./proto.js";

/** The crawl layer's message types and their shapes (the wire names are the ones every version has used). */
export const CRAWL_CHECKS: Record<string, Check> = {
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
/** Every message type a LanNode checks: the core's and the crawl layer's. */
export const MSG_CHECKS: Record<string, Check> = { ...CORE_CHECKS, ...CRAWL_CHECKS };
/** A message's verdict for a LanNode: "ok", "unknown" (ignored) or "bad" (the connection ends). */
export const checkMsg = (m: unknown) => verdictOf(m, MSG_CHECKS);

interface Running { conn: Conn; onPage: (rec: unknown) => void; resolve: (e: TaskEnd) => void; n: number }
type In<T> = T & Record<string, unknown>;

export type { CrawlCopy } from "./conn.js";
export type { LanOptions, LanTask, PeerInfo, TaskEnd, Block, BlockCodec, LanSelf } from "./proto.js";

/** The core node with GLLmolfar's crawl layer: the node GLLmolfar runs (pvlink/crawl). */
export class LanNode extends PeerNode {
  private running = new Map<string, Running>();
  private serving = new Map<string, AbortController>();
  private acks = new Map<string, (ok: boolean) => void>();

  constructor(o: LanOptions) {
    super(o);
    const on = <T>(type: string, f: (peer: PeerInfo, m: In<T>, c: Conn) => void) => this.register(type, CRAWL_CHECKS[type]!, (p, m, c) => f(p, m as In<T>, c));
    on<{ crawlId: number }>("unkeep", (peer, m) => this.o.onUnkeep?.(peer, m.crawlId));
    on<{ copy: CrawlCopy }>("keep", (peer, m) => this.o.onKeep?.(peer, m.copy));
    on<{ crawlId: number; batch: number; codec: number; z: string }>("pagesZ", (peer, m, c) => {
      let recs: unknown[] = [];
      try { if (m.z.length < 48 * 1024 * 1024) recs = this.decode({ codec: m.codec, payload: Buffer.from(m.z, "base64") }); } catch { recs = []; }
      if (!recs.length) { c.send({ t: "pagesAck", crawlId: m.crawlId, batch: m.batch, ok: false }); return; }
      this.pages(peer, c, m.crawlId, m.batch, recs);
    });
    on<{ crawlId: number; batch: number; recs: unknown[] }>("pages", (peer, m, c) => this.pages(peer, c, m.crawlId, m.batch, m.recs));
    on<{ crawlId: number; batch: number; ok: boolean }>("pagesAck", (peer, m) => {
      const k = peer.dev + "|" + m.crawlId + "#" + m.batch, a = this.acks.get(k);
      this.acks.delete(k); a?.(m.ok);
      safely(() => this.o.onPagesAck?.(peer, m.crawlId, m.batch, m.ok), undefined);
    });
    // 3.1.1: a task is known by its peer and its id together (two peers may use the same id)
    on<{ id: string; rec: unknown }>("page", (peer, m, c) => { const r = this.running.get(peer.dev + "|" + m.id); if (r && r.conn === c) { r.n++; safely(() => r.onPage(m.rec), undefined); } });
    on<{ id: string; n: number; code?: string }>("end", (peer, m, c) => { const k = peer.dev + "|" + m.id, r = this.running.get(k); if (r && r.conn === c) { this.running.delete(k); safely(() => r.resolve({ n: m.n, code: m.code }), undefined); } });
    on<{ id: string }>("cancel", (peer, m) => { const k = peer.dev + "|" + m.id; this.serving.get(k)?.abort(); this.serving.delete(k); });
    on<{ task: LanTask }>("task", (peer, m, c) => this.serveTask(peer, c, m.task));
  }

  private decode(b: Block): unknown[] { const r = this.o.blocks ? this.o.blocks.decode(b) : []; return Array.isArray(r) ? r : []; }
  private pages(peer: PeerInfo, c: Conn, crawlId: number, batch: number, recs: unknown[]) {
    const p = this.o.onPages ? safely(() => Promise.resolve(this.o.onPages!(peer, crawlId, recs)), Promise.resolve(false)) : Promise.resolve(false);
    void p.catch(() => false).then((ok) => c.send({ t: "pagesAck", crawlId, batch, ok: !!ok }));
  }
  /** A packed block that came as a binary frame: decoded and handed on like any batch of pages, then acknowledged. */
  protected override blockFrame(c: Conn, crawlId: number, batch: number, b: Block) {
    let recs: unknown[] = [];
    try { recs = this.decode(b); } catch { recs = []; }
    if (!recs.length) { c.send({ t: "pagesAck", crawlId, batch, ok: false }); return; }
    this.pages(c.peer!, c, crawlId, batch, recs);
  }
  private serveTask(peer: PeerInfo, c: Conn, t: LanTask) {
    const k = peer.dev + "|" + t.id;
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
  protected override connEnded(x: Conn, peerGone: boolean) {
    // the creator's side: a task out with this helper ends now, so its addresses go back at once
    for (const [id, r] of this.running) if (r.conn === x) { this.running.delete(id); safely(() => r.resolve({ n: r.n, code: "gone" }), undefined); }
    for (const [id, a] of this.serving) if (id.startsWith(x.peer?.dev + "|")) { a.abort(); this.serving.delete(id); }
    // 3.1.1: whatever waited on this peer is answered now, not after its timeout
    if (peerGone && x.peer) { const pre = x.peer.dev + "|"; for (const [k, a] of this.acks) if (k.startsWith(pre)) { this.acks.delete(k); a(false); } }
  }

  /** Sends a task to a connected helper; `onPage` gets each page as it comes; resolves when the helper ends it or goes. */
  runTask(dev: string, task: LanTask, onPage: (rec: unknown) => void): Promise<TaskEnd> {
    const c = this.connOf(dev);
    if (!c) return Promise.resolve({ n: 0, code: "gone" });
    // 3.1.1: one task per id and peer at a time; a second with the same id is answered at once, never overwrites the first
    const k = dev + "|" + task.id;
    if (this.running.has(k)) return Promise.resolve({ n: 0, code: "duplicate" });
    return new Promise((resolve) => {
      this.running.set(k, { conn: c, onPage, resolve, n: 0 });
      c.send({ t: "task", task });
    });
  }
  cancel(dev: string, id: string) { this.connOf(dev)?.send({ t: "cancel", id }); }
  /** 0.4.19: stops waiting for a task (the helper is told to cancel it); its runTask resolves now as `stalled`. */
  abandon(dev: string, id: string) { const k = dev + "|" + id, r = this.running.get(k); if (!r) return; this.running.delete(k); this.cancel(dev, id); r.resolve({ n: r.n, code: "stalled" }); }
  /** Stage 3: sends a crawl's copy, or its end, to a connected computer. */
  sendUnkeep(dev: string, crawlId: number): boolean { const c = this.connOf(dev); if (!c) return false; c.send({ t: "unkeep", crawlId }); return true; }
  sendKeep(dev: string, copy: CrawlCopy): boolean { const c = this.connOf(dev); if (!c) return false; c.send({ t: "keep", copy }); return true; }
  /** 0.4.21: a compressed block as it is kept, to a peer that decodes it; false when it cannot be sent. */
  sendBlock(dev: string, crawlId: number, batch: number, b: Block): boolean {
    const c = this.connOf(dev); if (!c) return false;
    if (c.proto.includes("bin1")) c.sendBin(crawlId, batch, b); else c.send({ t: "pagesZ", crawlId, batch, codec: b.codec, z: b.payload.toString("base64") });
    return true;
  }
  sendPages(dev: string, crawlId: number, batch: number, recs: unknown[]): boolean { const c = this.connOf(dev); if (!c) return false; c.send({ t: "pages", crawlId, batch, recs }); return true; }
  /**
   * pvlink 3.0: a run of blocks to a peer, `window` of them in flight at once, each acknowledged; the socket's
   * backpressure is respected. `plain` turns a block into records for a peer that does not decode its codec.
   */
  async sendBlocks(dev: string, crawlId: number, first: number, blocks: Block[], o: { window?: number; timeoutMs?: number; plain?: (b: Block) => unknown[] | null } = {}): Promise<boolean[]> {
    const out = new Array<boolean>(blocks.length).fill(false), win = Math.max(1, o.window ?? 32);
    let next = 0;
    const one = async (i: number): Promise<void> => {
      const c = this.connOf(dev); if (!c) return;
      const batch = first + i, k = dev + "|" + crawlId + "#" + batch, b = blocks[i]!;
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
}
