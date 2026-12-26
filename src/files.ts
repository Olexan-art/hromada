// hromada: files of any kind between peers (file1) - offered, decided by the receiver, sent in chunks with a window,
// written to <path>.part and renamed when size and SHA-256 match, resumed only from a part of the same file.
import { lstat, open, readFile, rename, rm, statfs, writeFile, type FileHandle } from "node:fs/promises";
import { dirname } from "node:path";
import { createHash } from "node:crypto";
import { isU32, safely } from "./checks.js";
import type { Conn, Msg } from "./conn.js";
import { MAX_FILE_CHUNK, type FileMeta, type FileResult, type LanOptions } from "./proto.js";

/** The answers a file transfer waits for (fileReply, fileAck, fileDone), as checked by checkMsg. */
type FileWaitMsg = { t: string; ok?: boolean; code?: string; have?: number; id?: number; i?: number };
/** A file coming in: written to `part` (with `side` naming the file), renamed to `path` when it checks out. */
interface Incoming { conn: Conn; meta: FileMeta; path: string; part: string; side: string; fh: FileHandle | null; overwrite: boolean; writes: Set<Promise<void>>; bad: boolean; hash: ReturnType<typeof createHash>; hashedTo: number; inOrder: boolean; contig: number; done: Set<number>; noted: number; note: Promise<unknown>; /** 5.9: something came since the last look (see IDLE_TICKS) */ active: boolean; idle: ReturnType<typeof setInterval> | null; /** 5.9: stopped before its end (the connection went, the sender gave up); `freed` resolves when its files are closed */ stopped: boolean; freed: Promise<void>; onFreed: () => void }

/**
 * 5.9: a file of which nothing has come for this long (looks x ms, counted so that a computer's sleep is one look) is put
 * aside as when its connection ends: the part stays for a resume, the slot is free. A sender that gave up while its
 * connection stayed open held its slot until the connection went.
 */
const IDLE_TICKS = 12;

export class FileService {
  constructor(private o: LanOptions, private conn: (dev: string) => Conn | undefined) {}
  // 3.1.1: every file operation is asynchronous (a 20 GB checksum no longer stops the heartbeat of every other peer), the
  // file goes to <path>.part with <path>.part.json naming which file it is, and only a part of the same file is resumed;
  // the part becomes <path> by rename once its size and SHA-256 match. Every file system error is an answer, not a crash.
  incoming = new Map<string, Incoming>();
  /**
   * 5.9: what counts against maxFilesPerPeer and maxFiles: every file from its offer until its files are closed - a file
   * being checked at its end, or put aside, too (they left `incoming` before that work, so more could come in meanwhile).
   */
  private slots = new Set<Incoming>();
  static IDLE_TICK_MS = 10_000;
  private free(r: Incoming) { this.slots.delete(r); if (r.idle) { clearInterval(r.idle); r.idle = null; } r.onFreed(); }
  fileWaits = new Map<string, (m: FileWaitMsg | null) => void>();
  nextFileId = 1;
  /** A file message from a peer: true when it was one. */
  handle(c: Conn, m: Msg): boolean {
    const dev = c.peer!.dev;
    if (m.t === "fileOffer") { const f = (m as { f: FileMeta }).f, id = Number((f as { id?: unknown }).id); void this.fileOffer(c, f).catch(() => c.send({ t: "fileReply", id, ok: false, code: "io" })); return true; }
    if (m.t === "fileEnd") { const id = (m as { id: number }).id; void this.fileEnd(c, id).catch(() => c.send({ t: "fileDone", id, ok: false })); return true; }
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
    // 5.9: a peer back after a cut waits for its stopped transfers to close their files (a moment), then may resume them
    for (;;) {
      const stopping = [...this.slots].find((r) => r.stopped && r.conn.peer?.dev === dev);
      if (!stopping) break;
      await stopping.freed;
    }
    if (!c.open) return;
    // from here to the slot taken there is no await: offers that come together cannot pass the limits together
    if (this.incoming.has(key)) return reply(false, { code: "duplicate" });
    // 5.9: by device, not by connection: a peer with a second connection for a moment has one limit
    let fromPeer = 0; for (const r of this.slots) if (r.conn.peer?.dev === dev) fromPeer++;
    if (fromPeer >= (this.o.maxFilesPerPeer ?? 4) || this.slots.size >= (this.o.maxFiles ?? 16)) return reply(false, { code: "busy" });
    const meta: FileMeta = { id, name: String(f.name ?? "").slice(0, 300), mime: String(f.mime ?? "").slice(0, 100), size: f.size, sha256: f.sha256, chunk: f.chunk };
    const ans = safely(() => this.o.onFileOffer?.(c.peer!, meta) ?? null, null);
    const path = typeof ans === "string" ? ans : ans && typeof ans.path === "string" ? ans.path : null;
    if (!path) return reply(false, { code: "refused" });
    // 3.7: two transfers never share a path (they would write one .part over the other)
    for (const r of this.slots) if (r.path === path) return reply(false, { code: "busy" });
    let onFreed = () => {};
    const freed = new Promise<void>((r) => { onFreed = r; });
    const entry: Incoming = { conn: c, meta, path, part: path + ".part", side: path + ".part.json", fh: null, overwrite: typeof ans === "object" && !!ans?.overwrite, writes: new Set(), bad: false, hash: createHash("sha256"), hashedTo: 0, inOrder: true, contig: 0, done: new Set(), noted: 0, note: Promise.resolve(), active: true, idle: null, stopped: false, freed, onFreed };
    this.incoming.set(key, entry); this.slots.add(entry); // the slot is taken before the first await, so two offers cannot race for it
    let fh: FileHandle | null = null;
    const refuse = (code: string) => Object.assign(new Error(code), { pv: code });
    try {
      const st = await lstat(path).catch(() => null);
      if (st && (st.isSymbolicLink() || !st.isFile())) throw refuse("bad_path");
      if (st && !entry.overwrite) throw refuse("exists");
      const pst = await lstat(entry.part).catch(() => null);
      if (pst && (pst.isSymbolicLink() || !pst.isFile())) throw refuse("bad_path");
      const sst = await lstat(entry.side).catch(() => null);
      if (sst && (sst.isSymbolicLink() || !sst.isFile())) throw refuse("bad_path");
      // a part is resumed only when its note names this very file (SHA-256, size, chunk), and only as far as the note
      // says it is whole: 3.7 notes `contig`, the bytes from the start with no chunk missing (with sixteen chunks in flight
      // a part could end past a hole, and resuming at its size skipped the hole; a note without it starts again)
      let have = 0;
      if (pst && sst) {
        const s = await readFile(entry.side, "utf8").then((t) => JSON.parse(t) as Partial<FileMeta> & { contig?: unknown }, () => null);
        if (s && s.sha256 === meta.sha256 && s.size === meta.size && s.chunk === meta.chunk && Number.isSafeInteger(s.contig) && (s.contig as number) >= 0)
          have = Math.min(Math.floor(Math.min(s.contig as number, pst.size) / meta.chunk) * meta.chunk, meta.size);
      }
      const fsx = await statfs(dirname(path)).catch(() => null);
      if (fsx && Number(fsx.bavail) * Number(fsx.bsize) < meta.size - have) throw refuse("no_space");
      if (this.incoming.get(key) !== entry) { this.free(entry); return; } // the connection ended meanwhile
      fh = await open(entry.part, pst ? "r+" : "w+");
      entry.contig = entry.noted = have;
      await fh.truncate(have); await writeFile(entry.side, this.noteOf(entry));
      // the SHA-256 runs as the chunks come (they come in order on one connection), from the part already there
      const buf = Buffer.alloc(Math.min(have, 1024 * 1024));
      for (let at = 0; at < have && this.incoming.get(key) === entry;) { const { bytesRead } = await fh.read(buf, 0, Math.min(buf.length, have - at), at); if (!bytesRead) break; entry.hash.update(buf.subarray(0, bytesRead)); at += bytesRead; entry.hashedTo = at; }
      if (!c.open || this.incoming.get(key) !== entry) { if (this.incoming.get(key) === entry) this.incoming.delete(key); await fh.close().catch(() => {}); this.free(entry); return; }
      entry.fh = fh;
      this.watch(key, entry);
      reply(true, { have });
    } catch (e) {
      await fh?.close().catch(() => {});
      if (this.incoming.get(key) === entry) this.incoming.delete(key);
      this.free(entry);
      reply(false, { code: (e as { pv?: string }).pv ?? "io" });
    }
  }
  /** 5.9: looks after a file coming in: one that has gone quiet is put aside (see IDLE_TICKS). */
  private watch(key: string, r: Incoming) {
    let quiet = 0;
    r.idle = setInterval(() => {
      if (r.active || r.writes.size) { r.active = false; quiet = 0; return; }
      if (++quiet < IDLE_TICKS || this.incoming.get(key) !== r) return;
      this.incoming.delete(key);
      this.park(r);
    }, FileService.IDLE_TICK_MS);
    r.idle.unref?.();
  }
  private async fileEnd(c: Conn, id: number) {
    const key = c.peer!.dev + "|" + id, r = this.incoming.get(key);
    if (!r || r.conn !== c || !r.fh) { c.send({ t: "fileDone", id, ok: false }); return; }
    this.incoming.delete(key);
    let ok = false;
    try { ok = await this.finish(r); } finally { this.free(r); } // 5.9: the slot is free once the file is checked, before the sender is told
    c.send({ t: "fileDone", id, ok });
    safely(() => this.o.onFile?.(c.peer!, r.meta, r.path, ok), undefined);
  }
  private async finish(r: Incoming): Promise<boolean> {
    await Promise.all([...r.writes]);
    // against the checksum the sender gave: the running SHA-256 when every chunk came in order, else the whole part read
    // back (in steps: the event loop keeps turning)
    const fh = r.fh!;
    let ok = !r.bad;
    try {
      if (ok && r.inOrder && r.hashedTo === r.meta.size) ok = r.hash.digest("hex") === r.meta.sha256 && (await fh.stat()).size === r.meta.size;
      else if (ok) {
        const h = createHash("sha256"), buf = Buffer.alloc(1024 * 1024);
        let size = 0;
        for (;;) { const { bytesRead } = await fh.read(buf, 0, buf.length, size); if (!bytesRead) break; h.update(buf.subarray(0, bytesRead)); size += bytesRead; }
        ok = size === r.meta.size && h.digest("hex") === r.meta.sha256;
      }
    } finally { await fh.close().catch(() => {}); }
    if (ok) {
      const st = await lstat(r.path).catch(() => null); // the destination may have appeared meanwhile
      if (st && (!r.overwrite || st.isSymbolicLink() || !st.isFile())) ok = false;
      else ok = await rename(r.part, r.path).then(() => true, () => false);
    }
    // a part that did not match is not a part of this file: it goes, so the next try starts clean
    if (!ok) await rm(r.part, { force: true }).catch(() => {});
    await rm(r.side, { force: true }).catch(() => {});
    return ok;
  }
  chunk(c: Conn, id: number, i: number, data: Uint8Array) {
    const key = c.peer!.dev + "|" + id, r = this.incoming.get(key);
    if (!r || r.conn !== c || !r.fh) return;
    r.active = true;
    const at = i * r.meta.chunk;
    // 3.8: a chunk is exactly its size (the last one what is left): a short one would move the whole prefix past a hole
    if (data.length !== Math.min(r.meta.chunk, r.meta.size - at) || at >= r.meta.size && r.meta.size > 0) { this.incoming.delete(key); this.park(r); return; }
    if (r.inOrder && at === r.hashedTo) { r.hash.update(data); r.hashedTo += data.length; } else r.inOrder = false;
    const p: Promise<void> = r.fh.write(data, 0, data.length, at).then(
      () => {
        // the whole prefix moves on only over chunks that are written; every 64 MB of it the note on disk follows
        r.done.add(at);
        while (r.done.has(r.contig)) { r.done.delete(r.contig); r.contig = Math.min(r.contig + r.meta.chunk, r.meta.size); }
        if (r.contig - r.noted >= 64 * 1024 * 1024) this.writeNote(r);
        c.send({ t: "fileAck", id, i });
      },
      () => { r.bad = true; }, // a disk error: no ack (the sender stops), and the end check fails
    );
    r.writes.add(p); void p.finally(() => r.writes.delete(p));
  }
  private noteOf(r: Incoming) { return JSON.stringify({ sha256: r.meta.sha256, size: r.meta.size, chunk: r.meta.chunk, contig: r.contig }); }
  /** The note beside the part, one write after another (never two at once). */
  private writeNote(r: Incoming) { r.noted = r.contig; const text = this.noteOf(r); r.note = r.note.then(() => writeFile(r.side, text)).catch(() => {}); return r.note; }
  /** A transfer that stops before its end: its writes finish, the part is cut to its whole prefix and the note says so. */
  private park(r: Incoming) {
    r.stopped = true;
    if (r.fh) void this.putAside(r).finally(() => this.free(r)); // else still being opened: its offer closes it and frees the slot
  }
  private async putAside(r: Incoming) {
    await Promise.all([...r.writes]);
    try { await r.fh?.truncate(r.contig); await this.writeNote(r); } catch { /* the next offer starts from the note */ }
    await r.fh?.close().catch(() => {});
  }
  /** 4.0: a wait on a connection that has already ended is answered at once (it waited for its whole timeout). */
  private waitFile(key: string, ms: number, c?: Conn): Promise<FileWaitMsg | null> {
    if (c && !c.open) return Promise.resolve(null);
    return new Promise((res) => {
      const t = setTimeout(() => { this.fileWaits.delete(key); this.waitOn.delete(key); res(null); }, ms);
      this.fileWaits.set(key, (m) => { clearTimeout(t); this.waitOn.delete(key); res(m); });
      if (c) this.waitOn.set(key, c);
    });
  }
  /** 5.0: which connection each wait belongs to (its answer can only come over that one). */
  private waitOn = new Map<string, Conn>();
  /**
   * 3.1: a file of any kind to a peer that takes files (file1): offered first (the peer decides where it goes, or
   * refuses), then sent in chunks with `window` in flight, each acknowledged, resumed where an earlier try ended, and
   * checked whole by the peer at the end.
   */
  async sendFile(dev: string, src: string, o: { name?: string; mime?: string; chunk?: number; window?: number; timeoutMs?: number; /** 3.8: the file's SHA-256 when the caller knows it (no reading the whole file before the first byte goes) */ sha256?: string } = {}): Promise<FileResult> {
    const t0 = Date.now(), c = this.conn(dev), timeout = o.timeoutMs ?? 30_000;
    const done = (ok: boolean, code?: string, bytes = 0, resumedFrom = 0): FileResult => ({ ok, ...(code ? { code } : {}), bytes, resumedFrom, ms: Date.now() - t0 });
    if (!c?.open) return done(false, "gone");
    if (!c.proto.includes("file1")) return done(false, "unsupported");
    const chunk = Math.min(MAX_FILE_CHUNK, Math.max(16 * 1024, o.chunk ?? MAX_FILE_CHUNK));
    let fh: FileHandle;
    try { fh = await open(src, "r"); } catch { return done(false, "io"); }
    try {
      const size = (await fh.stat()).size;
      let sha = o.sha256 && /^[0-9a-f]{64}$/.test(o.sha256) ? o.sha256 : "";
      if (!sha) { const h = createHash("sha256"), buf = Buffer.allocUnsafe(chunk); for (let at = 0; ;) { const { bytesRead } = await fh.read(buf, 0, chunk, at); if (!bytesRead) break; h.update(buf.subarray(0, bytesRead)); at += bytesRead; } sha = h.digest("hex"); }
      const id = this.nextFileId++ >>> 0;
      const meta: FileMeta = { id, name: o.name ?? src.split(/[\\/]/).pop()!, mime: o.mime ?? "application/octet-stream", size, sha256: sha, chunk };
      const reply = this.waitFile(dev + "|fileReply|" + id, timeout, c);
      c.send({ t: "fileOffer", f: meta });
      const r = await reply;
      // no answer: "gone" when the connection ended (connEnded answers the wait with null), "timeout" only while it is open -
      // the other waits below already told the two apart; a peer that went before answering read as a timeout
      if (!r) return done(false, c.open ? "timeout" : "gone");
      if (!r.ok) return done(false, r.code || "refused");
      const total = Math.ceil(size / chunk), from = Math.min(total, Math.floor((Number(r.have) || 0) / chunk)), win = Math.max(1, o.window ?? 16);
      let next = from, failed = false, sent = 0;
      // 3.7: one chunk that fails stops the others at once (they waited for their own timeouts, 30 s each)
      const fail = () => { if (failed) return; failed = true; const pre = dev + "|ack|" + id + "|"; for (const [k, w] of this.fileWaits) if (k.startsWith(pre)) { this.fileWaits.delete(k); w(null); } };
      const one = async (i: number) => {
        const data = Buffer.allocUnsafe(Math.min(chunk, size - i * chunk)); // filled by the read below
        const { bytesRead } = await fh.read(data, 0, data.length, i * chunk);
        if (bytesRead !== data.length) { fail(); return; } // the file changed under us
        const ack = this.waitFile(dev + "|ack|" + id + "|" + i, timeout, c);
        c.sendFileChunk(id, i, data);
        if (!(await ack)) { fail(); return; }
        sent += data.length;
        await c.drained();
      };
      await Promise.all(Array.from({ length: Math.min(win, Math.max(0, total - from)) }, async () => { while (!failed && next < total && c.open) await one(next++); }));
      if (failed || !c.open) return done(false, c.open ? "timeout" : "gone", sent, from * chunk);
      const fin = this.waitFile(dev + "|fileDone|" + id, timeout, c);
      c.send({ t: "fileEnd", id });
      const d = await fin;
      return done(!!d?.ok, d ? (d.ok ? undefined : "checksum") : c.open ? "timeout" : "gone", sent, from * chunk);
    } finally { await fh.close().catch(() => {}); }
  }
  /** 5.8: whether a transfer runs over this connection, either way. */
  uses(c: Conn): boolean {
    for (const r of this.incoming.values()) if (r.conn === c) return true;
    for (const x of this.waitOn.values()) if (x === c) return true;
    return false;
  }
  /** A connection ended: its incoming files close (their parts stay for a resume); when the peer is gone, every wait on it is answered now. */
  connEnded(c: Conn, peerGone: boolean) {
    for (const [k, r] of this.incoming) if (r.conn === c) { this.incoming.delete(k); this.park(r); }
    // 5.0: the waits of that connection end now, the peer gone or not - when a direct connection replaced a relayed one
    // mid-transfer, the sender waited out its whole timeout (30 s) for answers that could no longer come
    for (const [k, w] of this.fileWaits) {
      const on = this.waitOn.get(k);
      if (on === c || (!on && peerGone && c.peer && k.startsWith(c.peer.dev + "|"))) { this.fileWaits.delete(k); this.waitOn.delete(k); w(null); }
    }
  }
}
