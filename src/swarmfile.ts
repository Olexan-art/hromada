// 4.0 (mf1): one file from several peers at once. The owner signs a manifest - the file's size, its chunk size, the
// SHA-256 of every chunk and of the whole - with its device key; any peer holding the file (or part of it) serves chunks
// by index; a fetching peer asks different peers for different chunks, checks every chunk against the manifest as it
// arrives, drops a peer that sent a wrong one, and writes `.part`, renamed once the whole file matches.
//
//   cget  {id, f: file sha256, i}           JSON, asks for chunk i of file f
//   binary type 3: 0x01 | 3 | id u32 | data  the chunk
//   cnone {id}                               JSON, this peer does not have it
import { createHash } from "node:crypto";
import { lstat, open, rename, rm, type FileHandle } from "node:fs/promises";
import { ed25519 } from "@noble/curves/ed25519.js";
import { isU32, safely } from "./checks.js";
import type { Conn, Msg } from "./conn.js";
import { HromadaError } from "./proto.js";
import { b64url, canonicalJson, fromB64url, utf8 } from "./util.js";

/** A signed description of a file: enough to fetch it from anyone and check every chunk. */
export interface FileManifest { v: 1; name: string; size: number; chunk: number; sha256: string; chunks: string[]; owner: string; sig: string }
export interface SwarmFetchResult { ok: boolean; code?: string; bytes: number; from: Record<string, number>; ms: number }

const MAX_CHUNK = 1024 * 1024, HEX64 = /^[0-9a-f]{64}$/;
const body = (m: Omit<FileManifest, "sig"> | FileManifest) => { const { sig: _s, ...rest } = m as FileManifest; return utf8(canonicalJson(rest)); };

/** Reads a file and signs its manifest with the owner's device key (`self.devSeed`; `owner` is its device id). */
export async function makeManifest(path: string, owner: { dev: string; devSeed: Uint8Array }, o: { name?: string; chunk?: number } = {}): Promise<FileManifest> {
  const chunk = o.chunk ?? MAX_CHUNK;
  if (!Number.isSafeInteger(chunk) || chunk < 1024 || chunk > MAX_CHUNK) throw new HromadaError("bad_chunk", `chunk ${chunk}: 1 KB to 1 MB`);
  const fh = await open(path, "r");
  try {
    const size = (await fh.stat()).size, whole = createHash("sha256"), chunks: string[] = [], buf = Buffer.allocUnsafe(chunk);
    for (let at = 0; at < size; at += chunk) {
      const n = Math.min(chunk, size - at); let got = 0;
      while (got < n) { const { bytesRead } = await fh.read(buf, got, n - got, at + got); if (!bytesRead) throw new HromadaError("io", "the file changed while it was read"); got += bytesRead; }
      const c = buf.subarray(0, n); whole.update(c); chunks.push(createHash("sha256").update(c).digest("hex"));
    }
    const m: Omit<FileManifest, "sig"> = { v: 1, name: o.name ?? path.split(/[\\/]/).pop()!, size, chunk, sha256: whole.digest("hex"), chunks, owner: owner.dev };
    return { ...m, sig: b64url(ed25519.sign(body(m), owner.devSeed)) };
  } finally { await fh.close(); }
}

/**
 * 4.1: signs a manifest from a description already at hand - recpack's archive manifest has the file's size, chunk size
 * and the SHA-256 of every chunk and of the whole - so a 20 GB file is not read again to be shared.
 */
export function signManifest(desc: { name: string; size: number; chunk: number; sha256: string; chunks: Array<string | { sha256: string }> }, owner: { dev: string; devSeed: Uint8Array }): FileManifest {
  const m: Omit<FileManifest, "sig"> = { v: 1, name: desc.name, size: desc.size, chunk: desc.chunk, sha256: desc.sha256, chunks: desc.chunks.map((c) => (typeof c === "string" ? c : c.sha256)), owner: owner.dev };
  const full = { ...m, sig: b64url(ed25519.sign(body(m), owner.devSeed)) };
  if (!checkManifest(full)) throw new HromadaError("bad_manifest", "the description does not make a valid manifest (chunk size 1 KB - 1 MB, one hash a chunk)");
  return full;
}

/** The manifest is whole and signed by the device it names as owner (check `owner` against whom you trust). */
export function checkManifest(m: unknown): m is FileManifest {
  const x = m as FileManifest;
  if (x?.v !== 1 || typeof x.name !== "string" || typeof x.owner !== "string" || typeof x.sig !== "string" || !HEX64.test(String(x.sha256))) return false;
  if (!Number.isSafeInteger(x.size) || x.size < 0 || !Number.isSafeInteger(x.chunk) || x.chunk < 1024 || x.chunk > MAX_CHUNK) return false;
  if (!Array.isArray(x.chunks) || x.chunks.length !== Math.ceil(x.size / x.chunk) || !x.chunks.every((h) => HEX64.test(String(h)))) return false;
  try { return ed25519.verify(fromB64url(x.sig), body(x), fromB64url(x.owner)); } catch { return false; }
}

/** Serves chunks of shared files and fetches files from several peers. */
export class SwarmFiles {
  private shared = new Map<string, { m: FileManifest; path: string; have: Set<number> | null; fh?: Promise<FileHandle> }>();
  /** 4.0.1: chunk reads at once (more wait their turn: a peer cannot ask for gigabytes of memory or handles) */
  private reading = 0; private queue: Array<() => void> = [];
  private async slot() { if (this.reading >= 16) await new Promise<void>((r) => this.queue.push(r)); this.reading++; }
  private release() { this.reading--; this.queue.shift()?.(); }
  private waits = new Map<string, (d: Uint8Array | null) => void>();
  private nextId = 1;
  constructor(private conn: (dev: string) => Conn | undefined) {}

  /** Serves a file's chunks to peers that ask (all of them, or only `have` when it is partly here). */
  share(m: FileManifest, path: string, have?: Iterable<number>) {
    if (!checkManifest(m)) throw new HromadaError("bad_manifest");
    this.shared.set(m.sha256, { m, path, have: have ? new Set(have) : null });
  }
  unshare(sha256: string) { const s = this.shared.get(sha256); this.shared.delete(sha256); void s?.fh?.then((h) => h.close()).catch(() => {}); }

  /** A cget, cnone or binary chunk from a peer: true when it was one. */
  handle(c: Conn, m: Msg): boolean {
    const x = m as unknown as { t: string; id?: unknown; f?: unknown; i?: unknown };
    if (x.t === "cget") { void this.serve(c, x); return true; }
    if (x.t === "cnone") { const k = c.peer!.dev + "|" + Number(x.id), w = this.waits.get(k); if (w) { this.waits.delete(k); w(null); } return true; }
    return false;
  }
  data(c: Conn, id: number, d: Uint8Array) { const k = c.peer!.dev + "|" + id, w = this.waits.get(k); if (w) { this.waits.delete(k); w(d); } }
  private async serve(c: Conn, x: { id?: unknown; f?: unknown; i?: unknown }) {
    const id = Number(x.id), s = typeof x.f === "string" ? this.shared.get(x.f) : undefined, i = Number(x.i);
    const none = () => c.send({ t: "cnone", id } as unknown as Msg);
    if (!isU32(x.id) || !s || !Number.isSafeInteger(i) || i < 0 || i >= s.m.chunks.length || (s.have && !s.have.has(i))) return none();
    // 5.3.1: at most 256 requests wait for a read; more are answered "none" at once (the queue had no cap)
    if (this.queue.length >= 256) return none();
    await this.slot();
    try {
      // one handle per shared file, opened on the first request and kept while it is shared
      s.fh ??= open(s.path, "r");
      const fh = await s.fh;
      const n = Math.min(s.m.chunk, s.m.size - i * s.m.chunk), buf = Buffer.allocUnsafe(n);
      const { bytesRead } = await fh.read(buf, 0, n, i * s.m.chunk);
      if (bytesRead !== n) return none();
      c.sendBinary(3, idHead(id), buf);
    } catch { s.fh = undefined; none(); } finally { this.release(); }
  }
  private ask(c: Conn, f: string, i: number, timeoutMs: number): Promise<Uint8Array | null> {
    const id = this.nextId++ >>> 0, k = c.peer!.dev + "|" + id;
    return new Promise((res) => {
      const t = setTimeout(() => { this.waits.delete(k); this.waitOn.delete(k); res(null); }, timeoutMs);
      this.waits.set(k, (d) => { clearTimeout(t); this.waitOn.delete(k); res(d); });
      this.waitOn.set(k, c);
      c.send({ t: "cget", id, f, i } as unknown as Msg);
    });
  }
  /** 5.0: which connection each wait went out on. */
  private waitOn = new Map<string, Conn>();
  /** 5.8: whether something asked for over this connection is still awaited. */
  uses(c: Conn): boolean {
    for (const x of this.waitOn.values()) if (x === c) return true;
    return false;
  }
  /**
   * Every wait sent over a connection that ended is answered now. 5.0: only those of that connection - when a direct
   * connection replaced a relayed one, the waits already sent over the new one were answered "none" too.
   */
  connEnded(c: Conn) { for (const [k, w] of this.waits) if (this.waitOn.get(k) === c) { this.waits.delete(k); w(null); } }

  /**
   * Fetches a file from several peers at once: each peer has `window` chunks in flight (8); a chunk that does not match
   * the manifest drops that peer and goes to another; the file is written to `dest`.part and renamed once whole.
   */
  async fetch(m: FileManifest, dest: string, peers: string[], o: { window?: number; timeoutMs?: number; /** 4.0.1: replace an existing file at dest */ overwrite?: boolean } = {}): Promise<SwarmFetchResult> {
    const t0 = Date.now(), from: Record<string, number> = {};
    const done = (ok: boolean, code?: string, bytes = 0): SwarmFetchResult => ({ ok, ...(code ? { code } : {}), bytes, from, ms: Date.now() - t0 });
    if (!checkManifest(m)) return done(false, "bad_manifest");
    const live = peers.filter((d) => this.conn(d)?.proto.includes("mf1"));
    if (!live.length && m.size > 0) return done(false, "no_peers");
    // 4.0.1: as for files sent to this node - no link, nothing overwritten unless asked
    const st = await lstat(dest).catch(() => null), pst = await lstat(dest + ".part").catch(() => null);
    if (st && (st.isSymbolicLink() || !st.isFile())) return done(false, "bad_path");
    if (st && !o.overwrite) return done(false, "exists");
    if (pst && (pst.isSymbolicLink() || !pst.isFile())) return done(false, "bad_path");
    const part = dest + ".part", fh = await open(part, "w+");
    const queue = Array.from({ length: m.chunks.length }, (_, i) => i);
    // what each peer said it lacks (it is not asked for that chunk again), the peers dropped for a wrong chunk, and the
    // chunks in flight (a worker with nothing to take waits while any are: a failed one comes back to the queue)
    const lacks = new Map<string, Set<number>>(), dropped = new Set<string>();
    let bytes = 0, inflight = 0;
    try {
      const take = (dev: string) => { const l = lacks.get(dev); const k = queue.findIndex((i) => !l?.has(i)); return k < 0 ? -1 : queue.splice(k, 1)[0]!; };
      const worker = async (dev: string) => {
        for (;;) {
          const c = this.conn(dev); if (!c || dropped.has(dev)) return;
          const i = take(dev);
          if (i < 0) { if (!inflight) return; await new Promise((r) => setTimeout(r, 5)); continue; }
          inflight++;
          const d = await this.ask(c, m.sha256, i, o.timeoutMs ?? 30_000);
          inflight--;
          const want = Math.min(m.chunk, m.size - i * m.chunk);
          if (!d) { const l = lacks.get(dev) ?? new Set<number>(); l.add(i); lacks.set(dev, l); queue.push(i); continue; } // it lacks it (or did not answer)
          if (d.length !== want || createHash("sha256").update(d).digest("hex") !== m.chunks[i]) { dropped.add(dev); queue.push(i); return; } // a wrong chunk: this peer is done
          await fh.write(d, 0, d.length, i * m.chunk);
          bytes += d.length; from[dev] = (from[dev] ?? 0) + 1;
        }
      };
      await Promise.all(live.flatMap((d) => Array.from({ length: o.window ?? 8 }, () => worker(d))));
      if (queue.length || Object.values(from).reduce((a, b) => a + b, 0) !== m.chunks.length) { await fh.close(); await rm(part, { force: true }); return done(false, "incomplete", bytes); }
      // the whole file, read back, against the manifest
      const h = createHash("sha256"), buf = Buffer.allocUnsafe(MAX_CHUNK);
      for (let at = 0; at < m.size;) { const { bytesRead } = await fh.read(buf, 0, Math.min(buf.length, m.size - at), at); if (!bytesRead) break; h.update(buf.subarray(0, bytesRead)); at += bytesRead; }
      await fh.close();
      if (h.digest("hex") !== m.sha256) { await rm(part, { force: true }); return done(false, "checksum", bytes); }
      await rename(part, dest);
      return done(true, undefined, bytes);
    } catch (e) {
      await fh.close().catch(() => {}); await rm(part, { force: true });
      return done(false, safely(() => (e as { code?: string }).code ?? "io", "io"), bytes);
    }
  }
}
const idHead = (id: number) => { const b = Buffer.allocUnsafe(4); b.writeUInt32BE(id >>> 0, 0); return b; };
