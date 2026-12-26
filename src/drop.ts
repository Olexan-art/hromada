// hromada drop (5.1): a file to a member, where only what the other side does not have yet travels. The sender cuts the
// file into content-defined chunks (a rolling gear hash, as FastCDC: an edit changes only the chunks around it) and
// offers their SHA-256; the receiver cuts its own earlier copy of that file the same way and asks only for the chunks it
// lacks. The new file is put together in `<name>.part` beside the old one, checked whole against its SHA-256, then renamed.
//
//   rpc pvm-drop-offer  { name, size, sha256, chunks: [[len, sha256], ...] }  ->  { id, need: [chunk indices] }
//   stream pvm-drop     "{"drop":id}\n", then for each needed chunk: index u32 | length u32 | bytes
//   rpc pvm-drop-done   { id }  ->  { ok, reused }   (once the receiver has checked and renamed the file)
//
// Only members may drop, never an invite's guest; the receiver names the folder, the sender's file name is a hint
// (safeName), and `from` narrows who may send (device ids or credential names).
import { createHash } from "node:crypto";
import { createReadStream, existsSync } from "node:fs";
import { lstat, mkdir, open, rename, rm, stat } from "node:fs/promises";
import { basename, join } from "node:path";
import type { Mesh } from "./mesh.js";
import { HromadaError, safeName } from "./proto.js";
import type { PvStream } from "./stream.js";

export const DROP_CHUNK = { min: 16 * 1024, avg: 64 * 1024, max: 256 * 1024 };
const MAX_CHUNKS = 400_000;
const HEX64 = /^[0-9a-f]{64}$/;

const GEAR = (() => { const g = new Uint32Array(256); let x = 0x9e3779b9; for (let i = 0; i < 256; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; g[i] = x; } return g; })();
const topBits = (k: number) => (k >= 32 ? 0xffffffff : (((1 << k) - 1) << (32 - k)) >>> 0);
const BITS = Math.round(Math.log2(DROP_CHUNK.avg)), MASK_S = topBits(BITS + 2), MASK_L = topBits(BITS - 2);
/** Where the chunk that starts at buf[0] ends, within the first `n` bytes. */
export function dropCut(buf: Uint8Array, n: number): number {
  if (n <= DROP_CHUNK.min) return n;
  const end = Math.min(n, DROP_CHUNK.max), mid = Math.min(end, DROP_CHUNK.avg);
  let h = 0, i = DROP_CHUNK.min;
  for (; i < mid; i++) { h = ((h << 1) + GEAR[buf[i]!]!) >>> 0; if ((h & MASK_S) === 0) return i + 1; }
  for (; i < end; i++) { h = ((h << 1) + GEAR[buf[i]!]!) >>> 0; if ((h & MASK_L) === 0) return i + 1; }
  return end;
}

export interface DropChunk { off: number; len: number; sha: string }
/** A file's content-defined chunks and its whole SHA-256, read once. */
export async function dropScan(path: string): Promise<{ size: number; sha256: string; chunks: DropChunk[] }> {
  const whole = createHash("sha256"), chunks: DropChunk[] = [];
  let buf: Buffer = Buffer.alloc(0), off = 0;
  const cut = (final: boolean) => {
    while (buf.length && (final || buf.length >= DROP_CHUNK.max)) {
      const n = dropCut(buf, buf.length), c = buf.subarray(0, n);
      chunks.push({ off, len: n, sha: createHash("sha256").update(c).digest("hex") });
      whole.update(c); off += n; buf = buf.subarray(n);
    }
  };
  for await (const d of createReadStream(path, { highWaterMark: 4 * 1024 * 1024 })) { buf = buf.length ? Buffer.concat([buf, d as Buffer]) : (d as Buffer); cut(false); }
  cut(true);
  return { size: off, sha256: whole.digest("hex"), chunks };
}

// ---------- receiving ----------

export interface DropReceiveOptions {
  /** The folder files land in. */
  into: string;
  /** Members that may drop here (device ids or credential names); default: every member. */
  from?: string[];
  /** The largest file taken (20 GB). */
  maxBytes?: number;
  /** A file arrived (ok) or did not (code). */
  onFile?: (e: { name: string; from: string; ok: boolean; code?: string; size: number; chunks: number; reused: number }) => void;
}

/**
 * 5.5: a buffer written whole at a position: a short write goes on from where it stopped, a write that takes nothing is
 * an error (a full disk), so a chunk is never counted as written when only part of it is.
 * @internal exported for the tests
 */
export async function writeAt(fh: { write: (b: Buffer, o: number, l: number, p: number) => Promise<{ bytesWritten: number }> }, b: Buffer, pos: number): Promise<void> {
  for (let done = 0; done < b.length;) {
    const { bytesWritten } = await fh.write(b, done, b.length - done, pos + done);
    if (bytesWritten <= 0) throw new HromadaError("io");
    done += bytesWritten;
  }
}

interface Incoming { id: number; dev: string; who: string; name: string; path: string; part: string; size: number; sha256: string; chunks: Array<[number, string]>; offs: number[]; need: Set<number>; got: number; reused: number; fh: Awaited<ReturnType<typeof open>>; ready: Promise<boolean>; streamed: boolean; last: number; done?: Promise<{ ok: boolean; code?: string }>; /** 5.4: pvm-drop-done is under way */ finishing?: boolean; /** 5.5: the stream was closed at the in-flight limit */ cut?: boolean }

/**
 * 5.4: chunks checked but not yet written to disk, per stream, at most this many bytes; past it the stream is closed
 * and the transfer ends as "cut". 5.5: past half of it the connection is held (nothing more is read: the sender waits,
 * TCP backpressure) until the disk is down to an eighth, so a sender faster than the disk slows down instead of being
 * cut; the limit stays for what no hold can stop.
 */
export const DROP_MAX_INFLIGHT = 16 * 1024 * 1024;

/** 5.4: a path that is a symbolic link (a missing path is not). */
async function isLink(p: string) { try { return (await lstat(p)).isSymbolicLink(); } catch { return false; } }

/** A transfer quiet this long (no chunk, no answer) is dropped: its part removed, its slot freed. */
export const DROP_IDLE_MS = 60_000;

/** 5.9: transfers one member may have here at once, and all members together; past it an offer is answered `busy`. */
export const DROP_MAX_PER_MEMBER = 2, DROP_MAX_LIVE = 8;

/** Takes files members drop on this device. Returns a function that stops taking them (transfers under way end). */
export function dropReceive(mesh: Mesh, o: DropReceiveOptions & { /** tests: the idle limit */ idleMs?: number; /** tests: DROP_MAX_INFLIGHT */ maxInFlight?: number }): () => void {
  const live = new Map<number, Incoming>();
  let nextId = 1, stopped = false;
  /**
   * 5.9: a slot is held from the moment an offer is taken until its files are closed and gone or renamed. It was counted
   * only once an offer had been worked through (links looked at, the earlier copy read, the part opened), so offers sent
   * together all passed the check - 40 of 40 taken with a limit of 2 - and not while the finished file was being checked.
   */
  interface Slot { dev: string; path: string }
  const slots = new Set<Slot>(), slotOf = new WeakMap<Incoming, Slot>();
  const free = (x: Incoming) => { slots.delete(slotOf.get(x)!); };
  const credName = (dev: string) => mesh.node.peers().find((p) => p.dev === dev)?.name ?? "";
  const allowed = (dev: string) => !o.from || o.from.includes(dev) || o.from.includes(credName(dev));
  const report = (x: Incoming, ok: boolean, code?: string) => o.onFile?.({ name: x.name, from: x.who, ok, ...(code ? { code } : {}), size: x.size, chunks: x.chunks.length, reused: x.reused });
  /** 5.1: a transfer that will not finish lets go of everything: the slot, the open file, the part. */
  const abandon = async (x: Incoming, code: string) => {
    if (live.get(x.id) !== x) return;
    live.delete(x.id);
    await x.fh.close().catch(() => {}); await rm(x.part, { force: true }).catch(() => {});
    free(x);
    report(x, false, code);
  };
  // a sender that went quiet, or left the mesh, before it said done
  const sweep = setInterval(() => {
    const here = new Set(mesh.node.peers().map((p) => p.dev)), idle = o.idleMs ?? DROP_IDLE_MS;
    for (const x of live.values()) if (!here.has(x.dev) || Date.now() - x.last > idle) void abandon(x, here.has(x.dev) ? "idle" : "gone");
  }, Math.min(5000, Math.max(100, (o.idleMs ?? DROP_IDLE_MS) / 4)));
  sweep.unref?.();
  // 5.9: a member that left frees its slots at once, not at the next sweep
  const offGone = mesh.node.onGone((dev) => { for (const x of [...live.values()]) if (x.dev === dev) void abandon(x, "gone"); });

  mesh.serve("pvm-drop-offer", (b) => typeof b === "object" && b !== null, async (member, body) => {
    if (stopped || !allowed(member.dev)) throw new HromadaError("refused");
    const b = body as { name?: unknown; size?: unknown; sha256?: unknown; chunks?: unknown };
    if (typeof b.name !== "string" || !Number.isSafeInteger(b.size) || (b.size as number) < 0 || typeof b.sha256 !== "string" || !HEX64.test(b.sha256) || !Array.isArray(b.chunks) || b.chunks.length > MAX_CHUNKS) throw new HromadaError("bad_offer");
    if ((b.size as number) > (o.maxBytes ?? 20e9)) throw new HromadaError("too_large");
    const full = () => { let n = 0; for (const s of slots) if (s.dev === member.dev) n++; return n >= DROP_MAX_PER_MEMBER || slots.size >= DROP_MAX_LIVE; };
    if (full()) throw new HromadaError("busy");
    const chunks = b.chunks as Array<[number, string]>, offs: number[] = [];
    let total = 0;
    for (const c of chunks) {
      if (!Array.isArray(c) || !Number.isSafeInteger(c[0]) || c[0] < 1 || c[0] > DROP_CHUNK.max || typeof c[1] !== "string" || !HEX64.test(c[1])) throw new HromadaError("bad_offer");
      offs.push(total); total += c[0];
    }
    if (total !== b.size) throw new HromadaError("bad_offer");
    const name = safeName(b.name), path = join(o.into, name), part = path + ".part";
    // 5.1: one transfer to a file at a time; never through a symbolic link (at the file or at its part)
    if ([...slots].some((s) => s.path === path)) throw new HromadaError("busy");
    // 5.9: the slot and the name are taken here, before the first await
    const slot: Slot = { dev: member.dev, path };
    slots.add(slot);
    try { return await take(member, slot, { name, part, total, sha256: b.sha256, chunks, offs }); } catch (e) { slots.delete(slot); throw e; }
  });
  const take = async (member: { dev: string; name: string }, slot: Slot, f: { name: string; part: string; total: number; sha256: string; chunks: Array<[number, string]>; offs: number[] }) => {
    const { path } = slot, { name, part, total, chunks, offs } = f;
    for (const p of [path, part]) { try { if ((await lstat(p)).isSymbolicLink()) throw new HromadaError("bad_path"); } catch (e) { if (e instanceof HromadaError) throw e; } }
    // what this side has already: its earlier copy of the file, cut the same way
    const have = new Map<string, DropChunk>();
    if (existsSync(path)) { try { for (const c of (await dropScan(path)).chunks) have.set(c.sha, c); } catch { /* unreadable: take it all */ } }
    const need = new Set<number>();
    chunks.forEach((c, i) => { if (!have.has(c[1])) need.add(i); });
    // 5.1: the folder and the part are made here, so a file system error is this call's answer, not a crash later
    let fh: Incoming["fh"];
    try { await mkdir(o.into, { recursive: true }); fh = await open(part, "w"); } catch { throw new HromadaError("io"); }
    const drop = async (code: string) => { await fh.close().catch(() => {}); await rm(part, { force: true }).catch(() => {}); return new HromadaError(code); };
    try { await fh.truncate(total); } catch { throw await drop("io"); }
    // 5.9: the sender left, or this side stopped, while the offer was worked through
    if (stopped || !mesh.node.peers().some((p) => p.dev === member.dev)) throw await drop("refused");
    const id = nextId++ >>> 0;
    const x: Incoming = { id, dev: member.dev, who: credName(member.dev) || member.name, name, path, part, size: total, sha256: f.sha256, chunks, offs, need: new Set(need), got: 0, reused: chunks.length - need.size, fh, ready: Promise.resolve(true), streamed: false, last: Date.now() };
    if (!need.size) x.done = Promise.resolve({ ok: true }); // nothing to send: no stream comes
    // the chunks this side has go into the part now, from the earlier copy; a failure is kept, never thrown at nobody
    if (x.reused) x.ready = (async () => {
      const old = await open(path, "r");
      try {
        for (let i = 0; i < chunks.length; i++) {
          if (need.has(i)) continue;
          const src = have.get(chunks[i]![1])!, buf = Buffer.allocUnsafe(src.len);
          await old.read(buf, 0, src.len, src.off);
          await writeAt(x.fh, buf, offs[i]!);
        }
      } finally { await old.close(); }
      return true;
    })().catch(() => false);
    slotOf.set(x, slot);
    live.set(id, x);
    return { id, need: [...need] };
  };

  mesh.node.onStream("pvm-drop", (peer, s: PvStream) => {
    let head: Incoming | null = null, buf: Buffer = Buffer.alloc(0), writing: Promise<boolean> = Promise.resolve(true), inFlight = 0, held = false;
    const maxInFlight = o.maxInFlight ?? DROP_MAX_INFLIGHT;
    // 5.5: backpressure - held past half the limit, released at an eighth (and always when the stream ends)
    const hold = () => { if (!held && inFlight > maxInFlight / 2) { held = true; s.conn.hold(); } };
    const release = (all = false) => { if (held && (all || inFlight <= maxInFlight / 8)) { held = false; s.conn.release(); } };
    s.on("end", () => release(true));
    // 5.1: the header line comes within 10 s, or the stream is closed
    const headTimer = setTimeout(() => { if (!head) s.end(); }, 10_000); headTimer.unref?.();
    s.on("data", (d: Buffer) => {
      buf = buf.length ? Buffer.concat([buf, d]) : d;
      if (!head) {
        const i = buf.indexOf(10); if (i < 0) { if (buf.length > 256) s.end(); return; }
        let id = -1; try { id = Number((JSON.parse(buf.subarray(0, i).toString()) as { drop?: unknown }).drop); } catch { /* below */ }
        const x = live.get(id);
        // 5.1: the sender's own transfer, and one stream for it
        if (!x || x.dev !== peer.dev || x.streamed) { s.end(); return; }
        x.streamed = true; head = x; clearTimeout(headTimer); buf = buf.subarray(i + 1);
      }
      const x = head;
      x.last = Date.now();
      while (buf.length >= 8) {
        const idx = buf.readUInt32BE(0), len = buf.readUInt32BE(4);
        if (!x.need.has(idx) || len !== x.chunks[idx]![0]) { s.end(); return; }
        if (buf.length < 8 + len) break;
        const data = Buffer.from(buf.subarray(8, 8 + len)); buf = buf.subarray(8 + len);
        if (createHash("sha256").update(data).digest("hex") !== x.chunks[idx]![1]) { s.end(); return; }
        // 5.4: what waits for the disk is bounded
        if (inFlight + len > maxInFlight) { x.cut = true; s.end(); return; }
        x.need.delete(idx);
        inFlight += len;
        // 5.5: the count comes down for every queued chunk, a failed one's too, so a disk error never leaves the connection held
        writing = writing.then(async (ok) => { try { if (!ok) return false; await writeAt(x.fh, data, x.offs[idx]!); x.got++; return true; } catch { return false; } finally { inFlight -= len; release(); } });
        hold();
      }
    });
    s.on("end", () => {
      clearTimeout(headTimer);
      if (!head) return;
      const x = head;
      x.done = writing.then((ok) => (ok ? { ok: true } : { ok: false, code: "io" }));
      // 5.1: a stream cut before every chunk came - the transfer will not finish
      if (x.need.size) setTimeout(() => { if (live.get(x.id) === x && x.need.size) void abandon(x, "cut"); }, 2000).unref?.();
    });
  });

  mesh.serve("pvm-drop-done", (b) => typeof b === "object" && b !== null && Number.isSafeInteger((b as { id?: unknown }).id), async (member, body) => {
    const x = live.get((body as { id: number }).id);
    if (!x || x.dev !== member.dev) throw new HromadaError("refused");
    // 5.4: one finish per transfer - set before the first await, so two calls with one id do not both close and rename
    if (x.finishing) throw new HromadaError("busy");
    x.finishing = true;
    let taken = false; // off `live`, so its slot is freed here and not by abandon()
    x.last = Date.now();
    const fail = async (code: string) => { await abandon(x, code); return { ok: false, code }; };
    try {
      if (!(await x.ready)) return await fail("io");
      for (let t = 0; t < 600 && !x.done; t++) await new Promise((r) => setTimeout(r, 50)); // the stream's last bytes
      const d = await x.done;
      if (live.get(x.id) !== x) return { ok: false, code: "gone" }; // 5.9: given up meanwhile (and reported)
      if (x.cut) return await fail("cut"); // 5.5: said as it is, even when the sender asks before it saw the stream close
      if (!d?.ok) return await fail(d?.code ?? "missing");
      if (x.need.size) return await fail("missing");
      live.delete(x.id); taken = true;
      await x.fh.close();
      const h = createHash("sha256");
      for await (const c of createReadStream(x.part)) h.update(c as Buffer);
      if (h.digest("hex") !== x.sha256 || (await stat(x.part)).size !== x.size) { await rm(x.part, { force: true }); report(x, false, "checksum"); return { ok: false, code: "checksum" }; }
      // 5.4: never through a symbolic link put at the file or at its part while the transfer ran (as files.ts)
      if ((await isLink(x.path)) || (await isLink(x.part))) { await rm(x.part, { force: true }); report(x, false, "bad_path"); return { ok: false, code: "bad_path" }; }
      // 5.4: tried again (5 x 20 ms) when Windows answers EPERM, EBUSY or EACCES (a scanner holding the new file a moment)
      for (let i = 1; ; i++) {
        try { await rename(x.part, x.path); break; } catch (e) {
          const code = (e as { code?: string }).code;
          if (i >= 5 || (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES")) throw e;
          await new Promise((r) => setTimeout(r, 20));
        }
      }
      report(x, true);
      return { ok: true, reused: x.reused };
    } catch { live.set(x.id, x); return await fail("io"); } finally { if (taken) free(x); }
  });

  return () => { stopped = true; clearInterval(sweep); offGone(); for (const x of [...live.values()]) void abandon(x, "stopped"); };
}

// ---------- sending ----------

/** 5.5: the most bytes one read takes for neighbouring chunks (4 MiB). */
export const DROP_READ_GROUP = 4 * 1024 * 1024;
/**
 * 5.5: the needed chunks as runs of neighbours in the file (each starts where the one before ended), a run at most
 * DROP_READ_GROUP bytes (one chunk larger than that is a run of its own).
 * @internal exported for the tests
 */
export function dropGroups(need: readonly number[], chunks: readonly { off: number; len: number }[]): number[][] {
  const out: number[][] = [];
  let run: number[] = [], bytes = 0;
  for (const i of need) {
    const c = chunks[i]!, last = run.length ? chunks[run[run.length - 1]!]! : null;
    if (last && last.off + last.len === c.off && bytes + c.len <= DROP_READ_GROUP) { run.push(i); bytes += c.len; continue; }
    if (run.length) out.push(run);
    run = [i]; bytes = c.len;
  }
  if (run.length) out.push(run);
  return out;
}

export interface DropResult { name: string; size: number; chunks: number; reused: number; sentBytes: number }

/** Drops `file` on a member (device id or name): only the chunks the member lacks travel. Rejects with a HromadaError. */
export async function dropSend(mesh: Mesh, to: string, file: string, o: { name?: string; onProgress?: (p: { sentChunks: number; needChunks: number; sentBytes: number }) => void; timeoutMs?: number } = {}): Promise<DropResult> {
  // 5.2: a device id or the name in a credential - never the name a member advertises about itself
  const m = mesh.member(to);
  if (!m) throw new HromadaError("gone", `${to} is not connected`);
  const scan = await dropScan(file), name = o.name ?? basename(file);
  if (scan.chunks.length > MAX_CHUNKS) throw new HromadaError("too_large");
  const offer = (await mesh.call(m.dev, "pvm-drop-offer", { name, size: scan.size, sha256: scan.sha256, chunks: scan.chunks.map((c) => [c.len, c.sha]) }, { timeoutMs: o.timeoutMs ?? 120_000 })) as { id: number; need: number[] };
  const need = offer.need.filter((i) => Number.isSafeInteger(i) && i >= 0 && i < scan.chunks.length);
  let sentBytes = 0, sentChunks = 0;
  if (need.length) {
    const s = mesh.node.openStream(m.dev, "pvm-drop");
    s.write(Buffer.from(JSON.stringify({ drop: offer.id }) + "\n"));
    const fh = await open(file, "r");
    try {
      // 5.5: chunks next to each other in the file are read at once (up to DROP_READ_GROUP), scattered ones each alone -
      // nothing is read that is not sent; a read is repeated until it has every byte it asked for
      for (const group of dropGroups(need, scan.chunks)) {
        const first = scan.chunks[group[0]!]!, len = group.reduce((n, i) => n + scan.chunks[i]!.len, 0), data = Buffer.allocUnsafe(len);
        for (let got = 0; got < len;) { const { bytesRead } = await fh.read(data, got, len - got, first.off + got); if (!bytesRead) throw new HromadaError("failed", "the file changed while it was sent"); got += bytesRead; }
        const out = Buffer.allocUnsafe(len + 8 * group.length);
        let at = 0, from = 0;
        for (const i of group) { const c = scan.chunks[i]!; out.writeUInt32BE(i, at); out.writeUInt32BE(c.len, at + 4); data.copy(out, at + 8, from, from + c.len); at += 8 + c.len; from += c.len; }
        if (s.ended) throw new HromadaError("gone", "the transfer was cut");
        if (!s.write(out)) await new Promise<void>((r) => s.once("drain", () => r()));
        for (const i of group) { sentBytes += scan.chunks[i]!.len; sentChunks++; o.onProgress?.({ sentChunks, needChunks: need.length, sentBytes }); }
      }
    } finally { await fh.close(); s.end(); } // 5.9: ended on a failure too: the receiver lets go of the transfer at once
  }
  const done = (await mesh.call(m.dev, "pvm-drop-done", { id: offer.id }, { timeoutMs: o.timeoutMs ?? 120_000 })) as { ok: boolean; code?: string };
  if (!done.ok) throw new HromadaError(done.code === "checksum" ? "checksum" : "failed", `the receiver could not keep the file (${done.code})`);
  return { name, size: scan.size, chunks: scan.chunks.length, reused: scan.chunks.length - need.length, sentBytes };
}
