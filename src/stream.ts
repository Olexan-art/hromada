// 4.0 (st1): binary streams between two peers over their connection - a node opens one of a kind the other
// accepts, writes bytes, ends it. Data travels as binary frames of type 4 (0x01 | 4 | stream id u32 | data), under the
// connection's encryption and backpressure; nothing is copied into JSON.
//
//   sopen {id, s: kind}   sclose {id}
import { EventEmitter } from "node:events";
import type { Conn, Msg } from "./conn.js";
import { HromadaError, type PeerInfo } from "./proto.js";

/** One side of a stream: `write(data)` (false when the connection is behind: wait for "drain"), `end()`; events "data", "end". */
export class PvStream extends EventEmitter {
  ended = false;
  /** 5.8: true at "end" when the connection went before the other side closed the stream: what came may not be all of it. */
  cut = false;
  /** 5.8: small writes of one turn wait for its end and go as one frame: a frame costs a seal, a header and a message */
  private small: Buffer[] = [];
  private smallBytes = 0;
  private turn = false;
  /** Sends what waits (the library calls it: at the turn's end, before a large write, the stream's end, the node's stop). */
  sendWaiting() {
    this.turn = false;
    if (!this.smallBytes) return;
    const b = this.small.length === 1 ? this.small[0]! : Buffer.concat(this.small, this.smallBytes);
    this.small = [];
    this.smallBytes = 0;
    if (this.c.open) this.c.sendBinary(4, head(this.id), b);
  }
  private drainPending = false;
  /** 4.3: what came before anybody listened to "data" (a handler that awaited something first lost it) - up to 16 MB */
  private held: Buffer[] = [];
  private heldBytes = 0;
  private endHeld = false;
  static MAX_HELD = 16 * 1024 * 1024;
  /** 5.0: the connection this stream runs on (a stream never moves to another connection to the same peer). */
  get conn(): Conn { return this.c; }
  constructor(private c: Conn, readonly id: number, readonly kind: string, private closeOut: () => void) {
    super();
    this.on("newListener", (ev) => { if (ev === "data" && (this.held.length || this.endHeld)) queueMicrotask(() => this.flush()); });
  }
  /** Bytes from the peer: to the listeners, or held until one comes. */
  push(d: Buffer) {
    if (this.listenerCount("data") && !this.held.length) { this.emit("data", d); return; }
    this.heldBytes += d.length;
    if (this.heldBytes > PvStream.MAX_HELD) { this.held = []; this.heldBytes = 0; this.end(); return; }
    this.held.push(d);
  }
  /** The peer closed it: "end" once what is held has been read. */
  finish() { if (this.held.length) this.endHeld = true; else this.emit("end"); }
  private flush() {
    while (this.held.length && this.listenerCount("data")) { const d = this.held.shift()!; this.heldBytes -= d.length; this.emit("data", d); }
    if (!this.held.length && this.endHeld) { this.endHeld = false; this.emit("end"); }
  }
  write(data: Uint8Array): boolean {
    if (this.ended) throw new HromadaError("ended", "the stream has ended");
    if (data.length < SMALL_WRITE) {
      this.small.push(Buffer.from(data)); // a copy: the caller may reuse its buffer
      this.smallBytes += data.length;
      if (this.smallBytes >= MERGED_MAX) this.sendWaiting();
      else if (!this.turn) { this.turn = true; setImmediate(() => this.sendWaiting()); }
    } else {
      this.sendWaiting();
      for (let at = 0; at < data.length; at += 1024 * 1024) this.c.sendBinary(4, head(this.id), data.subarray(at, Math.min(data.length, at + 1024 * 1024)));
    }
    if (!this.c.isBlocked) return true;
    // 4.0.1: one wait for the drain however many writes found the connection behind
    if (!this.drainPending) { this.drainPending = true; void this.c.drained().then(() => { this.drainPending = false; this.emit("drain"); }); }
    return false;
  }
  end() { if (this.ended) return; this.sendWaiting(); this.ended = true; this.c.send({ t: "sclose", id: this.id } as unknown as Msg); this.closeOut(); this.emit("end"); }
}
const SMALL_WRITE = 64 * 1024, MERGED_MAX = 256 * 1024;
const head = (id: number) => { const b = Buffer.allocUnsafe(4); b.writeUInt32BE(id >>> 0, 0); return b; };

export class Streams {
  private kinds = new Map<string, (peer: PeerInfo, s: PvStream) => void>();
  private open_ = new Map<string, PvStream>();
  private nextId = 1;
  /** 4.0.1: incoming streams one peer may hold open at once */
  static MAX_INCOMING = 64;
  constructor(private conn: (dev: string) => Conn | undefined, private me: () => string) {}
  /** 4.0.1: the side with the smaller device id opens odd ids, the other even: two streams opened at once never share one. */
  private mine(dev: string) { return this.me() < dev ? 1 : 0; }
  private key(dev: string, id: number) { return dev + ((id & 1) === this.mine(dev) ? "|o" : "|i") + id; }
  accept(kind: string, h: (peer: PeerInfo, s: PvStream) => void) {
    if (!/^[a-z][a-z0-9-]{1,40}$/.test(kind)) throw new HromadaError("bad_type", `stream kind ${kind}: lower case letters, digits and dashes`);
    this.kinds.set(kind, h);
  }
  open(dev: string, kind: string): PvStream {
    const c = this.conn(dev);
    if (!c) throw new HromadaError("gone");
    if (!c.proto.includes("st1")) throw new HromadaError("unsupported");
    const id = (this.nextId++ * 2 + this.mine(dev)) >>> 0, k = dev + "|o" + id;
    const s = new PvStream(c, id, kind, () => this.open_.delete(k));
    this.open_.set(k, s);
    c.send({ t: "sopen", id, s: kind } as unknown as Msg);
    return s;
  }
  handle(c: Conn, m: Msg): boolean {
    const x = m as unknown as { t: string; id?: number; s?: string };
    if (x.t === "sopen") {
      const dev = c.peer!.dev, h = this.kinds.get(x.s!), k = dev + "|i" + x.id;
      let mine = 0; for (const key of this.open_.keys()) if (key.startsWith(dev + "|i")) mine++;
      // an id of this side's parity cannot be the peer's to open; past the cap, a new stream is closed at once
      if (!h || this.open_.has(k) || (x.id! & 1) === this.mine(dev) || mine >= Streams.MAX_INCOMING) { c.send({ t: "sclose", id: x.id } as unknown as Msg); return true; }
      const s = new PvStream(c, x.id!, x.s!, () => this.open_.delete(k));
      this.open_.set(k, s);
      try { h(c.peer!, s); } catch { s.end(); }
      return true;
    }
    if (x.t === "sclose") {
      const k = this.key(c.peer!.dev, x.id!), s = this.open_.get(k);
      if (s && !s.ended) { s.ended = true; this.open_.delete(k); s.finish(); }
      return true;
    }
    return false;
  }
  /** 5.0: streams open with a peer now, both ways (for a panel). */
  count(dev: string): number { let n = 0; for (const k of this.open_.keys()) if (k.startsWith(dev + "|")) n++; return n; }
  data(c: Conn, id: number, d: Uint8Array) {
    const s = this.open_.get(this.key(c.peer!.dev, id));
    if (s && !s.ended && s.conn === c) s.push(Buffer.from(d)); // 5.0: only over the connection the stream runs on
  }
  /** 5.8: whether a stream is open over this connection. */
  uses(c: Conn): boolean {
    for (const s of this.open_.values()) if (s.conn === c) return true;
    return false;
  }
  /** 5.8: what small writes still wait for their turn's end goes out now (the node stops). */
  flush() { for (const s of this.open_.values()) s.sendWaiting(); }
  /**
   * The streams of a connection that ended end too. 5.0: only that connection's - when a direct connection replaced a
   * relayed one, streams already opened over the new one were ended with the old one.
   */
  connEnded(c: Conn) {
    for (const [k, s] of this.open_) if (s.conn === c) { this.open_.delete(k); if (!s.ended) { s.ended = true; s.cut = true; s.finish(); } }
  }
}
