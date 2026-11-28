// pvlink 4.0 (st1): binary streams between two peers over their connection - a node opens one of a kind the other
// accepts, writes bytes, ends it. Data travels as binary frames of type 4 (0x01 | 4 | stream id u32 | data), under the
// connection's encryption and backpressure; nothing is copied into JSON.
//
//   sopen {id, s: kind}   sclose {id}
import { EventEmitter } from "node:events";
import type { Conn, Msg } from "./conn.js";
import { PvlinkError, type PeerInfo } from "./proto.js";

/** One side of a stream: `write(data)` (false when the connection is behind: wait for "drain"), `end()`; events "data", "end". */
export class PvStream extends EventEmitter {
  ended = false;
  constructor(private c: Conn, readonly id: number, readonly kind: string, private closeOut: () => void) { super(); }
  write(data: Uint8Array): boolean {
    if (this.ended) throw new PvlinkError("ended", "the stream has ended");
    for (let at = 0; at < data.length; at += 1024 * 1024) this.c.sendBinary(4, head(this.id), data.subarray(at, Math.min(data.length, at + 1024 * 1024)));
    if (!this.c.isBlocked) return true;
    void this.c.drained().then(() => this.emit("drain"));
    return false;
  }
  end() { if (this.ended) return; this.ended = true; this.c.send({ t: "sclose", id: this.id } as unknown as Msg); this.closeOut(); this.emit("end"); }
}
const head = (id: number) => { const b = Buffer.allocUnsafe(4); b.writeUInt32BE(id >>> 0, 0); return b; };

export class Streams {
  private kinds = new Map<string, (peer: PeerInfo, s: PvStream) => void>();
  private open_ = new Map<string, PvStream>();
  private nextId = 1;
  constructor(private conn: (dev: string) => Conn | undefined) {}
  accept(kind: string, h: (peer: PeerInfo, s: PvStream) => void) {
    if (!/^[a-z][a-z0-9-]{1,40}$/.test(kind)) throw new PvlinkError("bad_type", `stream kind ${kind}: lower case letters, digits and dashes`);
    this.kinds.set(kind, h);
  }
  open(dev: string, kind: string): PvStream {
    const c = this.conn(dev);
    if (!c) throw new PvlinkError("gone");
    if (!c.proto.includes("st1")) throw new PvlinkError("unsupported");
    // ids this side opens are odd, the other side's even: the two never collide
    const id = ((this.nextId++ * 2 + 1) >>> 0), k = dev + "|o" + id;
    const s = new PvStream(c, id, kind, () => this.open_.delete(k));
    this.open_.set(k, s);
    c.send({ t: "sopen", id, s: kind } as unknown as Msg);
    return s;
  }
  handle(c: Conn, m: Msg): boolean {
    const x = m as unknown as { t: string; id?: number; s?: string };
    if (x.t === "sopen") {
      const h = this.kinds.get(x.s!), k = c.peer!.dev + "|i" + x.id;
      if (!h || this.open_.has(k)) { c.send({ t: "sclose", id: x.id } as unknown as Msg); return true; }
      const s = new PvStream(c, x.id!, x.s!, () => this.open_.delete(k));
      this.open_.set(k, s);
      try { h(c.peer!, s); } catch { s.end(); }
      return true;
    }
    if (x.t === "sclose") {
      const dev = c.peer!.dev;
      for (const k of [dev + "|i" + x.id, dev + "|o" + x.id]) { const s = this.open_.get(k); if (s && !s.ended) { s.ended = true; this.open_.delete(k); s.emit("end"); } }
      return true;
    }
    return false;
  }
  data(c: Conn, id: number, d: Uint8Array) {
    const dev = c.peer!.dev, s = this.open_.get(dev + "|i" + id) ?? this.open_.get(dev + "|o" + id);
    if (s && !s.ended) s.emit("data", Buffer.from(d));
  }
  connEnded(c: Conn) {
    if (!c.peer) return;
    const pre = c.peer.dev + "|";
    for (const [k, s] of this.open_) if (k.startsWith(pre)) { this.open_.delete(k); if (!s.ended) { s.ended = true; s.emit("end"); } }
  }
}
