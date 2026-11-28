// hromada/relay: for networks where holepunching fails (UDP blocked, symmetric NAT, an office firewall). A relay is a dumb
// pipe: two clients that name the same room are joined byte for byte. It sees only what hromada already encrypts (with a
// private hello, not even who the two are); it keeps no state but the rooms waiting for their second client.
//
//   client -> relay:  64 hex characters (the room) + "\n"
//   relay -> both:    "OK\n" once the second client is there; then the hromada connection as usual (4.0.1: a client
//                     starts its handshake only after OK, so nothing waits in the relay and no handshake times out)
import net from "node:net";
import { createHash } from "node:crypto";
import type { PeerNode } from "./node.js";
import type { PeerInfo } from "./proto.js";

/**
 * The room two devices meet in: SHA-256 of their device ids (sorted) and an optional shared secret, as hex. Both sides
 * compute it; the relay learns nothing it can turn back into the devices without guessing them (add a secret to stop that).
 */
export function relayRoom(devA: string, devB: string, secret = ""): string {
  const [x, y] = devA < devB ? [devA, devB] : [devB, devA];
  // the room's name on the wire keeps the name the protocol had ("pvlink-relay"): peers of every version meet
  return createHash("sha256").update(`pvlink-relay\u0000${x}\u0000${y}\u0000${secret}`).digest("hex");
}

export interface RelayOptions { port?: number; host?: string; /** rooms waiting at once (1000) */ maxRooms?: number; /** clients at once (4000) */ maxClients?: number; /** how long a room waits for its second client (60 s) */ waitMs?: number }
export interface Relay { port: number; rooms(): number; close(): Promise<void> }

/** Starts a relay. It joins two clients per room; a third in a full room, a bad first line or a full relay is closed. */
export async function startRelay(o: RelayOptions = {}): Promise<Relay> {
  const waiting = new Map<string, { sock: net.Socket; timer: ReturnType<typeof setTimeout> }>();
  const live = new Set<net.Socket>();
  const server = net.createServer((sock) => {
    if (live.size >= (o.maxClients ?? 4000)) return void sock.destroy();
    live.add(sock); sock.on("close", () => live.delete(sock)); sock.on("error", () => {});
    let head = Buffer.alloc(0);
    const t = setTimeout(() => sock.destroy(), 5000); // the room line comes at once or not at all
    const onData = (d: Buffer) => {
      head = Buffer.concat([head, d]);
      if (head.length < 65) return;
      if (head.length > 65) return void sock.destroy(); // nothing may follow the room line before OK
      sock.off("data", onData); clearTimeout(t);
      const room = head.subarray(0, 64).toString("latin1"), rest = head.subarray(65);
      if (!/^[0-9a-f]{64}$/.test(room) || head[64] !== 0x0a) return void sock.destroy();
      const first = waiting.get(room);
      if (!first) {
        if (waiting.size >= (o.maxRooms ?? 1000)) return void sock.destroy();
        sock.pause(); // nothing is read (or held) until the pair is made
        const timer = setTimeout(() => { waiting.delete(room); sock.destroy(); }, o.waitMs ?? 60_000);
        waiting.set(room, { sock, timer });
        sock.once("close", () => { if (waiting.get(room)?.sock === sock) { clearTimeout(timer); waiting.delete(room); } });
        return;
      }
      // the second client: join the two, the first one's early bytes first
      waiting.delete(room); clearTimeout(first.timer);
      const a = first.sock, b = sock;
      void rest;
      a.write("OK\n"); b.write("OK\n");
      a.pipe(b); b.pipe(a); a.resume();
      a.on("close", () => b.destroy()); b.on("close", () => a.destroy());
    };
    sock.on("data", onData);
  });
  await new Promise<void>((r) => server.listen(o.port ?? 0, o.host, () => r()));
  return {
    port: (server.address() as net.AddressInfo).port,
    rooms: () => waiting.size,
    close: () => new Promise<void>((r) => { for (const s of live) s.destroy(); for (const w of waiting.values()) clearTimeout(w.timer); server.close(() => r()); }),
  };
}

/**
 * Connects a node to a peer through a relay: both sides call it with the same room (relayRoom of their two devices).
 * Resolves with the peer once the handshake through the relay is done, or null.
 */
export function relayDial(node: PeerNode, host: string, port: number, room: string, timeoutMs = 30_000, o: { /** 4.3: gives up the wait (a node that stops) */ signal?: AbortSignal } = {}): Promise<PeerInfo | null> {
  return new Promise((done) => {
    if (o.signal?.aborted) return done(null);
    const resolve = (v: PeerInfo | null) => { o.signal?.removeEventListener("abort", onAbort); done(v); };
    const onAbort = () => { clearTimeout(t); if (!s.destroyed) s.destroy(); resolve(null); };
    let s: net.Socket;
    try { s = net.connect({ host, port }); } catch { return resolve(null); }
    const t = setTimeout(() => { s.destroy(); resolve(null); }, timeoutMs);
    o.signal?.addEventListener("abort", onAbort, { once: true });
    s.once("error", () => { clearTimeout(t); resolve(null); });
    s.once("connect", () => {
      s.write(room + "\n");
      // 4.0.1: the handshake starts once the relay says the other side is there
      let got = Buffer.alloc(0);
      const onOk = (d: Buffer) => {
        got = Buffer.concat([got, d]);
        if (got.length < 3) return;
        s.off("data", onOk);
        if (got.subarray(0, 3).toString("latin1") !== "OK\n") { clearTimeout(t); s.destroy(); return resolve(null); }
        s.pause(); if (got.length > 3) s.unshift(got.subarray(3));
        start();
      };
      s.on("data", onOk);
    });
    const start = () => {
      const c = node.adopt(s, false, "", "relay");
      s.resume(); // paused to put back what came after OK; adopting does not resume an explicitly paused socket
      if (!c) { clearTimeout(t); return resolve(null); }
      const ready = c.onReady; c.onReady = (x) => { ready(x); clearTimeout(t); resolve(x.peer); };
      const end = c.onEnd; c.onEnd = (x, code) => { end(x, code); clearTimeout(t); resolve(null); };
    };
  });
}
