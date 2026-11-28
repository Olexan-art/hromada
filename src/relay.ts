// pvlink/relay: for networks where holepunching fails (UDP blocked, symmetric NAT, an office firewall). A relay is a dumb
// pipe: two clients that name the same room are joined byte for byte. It sees only what pvlink already encrypts (with a
// private hello, not even who the two are); it keeps no state but the rooms waiting for their second client.
//
//   client -> relay:  64 hex characters (the room) + "\n", then the pvlink connection as usual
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
  return createHash("sha256").update(`pvlink-relay\u0000${x}\u0000${y}\u0000${secret}`).digest("hex");
}

export interface RelayOptions { port?: number; host?: string; /** rooms waiting at once (1000) */ maxRooms?: number; /** how long a room waits for its second client (60 s) */ waitMs?: number }
export interface Relay { port: number; rooms(): number; close(): Promise<void> }

/** Starts a relay. It joins two clients per room; a third in a full room, a bad first line or a full relay is closed. */
export async function startRelay(o: RelayOptions = {}): Promise<Relay> {
  const waiting = new Map<string, { sock: net.Socket; early: Buffer[]; timer: ReturnType<typeof setTimeout> }>();
  const live = new Set<net.Socket>();
  const server = net.createServer((sock) => {
    live.add(sock); sock.on("close", () => live.delete(sock)); sock.on("error", () => {});
    let head = Buffer.alloc(0);
    const t = setTimeout(() => sock.destroy(), 5000); // the room line comes at once or not at all
    const onData = (d: Buffer) => {
      head = Buffer.concat([head, d]);
      if (head.length < 65) return;
      sock.off("data", onData); clearTimeout(t);
      const room = head.subarray(0, 64).toString("latin1"), rest = head.subarray(65);
      if (!/^[0-9a-f]{64}$/.test(room) || head[64] !== 0x0a) return void sock.destroy();
      const first = waiting.get(room);
      if (!first) {
        if (waiting.size >= (o.maxRooms ?? 1000)) return void sock.destroy();
        const early: Buffer[] = rest.length ? [Buffer.from(rest)] : [];
        const keep = (b: Buffer) => early.push(b);
        sock.on("data", keep);
        const timer = setTimeout(() => { waiting.delete(room); sock.destroy(); }, o.waitMs ?? 60_000);
        waiting.set(room, { sock, early, timer });
        sock.once("close", () => { if (waiting.get(room)?.sock === sock) { clearTimeout(timer); waiting.delete(room); } });
        (sock as net.Socket & { keep?: typeof keep }).keep = keep;
        return;
      }
      // the second client: join the two, the first one's early bytes first
      waiting.delete(room); clearTimeout(first.timer);
      const a = first.sock, b = sock;
      a.off("data", (a as net.Socket & { keep?: (b: Buffer) => void }).keep!);
      for (const e of first.early) b.write(e);
      if (rest.length) a.write(rest);
      a.pipe(b); b.pipe(a);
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
export function relayDial(node: PeerNode, host: string, port: number, room: string, timeoutMs = 30_000): Promise<PeerInfo | null> {
  return new Promise((resolve) => {
    let s: net.Socket;
    try { s = net.connect({ host, port }); } catch { return resolve(null); }
    const t = setTimeout(() => { s.destroy(); resolve(null); }, timeoutMs);
    s.once("error", () => { clearTimeout(t); resolve(null); });
    s.once("connect", () => {
      s.write(room + "\n");
      const c = node.adopt(s, false);
      if (!c) { clearTimeout(t); return resolve(null); }
      const ready = c.onReady; c.onReady = (x) => { ready(x); clearTimeout(t); resolve(x.peer); };
      const end = c.onEnd; c.onEnd = (x, code) => { end(x, code); clearTimeout(t); resolve(null); };
    });
  });
}
