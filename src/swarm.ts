// hromada/hyperswarm: the internet without a server of ours.
// computers anywhere find each other on the public Hyperswarm DHT and connect through their home routers (UDP hole
// punching). There is no server of ours on the way. Each connection is handed to the same node as a local one, so
// the credential check, the encryption and the work over it are the same.
//
// Addresses: Hyperswarm knows a peer's address to reach it; this module never reads it, logs it or passes it on.
import { createRequire } from "node:module";
import { sha256 } from "@noble/hashes/sha2.js";
import { HromadaError, type PeerNode, type Wire } from "./lan.js";
import { utf8 } from "./util.js";

/**
 * The topic a network meets under, from its name: everyone running it joins this one; who may stay is decided by the
 * credential check, not by it. The app names its network (2.0: there is no default).
 */
export const swarmTopic = (name: string): Uint8Array => sha256(utf8(name));
/**
 * 4.1: a DHT topic only one organisation's members can compute: the name with a secret they share (an issuer's key, an
 * org secret), optionally with the day so that the topic moves every day. On a public DHT, a topic is the list of the IP
 * addresses of everyone in it; a private topic keeps that list to the members.
 */
export const privateTopic = (name: string, secret: string | Uint8Array, rotate: "day" | "never" = "never"): Uint8Array =>
  sha256(utf8(name + "\u0000" + (typeof secret === "string" ? secret : Buffer.from(secret).toString("base64url")) + "\u0000" + (rotate === "day" ? Math.floor(Date.now() / 86_400_000) : "")));

export interface SwarmOptions {
  /** Where `hyperswarm` is resolved from (the app's own modules when built in); default: next to this file. */
  modulesFrom?: string;
  /** A private DHT's bootstrap nodes (tests); default: the public DHT. */
  bootstrap?: Array<{ host: string; port: number }>;
  topic?: Uint8Array;
  maxPeers?: number;
}

interface Discovery { flushed(): Promise<void>; refresh(): Promise<unknown> }
/** What Hyperswarm knows of a peer: banned, it is not dialled. */
interface Banned { ban(v: boolean): void }

export class SwarmLink {
  private topic(): Uint8Array { if (this.o.topic?.length !== 32) throw new HromadaError("no_topic", "SwarmLink: a 32-byte topic is required (swarmTopic(name))"); return this.o.topic; }
  /** Hyperswarm, loaded at start (an optional dependency): only the calls this class makes. */
  private swarm: { on(ev: "connection", f: (conn: Wire & { on(ev: "error", f: () => void): unknown }, info?: Banned) => void): unknown; join(topic: Buffer, o: { server: boolean; client: boolean }): Discovery; destroy(): Promise<void> } | null = null;
  /** Peers met through the DHT so far (connections, not computers: one computer may come twice). */
  met = 0;
  error = "";

  constructor(private node: PeerNode, private o: SwarmOptions = {}) {}

  async start(): Promise<void> {
    const req = createRequire(this.o.modulesFrom ?? import.meta.url);
    const Hyperswarm = req("hyperswarm");
    this.swarm = new Hyperswarm({ maxPeers: this.o.maxPeers ?? 24, ...(this.o.bootstrap ? { bootstrap: this.o.bootstrap } : {}) });
    // 5.8: a peer left: it may be dialled through the DHT again, and the topic is looked up now - Hyperswarm's own lookup
    // comes every ten minutes, and it has forgotten a peer whose DHT connection was the duplicate
    this.offGone = this.node.onGone((dev) => {
      this.parked.get(dev)?.ban(false);
      this.parked.delete(dev);
      this.refresh();
    });
    this.swarm!.on("connection", (conn, info) => {
      // a reset or a closed peer must never become an uncaught error (it did in the first test: a dialog in the app)
      conn.on("error", () => {});
      this.met++;
      const c = this.node.adopt(conn, false, "", "dht");
      const end = c?.onEnd;
      if (!c || !end || !info) return;
      // 5.8: ended as a duplicate: a better link to this peer is open, and Hyperswarm must not dial it again until that
      // one goes
      c.onEnd = (x, code) => {
        if (code === "duplicate" && x.peer) {
          this.parked.set(x.peer.dev, info);
          info.ban(true);
        }
        end(x, code);
      };
    });
    const d = this.swarm!.join(Buffer.from(this.topic()), { server: true, client: true });
    this.discovery = d;
    await d.flushed();
  }

  private discovery: Discovery | null = null;
  private offGone: () => void = () => {};
  /** Peers met through the DHT that a better link serves now, by device id. */
  private parked = new Map<string, Banned>();
  /** 5.8: looks the topic up again now (a computer that woke up; a peer that left is looked up by itself). */
  refresh(): void { void this.discovery?.refresh().catch(() => {}); }
  async stop(): Promise<void> {
    this.offGone();
    this.parked.clear();
    this.discovery = null;
    const s = this.swarm; this.swarm = null;
    if (s) await s.destroy().catch(() => {});
  }
}
