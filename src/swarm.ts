// Stage 2 of docs/PLAN-P2P.md (owner, 2026-11-27: "the global web matters most, ideally with no server at all"):
// computers anywhere find each other on the public Hyperswarm DHT and connect through their home routers (UDP hole
// punching). There is no server of ours on the way. Each connection is handed to the same LanNode as a local one, so
// the credential check, the encryption and the work over it are the same.
//
// Addresses: Hyperswarm knows a peer's address to reach it; this module never reads it, logs it or passes it on.
import { createRequire } from "node:module";
import { sha256 } from "@noble/hashes/sha2.js";
import type { LanNode } from "./lan.js";
import { utf8 } from "./util.js";

/** Everyone running the network meets under this topic; who may stay is decided by the credential check, not by it. */
export const SWARM_TOPIC = sha256(utf8("gllmolfar/pavutyna/v1"));

export interface SwarmOptions {
  /** Where `hyperswarm` is resolved from (the app's own modules when built in); default: next to this file. */
  modulesFrom?: string;
  /** A private DHT's bootstrap nodes (tests); default: the public DHT. */
  bootstrap?: Array<{ host: string; port: number }>;
  topic?: Uint8Array;
  maxPeers?: number;
}

export class SwarmLink {
  private swarm: any = null;
  /** Peers met through the DHT so far (connections, not computers: one computer may come twice). */
  met = 0;
  error = "";

  constructor(private node: LanNode, private o: SwarmOptions = {}) {}

  async start(): Promise<void> {
    const req = createRequire(this.o.modulesFrom ?? import.meta.url);
    const Hyperswarm = req("hyperswarm");
    this.swarm = new Hyperswarm({ maxPeers: this.o.maxPeers ?? 24, ...(this.o.bootstrap ? { bootstrap: this.o.bootstrap } : {}) });
    this.swarm.on("connection", (conn: any) => {
      // a reset or a closed peer must never become an uncaught error (it did in the first test: a dialog in the app)
      conn.on("error", () => {});
      this.met++;
      this.node.adopt(conn);
    });
    const d = this.swarm.join(Buffer.from(this.o.topic ?? SWARM_TOPIC), { server: true, client: true });
    await d.flushed();
  }

  async stop(): Promise<void> {
    const s = this.swarm; this.swarm = null;
    if (s) await s.destroy().catch(() => {});
  }
}
