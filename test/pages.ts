// The core's tests send records as an application would: a message type of its own (handle/sendMsg). Before 5.0 these
// tests used the crawl layer's pages for this; what they test is the wire, not the records.
import type { LanOptions, PeerInfo } from "../src/index.js";
import { PeerNode } from "../src/index.js";

export interface TestOptions extends LanOptions {
  /** records from a peer (`a` is the sender's tag, as a crawl id was) */
  onPages?: (peer: PeerInfo, a: number, recs: unknown[]) => unknown;
}

export class TestNode extends PeerNode {
  constructor(o: TestOptions) {
    super(o);
    this.handle("app-recs", (m) => typeof m.a === "number" && typeof m.b === "number" && Array.isArray(m.recs), (p, m) => { void o.onPages?.(p, m.a as number, m.recs as unknown[]); });
  }
  sendPages(dev: string, a: number, b: number, recs: unknown[]): boolean { return this.sendMsg(dev, "app-recs", { a, b, recs }); }
}
