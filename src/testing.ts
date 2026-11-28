// hromada/testing: what a test of an application built on hromada needs - a throwaway issuer, devices with credentials,
// and a pair of connected wires in memory (no sockets, no ports). Not for production: the issuer's seed is public.
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64url, canonicalJson } from "./util.js";
import type { LanSelf, Wire } from "./lan.js";

/** The test issuer: a fixed, public seed. Pass ISSUER_PUB in `issuers`. */
export const ISSUER_SEED = new Uint8Array(32).fill(42);
export const ISSUER_PUB = ed25519.getPublicKey(ISSUER_SEED);

/** An owner pseudonym for an account name (a test stand-in for the issuer's own). */
export const ownerOf = (account: string) => createHash("sha256").update("test:" + account.toLowerCase()).digest("hex").slice(0, 32);

/** A credential v2 for a device, signed by the test issuer (or `seed`), valid 30 days unless `exp` says otherwise. */
export function issue(account: string, a: { dev: string; kem: string; name: string }, exp = Date.now() + 30 * 86400_000, seed: Uint8Array = ISSUER_SEED) {
  const bytes = new TextEncoder().encode(canonicalJson({ v: 2, owner: ownerOf(account), dev: a.dev, kem: a.kem, name: a.name, exp }));
  return { cred: Buffer.from(bytes).toString("base64url"), csig: Buffer.from(ed25519.sign(bytes, seed)).toString("base64url") };
}

/** A new device with a credential from the test issuer: pass it as `self: () => device`. */
export function testDevice(name: string, exp?: number): LanSelf & { dev: string } {
  const devSeed = ed25519.utils.randomSecretKey(), dev = b64url(ed25519.getPublicKey(devSeed));
  return { ...issue(name + "@example.test", { dev, kem: b64url(new Uint8Array(32)), name }, exp), devSeed, dev };
}

class MemWire extends EventEmitter implements Wire {
  other: MemWire | null = null;
  private closed = false;
  write(b: Uint8Array) {
    if (this.closed) return false;
    const copy = Buffer.from(b), o = this.other;
    setImmediate(() => { if (o && !o.closed) o.emit("data", copy); });
    return true;
  }
  destroy() {
    if (this.closed) return;
    this.closed = true;
    setImmediate(() => this.emit("close"));
    this.other?.destroy();
  }
}
/** Two wires joined in memory: give one to each node's `adopt()`. Bytes arrive in order, on a later turn. */
export function memoryPair(): [Wire, Wire] {
  const a = new MemWire(), b = new MemWire();
  a.other = b; b.other = a;
  return [a, b];
}
