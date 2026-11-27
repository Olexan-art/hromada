// A throwaway credential issuer for the tests, standing in for getlooploop.com: credential v2 = canonical JSON
// { v: 2, owner, dev, kem, name, exp } signed with Ed25519. The owner is a pseudonym of the account, never the account.
import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { canonicalJson } from "../src/util.js";

export const ISSUER_SEED = new Uint8Array(32).fill(42);
export const ISSUER_PUB = ed25519.getPublicKey(ISSUER_SEED);

export const ownerOf = (account: string) => createHash("sha256").update("test:" + account.toLowerCase()).digest("hex").slice(0, 32);

export function issue(account: string, a: { dev: string; kem: string; name: string }, exp = Date.now() + 30 * 86400_000, seed: Uint8Array = ISSUER_SEED) {
  const bytes = new TextEncoder().encode(canonicalJson({ v: 2, owner: ownerOf(account), dev: a.dev, kem: a.kem, name: a.name, exp }));
  return { cred: Buffer.from(bytes).toString("base64url"), csig: Buffer.from(ed25519.sign(bytes, seed)).toString("base64url") };
}
