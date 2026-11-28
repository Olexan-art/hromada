// hromada: device credentials signed by an issuer (who a peer is; what it may do is the application's decision).
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64url, fromB64url, fromUtf8 } from "./util.js";
import { isObj } from "./checks.js";
import type { LanCode, LanSelf, PeerInfo } from "./proto.js";

// ---------- credentials ----------

export function checkPeerCred(cred: string, csig: string, issuers: Uint8Array[], now: number): { peer: PeerInfo; devPub: Uint8Array; exp: number } | { code: LanCode } {
  let bytes: Uint8Array, sig: Uint8Array;
  try { bytes = fromB64url(cred); sig = fromB64url(csig); } catch { return { code: "bad_cred" }; }
  if (bytes.length > 8192) return { code: "bad_cred" };
  let parsed: unknown;
  try { parsed = JSON.parse(fromUtf8(bytes)); } catch { return { code: "bad_cred" }; }
  if (!isObj(parsed)) return { code: "bad_cred" };
  const c = parsed as { v?: unknown; owner?: unknown; dev?: unknown; exp?: unknown; name?: unknown; anon?: unknown };
  if (c.v !== 2 || typeof c.owner !== "string" || !/^[0-9a-f]{32}$/.test(c.owner) || typeof c.dev !== "string" || typeof c.exp !== "number" || !Number.isFinite(c.exp)) return { code: "bad_cred" };
  let devPub: Uint8Array;
  try { devPub = fromB64url(c.dev); } catch { return { code: "bad_cred" }; }
  if (devPub.length !== 32) return { code: "bad_cred" };
  if (!issuers.some((pub) => { try { return ed25519.verify(sig, bytes, pub); } catch { return false; } })) return { code: "bad_csig" };
  const exp = c.exp < 1e11 ? c.exp * 1000 : c.exp;
  if (exp <= now) return { code: "expired" };
  return { peer: { dev: b64url(devPub), owner: c.owner, name: typeof c.name === "string" ? c.name.slice(0, 80) : "", ...(c.anon === true ? { anon: true } : {}) }, devPub, exp };
}
export const devOf = (s: Pick<LanSelf, "cred">): string => { try { const c: unknown = JSON.parse(fromUtf8(fromB64url(s.cred))); return isObj(c) && typeof c.dev === "string" ? c.dev : ""; } catch { return ""; } };

