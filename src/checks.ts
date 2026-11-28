// hromada: every message checked at the edge, before this library's logic or the application sees it.
// A peer with a valid credential is still a stranger's program: before a message reaches this library's logic or the
// app, its type's shape is checked. An unknown type is ignored (a newer peer's message, or an application type this
// node has no handler for); a known type with a body that does not fit ends the connection (bad_frame). Limits are
// generous: they stop nonsense, not real work.
export const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
export const isId = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
export const isU32 = (v: unknown) => isId(v) && (v as number) <= 0xffffffff;
export const isStr = (v: unknown, max: number) => typeof v === "string" && v.length <= max;
export const optStr = (v: unknown, max: number) => v === undefined || isStr(v, max);
export const isUrlItem = (v: unknown) => isObj(v) && isStr(v.url, 8192) && isId(v.depth);
export const MAX_LIST = 1_000_000;
export type Check = (m: Record<string, unknown>) => boolean;

/** 3.6: the core's own message types (the connection and files); layers and applications add theirs with `register`/`handle`. */
export const CORE_CHECKS: Record<string, Check> = {
  hi: (m) => (m.caps === undefined || Array.isArray(m.caps)) && (m.x === undefined || Array.isArray(m.x)),
  ping: () => true,
  rk: () => true,
  fileOffer: (m) => isObj(m.f),
  fileReply: (m) => isU32(m.id) && typeof m.ok === "boolean" && (m.have === undefined || isId(m.have)) && optStr(m.code, 64),
  fileAck: (m) => isU32(m.id) && isU32(m.i),
  fileEnd: (m) => isU32(m.id),
  fileDone: (m) => isU32(m.id) && typeof m.ok === "boolean",
  // 3.9: a call and its answer (rpc1)
  // 4.1: the peer is closing (in-flight work ends at once)
  bye: () => true,
  rpc: (m) => isU32(m.id) && typeof m.m === "string" && /^[a-z][a-z0-9-]{1,40}$/.test(m.m as string),
  rpcr: (m) => isU32(m.id) && typeof m.ok === "boolean" && optStr(m.code, 64),
  // 4.0: chunks of a shared file (mf1) and streams (st1)
  cget: (m) => isU32(m.id) && typeof m.f === "string" && /^[0-9a-f]{64}$/.test(m.f as string) && isId(m.i),
  cnone: (m) => isU32(m.id),
  sopen: (m) => isU32(m.id) && typeof m.s === "string" && /^[a-z][a-z0-9-]{1,40}$/.test(m.s as string),
  sclose: (m) => isU32(m.id),
};
/** A message's verdict against a table of checks: "ok", "unknown" (ignored) or "bad" (the connection ends). */
export function verdictOf(m: unknown, table: Record<string, Check>): "ok" | "unknown" | "bad" {
  if (!isObj(m) || typeof m.t !== "string") return "bad";
  const f = Object.hasOwn(table, m.t) ? table[m.t] : undefined;
  if (!f) return "unknown";
  try { return f(m) ? "ok" : "bad"; } catch { return "bad"; }
}
/** An app callback that throws must not take the node down with it. */
export function safely<T>(f: () => T, fallback: T): T { try { return f(); } catch { return fallback; } }
export const xList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").slice(0, 16) : []);
