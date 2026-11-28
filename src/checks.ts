// pvlink: every message checked at the edge, before this library's logic or the application sees it.
// ---------- 3.1.1: every message checked at the edge ----------
// A peer with a valid credential is still a stranger's program: before a message reaches this module's logic or the
// app, its type's shape is checked. An unknown type is ignored (a newer peer's message); a known type with a body that
// does not fit ends the connection (bad_frame). Limits are generous: they stop nonsense, not real crawls.
export const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
export const isId = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
export const isU32 = (v: unknown) => isId(v) && (v as number) <= 0xffffffff;
export const isStr = (v: unknown, max: number) => typeof v === "string" && v.length <= max;
export const optStr = (v: unknown, max: number) => v === undefined || isStr(v, max);
const isUrlItem = (v: unknown) => isObj(v) && isStr(v.url, 8192) && isId(v.depth);
const MAX_LIST = 1_000_000;
export const MSG_CHECKS: Record<string, (m: Record<string, unknown>) => boolean> = {
  hi: (m) => (m.caps === undefined || Array.isArray(m.caps)) && (m.x === undefined || Array.isArray(m.x)),
  ping: () => true,
  rk: () => true,
  fileOffer: (m) => isObj(m.f),
  fileReply: (m) => isU32(m.id) && typeof m.ok === "boolean" && (m.have === undefined || isId(m.have)) && optStr(m.code, 64),
  fileAck: (m) => isU32(m.id) && isU32(m.i),
  fileEnd: (m) => isU32(m.id),
  fileDone: (m) => isU32(m.id) && typeof m.ok === "boolean",
  pagesZ: (m) => isId(m.crawlId) && isId(m.batch) && isId(m.codec) && (m.codec as number) < 256 && typeof m.z === "string",
  keep: (m) => { const c = m.copy; return isObj(c) && isId(c.crawlId) && isStr(c.origin, 8192) && Array.isArray(c.queue) && c.queue.length <= MAX_LIST && c.queue.every(isUrlItem) && Array.isArray(c.done) && c.done.length <= MAX_LIST && c.done.every((u) => isStr(u, 8192)) && isId(c.remaining) && typeof c.maxRps === "number" && Number.isFinite(c.maxRps) && typeof c.at === "number"; },
  unkeep: (m) => isId(m.crawlId),
  pages: (m) => isId(m.crawlId) && isId(m.batch) && Array.isArray(m.recs) && m.recs.length <= MAX_LIST,
  pagesAck: (m) => isId(m.crawlId) && isId(m.batch) && typeof m.ok === "boolean",
  task: (m) => { const t = m.task; return isObj(t) && isStr(t.id, 200) && (t.id as string).length > 0 && (t.crawlId === undefined || isId(t.crawlId)) && isStr(t.origin, 8192) && Array.isArray(t.urls) && t.urls.length <= 100_000 && t.urls.every(isUrlItem) && typeof t.maxRps === "number" && Number.isFinite(t.maxRps) && t.maxRps >= 0 && optStr(t.robotsTxt, 2 * 1024 * 1024); },
  page: (m) => isStr(m.id, 200) && "rec" in m,
  end: (m) => isStr(m.id, 200) && isId(m.n) && optStr(m.code, 64),
  cancel: (m) => isStr(m.id, 200),
};
/** A message's verdict: "ok", "unknown" (ignored) or "bad" (the connection ends). */
export function checkMsg(m: unknown): "ok" | "unknown" | "bad" {
  if (!isObj(m) || typeof m.t !== "string") return "bad";
  const f = Object.hasOwn(MSG_CHECKS, m.t) ? MSG_CHECKS[m.t] : undefined;
  if (!f) return "unknown";
  try { return f(m) ? "ok" : "bad"; } catch { return "bad"; }
}
/** An app callback that throws must not take the node down with it. */
export function safely<T>(f: () => T, fallback: T): T { try { return f(); } catch { return fallback; } }
export const xList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string").slice(0, 16) : []);

