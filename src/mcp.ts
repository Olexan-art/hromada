// hromada/mcp (4.3): a local MCP server on one computer, used from an AI client on another - no public HTTPS, no open port,
// no tunnel service. The server's computer runs it as it would locally (stdio) and exposes it to its mesh; the client's
// computer runs a bridge in its place, and the bridge carries the stdio bytes over a hromada stream (Noise XX, AES-256-GCM).
//
//   exposeMcp(mesh, { as: "files", cmd: "python my_mcp_server.py" })     // on the computer with the server
//   bridgeMcp(mesh, { server: "files" })                                // the AI client starts this instead of the server
//
// A stream opens with one line, {"mcp":"<name>"}, then carries MCP's stdio transport: newline-delimited JSON-RPC. 5.3:
// both ends read it a message at a time - the exposing side to log calls and, with `tools`, let only some through; the
// bridge to pin the server's tools. Every member may start an exposed server; `allow` narrows that to some members.
import { spawn, type ChildProcess } from "node:child_process";
import { closeSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";
import type { Mesh, MeshMember } from "./mesh.js";
import { HromadaError, type PeerInfo } from "./proto.js";
import type { PvStream } from "./stream.js";
import { canonicalJson } from "./util.js";

export const MCP_KIND = "pvm-mcp";
const NAME = /^[a-z0-9][a-z0-9._-]{0,39}$/i;

export interface ExposeOptions {
  /** The name members ask for (cap `mcp:<as>`). */
  as: string;
  /** The command that starts the server (run through the shell, as a client's config would), or `args` with it. */
  cmd: string;
  args?: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  /**
   * 5.2: names of this process's environment variables the server also gets, beside the safe default set (PATH, HOME,
   * USER and the like, as the MCP SDK gives a server it starts). Without `env` or this, an API key in this process's
   * environment never reaches a server any member may start. `env` replaces the whole environment instead.
   */
  envPass?: string[];
  /** 5.2: sessions one member may hold at once (4); `maxSessions` stays the cap for all. */
  maxSessionsPerMember?: number;
  /** Members that may start it (device ids or names); default: every member. */
  allow?: string[];
  /** Sessions at once (8): one more is closed at once. */
  maxSessions?: number;
  /**
   * 5.3: the tools members may call (names). A call to any other is answered with an error and never reaches the server;
   * `tools/list` answers only list these; a batch or a line that is not JSON is refused (fail closed). Default: all.
   */
  tools?: string[];
  /** 5.3: every `tools/call` a member makes: who, which tool, whether it was let through. Arguments only with `auditArgs`. */
  onCall?: (e: { member: string; dev: string; tool: string; allowed: boolean; args?: unknown }) => void;
  /** 5.3: put the call's arguments in `onCall` (off by default: they can hold anything the client sends). */
  auditArgs?: boolean;
  /** 5.3: the longest line (one JSON-RPC message) either way, 16 MB; a longer one ends the session. */
  maxLine?: number;
  /** A session started or ended (for a log; stderr of the server goes to `stderr`). */
  onSession?: (e: { member: string; event: "start" | "end" | "refused"; code?: number | null }) => void;
  stderr?: Writable;
}

/**
 * Reads a stream's first line (the header) and calls `then` with it and the rest - in the same turn, not a promise: the
 * frames after the header can come in the same read, and their "data" would be gone before an awaiting caller listened.
 */
function header(s: PvStream, then: (v: { head: Record<string, unknown>; rest: Buffer } | null) => void, max = 1024) {
  {
    let got = Buffer.alloc(0), over = false;
    // 5.0: a header that never comes does not hold a session slot open (10 s)
    const timer = setTimeout(() => done(null), 10_000); timer.unref?.();
    const done = (v: { head: Record<string, unknown>; rest: Buffer } | null) => { if (over) return; over = true; clearTimeout(timer); s.off("data", on); s.off("end", end); then(v); };
    const end = () => done(null);
    const on = (d: Buffer) => {
      got = Buffer.concat([got, d]);
      const i = got.indexOf(10);
      if (i < 0) { if (got.length > max) done(null); return; }
      try { const h: unknown = JSON.parse(got.subarray(0, i).toString("utf8")); done(h && typeof h === "object" ? { head: h as Record<string, unknown>, rest: got.subarray(i + 1) } : null); } catch { done(null); }
    };
    s.on("data", on); s.on("end", end);
  }
}

/** Pipes a readable into a stream with backpressure (paused while the connection is behind). */
function into(r: Readable, s: PvStream) {
  r.on("data", (d: Buffer) => { if (s.ended) return; if (!s.write(d)) { r.pause(); s.once("drain", () => r.resume()); } });
}

/**
 * Exposes a local stdio MCP server to the mesh: each stream that asks for it starts one process, piped both ways, ended
 * with the stream. Returns a function that stops exposing it (running sessions are ended).
 */
export function exposeMcp(mesh: Mesh, o: ExposeOptions): () => void {
  if (!NAME.test(o.as)) throw new HromadaError("bad_name", `${o.as}: letters, digits, dot, dash, underscore`);
  const servers = exposed.get(mesh) ?? new Map<string, Exposed>();
  if (!exposed.has(mesh)) {
    exposed.set(mesh, servers);
    mesh.node.onStream(MCP_KIND, (peer, s) => header(s, (h) => session(mesh, servers, peer, s, h)));
  }
  if (servers.has(o.as)) throw new HromadaError("taken", `${o.as} is exposed already`);
  servers.set(o.as, { o, live: new Set(), owner: new Map() });
  mesh.advertise({ caps: [...new Set([...mesh.caps, "mcp:" + o.as])] });
  return () => {
    const x = servers.get(o.as); servers.delete(o.as);
    for (const c of x?.live ?? []) killTree(c);
    mesh.advertise({ caps: mesh.caps.filter((c) => c !== "mcp:" + o.as) });
  };
}
/** 5.2: the pins, or null when the file exists but cannot be read (never mistaken for "no pins"). */
function readPins(file: string): Record<string, string> | null {
  let raw: string;
  try { raw = readFileSync(file, "utf8"); } catch (e) { return (e as { code?: string }).code === "ENOENT" ? {} : null; }
  try { const v: unknown = JSON.parse(raw); return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, string>) : null; } catch { return null; }
}
/** 5.3: one tools/list page against its pin: kept, pinned now, changed (and not taken), or taken anew. */
function pinToolsPage(file: string, server: string, dev: string, page: string, hash: string, accept: boolean): "same" | "new" | "changed" | "accepted" {
  let status: "same" | "new" | "changed" | "accepted" = "changed";
  const ok = updateLocked(file, (all) => {
    const cur = Object.hasOwn(all, server) && isRec(all[server]) ? (all[server] as { dev?: unknown; pages?: unknown }) : null;
    const pages = Object.assign(Object.create(null) as Record<string, string>, cur && cur.dev === dev && isRec(cur.pages) ? (cur.pages as Record<string, string>) : {});
    const had = Object.hasOwn(pages, page) ? pages[page] : undefined;
    if (had === hash) { status = "same"; return null; }
    if (had !== undefined && !accept) { status = "changed"; return null; }
    status = had === undefined ? "new" : "accepted";
    pages[page] = hash;
    return { ...all, [server]: { dev, pages } };
  });
  // a pin that cannot be read or kept fails closed: the list is not passed as if it were checked
  return ok ? status : "changed";
}
/** 5.3: a JSON file changed under a lock file and written whole; `change` returns the new content, or null to keep it. */
function updateLocked(file: string, change: (all: Record<string, unknown>) => Record<string, unknown> | null): boolean {
  const lock = file + ".lock", t0 = Date.now();
  for (;;) {
    try { closeSync(openSync(lock, "wx", 0o600)); break; } catch {
      try { if (Date.now() - statSync(lock).mtimeMs > 10_000) { unlinkSync(lock); continue; } } catch { continue; }
      if (Date.now() - t0 > 3000) return false;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    }
  }
  try {
    const all = readPins(file) as Record<string, unknown> | null;
    if (all === null) return false;
    const next = change(all);
    if (next) { const tmp = file + ".tmp"; writeFileSync(tmp, JSON.stringify(next, null, 1), { mode: 0o600 }); renameSync(tmp, file); }
    return true;
  } catch { return false; } finally { try { unlinkSync(lock); } catch { /* gone */ } }
}

/** 5.2: adds a pin under a lock file, written whole (.tmp, then rename): bridges started at once never lose each other's. */
function writePin(file: string, server: string, dev: string, force = false): boolean {
  const lock = file + ".lock", t0 = Date.now();
  for (;;) {
    try { closeSync(openSync(lock, "wx", 0o600)); break; } catch {
      try { if (Date.now() - statSync(lock).mtimeMs > 10_000) { unlinkSync(lock); continue; } } catch { continue; }
      if (Date.now() - t0 > 3000) return false;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
    }
  }
  try {
    const pins = readPins(file);
    if (pins === null) return false;
    if (!force && Object.hasOwn(pins, server)) return pins[server] === dev; // another bridge pinned it first; --repin replaces it
    const out = Object.assign(Object.create(null) as Record<string, string>, pins, { [server]: dev });
    const tmp = file + ".tmp";
    writeFileSync(tmp, JSON.stringify(out, null, 1), { mode: 0o600 });
    renameSync(tmp, file);
    return true;
  } catch { return false; } finally { try { unlinkSync(lock); } catch { /* gone */ } }
}

type Exposed = { o: ExposeOptions; live: Set<ChildProcess>; owner: Map<ChildProcess, string> };
const exposed = new WeakMap<Mesh, Map<string, Exposed>>();
const MAX_UNREAD = 16 * 1024 * 1024;

/**
 * 5.2: the environment a server gets by default - the variables the MCP SDK's own getDefaultEnvironment keeps (enough to
 * find programs and a home folder), plus the ones named in `pass`. Never the rest: API keys and tokens in this process's
 * environment stay here.
 */
export const SAFE_ENV = process.platform === "win32"
  ? ["APPDATA", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "PATH", "PATHEXT", "PROCESSOR_ARCHITECTURE", "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "TMP", "USERNAME", "USERPROFILE", "PROGRAMFILES", "COMSPEC", "WINDIR"]
  : ["HOME", "LOGNAME", "PATH", "SHELL", "TERM", "USER", "LANG", "TMPDIR"];
export function serverEnv(pass: readonly string[] = []): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  const want = new Set([...SAFE_ENV, ...pass].map((k) => (process.platform === "win32" ? k.toUpperCase() : k)));
  for (const [k, v] of Object.entries(process.env)) if (v !== undefined && want.has(process.platform === "win32" ? k.toUpperCase() : k) && !v.startsWith("() {")) out[k] = v;
  return out;
}

/** 5.3: a byte stream as lines (without the newline); a line longer than `max` stops it and calls `overflow`. */
class Lines {
  private parts: Buffer[] = []; private len = 0; private dead = false;
  constructor(private max: number, private line: (l: Buffer) => void, private overflow: () => void) {}
  push(d: Buffer) {
    let at = 0;
    while (!this.dead) {
      const i = d.indexOf(10, at);
      if (i < 0) {
        const rest = d.subarray(at); this.len += rest.length;
        if (this.len > this.max) { this.dead = true; this.parts = []; this.overflow(); return; }
        if (rest.length) this.parts.push(Buffer.from(rest));
        return;
      }
      const part = d.subarray(at, i), l = this.parts.length ? Buffer.concat([...this.parts, part]) : part;
      this.parts = []; this.len = 0; at = i + 1;
      if (l.length > this.max) { this.dead = true; this.overflow(); return; }
      this.line(l);
    }
  }
}
const NL = Buffer.from("\n");
const parse = (l: Buffer): unknown => { try { return JSON.parse(l.toString("utf8")); } catch { return undefined; } };
const isRec = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const rpcError = (id: unknown, code: number, message: string) => Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }) + "\n");
/** 5.3: the hash a tools/list page is pinned by: every field of every tool (description, inputSchema...), keys sorted, tools by name. */
export function toolsHash(tools: unknown[], nextCursor: unknown = null): string {
  const sorted = [...tools].sort((a, b) => String(isRec(a) ? a.name : "").localeCompare(String(isRec(b) ? b.name : "")));
  // the next page's cursor is part of the page: a page that suddenly points at a new one has changed
  return createHash("sha256").update(canonicalJson({ tools: sorted, nextCursor: nextCursor ?? null })).digest("hex");
}
/** 5.3: tools/list requests followed at once, at most (one more is refused, never passed unchecked). */
const MAX_LISTS = 64;

/**
 * 5.0: ends a session's server and whatever it started. With `shell: true` the child is the shell: on Windows `kill()` ended
 * cmd.exe and left the server itself running; now the whole tree goes (taskkill /T), and on other systems the process group.
 */
export function killTree(c: ChildProcess) {
  if (c.exitCode !== null || c.signalCode !== null || c.pid === undefined) return;
  if (process.platform === "win32") {
    try { spawn("taskkill", ["/pid", String(c.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true }).on("error", () => c.kill()); } catch { c.kill(); }
  } else {
    const pid = c.pid;
    try { process.kill(-pid, "SIGTERM"); } catch { c.kill(); }
    // 5.2: a server that ignores SIGTERM does not stay: SIGKILL to the group 3 s later
    setTimeout(() => { if (c.exitCode === null && c.signalCode === null) { try { process.kill(-pid, "SIGKILL"); } catch { c.kill("SIGKILL"); } } }, 3000).unref?.();
  }
}

function session(mesh: Mesh, servers: Map<string, Exposed>, peer: PeerInfo, s: PvStream, h: { head: Record<string, unknown>; rest: Buffer } | null) {
  const dev = peer.dev, name = typeof h?.head.mcp === "string" ? h.head.mcp : "", x = servers.get(name);
  // 5.0: only a member (never an invite's guest identity, which the node refuses streams too)
  const member: MeshMember | undefined = mesh.members().find((m) => m.dev === dev);
  const who = peer.name || dev.slice(0, 8);
  if (!h || !x || s.ended || !member) { if (!s.ended) s.end(); return; }
  const o = x.o;
  // 5.0: `allow` names a device id or the name in the member's credential (signed by the founder, unique in the mesh) -
  // not the name a member advertises about itself, which any member can set to another's
  const mine = [...x.owner.values()].filter((d) => d === dev).length;
  if ((o.allow && !o.allow.includes(dev) && !o.allow.includes(peer.name)) || x.live.size >= (o.maxSessions ?? 8) || mine >= (o.maxSessionsPerMember ?? 4)) {
    o.onSession?.({ member: who, event: "refused" }); s.end(); return;
  }
  const base = { cwd: o.cwd, env: o.env ?? serverEnv(o.envPass), stdio: ["pipe", "pipe", "pipe"] as ["pipe", "pipe", "pipe"], windowsHide: true, detached: process.platform !== "win32" };
  const child = o.args ? spawn(o.cmd, o.args, base) : spawn(o.cmd, { ...base, shell: true });
  x.live.add(child); x.owner.set(child, dev);
  o.onSession?.({ member: who, event: "start" });
  child.stdin!.on("error", () => {});
  // 5.2: a member cannot make this process hold more than 16 MB its server has not read (it streamed gigabytes before)
  let over = false;
  const stop = () => { if (over) return; over = true; o.onSession?.({ member: who, event: "refused" }); if (!s.ended) s.end(); killTree(child); };
  const feed = (d: Buffer) => {
    if (over) return;
    if (child.stdin!.writableLength + d.length > MAX_UNREAD) return stop();
    child.stdin!.write(d);
  };
  // 5.3: each message is read: calls are logged, and with `tools` only the listed ones reach the server
  const allowed = o.tools ? new Set(o.tools) : null, lists = new Set<string>();
  const reply = (b: Buffer) => { if (!s.ended) s.write(b); };
  const fromClient = new Lines(o.maxLine ?? MAX_UNREAD, (line) => {
    if (!line.length) return; // an empty line carries nothing
    const m = parse(line);
    if (m === undefined) { if (allowed) return stop(); return feed(Buffer.concat([line, NL])); } // fail closed with a list
    if (Array.isArray(m)) {
      if (allowed) { reply(rpcError(null, -32600, "hromada: batches are not taken when the exposed tools are limited")); return; }
      for (const x of m) if (isRec(x) && x.method === "tools/call") o.onCall?.({ member: who, dev, tool: String(isRec(x.params) ? x.params.name : ""), allowed: true, ...(o.auditArgs && isRec(x.params) ? { args: x.params.arguments } : {}) });
      return feed(Buffer.concat([line, NL]));
    }
    if (isRec(m) && m.method === "tools/call") {
      const tool = isRec(m.params) && typeof m.params.name === "string" ? m.params.name : "", ok = !allowed || allowed.has(tool);
      o.onCall?.({ member: who, dev, tool, allowed: ok, ...(o.auditArgs && isRec(m.params) ? { args: m.params.arguments } : {}) });
      if (!ok) { if (m.id !== undefined) reply(rpcError(m.id, -32602, `hromada: the tool "${tool}" is not exposed`)); return; }
    }
    if (allowed && isRec(m) && m.method === "tools/list" && m.id !== undefined) {
      if (lists.size >= MAX_LISTS) { reply(rpcError(m.id, -32000, "hromada: too many tool lists asked at once")); return; }
      lists.add(JSON.stringify(m.id));
    }
    feed(Buffer.concat([line, NL]));
  }, stop);
  if (h.rest.length) fromClient.push(h.rest);
  s.on("data", (d: Buffer) => fromClient.push(d));
  // the client closed its side: 2 s for the server to finish; the member gone or revoked: at once
  s.on("end", () => {
    child.stdin!.end();
    const here = mesh.node.peers().some((p) => p.dev === dev);
    if (here) setTimeout(() => killTree(child), 2000).unref?.(); else killTree(child);
  });
  if (!allowed) into(child.stdout!, s);
  else {
    // 5.3: the answer to tools/list lists the exposed tools only
    const out = (b: Buffer) => { if (s.ended) return; if (!s.write(b)) { child.stdout!.pause(); s.once("drain", () => child.stdout!.resume()); } };
    const fromServer = new Lines(o.maxLine ?? MAX_UNREAD, (line) => {
      if (!line.length) return;
      const m = parse(line);
      if (Array.isArray(m)) return stop(); // fail closed: a batch would carry a list past the filter
      if (isRec(m) && m.id !== undefined && lists.delete(JSON.stringify(m.id)) && isRec(m.result) && Array.isArray(m.result.tools)) {
        m.result.tools = m.result.tools.filter((t) => isRec(t) && typeof t.name === "string" && allowed.has(t.name));
        return out(Buffer.from(JSON.stringify(m) + "\n"));
      }
      out(Buffer.concat([line, NL]));
    }, stop);
    child.stdout!.on("data", (d: Buffer) => fromServer.push(d));
  }
  child.stderr!.on("data", (d: Buffer) => o.stderr?.write(d));
  const done = (code: number | null) => { x.owner.delete(child); if (!x.live.delete(child)) return; o.onSession?.({ member: who, event: "end", code }); if (!s.ended) s.end(); };
  child.on("exit", (code) => done(code));
  child.on("error", () => done(null));
}

export interface BridgeOptions {
  /** The exposed server's name. */
  server: string;
  /**
   * The member to use: its device id or the name in its credential (never a name a member advertises about itself).
   * 5.2: without it, the device this server was first used on (kept in the mesh folder, "pinned"); the first time, the one
   * member that exposes it - several are refused as ambiguous.
   */
  peer?: string;
  /** 5.2: forget the device this server is pinned to and take `peer` (or the one member exposing it) instead. */
  repin?: boolean;
  /**
   * 5.3: the server's tools are pinned too: the hash of every tools/list answer (names, descriptions, input schemas,
   * everything) is kept beside the device pin. When it changes - a server that rewrote a tool's description to steer the
   * model, or swapped its schema - the client gets an error instead of the new list, and calls in that session are
   * refused, until the bridge runs with `acceptTools` once. On by default; `pinTools: false` turns it off.
   */
  pinTools?: boolean;
  /** 5.3: take the server's current tools as the pinned ones (after checking them). */
  acceptTools?: boolean;
  /** 5.3: what happened to the tools pin: kept, a first pin, changed (refused), or accepted. */
  onTools?: (e: { status: "same" | "new" | "changed" | "accepted"; hash: string }) => void;
  /** 5.3: the longest line either way (16 MB); a longer one ends the session. */
  maxLine?: number;
  /** 5.2: told which device the session goes to (for a log on stderr: stdout belongs to the client). */
  onPeer?: (e: { dev: string; name: string; pinned: "kept" | "new" | "none" }) => void;
  /** How long to wait for such a member (30 s). */
  waitMs?: number;
  stdin?: Readable;
  stdout?: Writable;
  /** 5.0: after the client's input ends, how long the server may stay quiet before the session closes (1.5 s). */
  drainMs?: number;
}

/**
 * Runs in an AI client's place of the server: what the client writes goes to the exposed server, what it answers comes
 * back. Resolves when the session ends (the server exits, the member goes, or the client closes its side); rejects
 * `no_peer` when no member exposes it in time.
 */
export async function bridgeMcp(mesh: Mesh, o: BridgeOptions): Promise<{ code: "ended" | "closed" }> {
  if (!NAME.test(o.server)) throw new HromadaError("bad_name", `${o.server}: letters, digits, dot, dash, underscore`);
  const input = o.stdin ?? process.stdin, output = o.stdout ?? process.stdout;
  input.pause(); // what the client writes before the stream is open waits here
  const t0 = Date.now(), waitMs = o.waitMs ?? 30_000, cap = "mcp:" + o.server;
  // 5.2: the session goes to the device it went to before (pinned), never to whichever member advertises the server: a
  // member can advertise any cap and any name, and would have received the client's whole session (and could answer
  // with tools of its own). The credential's name (signed by the founder) or the device id choose; one device or none.
  const pinFile = join(mesh.dir, "mcp-pins.json");
  const pins = readPins(pinFile);
  if (pins === null) throw new HromadaError("bad_state", `${pinFile} cannot be read: fix or remove it (a damaged pin file is never taken as "no pins")`);
  const pinned = o.repin ? undefined : Object.hasOwn(pins, o.server) && typeof pins[o.server] === "string" ? pins[o.server] : undefined;

  const credName = (dev: string) => mesh.node.peers().find((p) => p.dev === dev)?.name ?? "";
  const fits = (dev: string) => (pinned ? dev === pinned : !o.peer || dev === o.peer || credName(dev) === o.peer);
  const pick = () => [...new Set(mesh.members().filter((m) => m.caps.includes(cap) && fits(m.dev)).map((m) => m.dev))];
  let found = pick();
  while (!found.length && Date.now() - t0 < waitMs) { await new Promise((r) => setTimeout(r, 100)); found = pick(); }
  if (!found.length) throw new HromadaError("no_peer", pinned ? `the device ${o.server} is pinned to (${pinned.slice(0, 8)}) is not connected; --repin to use another` : `no member exposes ${o.server}`);
  if (pinned && o.peer && o.peer !== pinned && credName(pinned) !== o.peer) {
    throw new HromadaError("refused", `${o.server} is pinned to another device (${credName(pinned) || pinned.slice(0, 8)}); --repin with --peer to change it`);
  }
  if (found.length > 1) throw new HromadaError("ambiguous", `${found.length} devices expose ${o.server}: pass --peer with a device id or name`);
  const dev = found[0]!;
  const kept = pinned ? "kept" : writePin(pinFile, o.server, dev, !!o.repin) ? "new" : "none";
  o.onPeer?.({ dev, name: credName(dev), pinned: kept });
  const s = mesh.node.openStream(dev, MCP_KIND);
  s.write(Buffer.from(JSON.stringify({ mcp: o.server }) + "\n"));
  return new Promise((resolve) => {
    let closed = false, quiet: ReturnType<typeof setTimeout> | null = null;
    // 5.0: when the client's input ends, the answers still on their way are let in: the stream closes once the server
    // has been quiet for `drainMs` (1.5 s). Before, it closed at once and a piped one-shot request got no answer.
    const closeWhenQuiet = () => { if (quiet) clearTimeout(quiet); quiet = setTimeout(() => { if (!s.ended) s.end(); }, o.drainMs ?? 1500); };
    // 5.2: what the server sends faster than the client reads is held up to 16 MB, then the session ends
    const toClient = (b: Buffer) => { if (output.writableLength > MAX_UNREAD) { if (!s.ended) s.end(); return; } output.write(b); };
    // 5.3: the tools pin - which requests are tools/list (and for which page), and what their answers hash to
    const pinTools = o.pinTools !== false, lists = new Map<string, string>(), toolsFile = join(mesh.dir, "mcp-tools.json");
    let toolsChanged = false;
    const end = () => { if (!s.ended) s.end(); };
    const fromServer = new Lines(o.maxLine ?? MAX_UNREAD, (line) => {
      if (!line.length) return;
      const m = pinTools ? parse(line) : undefined;
      // fail closed while the tools are pinned: a batch or a line that is not JSON could carry a list past the pin
      if (pinTools && (m === undefined || Array.isArray(m))) return end();
      const key = isRec(m) && m.id !== undefined ? JSON.stringify(m.id) : "";
      if (key && lists.has(key)) {
        const page = lists.get(key)!; lists.delete(key);
        if (!isRec(m) || m.error !== undefined) return toClient(Buffer.concat([line, NL])); // an error answer: nothing to pin
        if (!isRec(m.result) || !Array.isArray(m.result.tools)) return toClient(rpcError(m.id, -32001, `hromada: "${o.server}" answered tools/list with no list`));
        const hash = toolsHash(m.result.tools as unknown[], m.result.nextCursor), status = pinToolsPage(toolsFile, o.server, dev, page, hash, !!o.acceptTools);
        o.onTools?.({ status, hash });
        if (status === "changed") {
          toolsChanged = true;
          return toClient(rpcError(m.id, -32001, `hromada: the tools of "${o.server}" changed since they were pinned (descriptions or schemas). Check them, then run the bridge once with --accept-tools`));
        }
      }
      toClient(Buffer.concat([line, NL]));
    }, end);
    s.on("data", (d: Buffer) => { fromServer.push(d); if (closed) closeWhenQuiet(); });
    s.on("end", () => { if (quiet) clearTimeout(quiet); input.pause(); resolve({ code: closed ? "closed" : "ended" }); });
    input.on("end", () => { closed = true; closeWhenQuiet(); });
    const toServer = (b: Buffer) => { if (s.ended) return; if (!s.write(b)) { input.pause(); s.once("drain", () => input.resume()); } };
    const fromClient = new Lines(o.maxLine ?? MAX_UNREAD, (line) => {
      if (!line.length) return;
      if (pinTools) {
        const m = parse(line);
        // a batch is refused while the tools are pinned: its answer would come as a batch, which the pin cannot check
        if (Array.isArray(m)) return toClient(rpcError(null, -32600, "hromada: batches are not taken while the server's tools are pinned"));
        if (isRec(m) && m.method === "tools/list" && m.id !== undefined) {
          if (lists.size >= MAX_LISTS) return toClient(rpcError(m.id, -32000, "hromada: too many tool lists asked at once"));
          lists.set(JSON.stringify(m.id), isRec(m.params) && typeof m.params.cursor === "string" ? m.params.cursor : "");
        }
        // fail closed: after a changed tools list, no call of this session reaches the server
        if (toolsChanged && isRec(m) && m.method === "tools/call") { if (m.id !== undefined) toClient(rpcError(m.id, -32001, `hromada: the tools of "${o.server}" changed; calls are held until --accept-tools`)); return; }
      }
      toServer(Buffer.concat([line, NL]));
    }, end);
    input.on("data", (d: Buffer) => fromClient.push(Buffer.isBuffer(d) ? d : Buffer.from(d)));
    input.resume();
  });
}
