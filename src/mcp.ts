// hromada/mcp (4.3): a local MCP server on one computer, used from an AI client on another - no public HTTPS, no open port,
// no tunnel service. The server's computer runs it as it would locally (stdio) and exposes it to its mesh; the client's
// computer runs a bridge in its place, and the bridge carries the stdio bytes over a hromada stream (Noise XX, AES-256-GCM).
//
//   exposeMcp(mesh, { as: "files", cmd: "python my_mcp_server.py" })     // on the computer with the server
//   bridgeMcp(mesh, { server: "files" })                                // the AI client starts this instead of the server
//
// A stream opens with one line, {"mcp":"<name>"}, and carries the bytes as they are after it: MCP's stdio transport is
// newline-delimited JSON-RPC, and nothing here reads it. Every member of the mesh may start an exposed server; `allow`
// narrows that to some members.
import { spawn, type ChildProcess } from "node:child_process";
import { closeSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Readable, Writable } from "node:stream";
import type { Mesh, MeshMember } from "./mesh.js";
import { HromadaError, type PeerInfo } from "./proto.js";
import type { PvStream } from "./stream.js";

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
/** 5.2: adds a pin under a lock file, written whole (.tmp, then rename): bridges started at once never lose each other's. */
function writePin(file: string, server: string, dev: string): boolean {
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
    if (Object.hasOwn(pins, server)) return pins[server] === dev; // another bridge pinned it first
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
    setTimeout(() => { if (c.exitCode === null && c.signalCode === null) { try { process.kill(-pid, "SIGKILL"); } catch { c.kill("SIGKILL"); } } }, 3000).unref();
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
  const feed = (d: Buffer) => {
    if (child.stdin!.writableLength + d.length > MAX_UNREAD) { o.onSession?.({ member: who, event: "refused" }); if (!s.ended) s.end(); killTree(child); return; }
    child.stdin!.write(d);
  };
  if (h.rest.length) feed(h.rest);
  s.on("data", feed);
  // the client closed its side: 2 s for the server to finish; the member gone or revoked: at once
  s.on("end", () => {
    child.stdin!.end();
    const here = mesh.node.peers().some((p) => p.dev === dev);
    if (here) setTimeout(() => killTree(child), 2000).unref(); else killTree(child);
  });
  into(child.stdout!, s);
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
  if (pinned && o.peer && o.peer !== pinned && mesh.node.peers().find((p) => p.dev === pinned)?.name !== o.peer) {
    throw new HromadaError("refused", `${o.server} is pinned to another device (${pinned.slice(0, 8)}); --repin with --peer to change it`);
  }
  const credName = (dev: string) => mesh.node.peers().find((p) => p.dev === dev)?.name ?? "";
  const fits = (dev: string) => (pinned ? dev === pinned : !o.peer || dev === o.peer || credName(dev) === o.peer);
  const pick = () => [...new Set(mesh.members().filter((m) => m.caps.includes(cap) && fits(m.dev)).map((m) => m.dev))];
  let found = pick();
  while (!found.length && Date.now() - t0 < waitMs) { await new Promise((r) => setTimeout(r, 100)); found = pick(); }
  if (!found.length) throw new HromadaError("no_peer", pinned ? `the device ${o.server} is pinned to (${pinned.slice(0, 8)}) is not connected; --repin to use another` : `no member exposes ${o.server}`);
  if (found.length > 1) throw new HromadaError("ambiguous", `${found.length} devices expose ${o.server}: pass --peer with a device id or name`);
  const dev = found[0]!;
  const kept = pinned ? "kept" : writePin(pinFile, o.server, dev) ? "new" : "none";
  o.onPeer?.({ dev, name: credName(dev), pinned: kept });
  const s = mesh.node.openStream(dev, MCP_KIND);
  s.write(Buffer.from(JSON.stringify({ mcp: o.server }) + "\n"));
  return new Promise((resolve) => {
    let closed = false, quiet: ReturnType<typeof setTimeout> | null = null;
    // 5.0: when the client's input ends, the answers still on their way are let in: the stream closes once the server
    // has been quiet for `drainMs` (1.5 s). Before, it closed at once and a piped one-shot request got no answer.
    const closeWhenQuiet = () => { if (quiet) clearTimeout(quiet); quiet = setTimeout(() => { if (!s.ended) s.end(); }, o.drainMs ?? 1500); };
    // 5.2: what the server sends faster than the client reads is held up to 16 MB, then the session ends
    s.on("data", (d: Buffer) => { if (output.writableLength > MAX_UNREAD) { if (!s.ended) s.end(); return; } output.write(d); if (closed) closeWhenQuiet(); });
    s.on("end", () => { if (quiet) clearTimeout(quiet); input.pause(); resolve({ code: closed ? "closed" : "ended" }); });
    input.on("end", () => { closed = true; closeWhenQuiet(); });
    into(input, s);
    input.resume();
  });
}
