// hromada: the command line, read once (5.3.3). `--name value` and `--name=value`; a flag that takes a value and has
// none is an error (before, `--relay --dht` read "--dht" as the relay); host:port and ports are checked; a flag the
// command does not know is reported (and ignored, as before).

/** The flags that take a value; every other `--flag` is a switch. */
export const VALUE_FLAGS = new Set(["dir", "name", "relay", "relay-token", "token", "port", "host", "ttl", "addr", "as", "cmd", "allow", "env", "tools", "audit", "server", "peer", "to", "into", "from"]);
/** The switches. */
export const SWITCHES = new Set(["dht", "hide-identity", "qr", "audit-args", "repin", "accept-tools", "version"]);

export interface Args { positional: string[]; values: Map<string, string>; switches: Set<string>; unknown: string[] }

/** Reads argv (without node and the script). Throws on a value flag without a value. */
export function parseArgs(argv: string[]): Args {
  const a: Args = { positional: [], values: new Map(), switches: new Set(), unknown: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i]!;
    if (!t.startsWith("--") || t === "--") { a.positional.push(t); continue; }
    const eq = t.indexOf("="), name = eq < 0 ? t.slice(2) : t.slice(2, eq);
    if (VALUE_FLAGS.has(name)) {
      let v: string | undefined;
      if (eq >= 0) v = t.slice(eq + 1);
      else { v = argv[i + 1]; if (v === undefined || v.startsWith("--")) v = undefined; else i++; }
      if (v === undefined || v === "") throw new Error(`--${name} needs a value (--${name} VALUE or --${name}=VALUE)`);
      a.values.set(name, v);
    } else if (SWITCHES.has(name) && eq < 0) a.switches.add(name);
    else a.unknown.push(t);
  }
  return a;
}

/** A port: a whole number 1-65535 (0 too when `zero`, for "any free port"). */
export function parsePort(s: string, what = "port", zero = false): number {
  const n = /^\d{1,5}$/.test(s) ? Number(s) : NaN;
  if (!(n >= (zero ? 0 : 1) && n <= 65535)) throw new Error(`${what}: "${s}" is not a port (${zero ? 0 : 1}-65535)`);
  return n;
}

/** host:port (an IPv6 host in brackets or not: the last colon splits). */
export function parseHostPort(s: string, what: string): { host: string; port: number } {
  const i = s.lastIndexOf(":");
  const host = i > 0 ? s.slice(0, i).replace(/^\[(.*)\]$/, "$1") : "";
  if (!host) throw new Error(`${what}: "${s}" is not host:port`);
  return { host, port: parsePort(s.slice(i + 1), what) };
}

/** A comma list, trimmed, empty items dropped. */
export const list = (s: string | undefined) => s?.split(",").map((x) => x.trim()).filter(Boolean);
