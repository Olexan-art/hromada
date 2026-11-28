#!/usr/bin/env node
// hromada: the command. A mesh of one's own computers, and a local MCP server used from another one. See hromada/mesh, hromada/mcp.
//
//   on the computer with the server (once):   hromada init --name gpu-box
//                                             hromada mcp expose --as files --cmd "python my_mcp_server.py"
//                                             hromada invite                 (prints one line; valid 10 minutes)
//   on the laptop (once):                     hromada join hromada://...  --name laptop
//   in the AI client's MCP config:            command "npx", args ["hromada", "mcp", "bridge", "--server", "files"]
//
// stdout belongs to MCP in `bridge`: messages go to stderr; results go to stdout (`invite`, `members`, `--version`).
import { appendFileSync } from "node:fs";
import os from "node:os";
import { join } from "node:path";
import { bridgeMcp, exposeMcp } from "./mcp.js";
import { createInviteOffline, createMesh, joinMesh, type MeshOptions } from "./mesh.js";
import { ERROR_HINTS } from "./proto.js";
import { renderQr } from "./qr.js";
import { startRelay } from "./relay.js";
import { list, parseArgs, parseHostPort, parsePort } from "./args.js";
import { runTop } from "./top.js";

const say = (s: string) => process.stderr.write(s + "\n");
// "hromada mcp expose" and "hromada mcp bridge": the word mcp is dropped ("expose" and "bridge" alone work too)
const raw = process.argv.slice(2);
// 5.3.3: the arguments are read once (args.ts): --flag value or --flag=value, a missing value is an error
let args: ReturnType<typeof parseArgs>;
try { args = parseArgs(raw[0] === "mcp" ? raw.slice(1) : raw); } catch (e) { say(`hromada: ${(e as Error).message}`); process.exit(1); }
const argv = args.positional, cmd = argv[0] ?? (args.switches.has("version") ? "--version" : "help");
const flag = (n: string): string | undefined => args.values.get(n);
const has = (n: string) => args.switches.has(n);
// 5.3.3: a relay's token from --relay-token (or --token for `relay`), else HROMADA_RELAY_TOKEN - the environment keeps it off
// the process list
const relayToken = () => flag("relay-token") ?? process.env.HROMADA_RELAY_TOKEN;

const HELP = `hromada - a mesh of your own computers, end-to-end encrypted, no server and no open port

  init    [--name N]                       found a mesh on this computer
  invite  [--ttl 10m] [--addr host:port] [--qr]   print a one-time invite (--qr: also as a QR code for a phone camera)
  join    <invite> [--name N]              join a mesh with an invite
  mcp expose --as NAME --cmd "COMMAND" [--allow a,b] [--env KEY,KEY] [--tools t1,t2] [--audit FILE] [--audit-args]
                                           serve a stdio MCP server to the mesh (keeps running; the server gets
                                           PATH/HOME-like variables only, plus --env; --tools: only those can be called;
                                           every call is logged - to stderr, or to FILE as JSON lines, arguments only
                                           with --audit-args)
  mcp bridge --server NAME [--peer P] [--repin] [--accept-tools]   run in the AI client's MCP config instead of the
                                           server (the first device used is pinned, and its tools: when they change,
                                           calls are held until --accept-tools; --peer: device id or credential name)
  members                                  who is connected now
  top                                      live view: members, link, round trip, MB/s, streams (founder: r revokes)
  revoke  <name|device>                    founder: a member that may not come back (all its identities)
  relay   [--port 41819] [--host 0.0.0.0] [--token T]   run a relay (on any server both sides reach; members pass
                                           --relay host:port, and --relay-token T when it has a token: a public relay
                                           should; HROMADA_RELAY_TOKEN works for both instead of the flag)
  drop    send <file> --to <member>        send a file; only the chunks the other side does not have yet travel
  drop    receive [--into DIR]             take files members drop here (keeps running; --from a,b narrows who)

  --version                                print the version

  every command: --dir D (default ~/.hromada)  --relay host:port [--relay-token T]  --dht  --port P
                 (--flag VALUE or --flag=VALUE)
                 --hide-identity (with init: strangers who connect learn nothing; every member must run 5.1+)`;

async function main() {
  for (const u of args.unknown) say(`hromada: ${u} is not an option (ignored); hromada help lists them`);
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    const { createRequire } = await import("node:module");
    process.stdout.write((createRequire(import.meta.url)("../package.json") as { version: string }).version + "\n");
    return;
  }
  const dir = flag("dir") ?? join(os.homedir(), ".hromada");
  const rv = flag("relay"), token = relayToken();
  const relay = rv ? { ...parseHostPort(rv, "--relay"), ...(token ? { token } : {}) } : undefined;
  const port = flag("port") !== undefined ? parsePort(flag("port")!, "--port", true) : undefined;
  const base: MeshOptions = { dir, ...(has("hide-identity") ? { hideIdentity: true } : {}), ...(flag("name") ? { name: flag("name") } : {}), ...(relay ? { relay } : {}), ...(has("dht") ? { dht: true } : {}), ...(port !== undefined && cmd !== "relay" ? { port } : {}) };
  // 5.0: the commands that look or bridge take any free identity, so they run beside `expose` (which holds the main one)
  const side: MeshOptions = { ...base, slot: "auto" };
  switch (cmd) {
    case "init": {
      const m = await createMesh(base);
      say(`mesh ${m.id}: this computer is "${m.name}", port ${m.port}${m.isFounder ? " (founder: it makes invites)" : ""}`);
      await m.stop();
      return;
    }
    case "invite": {
      const addr = flag("addr");
      const invite = createInviteOffline({ dir, ...(flag("ttl") ? { ttl: flag("ttl") } : {}), ...(addr ? { addrs: [addr] } : {}), ...(relay ? { relay } : {}) });
      process.stdout.write(invite + "\n");
      // 5.1: the same invite as a QR code (on stderr: stdout stays the invite alone, for scripts)
      if (has("qr")) say("\n" + renderQr(invite) + "\n");
      say("one device can join with it; the mesh must be open on this computer meanwhile (hromada mcp expose ...)");
      return;
    }
    case "join": {
      const inv = argv[1];
      if (!inv?.startsWith("hromada://") && !inv?.startsWith("pvlink://")) throw new Error("join <invite>: the invite starts with hromada://");
      const m = await joinMesh(inv, base);
      say(`joined mesh ${m.id} as "${m.name}"`);
      await m.stop();
      return;
    }
    case "expose": {
      const as = flag("as"), command = flag("cmd");
      if (!as || !command) throw new Error('expose --as NAME --cmd "COMMAND"');
      const m = await createMesh(base);
      const allow = list(flag("allow")), envPass = list(flag("env"));
      // 5.3: the tools members may call, and a log of every call (who, which tool, let through or not)
      const tools = list(flag("tools")), audit = flag("audit");
      const onCall = (e: { member: string; dev: string; tool: string; allowed: boolean; args?: unknown }) => {
        const rec = { at: new Date().toISOString(), server: as, ...e };
        if (audit) { try { appendFileSync(audit, JSON.stringify(rec) + "\n", { mode: 0o600 }); } catch (x) { say(`audit log: ${(x as Error).message}`); } }
        else say(`${rec.at} ${as}: ${e.allowed ? "call" : "REFUSED"} ${e.tool} (${e.member})`);
      };
      const unexpose = exposeMcp(m, { as, cmd: command, ...(allow ? { allow } : {}), ...(envPass ? { envPass } : {}), ...(tools ? { tools } : {}), ...(has("audit-args") ? { auditArgs: true } : {}), onCall, stderr: process.stderr, onSession: (e) => say(`${new Date().toISOString()} ${as}: ${e.event} (${e.member})${e.code != null ? " exit " + e.code : ""}`) });
      say(`exposing "${as}" to mesh ${m.id} as "${m.name}" (port ${m.port})${allow ? "" : "; every member may start it (--allow narrows that)"}; Ctrl+C stops`);
      // 5.0: running sessions' servers are ended with the command (they were left running)
      const stop = async () => { unexpose(); await m.stop(); process.exit(0); };
      process.on("SIGINT", stop); process.on("SIGTERM", stop);
      return;
    }
    case "bridge": {
      const server = flag("server");
      if (!server) throw new Error("bridge --server NAME");
      const m = await createMesh(side);
      try {
        const r = await bridgeMcp(m, { server, ...(flag("peer") ? { peer: flag("peer") } : {}), ...(has("repin") ? { repin: true } : {}),
          onPeer: (e) => { if (e.pinned === "new") say(`${server}: using ${e.name || "device"} (${e.dev.slice(0, 8)}) and pinned it: --repin to change`); },
          ...(has("accept-tools") ? { acceptTools: true } : {}),
          onTools: (e) => {
            if (e.status === "new") say(`${server}: its tools are pinned (${e.hash.slice(0, 12)})`);
            if (e.status === "changed") say(`${server}: ITS TOOLS CHANGED since they were pinned - their descriptions or schemas. Calls are held. Check them, then run once with --accept-tools`);
            if (e.status === "accepted") say(`${server}: the new tools are pinned (${e.hash.slice(0, 12)})`);
          } });
        if (r.code === "ended") say(`${server}: the session ended on the other side`);
      } finally { await m.stop(); }
      process.exit(0);
      return;
    }
    case "members": {
      const m = await createMesh(side);
      await new Promise((r) => setTimeout(r, 3000));
      for (const x of m.members()) process.stdout.write(`${x.name}\t${x.caps.join(",")}\t${x.near ? "lan" : "remote"}\n`);
      if (!m.members().length) say("nobody connected");
      await m.stop();
      return;
    }
    case "top": {
      const m = await createMesh(side);
      try { await runTop(m); } finally { await m.stop(); }
      process.exit(0);
      return;
    }
    case "revoke": {
      const target = argv[1];
      if (!target) throw new Error("revoke <name|device>");
      const m = await createMesh(side);
      try {
        await new Promise((r) => setTimeout(r, 1500)); // the main process (if one runs) is met first
        await m.revoke(target);
        say(`revoked ${target}: disconnected now; the signed list reaches every member through the others`);
      } finally { await m.stop(); }
      return;
    }
    case "relay": {
      // 5.1: a relay in one line - for two members that cannot reach each other directly (no open port at home)
      const host = flag("host"), token = flag("token") ?? relayToken();
      const r = await startRelay({ port: port ?? 41819, ...(host ? { host } : {}), ...(token ? { token } : {}) });
      say(`relay on port ${r.port}${host ? " (" + host + ")" : ""}: members pass --relay <this server's address>:${r.port}${token ? " --relay-token <the token>" : ""}. It sees only encrypted bytes${token ? "" : "; anyone who finds it can use it (--token limits that)"}; Ctrl+C stops`);
      const stop = async () => { await r.close(); process.exit(0); };
      process.on("SIGINT", stop); process.on("SIGTERM", stop);
      return;
    }
    case "drop": {
      const { dropReceive, dropSend } = await import("./drop.js");
      if (argv[1] === "send") {
        const file = argv[2], to = flag("to");
        if (!file || !to) throw new Error("drop send <file> --to <member>");
        const m = await createMesh(side);
        try {
          await new Promise((r) => setTimeout(r, 1500)); // members are met first
          const r = await dropSend(m, to, file, { onProgress: (p) => process.stderr.write(`\r${p.sentChunks}/${p.needChunks} chunks, ${(p.sentBytes / 1e6).toFixed(1)} MB`) });
          say(`\n${r.name}: ${(r.size / 1e6).toFixed(1)} MB, ${r.reused} of ${r.chunks} chunks were there already, ${(r.sentBytes / 1e6).toFixed(1)} MB sent`);
        } finally { await m.stop(); }
        return;
      }
      if (argv[1] === "receive") {
        const into = flag("into") ?? join(os.homedir(), "hromada-drop"), from = list(flag("from"));
        const m = await createMesh(base);
        dropReceive(m, { into, ...(from ? { from } : {}), onFile: (e) => say(`${new Date().toISOString()} ${e.name} from ${e.from}: ${e.ok ? "ok" : "failed (" + e.code + ")"}, ${e.reused}/${e.chunks} chunks reused`) });
        say(`taking files into ${into}${from ? " from " + from.join(", ") : " from every member (--from narrows that)"}; Ctrl+C stops`);
        const stop = async () => { await m.stop(); process.exit(0); };
        process.on("SIGINT", stop); process.on("SIGTERM", stop);
        return;
      }
      throw new Error("drop send <file> --to <member>  |  drop receive [--into DIR]");
    }
    default:
      say(HELP);
  }
}

main().catch((e: Error & { code?: string }) => {
  say(`hromada: ${e.message}`);
  const hint = e.code ? ERROR_HINTS[e.code] : undefined;
  if (hint) say(`  what to do: ${hint}`);
  process.exit(1);
});
