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
import os from "node:os";
import { join } from "node:path";
import { bridgeMcp, exposeMcp } from "./mcp.js";
import { createInviteOffline, createMesh, joinMesh, type MeshOptions } from "./mesh.js";
import { ERROR_HINTS } from "./proto.js";
import { runTop } from "./top.js";

const say = (s: string) => process.stderr.write(s + "\n");
// "hromada mcp expose" and "hromada mcp bridge": the word mcp is dropped ("expose" and "bridge" alone work too)
const raw = process.argv.slice(2), argv = raw[0] === "mcp" ? raw.slice(1) : raw, cmd = argv[0] ?? "help";
const flag = (n: string): string | undefined => { const i = argv.indexOf("--" + n); return i > 0 ? argv[i + 1] : undefined; };
const has = (n: string) => argv.includes("--" + n);
const hostPort = (s: string | undefined) => { if (!s) return undefined; const i = s.lastIndexOf(":"); return { host: s.slice(0, i), port: Number(s.slice(i + 1)) }; };

const HELP = `hromada - a mesh of your own computers, end-to-end encrypted, no server and no open port

  init    [--name N]                       found a mesh on this computer
  invite  [--ttl 10m] [--addr host:port]   print a one-time invite (the mesh must be open here: expose, or init once)
  join    <invite> [--name N]              join a mesh with an invite
  mcp expose --as NAME --cmd "COMMAND" [--allow a,b]   serve a stdio MCP server to the mesh (keeps running)
  mcp bridge --server NAME [--peer P]      run in the AI client's MCP config instead of the server
  members                                  who is connected now
  top                                      live view: members, link, round trip, MB/s, streams (founder: r revokes)
  revoke  <name|device>                    founder: a member that may not come back (all its identities)

  --version                                print the version

  every command: --dir D (default ~/.hromada)  --relay host:port  --dht  --port P`;

async function main() {
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    const { createRequire } = await import("node:module");
    process.stdout.write((createRequire(import.meta.url)("../package.json") as { version: string }).version + "\n");
    return;
  }
  const dir = flag("dir") ?? join(os.homedir(), ".hromada");
  const relay = hostPort(flag("relay"));
  const base: MeshOptions = { dir, ...(flag("name") ? { name: flag("name") } : {}), ...(relay ? { relay } : {}), ...(has("dht") ? { dht: true } : {}), ...(flag("port") ? { port: Number(flag("port")) } : {}) };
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
      process.stdout.write(createInviteOffline({ dir, ...(flag("ttl") ? { ttl: flag("ttl") } : {}), ...(addr ? { addrs: [addr] } : {}), ...(relay ? { relay } : {}) }) + "\n");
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
      const allow = flag("allow")?.split(",").map((s) => s.trim()).filter(Boolean);
      const unexpose = exposeMcp(m, { as, cmd: command, ...(allow ? { allow } : {}), stderr: process.stderr, onSession: (e) => say(`${new Date().toISOString()} ${as}: ${e.event} (${e.member})${e.code != null ? " exit " + e.code : ""}`) });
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
        const r = await bridgeMcp(m, { server, ...(flag("peer") ? { peer: flag("peer") } : {}) });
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
