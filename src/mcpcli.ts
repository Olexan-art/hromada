#!/usr/bin/env node
// pvlink-mcp (4.3): a local MCP server used from another computer, over pvlink. See pvlink/mcp.
//
//   on the computer with the server (once):   pvlink-mcp init --name gpu-box
//                                             pvlink-mcp expose --as files --cmd "python my_mcp_server.py"
//                                             pvlink-mcp invite              (prints one line; valid 10 minutes)
//   on the laptop (once):                     pvlink-mcp join pvlink://...  --name laptop
//   in the AI client's MCP config:            command "npx", args ["pvlink-mcp", "bridge", "--server", "files"]
//
// stdout belongs to MCP in `bridge`: everything this tool says goes to stderr.
import os from "node:os";
import { join } from "node:path";
import { bridgeMcp, exposeMcp } from "./mcp.js";
import { createInviteOffline, createMesh, joinMesh, type MeshOptions } from "./mesh.js";

const say = (s: string) => process.stderr.write(s + "\n");
const argv = process.argv.slice(2), cmd = argv[0] ?? "help";
const flag = (n: string): string | undefined => { const i = argv.indexOf("--" + n); return i > 0 ? argv[i + 1] : undefined; };
const has = (n: string) => argv.includes("--" + n);
const hostPort = (s: string | undefined) => { if (!s) return undefined; const i = s.lastIndexOf(":"); return { host: s.slice(0, i), port: Number(s.slice(i + 1)) }; };

const HELP = `pvlink-mcp - a local MCP server used from another computer, end-to-end encrypted, no open port

  init    [--name N]                       found a mesh on this computer
  invite  [--ttl 10m] [--addr host:port]   print a one-time invite (the mesh must be open here: expose, or init once)
  join    <invite> [--name N]              join a mesh with an invite
  expose  --as NAME --cmd "COMMAND" [--allow a,b]   serve a stdio MCP server to the mesh (keeps running)
  bridge  --server NAME [--peer P]         run in the AI client's MCP config instead of the server
  members                                  who is connected now

  every command: --dir D (default ~/.pvlink/mcp)  --relay host:port  --dht  --port P`;

async function main() {
  const dir = flag("dir") ?? join(os.homedir(), ".pvlink", "mcp");
  const relay = hostPort(flag("relay"));
  const base: MeshOptions = { dir, ...(flag("name") ? { name: flag("name") } : {}), ...(relay ? { relay } : {}), ...(has("dht") ? { dht: true } : {}), ...(flag("port") ? { port: Number(flag("port")) } : {}) };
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
      say("one device can join with it; the mesh must be open on this computer meanwhile (pvlink-mcp expose ...)");
      return;
    }
    case "join": {
      const inv = argv[1];
      if (!inv?.startsWith("pvlink://")) throw new Error("join <invite>: the invite starts with pvlink://");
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
      exposeMcp(m, { as, cmd: command, ...(allow ? { allow } : {}), stderr: process.stderr, onSession: (e) => say(`${new Date().toISOString()} ${as}: ${e.event} (${e.member})${e.code != null ? " exit " + e.code : ""}`) });
      say(`exposing "${as}" to mesh ${m.id} as "${m.name}" (port ${m.port}); Ctrl+C stops`);
      const stop = async () => { await m.stop(); process.exit(0); };
      process.on("SIGINT", stop); process.on("SIGTERM", stop);
      return;
    }
    case "bridge": {
      const server = flag("server");
      if (!server) throw new Error("bridge --server NAME");
      const m = await createMesh(base);
      try {
        const r = await bridgeMcp(m, { server, ...(flag("peer") ? { peer: flag("peer") } : {}) });
        if (r.code === "ended") say(`${server}: the session ended on the other side`);
      } finally { await m.stop(); }
      process.exit(0);
      return;
    }
    case "members": {
      const m = await createMesh(base);
      await new Promise((r) => setTimeout(r, 3000));
      for (const x of m.members()) say(`${x.name}\t${x.caps.join(",")}\t${x.near ? "lan" : "remote"}`);
      if (!m.members().length) say("nobody connected");
      await m.stop();
      return;
    }
    default:
      say(HELP);
  }
}

main().catch((e: Error) => { say(`pvlink-mcp: ${e.message}`); process.exit(1); });
