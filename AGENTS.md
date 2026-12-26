# AGENTS.md - using hromada from code (for AI coding agents and people in a hurry)

hromada connects your own computers into an encrypted mesh with no server. Node.js 22.15+, ESM only
(`import`, not `require`). Install: `npm i hromada` (add `hyperswarm` only if you want the public DHT).

## The five functions you need

```ts
import { createMesh, joinMesh } from "hromada/mesh";
const mesh = await createMesh({ dir, name });           // found a mesh in `dir`, or open the one already there
const invite = mesh.createInvite({ ttl: "10m" });       // founder only; one device, once
const m2 = await joinMesh(invite, { dir: otherDir, name, caps });   // on the other computer (or another dir)
m2.serve("method-name", (body) => isValid(body), async (member, body) => result);
await mesh.call("name-or-device-id", "method-name", body);          // or callAny({ cap }, ...)
```

Then: `mesh.members()` (who is connected, with name, caps, near), `mesh.advertise({ caps })`, `mesh.revoke(nameOrDev)`
(founder), `await mesh.stop()`. Streams and files are on `mesh.node` (a `PeerNode`): `openStream(dev, kind)` /
`onStream(kind, (peer, s) => ...)`, `sendFile(dev, path)`, `share` / `fetchFile`.

## Recipes

**Two machines talking (sync, jobs, anything):**
```ts
const dir = join(os.homedir(), ".myapp-mesh");    // Node does not expand "~"
// machine A (once): const a = await createMesh({ dir, name: "desk" }); console.log(a.createInvite());
// machine B (once): await joinMesh(process.env.INVITE!, { dir, name: "nas" });
// both, every start: const m = await createMesh({ dir });  - they reconnect by themselves
m.serve("get-changes", (b) => typeof b === "object" && b !== null, (_from, b) => changesSince((b as { since: number }).since));
const changes = await m.call("nas", "get-changes", { since: lastSync }, { timeoutMs: 10_000 });
```

**Expose a local MCP server to your other computers:** run `npx hromada init`, then
`npx hromada mcp expose --as tools --cmd "node my-mcp.js" --allow laptop`; `npx hromada invite` on that computer,
`npx hromada join <invite> --name laptop` on the laptop; in the laptop's MCP client config: command `npx`, args
`["hromada", "mcp", "bridge", "--server", "tools"]`. In code: `exposeMcp(mesh, { as, cmd, allow })`, `bridgeMcp(mesh, { server })`.

**A call that must not run twice** (a payment, a write, a message): `callAny(sel, method, body, { retryOnTimeout: false, retryOnGone: false })` -
by default a call that timed out or lost its connection is tried on the next member, and the first may still have run
it. Even with both off nothing is exactly once: give the call an idempotency key the handler checks, or `call()` one device.

**Work queue over several GPUs:** each worker `joinMesh(..., { caps: ["gpu"] })` and `serve("infer", ...)`; the caller
`await mesh.callAny({ cap: "gpu" }, "infer", job, { timeoutMs: 120_000 })` - least busy first, next one on failure.

**A big file:** `await mesh.node.sendFile(dev, "./video.mp4")` (the receiver decides the path: `createMesh({ dir, node:
{ onFileOffer: (peer, meta) => join(inbox, safeName(meta.name)) } })`; an interrupted transfer resumes),
or a stream: `const s = mesh.node.openStream(dev, "backup"); s.write(chunk)` (respect `false` -> wait for `"drain"`).

**Store 1M JSON records small:** that is the sister library `@hromada/recpack` (`packTable` / `pack`), not hromada.

**Send a file, only the changes:** `import { dropSend, dropReceive } from "hromada/drop"`; receiver: `dropReceive(mesh, { into })`;
sender: `await dropSend(mesh, "nas", "./big.bin")` -> `{ reused, sentBytes }`. CLI: `hromada drop receive` / `drop send <file> --to <member>`.

**Expose only some tools, log calls:** `exposeMcp(mesh, { as, cmd, tools: ["read_file"], onCall: (e) => log(e) })`; CLI
`--tools read_file --audit calls.jsonl`. `--tools` limits `tools/list` and `tools/call` only: `resources/read`, `prompts/get` and
other methods pass. The bridge pins the server's tools; after a legitimate change: `--accept-tools`.

**Hide who is in the mesh:** `createMesh({ dir, hideIdentity: true })` on the founder (every member must run 5.1+).

**Internet without LAN:** pass `relay: { host, port }` (run `startRelay()` from `hromada/relay` on any VPS both reach) or
`dht: true` (needs `npm i hyperswarm`). A relayed peer moves to a direct link by itself when one appears.

## Common mistakes

- **Thousands of calls at once.** A peer reads at most `limits.msgsPerSec` messages a second (2000, bursts of 4000) and runs 64
  handlers for one caller: past the first it slows the caller down (5.9; an older one disconnects), past the second it
  answers `busy`. Await calls in small batches, or send lists.
- **Two processes, one `dir`.** Each identity can be open in one process; pass `slot: "auto"` to the second one (it
  gets identity 1..7). Error `busy`.
- **Calling a method that is not served yet.** `serve()` before the peer calls; the caller gets `no_method`.
- **Forgetting `check`.** `serve(name, check, fn)`: `check(body)` must return true for what you accept; it is your
  input validation against members. Bodies are JSON values.
- **Treating `member.name` from `members()` as proof.** A member advertises its name itself; for authorisation use
  `member.dev` (device id) - `exposeMcp`'s `allow` already does.
- **Expecting addresses.** Address peers by device id or name. Only `nat: true` (5.7) passes members' addresses on (`mesh.addrsOf`).
- **Making invites from a second process.** `createInvite` is for the main process; from a script or CLI use
  `createInviteOffline({ dir })` while the main process runs.
- **Not stopping.** `await mesh.stop()` before exit, or the process keeps sockets and timers open.
- **Old invite.** Invites expire (10 minutes) and work once. Errors `expired`, `refused`: make a new one.

## Errors

Every thrown error is a `HromadaError` with a stable `code` and `hint` (what to do). Codes: `gone`, `timeout`,
`aborted`, `unsupported`, `no_method`, `bad_request`, `failed`, `refused`, `no_peer`, `busy`, `bad_invite`, `expired`,
`other_mesh`, `not_founder`, `not_main`, `no_mesh`, `no_port`, `no_slot`, `bad_ttl`, `bad_name`, `bad_type`, `taken`,
`ended`, `bad_state`, `no_topic`, `bad_addr`, `ambiguous`, `checksum`; connection refusal `bad_psk` (5.1). Connection refusals (`node.refused`, `stats().refused`): `bad_hello`, `bad_cred`,
`bad_csig`, `expired`, `bad_proof`, `self`, `duplicate`, `timeout`, `closed`, `too_large`, `bad_frame`, `old_peer`,
`too_many`, `rate`, `revoked`. `ERROR_HINTS[code]` has the advice for each.

## Working on this repository

`npm ci`, `npm test` (node --test via tsx, about a minute), `npm run typecheck`, `npm run lint` (biome), `npm run build`.
Code, comments, docs and commits in English. The wire protocol is frozen: never change `"pv-lan/1"`, a message type
(`pvm-*` included), the relay room string `"pvlink-relay"`, or what an existing addition means; add a new addition
instead (PROTOCOL.md section 7). Every security-relevant change gets a test.
