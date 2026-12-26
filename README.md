# hromada

**Zero-server encrypted P2P mesh for Node.js & AI agents.**

[![npm](https://img.shields.io/npm/v/hromada)](https://www.npmjs.com/package/hromada)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/Olexan-art/hromada/blob/main/LICENSE)
[![node](https://img.shields.io/badge/node-%E2%89%A522.15-brightgreen)](https://github.com/Olexan-art/hromada/blob/main/package.json)
[![deps](https://img.shields.io/badge/dependencies-3%20(%40noble)-brightgreen)](https://github.com/Olexan-art/hromada/blob/main/package.json)

English · [Українська](https://github.com/Olexan-art/hromada/blob/main/docs/README.uk.md) · [Docs and examples](https://hromada.pages.dev/hromada/)

Your laptop, your GPU box and your Raspberry Pi find each other (LAN, NAT holepunching or a relay), prove who they are,
and talk end-to-end encrypted: calls, streams, files. No server of yours, no open port, no tunnel service, no account.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Olexan-art/hromada/main/docs/demo-two-computers-dark.gif">
  <img alt="Two computers: hromada init and invite on gpu-box, join, members and top on the laptop" src="https://raw.githubusercontent.com/Olexan-art/hromada/main/docs/demo-two-computers-light.gif">
</picture>

```ts
import { createMesh, joinMesh } from "hromada/mesh";
const home = await createMesh({ dir: "./mesh-laptop", name: "laptop" });       // found a mesh (keys made for you)
const invite = home.createInvite();                                            // "hromada://..." one device, 10 minutes
const gpu = await joinMesh(invite, { dir: "./mesh-gpu", name: "gpu", caps: ["gpu"] }); // on the other computer
// (two folders, so this runs as it is on one machine; on two computers each usually keeps "./mesh")
gpu.serve("infer", () => true, (from, body) => ({ from: from.name, echo: body }));   // your model goes here
const answer = await home.callAny({ cap: "gpu" }, "infer", { prompt: "hi" }); // the least busy GPU member; failover
console.log(answer);                                                           // { from: 'laptop', echo: { prompt: 'hi' } }
await gpu.stop(); await home.stop();
```

**Examples you can run:** [examples/](https://github.com/Olexan-art/hromada/tree/main/examples) - a home GPU used from a laptop, a file where only the changes travel,
workers that cover for each other, a "build done" message; each a whole program of 20-30 lines (`node examples/02-home-gpu-ollama.mjs`).

## Use a local MCP server from another computer

<img alt="hromada mcp expose on gpu-box; the laptop's AI client reaches it through hromada mcp bridge" src="https://raw.githubusercontent.com/Olexan-art/hromada/main/docs/demo-mcp.gif">

```sh
# on the computer that has the MCP server
npx hromada init --name gpu-box
npx hromada mcp expose --as files --cmd "python my_mcp_server.py" --allow laptop
npx hromada invite                     # prints one line, valid 10 minutes, usable once
# on the laptop
npx hromada join hromada://... --name laptop
# in your AI client's MCP config:   "command": "npx", "args": ["hromada", "mcp", "bridge", "--server", "files"]
```

## Send a file (only what changed travels)

```sh
npx hromada drop receive --into ~/inbox          # on the receiving computer (keeps running)
npx hromada drop send ./video.mp4 --to nas         # again after an edit: only the changed chunks go
```

No shared network? `npx hromada relay` on any server both reach, then `--relay host:41819` everywhere (a public relay:
`relay --token T`, members `--relay-token T`, or `HROMADA_RELAY_TOKEN` on both sides). `npx hromada
invite --qr` shows the invite as a QR code.

The bridge runs where the client expects the server and carries its stdio over the mesh. It pins the device it first
used (no other member that advertises `files` ever gets your session); the server gets PATH/HOME-like variables only
(`--env KEY` passes more), so your API keys stay where they are. `--tools read_file,list_dir` exposes only those tools
(it limits `tools/list` and `tools/call`; other MCP methods such as `resources/read` and `prompts/get` pass: do not expose a server whose resources are private);
the bridge pins the server's tool definitions too (a changed description holds calls until `--accept-tools`), and
every call is logged (`--audit calls.jsonl`). `npx hromada top` shows who
is connected, how (LAN, direct, DHT, relay), the round trip and MB/s; the founder can revoke a member from there.

## What you get

| | |
|---|---|
| **Identity** | Every device holds a key and a credential your mesh's founder signed. Peers are known by device id, never by address. |
| **Handshake** | Noise XX (`Noise_XX_25519_ChaChaPoly_SHA256`, checked against the cacophony vector), both hellos bound as the prologue. |
| **Channel** | AES-256-GCM frames (JS XChaCha20-Poly1305 where AES-GCM is missing), one-way rekey every 100k frames / 5 min / 16 GiB. |
| **Finding peers** | LAN broadcast on every subnet (a rotating private beacon), the founder's addresses, a relay you run, the Hyperswarm DHT (optional). A relayed peer moves to a direct link when one appears. |
| **Talking** | `call` / `serve` (rpc), `callAny` by capability with failover, binary streams with backpressure, resumable files, one file from several peers checked against a signed manifest. |
| **Privacy** | `hideIdentity` (5.1): with the mesh's pre-shared key (Noise XXpsk0) a stranger who connects learns nothing, not even who the device is. |
| **Membership** | One-time invites (a string of about 260 characters), names and caps, revocation of every identity of a device (signed, passed member to member), 8 identities per device for processes open at once. |
| **Compatibility** | The wire (`pv-lan/1`) is unchanged since 1.0; additions are negotiated. 5.0 is tested against 3.6.1, 3.9, 4.0 and 4.3. |

## Benchmarks

| What | Result | Conditions |
|---|---|---|
| Stream throughput, AES-256-GCM | **~500 MB/s** (504 and 543 MB/s; one run of three at 196) | 2 processes on one machine, TCP loopback, 1 MB writes, 400 MB, AMD Ryzen 9 8945HS, Node 22.22, Windows 11 |
| Stream throughput, JS XChaCha20-Poly1305 | 134 MB/s | the same, `xchacha` (a peer without AES-GCM) |
| File, one machine | 195 MB/s | 100 MB of random bytes, disk to disk with SHA-256, 1 MB chunks, 16 in flight |
| File over a 50 ms round trip | 107 MB/s | the same through a local proxy that holds every byte 25 ms each way |
| Framing overhead | 0.1 % | bytes on the wire per byte of file |
| Relay -> direct, two real computers | direct 0.5 s after LAN discovery started; 0 of 33 calls lost during the switch | two Windows PCs on one Wi-Fi, `tools/field-check` |

Reproduce: `npm ci && npx tsx bench/wire.ts 400` (add `xchacha` for the JS cipher) and
`npx tsx bench/files.ts <a 100 MB file> 50 16 1024` (round trip ms, window, chunk KB). Between two computers each side
encrypts only its own half, so the network is usually the limit.

## When NOT to use hromada

- **Hiding who talks to whom from the network.** Direct links show IP addresses to the peer, the DHT shows them to
  everyone on the topic, a relay sees both. Use Tor or a VPN for that.
- **Browsers or mobile apps.** It is Node.js only (Electron works).
- **Thousands of peers in one mesh, or public, open membership.** It is built for your own devices and a team's.
- **Where an independent security audit is required.** There has been none yet (see SECURITY.md).
- **When a plain HTTPS API is enough** - one server everyone can reach is simpler.

## New in 5.9

- Thousands of small calls in a row no longer lose the connection: past the message limit the peer is slowed down, and
  every call is answered (`stats().slowed` counts it).
- The limits on files coming in hold when many are offered at once, and a slot is free again after every ending.
- A connection opens about five times faster: the handshake uses Node's own crypto, with `@noble` where a runtime lacks
  it.

## New in 5.8

- Two computers that dial each other at once from different addresses keep one connection (5.7.1 could lose both).
- A fast, steady stream is no longer cut as a flood; small writes go out together (up to 7x faster at 512 bytes).
- When a better link appears, a stream or a file on the old one finishes there; `PvStream.cut` tells a cut stream from
  a finished one.
- `stop()` sends what was already written; `start()` no longer hangs on a port Windows keeps for itself; a mesh with
  the DHT starts at once without internet; a refused relay answers at once.
- Beside a LAN link, the DHT no longer dials the same computer again and again, and when the LAN link goes the DHT one
  comes back in a moment (`node.onGone`, `SwarmLink.refresh()`).

No change to the protocol in either. Everything in [CHANGELOG.md](https://github.com/Olexan-art/hromada/blob/main/CHANGELOG.md).

## Modules

| Import | What |
|---|---|
| `hromada/mesh` | `createMesh` (5.7.2: `onEnroll` - the owner lets each device in), `joinMesh` (`onWaiting`), `createInviteOffline`, `decodeInvite`, `exportFounder` and `restoreFounder` (5.7.2: a backup of the founder, sealed with a password); `Mesh`: `createInvite` (5.7.2: `until`), `renew` and `untilOf` (5.7.2), `expires`, `serve`, `call`, `callAny`, `members`, `advertise`, `revoke`, `rtt` |
| `hromada/mcp` | `exposeMcp`, `bridgeMcp` (and the `hromada mcp ...` commands) |
| `hromada` | `PeerNode`, the core: `handle`/`sendMsg`, `call`/`serve`, `openStream`/`onStream`, `sendFile`, `share`/`fetchFile`, `links()`, `stats()`, `stop(flushMs)` and `onGone` (5.8); credentials; `HromadaError` with `.hint` |
| `hromada/relay` | `startRelay`, `relayDial`, `relayRoom` - run your own relay anywhere both sides can reach |
| `hromada/hyperswarm` | `SwarmLink` (5.8: `refresh()`), `swarmTopic`, `privateTopic` (needs the optional `hyperswarm`) |
| `hromada/testing` | `testDevice`, `ISSUER_PUB`, `issue`, `memoryPair` - for your own tests |

Every error has a stable `code` and a `hint` saying what to do (`ERROR_HINTS`). For agents and LLMs: [AGENTS.md](https://github.com/Olexan-art/hromada/blob/main/AGENTS.md)
and [llms.txt](https://github.com/Olexan-art/hromada/blob/main/llms.txt). The wire protocol: [PROTOCOL.md](https://github.com/Olexan-art/hromada/blob/main/PROTOCOL.md). Threat model and limits: [SECURITY.md](https://github.com/Olexan-art/hromada/blob/main/SECURITY.md),
the last review: [docs/AUDIT-5.0.md](https://github.com/Olexan-art/hromada/blob/main/docs/AUDIT-5.0.md). Changes: [CHANGELOG.md](https://github.com/Olexan-art/hromada/blob/main/CHANGELOG.md).

## Develop

```sh
npm ci && npm test        # 190+ tests, about a minute; npm run typecheck, npm run lint, npm run build
```

Node 22.15 or later. Dependencies: `@noble/ciphers`, `@noble/curves`, `@noble/hashes` (exact versions); `hyperswarm` only
for `hromada/hyperswarm`. hromada grew out of the GLLmolfar app's built-in network. Licence: Apache-2.0.
