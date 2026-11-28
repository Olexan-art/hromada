# pvlink

Peers find each other without a server, prove who they are, and talk encrypted. Used by GLLmolfar's built-in network;
nothing in it knows about crawling except the message types it carries.

## Use

Node 22.15 or later. Dependencies: the `@noble` ciphers, curves and hashes; `hyperswarm` only for `pvlink/hyperswarm`.

```sh
npm ci && npm run build && npm test
```

```ts
import { PeerNode } from "pvlink";
import { ISSUER_PUB, testDevice } from "pvlink/testing"; // a throwaway issuer, for trying it out
const me = testDevice("me");
const node = new PeerNode({ self: () => me, issuers: [ISSUER_PUB] });
node.serve("echo", () => true, (_peer, body) => body); // other nodes can now call(dev, "echo", ...)
await node.start(); // announces itself on the local network and connects to the nodes it hears
```

### A mesh in three lines (4.3)

No keys to make and no credentials to sign: the first device founds a mesh, an invite lets one more in.

```ts
import { createMesh, joinMesh } from "pvlink/mesh";
const mesh = await createMesh({ dir: "./mesh", name: "laptop" });     // founds the mesh, or opens the one kept there
const invite = mesh.createInvite({ ttl: "10m" });                     // "pvlink://..." - one device, until it is used
// on the other computer:
const box = await joinMesh(invite, { dir: "./mesh", name: "gpu-box", caps: ["gpu", "ollama"] });
box.serve("infer", () => true, (from, body) => run(body));
// anywhere in the mesh: the least busy member with the cap; the next one if it goes or times out
const answer = await mesh.callAny({ cap: "gpu" }, "infer", { prompt });
```

The invite carries a one-time guest identity whose credential lives as long as the invite; the guest connects to the
founder (at the addresses in the invite, on the local network, or through a relay) over the usual handshake, asks for a
credential for a key it made itself, and keeps it in `dir`. A used or expired invite is refused, and a guest identity
can do nothing but ask. Members find each other on the local network, at the founder's addresses, through an optional
relay (`relay: { host, port }`: both sides wait in a room named by their device ids and the mesh's secret) and on the
public DHT (`dht: true`, a private topic). Addresses are never passed between members. The founder can `revoke(dev)`;
every member it meets drops that device too. A device holds eight identities, so processes of one computer can be open
at once (`slot: "auto"`).

### A local MCP server, used from another computer (4.3)

```sh
# on the computer with the server
npx pvlink-mcp init --name gpu-box
npx pvlink-mcp expose --as files --cmd "python my_mcp_server.py"     # keeps running
npx pvlink-mcp invite                                               # one line, valid 10 minutes
# on the laptop
npx pvlink-mcp join pvlink://... --name laptop
# in the AI client's MCP config: command "npx", args ["pvlink-mcp", "bridge", "--server", "files"]
```

The bridge runs where the client expects the server and carries its stdio over a pvlink stream: no public HTTPS, no open
port, no tunnel service. Every member may start an exposed server unless `--allow` names who may. In code:
`exposeMcp(mesh, { as, cmd })` and `bridgeMcp(mesh, { server })` from `pvlink/mcp`.

| Import | What |
|---|---|
| `pvlink/mesh` | `createMesh`, `joinMesh`, `createInviteOffline`, `decodeInvite`: invites, names and caps, `callAny` |
| `pvlink/mcp` | `exposeMcp`, `bridgeMcp`; the `pvlink-mcp` command |
| `pvlink` | `PeerNode` (the core): messages, `call`/`serve`, files, `fetchFile` from several peers, streams; credentials, `swarmTopic`, `SwarmLink` |
| `pvlink/crawl` | `LanNode`: the core with GLLmolfar's crawl layer (tasks, pages, a crawl's standby copy) |
| `pvlink/relay` | `startRelay`, `relayDial`, `relayRoom` |
| `pvlink/hyperswarm` | `SwarmLink`, `swarmTopic` (needs `hyperswarm`) |
| `pvlink/testing` | `ISSUER_PUB`, `issue`, `testDevice`, `memoryPair` |

The wire protocol is in PROTOCOL.md, the threat model and limits in SECURITY.md, changes in CHANGELOG.md. Licence:
Apache-2.0 (LICENSE, NOTICE).



- **Finding each other.** On the local network by UDP broadcast (port 41817); on the internet through the public
  Hyperswarm DHT on one topic the app names (`SwarmLink`, `swarmTopic(name)`, holepunching). There is no server of ours.
- **Who is who.** Every device holds a credential signed by an issuer (Ed25519 over canonical JSON). A peer is known by
  its device id, never by an address. The screen never shows an IP, but a peer connected directly can still see one.
- **The channel.** X25519 key agreement and HKDF, then XChaCha20-Poly1305 frames of JSON messages. An encrypted `hi`
  in each direction opens a connection; a heartbeat (15 s) closes a silent one (45 s).
- **What it carries.** Tasks of addresses and the pages they bring back, a crawl's standby copy (`keep` / `unkeep`), and
  pages handed back after a takeover, as plain records or as packed blocks.

## 3.0: faster and safer, still talking to 1.x

Each addition is said in the hello and in `hi` (`PROTO_CAPS`); it is used only when both sides said it, so a 3.0 peer and
a 1.x peer still connect and exchange pages the 1.x way.

| Addition | What it does |
|---|---|
| `kdf2` | Session keys bound to the whole handshake: both fresh keys, both challenges, both devices. |
| `bin1` | Packed blocks as binary frames: 0x01, type, crawl id, batch, codec, payload. No base64 or JSON around them. |
| `rk1` | A direction's key moves on (one-way, HKDF) every 100 000 frames or 5 minutes. An old key cannot read what follows. |

Also, for every peer:
- a frame from a peer that has not yet proved itself may be 16 KB at most;
- received bytes are read without copying the whole buffer at every chunk;
- `sendBlocks` sends a run of blocks with eight in flight, each acknowledged, waiting on the socket when it is behind.

Measured with `bench/transfer.ts` on 200 packed blocks of real pages (6.3 MB):

| | 2.0 | 3.0 |
|---|---|---|
| Bytes on the wire per byte of payload | 1.336 | 1.001 |
| Local, one machine | 31.5 MB/s | 40.9 MB/s |
| 50 ms round trip, one block at a time | 0.6 MB/s | 0.5 MB/s |
| 50 ms round trip, eight in flight | 4.3 MB/s * | 4.0 MB/s |

\* The 2.0 figure for eight in flight came from the benchmark's own loop; 2.0 itself had no windowed send.

Next: blocks signed by the crawl's owner (a manifest), so a run can be fetched from several keepers at once.

## 3.1: files of any kind

Audio, video, images, documents: `sendFile(dev, path)` offers a file (name, type, size, SHA-256). The receiver's
`onFileOffer` decides where it goes or refuses; the sender's name is a hint only (`safeName`), never a path. The file then
goes in 1 MB chunks as binary frames, sixteen in flight, each acknowledged. A partial file at the receiver's path is
resumed from its last whole chunk. At the end the receiver reads the whole file back against the SHA-256 (`onFile`
says ok or not). A 1.x peer says nothing of `file1`, and the sender is told `unsupported`.

Measured with `bench/files.ts` (a local proxy holds every byte 25 ms each way):

| File | Link | Chunk, window | Speed |
|---|---|---|---|
| 100 MB | this machine | 256 KB, 8 | 63.5 MB/s |
| 100 MB | 50 ms round trip | 256 KB, 1 | 4.0 MB/s |
| 100 MB | 50 ms round trip | 256 KB, 8 | 20.8 MB/s |
| 100 MB | 50 ms round trip | 1 MB, 16 (the default) | 59.2 MB/s |
| 5.7 MB video | 50 ms round trip | 1 MB, 8 | 20.5 MB/s (the file fits in one window) |

The framing costs 0.1 %: 1.000 bytes on the wire per byte of file.

Blocks of pages, `sendBlocks` at 50 ms (`bench/transfer.ts`, 400 blocks, 12.4 MB): 4.0 MB/s with 8 in flight,
15.2 MB/s with 32 (the default), 27 MB/s with 64.

## 3.1.1: a peer with a credential still cannot take a node down

Nothing changes on the wire for an honest peer; 3.0 and 1.x peers connect as before.

- **Every message is checked at the edge** (`checkMsg`, `MSG_CHECKS`): its type's fields, integers, lengths of lists and
  strings. A known type with a body that does not fit ends the connection (`bad_frame`); an unknown type is ignored (a
  newer peer's). Before, `{t: 5}` or `null` from any credentialed peer, anonymous installs included, threw inside the
  socket handler and ended the process. App callbacks (`onTask`, `onPages`, `onKeep`, `onFileOffer`...) that throw
  are caught too.
- **No downgrade.** The additions a peer lists in its clear hello must be the ones it repeats in the encrypted `hi`; a
  hello whose list was cut on the way (to talk both sides down to the 1.x keys) is refused (`bad_hello`).
  `requireProto: ["kdf2", "rk1"]` refuses peers without them (`old_peer`), for when every peer is new enough.
- **Files are written safely.** A file goes to `<path>.part` beside `<path>.part.json`, which names the file it belongs to
  (SHA-256, size, chunk); only a part of the same file is resumed, and the part becomes `<path>` by rename once its size
  and SHA-256 match. A part that does not match is removed, so the next try starts clean. An existing file is refused
  (`exists`) unless `onFileOffer` answers `{ path, overwrite: true }`; a symbolic link is `bad_path`, a full disk
  `no_space`, more than 4 files from one peer or 16 in all `busy` (`maxFilesPerPeer`, `maxFiles`). Every file system
  error is an answer (`io`), not a crash.
- **Nothing stops the event loop.** File reads, writes and checksums are asynchronous, the SHA-256 runs as chunks come
  in order, and a connection does at most 8 ms of crypto work per turn of the event loop (a 1 MB frame takes about 8 ms to
  encrypt in JS; sixteen at once held every timer, heartbeats included, for over 200 ms). Measured: 64 MB through sender
  and receiver in one process, p99 event-loop delay under 150 ms (it was 227 ms).
- **Nothing waits forever.** A task is known by its peer and its id together, and a second task with an active id is
  answered `duplicate` instead of taking the first one's place. When a peer goes, every file and block waiting on it is
  answered at once (it waited for its 30 s timeout).

The price: 100 MB between two nodes in one process went at 42 MB/s (59 MB/s with the synchronous file code of 3.1.0);
there both sides' encryption shares one thread. Between two computers each does only its own half.

`test/p0.test.ts` holds one test per fix: garbage in every message type, a stripped hello, `requireProto`, existing
files, links, a busy receiver, an empty file, a file of one chunk, a peer that goes mid-file, duplicate task ids, and the
event loop's delay during a transfer.



The protocol does not pack records itself. The app hands it a codec:

```ts
new LanNode({ ..., blocks: { caps: CAPS, decode: (b) => unpack({ codec: b.codec, bytes: b.payload }) } });
```

`caps` go out in `hi`; a peer that said nothing gets plain records. GLLmolfar uses `recpack` (a separate module).

## Versions

The wire protocol is `pv-lan/1` (`LAN_PROTO`), with the 3.0 additions negotiated on top of it. A change an older peer cannot read takes a new number. A new optional
field or message that older peers ignore does not.

## Tests

`npm test`: two nodes prove themselves to each other, traffic is unreadable on the wire, discovery finds peers once, a
helper that goes mid-task ends the task, refusals (unknown issuer, expired credential, wrong key), and two nodes on a
local DHT testnet stream a task's pages.
