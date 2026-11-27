# pvlink

Peers find each other without a server, prove who they are, and talk encrypted. Used by GLLmolfar's built-in network;
nothing in it knows about crawling except the message types it carries.

## What it does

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

## Packed blocks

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
