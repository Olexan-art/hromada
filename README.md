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

## Packed blocks

The protocol does not pack records itself. The app hands it a codec:

```ts
new LanNode({ ..., blocks: { caps: CAPS, decode: (b) => unpack({ codec: b.codec, bytes: b.payload }) } });
```

`caps` go out in `hi`; a peer that said nothing gets plain records. GLLmolfar uses `recpack` (a separate module).

## Versions

The wire protocol is `pv-lan/1` (`LAN_PROTO`). A change an older peer cannot read takes a new number. A new optional
field or message that older peers ignore does not.

## Tests

`npm test`: two nodes prove themselves to each other, traffic is unreadable on the wire, discovery finds peers once, a
helper that goes mid-task ends the task, refusals (unknown issuer, expired credential, wrong key), and two nodes on a
local DHT testnet stream a task's pages.
