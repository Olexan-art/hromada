# hromada wire protocol

Version of this document: the protocol as hromada 5.0 speaks it. The wire protocol is `pv-lan/1` (the name the library had
before 5.0, pvlink, stays on the wire so that peers of every version meet); the additions since 3.0 are negotiated on top of
it (section 7). Package versions and protocol versions are different numbers.

## 1. Transports and discovery

**Relay (3.9).** Where neither the local network nor holepunching works, two nodes open TCP to a relay and send 64 hex
characters - the room, hex SHA-256 of `"pvlink-relay" 0x00 dev_lo 0x00 dev_hi 0x00 secret` (the two device ids sorted; hromada/mesh uses its secret) - and a newline; when the second
client of a room comes, the relay sends both `OK\n` (4.0.1) and joins them byte for byte; each starts its handshake
only after OK. A relay started with a token (5.4) takes only the line `room SP proof LF`, where proof is
HMAC-SHA256(token, room) as 64 lowercase hex (the token itself never travels); a relay without a token takes both lines.
An invite carries the token as `host:port#token` (16-128 of A-Z a-z 0-9 _ -); hromada before 5.4 cannot read such an invite.

A connection is any ordered, reliable byte stream (`Wire`): a TCP socket on the local network, or a Hyperswarm stream
(Noise-encrypted by Hyperswarm itself; hromada adds its own layer on top regardless).

**Local network.** Each node binds UDP port 41817 and broadcasts, every 3 s, the JSON datagram
`{"p":"pv-lan","v":1,"d":<device id>,"port":<tcp port>}`. A node that hears a device id greater than its own, not yet
connected, dials it (so one connection results). The datagram is unauthenticated and unencrypted; it is a hint to dial,
nothing in it is trusted. With a private beacon (4.1) `d` is a token that changes every minute, HMAC-SHA256 of the device
id and the minute (5.0: keyed by a secret the members share; before, by the issuers' public keys). 5.0: a peer connected
directly is not dialled again; one connected only through a relay or the DHT is (see `lk1`).

**Internet.** Nodes join one Hyperswarm topic: `swarmTopic(name)` = SHA-256 of the UTF-8 name the application chooses.

## 2. Frames

Every frame is `u32 BE length | payload`. Before the peer has proved itself (hello and proof) a frame may be at most
16 KiB; after, at most 16 MiB. A larger length ends the connection (`too_large`).

## 3. Handshake

Each side sends, in the clear, a **hello** frame (JSON):

```
{ "p": "pv-lan", "v": 1, "cred": <b64url credential>, "csig": <b64url issuer signature>,
  "eph": <b64url X25519 public key, fresh per connection>, "ch": <b64url 32 random bytes>,
  "x": [<additions this side speaks>] }
```

The receiver checks the credential (section 4) and refuses its own device (`self`). What follows depends on `hs2`.

**hs2 (3.5, both hellos list it): Noise XX.** The two sides run `Noise_XX_25519_ChaChaPoly_SHA256` (noiseprotocol.org,
checked against the cacophony test vector). The side whose `ch` sorts first (bytewise) is the initiator. The prologue is
`"pv-lan/1 hs2" || initiator's hello frame || responder's hello frame`, byte for byte as sent, so a hello changed on the
way - a list cut, a byte added - breaks the handshake. Each side's Noise static key is the X25519 form of its device's
Ed25519 key; at the end each checks that the peer's static key is the X25519 form of the `dev` in the peer's credential
(`bad_proof` otherwise). The three Noise messages are frames of their own (empty payloads). The session keys are Noise's
split: the initiator sends with the first key, the responder with the second; they drive the XChaCha20-Poly1305 frames
below (24-byte nonces, counters from 0), exactly as the older keys do.

**Private hello (3.6, `privateHello`).** A node may open with `{"p":"pv-lan","v":1,"ch":…,"x":[…],"priv":1}` - no
credential, no key. When either first frame is private, both sides run the Noise XX above with the prologue
`"pv-lan/1 hs2 private" || initiator's first frame || responder's first frame`, and each side's credential
(`{"cred","csig"}`, JSON) travels as the encrypted payload of its Noise message (the responder's in message 2, the
initiator's in message 3, after the responder's credential and its Noise static key were both checked; 3.8: before, the
static key was compared only after message 3 had gone, so an active man in the middle holding someone else's valid
credential could receive the initiator's). Message 1 carries no payload. A peer without hs2 is refused (`old_peer`): a private
hello is for when every peer is 3.6 or later (`requireProto: ["hs2"]`).

**Without hs2 (older peers):** each side answers with a **proof** frame:

```
{ "sig": b64url( Ed25519_sign(devKey, SHA-256("pv-lan/1 proof" || myEph || peerEph || peerCh)) ) }
```

On a valid proof each side derives the session keys:

```
shared = X25519(myEphSecret, peerEph)
lo, hi = the two eph public keys in byte order
salt   = kdf2 ? SHA-256(lo || hi || ch_lo || ch_hi || dev_lo || dev_hi)   (ch, dev: each side's, in eph order)
              : SHA-256(lo || hi)
keys   = HKDF-SHA256(shared, salt, info = kdf2 ? "pv-lan/1 keys/2" : "pv-lan/1 keys", 64 bytes)
the side whose eph sorts first sends with keys[0..32) and receives with keys[32..64)
```

Then each side sends, encrypted, `{"t":"hi","caps":[<codecs it decodes>],"x":[<additions>]}`. The connection is open
when both `hi` have arrived. **3.1.1:** the `x` in `hi` must equal the `x` the same peer sent in its clear hello (same
items, same order); otherwise the connection ends (`bad_hello`). This stops a man in the middle from removing `kdf2`
from both hellos to talk the sides down to the older key derivation.

A handshake not finished in 10 s ends (`timeout`).

## 4. Credentials

A credential is UTF-8 JSON, at most 8 KiB, signed by one of the issuers the application trusts (Ed25519 over the exact
bytes): `{ "v": 2, "owner": <32 hex>, "dev": <b64url Ed25519 device public key>, "exp": <seconds or ms>,
"name"?: string, "anon"?: true }`. Refusals: `bad_cred` (shape), `bad_csig` (no trusted issuer signed it), `expired`.
A peer is known by `dev`, never by its address. A credential is valid until `exp`, or until the application
refuses it (`isRevoked`; a mesh's signed revocation list, section 6).

## 5. Encrypted frames

Each frame after the proof is `XChaCha20-Poly1305(key, nonce, plaintext)`, the nonce being 16 zero bytes followed by a
u64 BE counter per direction, starting at 0. A frame that does not decrypt ends the connection (`bad_frame`).

**rk1 (rekey).** After 100 000 frames, 5 minutes or (3.8) 16 GiB in one direction, the sender sends `{"t":"rk"}` under the old key and
continues with `key' = HKDF-SHA256(key, no salt, "pv-lan/1 rekey", 32)`, counter reset to 0. One-way: the old key cannot be
computed from the new one, so a key taken from memory later does not read the frames sent before it.

Plaintext is either JSON (a message, section 6) or binary, starting with `0x01`:

| Type | Layout | Requires |
|---|---|---|
| 1, block | `0x01 | 1 | tag u32 | seq u32 | codec u8 | payload` (an application layer names what tag and seq mean) | bin1 |
| 2, file chunk | `0x01 | 2 | transfer id u32 | chunk index u32 | data` | file1 |

**aead2 (3.7, both hellos list it):** the same keys and counters seal frames with AES-256-GCM (node:crypto; hardware-accelerated,
and present in Electron's BoringSSL, where ChaCha20-Poly1305 is not) and a 12-byte nonce, four zero bytes then the counter big-endian; the hi itself is the first frame sealed so.

A binary frame before the connection is open ends it. A binary type this version does not know is ignored (3.1.1).

## 6. Messages

Every JSON message is an object with a string `t`. The core node (`PeerNode`) knows the types below; applications may
layer their own message types with `handle` (unknown types are ignored by a peer without a handler). hromada/mesh uses
`pvm-ad` and the rpc methods `pvm-enroll`, `pvm-rtt` and `pvm-revoke`; 5.1, hromada/drop: the rpc methods `pvm-drop-offer`
{ name, size, sha256, chunks: [[length, sha256]] } -> { id, need }, `pvm-drop-done` { id } -> { ok }, and the stream kind
`pvm-drop` (`{"drop":id}` and a newline, then index u32, length u32 and the bytes of each needed chunk). 5.7.2: the rpc method
`pvm-enroll-wait` (null -> true), called by a founder on a guest every 5 s while its owner decides (`onEnroll`): the guest
asks `pvm-enroll` again with the same key when its call times out meanwhile (the founder answers it once); a guest before
5.7.2 answers `no_method` and gives up after 15 s. A guest the owner turns down gets the code `declined`.
5.7.2: the rpc method `pvm-renew` { creds: [{ cred, csig }] } -> true, from the founder to a member: new credentials
(another `exp`) for the member's identities; the member takes them only from the founder, signed by the mesh's issuer,
for keys it holds, and uses them from its next connection. 5.0: `pvm-ad` may carry `rl: { b, s }`, a
revocation list the founder signed with the issuer key (`b`: base64url canonical JSON `{ v: 1, mesh, seq, revoked }`,
`s`: Ed25519 signature); members keep the one with the highest `seq` and pass it on. **3.1.1:** a known `t` whose fields do not fit its shape ends the
connection (`bad_frame`); an unknown `t` is ignored. Shapes (`MSG_CHECKS` in the code is the authority):

| t | Fields | Meaning |
|---|---|---|
| hi | caps?: string[], x?: string[] | opens the connection |
| ping | | heartbeat, every 15 s; 45 s without any frame ends the connection |
| rk | | rekey (rk1) |
| fileOffer | f: { id u32, name, mime, size, sha256, chunk ≤1 MiB } | file1 |
| fileReply | id, ok, have?, code? | `refused`, `too_large`, `bad_offer`, `exists`, `bad_path`, `no_space`, `busy`, `duplicate`, `io` |
| fileAck | id, i | chunk i written |
| fileEnd | id | all chunks sent |
| fileDone | id, ok | size and SHA-256 matched, the file is in place |

Two connections to one peer (both dialled at once): both sides keep the one whose two challenges, sorted and joined, are
the smaller, and close the other (`duplicate`). 5.0, when both connections are `lk1`: first the better link (direct,
then DHT, then other, then relay) - both ends of a connection see the same kind - then the challenges. A credential is checked again with every heartbeat: past its `exp`, or
revoked by the application (`isRevoked`), the connection ends (`expired`, `revoked`).

## 7. Additions (caps in `x`)

| Name | Since | Meaning |
|---|---|---|
| kdf2 | 3.0 | session keys bound to both challenges and both devices |
| bin1 | 3.0 | blocks as binary frames |
| rk1 | 3.0 | rekey during a connection |
| file1 | 3.1 | file transfer |
| hs2 | 3.5 | session keys from Noise XX, bound to both hellos |
| ph1 | 3.6.1 | answers a private hello (counted to know when privateHello can be on) |
| mf1 | 4.0 | `cget` {id, f, i}, binary type 3 (0x01, 3, id u32, chunk) or `cnone` {id}: chunks of a file a signed manifest describes |
| st1 | 4.0 | `sopen` {id, s}, binary type 4 (0x01, 4, id u32, data), `sclose` {id}: streams |
| (bye) | 4.1 | `bye`: the peer is closing; in-flight work ends at once (a type older peers ignore) |
| rpc1 | 3.9 | `rpc` {id, m, b} and `rpcr` {id, ok, b?, code?}: a call and its answer |
| aead2 | 3.7.1 | frames sealed with AES-256-GCM (12-byte nonce: 4 zero bytes, then the counter) instead of XChaCha20-Poly1305 |
| lk1 | 5.0 | duplicates are ranked by link type first (no new message: only the rule in section 6) |
| hs3 | 5.1 | the private hello with a pre-shared key: Noise_XXpsk0_25519_ChaChaPoly_SHA256, prologue `"pv-lan/1 hs3 private" || initiator's hello || responder's hello`. Each private hello may carry `pk`: base64url of the first 16 bytes of HMAC-SHA256(key, "pv-lan/1 hs3 id" || ch). When both list hs3, the initiator uses its key and the responder finds the key whose tag matches the initiator's `pk` (`bad_psk` if none); message 1 then carries a tag the responder checks before it writes message 2. A node that requires a key refuses a private flow without hs3 (`old_peer`). Said only by a node that has a key. |

An addition is used only when both sides list it. `requireProto` refuses a peer without the listed additions
(`old_peer`). Reserved prefixes: `x-` for experiments, `pvm-` for hromada/mesh.

## 8. Files (file1)

The sender offers name, type, size, SHA-256 and chunk size. The receiver's application chooses the path or refuses.
The file is written to `<path>.part`, with `<path>.part.json` naming which file the part belongs to; `have` in the reply
is how much of a part of the same file is whole from its start - the note's `contig`, kept as chunks are written and
written again when a transfer stops (3.7: with sixteen chunks in flight a part could end past a hole) - rounded down to
whole chunks, and the sender starts there. Chunks go with a
window (16 by default), each acknowledged. After `fileEnd` the receiver checks size and SHA-256, renames the part to the
path, and answers `fileDone`. A part that does not match is removed.

## 9. Refusal codes

`bad_hello`, `bad_cred`, `bad_csig`, `expired`, `bad_proof`, `self`, `duplicate`, `timeout`, `closed`, `too_large`,
`bad_frame`, `old_peer`, `too_many` (over the cap of unproved connections), `rate` (a flood of messages; since 5.9 only where the transport cannot be paused, else the peer is read more slowly), `revoked`.
5.0: an rpc answer (`rpcr`, `ok: false`) carries the handler's own code when it threw a HromadaError (`refused`...), else
`failed`. 5.7.2: `declined` (the founder's owner did not let the device in). None of them, and no event the library emits, carries an address.

## 10. Known limits (to be addressed)

- The open hello, hs2 included, is in the clear: a passive observer sees the credentials. The private hello (3.6) hides
  them from passive observers (it refuses peers without hs2); an active prober still learns a listening node's
  credential, as the responder of Noise XX sends it before it knows who the initiator is.
- Revocation is the application's list (`isRevoked`), checked at the handshake and with every heartbeat, as `exp` is; only a
  mesh (section 6) passes a signed revocation list on by itself.
