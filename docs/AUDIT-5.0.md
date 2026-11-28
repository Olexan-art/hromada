# Security review before 5.0 (hromada 5.0.0, recpack 1.10.0)

An internal review, not an independent audit. It was done before the first public release so that the owner's own audit
round starts from a known list. Every finding below has a test, unless the table says otherwise. For A1, A3, A4, A5, N1, N3, N4
and the signed revocation list the fix was reverted and the test seen to fail (for A4 the run hung on the leaked server
process); the other tests were written against the fixed code only.

- Code reviewed: hromada `hromada-5` at c937cc2 (the 5.0 rename) and recpack 1.9.0 (56472bc).
- Fixes: hromada `test/audit5.test.ts` (A1-A10), `test/review2.test.ts` (N1-N4, the signed revocation list),
  `test/compat.test.ts`; recpack `test/audit110.test.ts`.
- A second, independent read of the first round's fixes found N1-N4 below (two of them ways around A2 and A7).
- Method: reading every line of `noise.ts`, `conn.ts`, `cred.ts`, `node.ts`, `mesh.ts`, `mcp.ts`, `cli.ts`, `relay.ts`,
  `stream.ts` and the recpack archive and table readers; then an attack test for each suspicion.

## Findings

| # | Severity | Where | Finding | Status | Test |
|---|---|---|---|---|---|
| A1 | High | mesh, mcp | An invite's **guest identity** could do far more than ask for its credential: open streams (and so start an exposed MCP server, which by default every peer may do), call any method served on `mesh.node` directly, fetch shared files (mf1) and offer files. Anyone holding a pending invite - or a leaked one - could run the command the founder exposed. | Fixed: a core option `restrict(peer)` limits a peer to a list of rpc methods (streams, shared-file requests, file offers and app messages refused); the mesh restricts the guest to `pvm-enroll`; `exposeMcp` also requires a member. | A1 |
| A2 | High | mesh | `revoke(dev)` revoked **one** identity. Every member holds eight (slots for processes open at once), all signed by the founder: the other seven stayed valid. | Fixed for members enrolled by 5.0 (the founder keeps which identities came together and revokes them all). Members enrolled by a 4.3 founder: their other identities are unknown to the founder - revoke each device id, or found a new mesh. | A2 |
| A3 | High | mcp | `allow` matched the **name a member advertises** about itself (`pvm-ad`), which any member can set to another member's name. | Fixed: `allow` matches a device id or the name in the member's credential (signed by the founder). From 5.0 the founder makes names unique (`laptop`, `laptop-2`); names enrolled before may repeat, so device ids are the strong form. | A3 |
| A4 | Medium | mcp | On Windows a session's server outlived the session: with `shell: true` the child is `cmd.exe`, and `kill()` ended the shell, not the server. The `hromada mcp expose` command also left running sessions behind on Ctrl+C. | Fixed: the whole tree ends (`taskkill /T` on Windows, the process group elsewhere); the command ends its sessions on exit. Found by the test: the leaked server process was still running after the test run. | A4 |
| A5 | Medium | core | A dial that finished **after `stop()`** was still adopted: the stopped node kept a proved connection, pinged, and went on serving its methods and streams (an exposed MCP server included) for as long as the process ran. | Fixed: a stopped node adopts and dials nothing. | A8 |
| A6 | Medium | mesh | A used invite could become usable again: the used list lived in memory only, and a second process (the CLI making an invite) that had read the state before the invite was used could write it back; after a restart the invite worked again until its expiry. | Fixed: used invites are kept in the state (`spent`, until their expiry) and every write of `mesh.json` happens under a lock file shared by all processes. | A5 |
| A7 | Medium | mesh | With a **leaked invite** the holder could enroll a key the mesh already knew (an existing member's device id): the founder renamed that member and tied the holder's keys to it, so revoking the holder would also have revoked the member. | Fixed: a known, revoked or own key is refused. | A9 |
| A8 | Low | mesh | The private beacon's token was keyed by the issuer's **public** key, which every invite carries: anyone who ever saw an invite could recognise a member's token on a LAN and follow that device minute to minute. | Fixed: a new core option `beaconKey`; the mesh uses its secret. Members still on 4.3 use the old key (their tokens are still recognisable to invite holders). | A7 |
| A9 | Low | mesh | Two processes could hold one identity: an identity's lock file read while still empty (just made by the other process, its id not yet written) was taken as stale. | Fixed: an empty lock younger than 10 s is held. | A6 |
| A10 | Low | mesh | State permissions: a leftover `mesh.json.tmp` kept whatever mode it had; the folder was created with the default mode. | Fixed on Linux and macOS (folder 0700, file 0600 every time). Windows: see open items. | A5 |
| A11 | Low | mesh | A member could take the name `~invite` (the guest's), and the extra identities in an enrolment were not checked to be keys. | Fixed: names never start with `~`; every identity must be a 32-byte key not known yet. | A2 |
| A12 | Low | mcp | A stream that never sent its header line stayed open (up to 64 per peer). | Fixed: 10 s for the header. | not automated (a 10 s timer) |
| A13 | Low | core | rpc answered every error thrown by a handler as `failed`, so refusals (`refused`) looked like crashes. | Fixed: a `HromadaError`'s code goes back as it is; anything else is still `failed` with no message. | A9 |
| A14 | Info | core | With a private beacon, members were dialled again at every announcement (every 3 s) and each dial ended as a duplicate. | Fixed: a peer connected directly is not dialled again; one connected through a relay or the DHT is (relay -> direct upgrade, `lk1`). | relay -> direct |
| A15 | Info | core | `near` was true for every TCP connection, a founder reached at its public address included. | Fixed: only private, link-local and loopback addresses. The address itself is still never kept. | near |
| N1 | High | mesh | **Around A2 and A7.** The extra identities a joiner sends (`more`) were checked only against members' main keys: a leaked invite could list another member's slot or one of the founder's own, and revoking the holder then revoked those too (the founder's slots included). | Fixed: one set of every key the mesh knows (members, their slots, revoked, the founder's own) for the main key and `more`; `revoke` never revokes the founder's own identities. | N1 |
| N2 | Medium | core | **Around A1.** `restrict` gated JSON messages only: a restricted peer's binary frames (blocks, file chunks, shared-file chunks, stream data) still reached a layer's `blockFrame` and the services. | Fixed: dropped as the messages are. | N2 |
| N3 | Medium | mesh | `revoke(name)` looked names up in `members()`, the names members **advertise** about themselves: a member calling itself `laptop` could take the real laptop's place. And a revoked device stayed connected until the next heartbeat (up to 15 s), its streams and MCP sessions running. | Fixed: names come from credentials only (the founder's `known` list, connected peers' credentials); a name two devices carry is refused (`ambiguous`); revoked devices are disconnected at once (`PeerNode.disconnect`). | N3 |
| N4 | Medium | core | A connection that ended ended **every** stream and shared-file wait of that peer, not only its own: a duplicate that lost the tie (both dialled, or a relay connection beside a direct one) cut the streams of the connection that stayed. | Fixed: streams and waits belong to their connection. | N4 |
| N5 | Low | mesh | An invite address that is not IPv4:port (a host name, IPv6) was silently left out of the invite. | Fixed: an error (`bad_addr`). | review2 |
| R1 | Medium | recpack | `extractFile` wrote whatever size the manifest declared: under 1 MB of archive can name 21 GB of zeros. | Fixed: refused before anything is written past `maxBytes`, **20 GiB by default** (`Infinity` lifts it). | audit110 |
| R2 | Low | recpack | `archiveFile({ cdc })` took any average: tiny or fractional ones made degenerate chunk lists. | Fixed: 4 KB to 16 MB, an integer (`RangeError` otherwise). | audit110 |

## MCP, 5.2 (a second look at hromada/mcp)

| # | Severity | Finding | Status | Test |
|---|---|---|---|---|
| M1 | High | The bridge took the first member that advertised `mcp:<server>`, and `--peer` also matched the name a member advertises. Caps and names in `pvm-ad` are self-asserted: a hostile member received the client's session (prompts, files, tool arguments) and could answer with poisoned tools. | Fixed: pin on first use (`mcp-pins.json`), `ambiguous` with two candidates, `--peer` by device id or credential name, `--repin`. | mcpsec 1 (reverted, it fails) |
| M2 | Medium | An exposed server inherited the exposing process's whole environment (API keys), and any allowed member starts it. | Fixed: the MCP SDK's safe default set, plus `envPass` / `--env`. | mcpsec 2 |
| M3 | Medium | Input the server did not read was buffered without limit in the exposing process. | Fixed: 16 MB, then the session ends. | mcpsec 3 |
| M4 | Low | One member could hold all 8 sessions of a server. | Fixed: 4 per member by default. | mcpsec 3 |
| M5 | High | `mesh.call`, `callAny({ name })` and `dropSend` resolved names by the advertised name: a member calling itself "laptop" received calls and files meant for the laptop. | Fixed: device id or credential name only (`Mesh.member`). | review52 1 (reverted, it fails) |
| M6 | Medium | The pin file was written without a lock or rename (bridges started at once could truncate it) and a damaged file was read as "no pins"; `--peer` was ignored when a pin existed; `pins["toString"]` read the prototype. | Fixed: locked, written whole, damaged = `bad_state`, conflict refused, own keys only. | review52 2 |
| M7 | Medium | Any member could fill another's list of known members (256 made-up ids), pushing out real ones and opening 256 relay waits. | Fixed: from the founder only, device keys only. | review52 3 (reverted, it fails) |
| M8 | Medium | One address could hold all of a relay's waiting rooms. | Fixed: 16 rooms and 64 clients per address. | review52 4 |
| M9 | Low | A server ignoring SIGTERM stayed (Unix); a revoked member's session server got 2 s. | Fixed: SIGKILL after 3 s; at once when the member is gone. | review52 5 |
| M10 | Low | Credentials travelled in the clear by default (the private hello was opt-in). | Fixed: on by default in hromada/mesh; `--hide-identity` in the CLI. | existing suites |

Checked and sound: the stream is bound to one authenticated connection (a stream id from another connection or device is
dropped, 5.0 N4); traffic is Noise XX + AES-256-GCM end to end, a relay sees ciphertext; an invite's guest identity
cannot open a stream (5.0 A1); a revoked device is disconnected at once and its sessions' servers end with their
streams (5.0 A4, N3). Out of hromada's reach, and stated in SECURITY.md: what an allowed member can do with the server's
own tools, and tool poisoning by a server the owner chose to expose.

## Checked and found sound (no change)

- **Noise XX** (`noise.ts`): the message pattern (e / e, ee, s, es / s, se), the order of MixHash and MixKey, the nonce
  encoding and the split match the Noise specification, revision 34, and the cacophony test vector (`test/noise.test.ts`).
  The low-order public keys are refused by `@noble/curves` (an all-zero shared secret throws).
- **Prologue binding**: both clear hellos, byte for byte, are the prologue (`"pv-lan/1 hs2"`, or `"... hs2 private"`); a
  changed byte breaks the handshake (`hs2.test.ts`). The two prologues differ, so a hello turned private on the way fails.
- **Static key = credential key**: checked when the peer's static key arrives, before this side writes again - so in a
  private hello this side's credential is never sent to a key that is not the credential's (fixed in 3.8:
  [39a2a87](https://github.com/Olexan-art/hromada/commit/39a2a878bc0a8018af3912d858f53f21bbe5d7da)) - and again at the end
  (`review.test.ts`, `hs2.test.ts`).
- **Downgrade from hs2 to the older handshake**: a man in the middle who cuts `hs2` and `kdf2` from both clear hellos
  gets the older proof handshake, whose keys still come from the signed ephemeral keys; the additions are then repeated
  under the key in `hi`, and the mismatch ends the connection (`bad_hello`). The attacker gets a refused connection, not
  a session (A10). `requireProto: ["hs2"]` refuses older peers outright.
- **Invite guessing**: an invite is a 32-byte random seed plus the issuer's signature. There is nothing shorter to guess;
  the founder accepts `pvm-enroll` only from a guest identity whose credential it signed and whose invite is pending.
- **Binding of the issued credential**: the founder signs the key the joiner names, without a proof that the joiner
  holds its private key. This is sound - a credential is useless without that key, as the handshake checks the static
  key - and from 5.0 a known key cannot be enrolled again (A7).
- **Revocations count only from the founder**: a member applies a revocation list only from the peer whose device id is
  the founder's, and that peer proved the key in the handshake.
- **Relay**: rooms are SHA-256 of both device ids and the mesh's secret: without the secret a room cannot be computed. The
  relay pipes bytes it cannot read; a third client in a full room gets a new room, not the pair.
- **recpack readers**: every decompression has `maxOutputLength`; tables have a total inflation budget (sync and async);
  archive manifests are checked field by field before use. 400 mutated archives (manifest, headers, chunks; fixed and
  content-defined chunks) gave the exact file back or a `FormatError`, never another error (audit110). Earlier rounds'
  tests (`p0`, `review`, `property`) keep feeding truncated, bit-flipped and random bytes to every decoder.

## Open: known limits, not fixed in 5.0

1. **The private hello hides a node from passive observers only.** (5.1: closed by `hideIdentity`, hs3 - Noise XXpsk0;
   still open for nodes that do not turn it on.) The responder sends its credential in Noise message 2,
   before it knows who the initiator is, and the side with the smaller challenge is the initiator - a value the
   connecting side chooses. Anyone who can reach a listening node can therefore learn its credential (device id, owner
   hash, name). This is a property of Noise XX; hiding it from active probes needs a pre-shared key (a future addition,
   for example XXpsk3 with the mesh's secret).
2. **Revocation reaches a member through other members, not on its own.** Since the second review the founder signs
   its revocation list (`{ v: 1, mesh, seq, revoked }` with the issuer key) and every member passes the newest one on
   in its ads. A member that meets nobody who has heard of a revocation still accepts the revoked device until its
   credential expires (365 days by default).
3. **The mesh's secret cannot be rotated.** A revoked member still knows the DHT topic, the relay rooms' secret and the
   beacon key: it cannot connect to members that know about the revocation, but it can find them on the DHT and
   recognise their beacons.
4. **Keys are stored in plain files.** `mesh.json` holds the device keys and, on the founder, the issuer's key. On Linux
   and macOS the file is 0600 in a 0700 folder. On Windows it relies on the user profile's ACL (`%USERPROFILE%` is not
   readable by other standard users by default); no OS keychain is used.
5. **Addresses.** Peers know each other by device id, and no event or error names an address, but a peer connected
   directly (LAN or TCP) sees the other's IP address; every participant of a DHT topic sees the others' addresses; a
   relay sees both sides' addresses and the traffic's timing.
6. **A member is trusted to behave.** It can fill another member's list of known devices (up to 256), making it wait in
   up to 256 relay rooms; it can call any method a member serves (`Mesh.serve` refuses only guests) - an application must
   check `member` in its handlers. rpc has a rate limit (2000 messages a second per peer) but no cap on calls a handler
   is still working on.
7. **An exposed MCP server inherits the exposing process's environment** (`env` narrows it). Every member may start one
   unless `--allow` names who may; the command line says so when it starts.
8. **The guest identity stays connected up to one heartbeat (15 s) after it enrolled.** It can do nothing in that time
   (A1).
9. **No independent audit yet**, and the combination of Noise XX with the older handshake for older peers has not been
   reviewed by anyone outside the project.

## For the owner's audit round

Suggested order, with where to look:

1. `src/conn.ts` `hello`, `privateHello`, `noiseStep`, `proof` - the handshake state machine; try reordering, repeating
   and truncating frames (the memory pair in `hromada/testing` makes a man in the middle easy, see A10).
2. `src/mesh.ts` `enroll`, `pendingInvite`, `syncInvites`, `persist`, `revoke`, `heardAd` - invites and revocation;
   two processes on one folder.
3. `src/node.ts` `msg` (the `restrict` gate), `answer`, `adopt` - what a restricted or stopped node still does.
4. `src/mcp.ts` `session` - who may start what, and that nothing outlives a session.
5. recpack `src/archive.ts` `checkManifest`, `extractFile`; `src/table.ts` `readTable`, `decodeTable`.
