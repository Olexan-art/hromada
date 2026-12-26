# Changelog

Package versions (semver of the API) and the wire protocol are separate: the protocol is `pv-lan/1` with negotiated
additions (PROTOCOL.md). A new version always talks to the older ones it lists as supported.

## 5.9.1 - 2026-12-27

The code and the protocol are the same as in 5.9.0.

- npm shows the English README: the Ukrainian one is now `docs/README.uk.md`. npm puts every `README*` of the root into the
  package and had picked the wrong one. Links in the README work on npm too. A test holds both.

## 5.9.0 - 2026-12-26

`test/review59.test.ts` holds what was found, each reproduced on 5.8.0 first. No change to the wire protocol: a 5.9 node
talks to the versions before it as they did.

- **A peer over the message limit is slowed down, not disconnected.** About 5000 small calls in a row used up the burst
  of 4000 (`limits.msgsPerSec`, `limits.burst`); the receiver ended the connection with `rate`, and the caller read
  `gone` ("not connected"). Now the receiver stops reading from that peer until there is room again, so its writes wait
  (ordinary TCP back pressure), and every call is answered over the same connection. An older peer is slowed down the
  same way. A flood stays bounded: no more than the limit is handled, and the rest waits in the sender, not here. What is
  let through is 97 % of the rate and 95 % of the burst, so an older caller, which counts the answers with the same
  limit, is not brought to its own edge. A transport that cannot be paused still ends with `rate` past 32 MB or 65 536
  pieces waiting. New: `stats().slowed`, how many times a peer was slowed down. The other way round, a receiver before
  5.9 still disconnects: update the side that serves the calls.
- **Drop: the limit on files coming in held only one after another.** 40 offers sent together were all taken with a
  limit of 2 a member (and 8 in all): an offer was counted only after its file work. The slot and the file name are now
  taken before any waiting, and kept until the transfer's files are closed, the check at the end included. Freed at
  every ending; new: at once when the member leaves, and when `dropSend` fails half-way (it left its stream open).
- **`sendFile`: the same limits (`maxFilesPerPeer`, `maxFiles`) count a file until it is checked and closed**, by device
  and not by connection. A file of which nothing has come for 2 minutes is put aside (its part stays, for a resume): a
  sender that gave up while its connection stayed open held its slot until the connection ended. A peer back after a cut
  waits a moment for its stopped files to close, then resumes them.
- **A connection opens about five times faster**: 26 ms -> 5 ms of work for both sides on one computer, the first one
  of a process 70 ms -> 15 ms (`bench/handshake.ts`). X25519, ChaCha20-Poly1305, SHA-256, HMAC and the check of Ed25519
  signatures in the handshake use Node's own crypto. Where a runtime lacks one (Electron has no ChaCha20-Poly1305), `@noble` does it as
  before. The bytes are the same, and so is what is refused: `test/prim.test.ts` holds the two against each other over the
  published Noise vectors, handshakes with one on each side, low-order and non-canonical keys, and odd signatures.

## 5.8.0 - 2026-12-17

Found by a review that broke things on purpose: each of these was reproduced first, and `test/review58.test.ts` fails
on 5.7.2. No change to the wire protocol; a 5.8 node talks to the versions before it as they did.

- **Two members dialling each other at once from different addresses lost both connections** (5.7.1's `moved` rule:
  with two network adapters, a NAT, or IPv4 and IPv6, each side saw another address and retired the connection the
  other kept; 17 of 30 tries). Another address now means "moved" only for a connection older than 5 s; a dial from
  both sides falls to the tie as before.
- **A steady stream on a fast link was cut as a flood**: every frame counted against `msgsPerSec`, and a copy in 64 KB
  writes ended with `rate` after about 500 MB. Binary frames of 4 KB and more are not counted (the transport's back
  pressure bounds them).
- **Small writes of one turn go as one frame** (up to 256 KB): 512-byte writes 18 -> 126 MB/s, 4 KB writes 110 -> 235
  MB/s, with less CPU. The stream copies what it is given.
- **A better link no longer cuts the work on the old one**: a stream, a file being sent or fetched, or a layer's own
  work (`protected connBusy(conn)`) finishes on the connection it began on while that one is alive, and the connection ends half a second after the last of it; it was cut after
  half a second, and the reader saw a plain "end". `PvStream.cut` is true at "end" when the connection went before the
  other side closed the stream.
- **`stop()` sends what was written before it ends the connections** (`stop(flushMs = 2000)`); 61 of 64 MB written
  before it were lost.
- **The DHT beside a LAN link**: a DHT connection that ends as a duplicate is no longer dialled again and again by
  Hyperswarm until the better link goes; when a peer leaves, the topic is looked up at once (`SwarmLink.refresh()`,
  `node.onGone(fn)`), so a lost LAN link comes back through the DHT in a moment instead of ten minutes.
- **Waits that hung**: `start()` with a discovery port the system will not give (Windows keeps ranges for Hyper-V and
  WSL) never resolved - discovery is now skipped; `relayDial` waited out its whole timeout when the relay closed the
  socket (a wrong token, full); `createMesh({ dht })` with no internet waited 16 s for the DHT before the relay and the
  router started - the DHT now starts beside them. The TCP server has an error listener after start.
- A mesh sends its ad to a member once per connection, not to every member at every change (one of ten leaving and
  coming back: 206 messages -> 51).
- Docs: revocation does travel (PROTOCOL 4 and 10); limits for MCP methods other than tools were promised for 5.4 and
  do not exist - the docs say so now; with `nat` members' addresses are passed on.

## 5.7.2 - 2026-12-01

- **A backup of the founder: `exportFounder(dir, password)` and `restoreFounder(backup, password, { dir })`**. The
  founder's whole state (its issuer key, the mesh's secret, the members it enrolled, the revocations) as one string
  sealed with a password (scrypt N=2^15, AES-256-GCM; 8 characters at least), to keep somewhere other than that
  computer; restored on another one, it is the same founder (the same device id and port): the members come back and
  it invites again. Only one may run - restore when the old one is gone. A founder now takes what it lacks from any
  revocation list it signed that a member passes on, and signs one above it: a member revoked after the backup stays
  revoked, and a revocation the restored founder makes is not below the number the members hold.
- **A member until a given time, and `renew()`**: `createInvite({ until })` (also `createInviteOffline`) - the member's
  credential ends then (for a guest let in for a while), instead of `credentialDays`. The founder's
  `mesh.renew(member, until)` moves that end - later to extend, sooner to cut short - for every identity the member was
  enrolled with: given at once if it is connected, else when it next connects (before the old end; after it, only a new
  invite). The member checks each new credential (signed by the mesh's issuer, for a key it holds, from the founder) and
  keeps it; its connections made with the old one end at the old time and come back with the new one. `mesh.untilOf(m)`
  (founder) and `mesh.expires` (any member) tell the end. A new rpc method, `pvm-renew`. Cut short, the founder
  refuses the member from the new end on, whatever credential it shows (one that never took the renewal); the other
  members know only the credential and take an older one until it ends - to shut a member out of the whole mesh at
  once, `revoke()` it. A revoked member's pending renewal is dropped.
- **`onEnroll`: the owner lets each device in** (`createMesh({ onEnroll })`, founder only). A device with a valid invite
  is asked about (its name, the device id it will have, the invite and its role, how it is connected) before it gets its
  credential or the mesh's secret; no, a throw or no answer in `enrollWaitMs` (90 s) turns it down with `declined` and
  spends the invite. While the owner decides, the founder tells the device to wait (`pvm-enroll-wait`, a new rpc
  method) and the device waits on past its `timeoutMs` (`joinMesh({ onWaiting })` is called meanwhile), up to
  `timeoutMs` or 2 minutes, whichever is longer; a device before 5.7.2 gives up after 15 s. The same invite asking
  for another key meanwhile is refused; asking again for the same key gets the one answer. Without `onEnroll`, nothing changes.
- **Saving the mesh state never blocks a running mesh, and works in an Electron renderer** (an Obsidian plugin). A
  retry used `Atomics.wait`, which throws on a browser-like main thread ("Atomics.wait cannot be called in this
  context"): when an antivirus held `mesh.json` for a moment or a CLI held the state lock, the change (an invite, a
  revocation, an address) stayed in memory only until the next one. Now a running mesh tries once without waiting and,
  if the file is busy, again in the background (100 ms, doubling up to 2 s) until it is written; on `stop()` a pending
  save gets up to 3 s more. One-off writers (`createMesh`, `joinMesh`, `createInviteOffline`) still wait briefly, with a
  spin where `Atomics.wait` throws. No change to the API or the protocol.

## 5.7.1 - 2026-12-01

- **`mesh.reconnectNow()`**: back at once after a wake or a change of network - connections that went out of an address
  this computer no longer has are ended (`node.dropStale()`), the router is asked again (on a new network it is another
  one), the members are told the new address and those apart are dialled, and the relay rooms are joined again. An app
  calls it on a wake or when the computer's addresses change; without it this happens within 30 s.
- **A new public address is told to the members at once** (the router answered late, the provider changed it): a
  `pvm-addrs` message to every member online; each member also sends its addresses when they connect, and asks again
  when it was refused while enrolling.
- **`nat.announce`**: addresses the router does not tell - a dynamic DNS name with the port forwarded
  (`"office.example.org:41820"`) - told to the members and dialled while apart. `mesh.addrsOf(dev)`: what a member told.
- **A peer that comes back from another address takes its place at once**: when a member that changed network dials
  again, its new connection replaces the old one (dead, though not yet silent long enough to end) instead of losing the
  tie to it - unless the new one is a worse kind of link (a relay for a direct one). An old connection silent for over
  two pings is replaced too. Measured in the field tests: a laptop that moves to another network and router is back,
  with a note written right after the move delivered, in about 4 s (it was a minute).
- **A dial with a deadline ends at the deadline**: its timer may fire a moment before the clock reaches it (seen on
  Node 24 on Linux), and the wait then went on until a hanging dial gave up (up to 10 s instead of the deadline).

## 5.7.0 - 2026-12-01

- **Reachable from the internet with nothing in between** (`createMesh({ nat: true })`, `joinMesh` too): the device asks
  its own router to forward its port (UPnP IGD, else NAT-PMP), learns the public address, and renews the mapping while
  it runs (removed on `stop()`). Members ask each other where they can be reached (`pvm-addrs`, members only) and dial
  those addresses every 30 s while they are apart; an invite carries the public address, so a device elsewhere joins
  directly. `mesh.reachable()` says how (`upnp` / `natpmp`), the public address, global IPv6 addresses, or why not
  (no answer from the router, or carrier-grade NAT). Only the device and its router talk: no server, no third party;
  Node's own dgram and http, no native code. The router is asked on every network of the computer (a VPN or a virtual
  machine's adapter often takes the default multicast route), and directly at its usual addresses as well; the SOAP
  body is sent with its length (many routers read no chunked body). Tested against a real UPnP daemon (miniupnpd)
  behind NAT. Additions only on the wire.
  A router is believed only so far: an SSDP answer counts when its description is plain http on the very device that
  answered (never loopback), and the control URL stays on that device - a stranger on a shared network cannot send this
  computer's requests elsewhere; a router with no internet (it gives 0.0.0.0) is told as such, not as reachable.

## 5.6.2 - 2026-11-30

- **A mesh with a relay did not start inside an Electron window** (an Obsidian plugin): `setInterval(...).unref()`
  threw there, because a browser-like host gives a number for a timer, not Node's Timeout. The two timers that called
  `unref()` unconditionally (the founder's invite check with a relay, the relay redial wait) and the two in `mcp` now
  call it only where it exists. Nothing on the wire changes.

## 5.6.1 - 2026-11-30

- **A call could fail `gone` while the peer was there.** When both ends dial at once, one side could start a call on
  the connection that then lost the tie to the other; the loser was ended at once and every call in flight on it, either
  way, was rejected `gone` (seen as a rare failure of the examples on macOS). A duplicate is now retired: new calls
  go over the connection kept, and the duplicate ends once nothing is in flight on it (at least 0.5 s, at most 10 s).
  If the connection kept ends first, the retiring one takes its place back. Nothing on the wire changes.

## 5.6.0 - 2026-11-29

- `mesh.onMembers(fn)`: a listener for members coming and going, any number of them, added and removed at any time
  (the `onMembers` option takes one, fixed when the mesh is opened). For libraries that work on a mesh someone else
  opened, such as [@hromada/sync](https://github.com/Olexan-art/sync). Nothing on the wire changes.

## 5.5.0 - 2026-11-29

Speed (wave 1). Measured on one Windows machine over loopback, before -> after:

- **Addresses are dialled staggered** (`joinMesh`, and a member opening its mesh): the next address when the one before
  fails or has not answered in time (500 ms when joining, 2 s for a member), two at most at once, within the deadline. A
  first address that took TCP and said nothing held the others back for 10 s: a join 10.3 s -> 0.8 s, a member meeting
  the founder again 10.1 s -> 2.1 s. (Shorter gaps were tried: on a busy machine a second dial to the same computer
  started before the first handshake ended, and the duplicate connection that closed took its streams with it.)
- **`dropSend` reads neighbouring chunks at once** (up to 4 MiB a read; scattered chunks each alone, nothing read that
  is not sent; a short read is read on). A 64 MB file: 886 reads -> 17 (the time over loopback, 1.9 s -> 1.3-1.8 s,
  is mostly the receiver's disk).
- **drop has backpressure.** A receiver whose disk is slower than its sender holds the connection past half its
  in-flight limit (nothing more is read; the sender's writes wait, as TCP makes them) and lets go at an eighth: the
  transfer slows down instead of being cut at 16 MB. Without it the faster reads above were cut on this machine
  already. `Conn.hold()` / `release()` (the silence limit does not count while held). A stream closed at the limit
  reports `cut` even when the sender asks before it saw the close.
- **A disk error on the receiver no longer leaves the connection held.** After a failed write the chunks queued behind
  it did not count themselves out of the in-flight total, so the hold was never released and the connection stopped
  reading until the stream ended (which, with the sender waiting, it did not). Every queued chunk now counts down, failed
  or not. Chunks are written whole: a short write goes on from where it stopped, a write that takes nothing is `io`.

## 5.4.1 - 2026-11-29

- **`joinMesh({ timeoutMs })` bounds the whole join.** Each address got 10 s and the handshake its own limit, and the
  enrolment call 15 s, whatever was left: with `timeoutMs: 50` a join through a first address that took TCP and said
  nothing succeeded after 10 s. Every step now gets what is left (an address 10 s at most, the handshake included);
  past it the join fails. `node.connect(host, port, timeoutMs)` takes the same limit.
- `call()` with a body JSON cannot hold (a BigInt, a cycle) rejects at once and leaves no timer or entry waiting.
- `limits.maxConcurrentCalls` (64): rpc handlers one peer may have running at once; past it a call is answered `busy`.
  A member could start any number of slow handlers.
- With `rk1` the key changes before the frame that would take it past its volume, the frame's own size counted (a
  fixed 1 MiB margin let a larger frame cross it).

## 5.4.0 - 2026-11-29

- **A join that lost the founder's answer comes back under `hideIdentity` and through a relay too.** The founder keeps
  the invite's pre-shared key for the minute after the enrolment (it was dropped with the invite, so the guest's second
  connection was refused as `bad_psk`) and waits in the guest's relay room again in that minute (it left the room once
  the invite was used, so a relay-only guest could not reach it).
- `callAny({ retryOnGone: false })`: no second member when the connection to the first drops during the call (it may
  have run the call and dropped before its answer). With `retryOnTimeout: false` too, no request goes to a second
  member once one went out. Neither makes a call exactly once: only an idempotency key the application checks does, or
  `call()` to one device.
- `sendFile`: a receiver gone before it answers the offer is `gone`, not `timeout`.
- Every wait a connection measures (silence, the sleep guard, the rekey interval, the rate limit) runs on a monotonic
  clock: a wall clock moved by NTP, either way, neither ends a connection nor keeps a dead one.
- `key_limit` has a hint in `ERROR_HINTS`.
- **Joins that lost the founder's answer.** The founder marked the invite used while its answer was on the way, and
  the next heartbeat cut the guest's connection as revoked; on Windows the reset dropped the answer not yet read, the
  joiner saw `gone` and the invite was spent. Now a guest stays connected for a minute after its enrolment (it can
  still do nothing but enrol), the same guest asking again with the same key gets the same answer, and `joinMesh`
  reaches the founder again and asks once more when the connection drops in between.
- `mesh.json` is renamed into place with retries (5 x 20 ms) on Windows' EPERM, EBUSY and EACCES: the error was
  swallowed and the state (a revocation list, for one) stayed in memory only.
- `callAny({ retryOnTimeout: false })`: no second member after a timeout. A call that timed out may still have run, so
  the default (true, as before) is at least once, not exactly once - pass false for a call that must not run twice.
- README: the first example runs as it is (a real handler, and both nodes stopped); a test runs it from the README.
- **drop**: chunks checked but not yet on disk are bounded (16 MB a stream; past that the stream is closed and the
  transfer ends as `cut` - a sender faster than the disk, or a hostile one, grew the queue without a limit); one
  `pvm-drop-done` per transfer (a second call with the same id while the first runs is `busy`); the file is not renamed
  over a symbolic link put at it, or at its part, while the transfer ran (`bad_path`).
- The message rate limit refills on a monotonic clock (a wall clock set back by NTP stopped it, and the connection
  ended as `rate`).
- One send key never seals more than 16 GiB: with `rk1` the key changes before that (as since 3.8); with a peer
  without `rk1` the connection now ends (`key_limit`) instead of going on under the same AES-GCM key.
- **Relays with a token**: `startRelay({ token })`, `hromada relay --token T`; members pass `relay: { host, port, token }`,
  `--relay-token T` or `HROMADA_RELAY_TOKEN`. A client proves the token with HMAC-SHA256(token, room); the token never
  travels to the relay. Invites carry it (`host:port#token`; hromada before 5.4 cannot read such an invite). A relay
  without a token takes both lines, so nothing changes for existing relays and clients.
- The command line is read once (`--flag value` or `--flag=value`): a flag that needs a value and has none is an error
  (`--relay --dht` took "--dht" as the relay), `host:port` and ports are checked, an unknown flag is reported.
- Docs: `--tools` limits `tools/list` and `tools/call` only; `resources/read`, `prompts/get` and the other MCP methods
  pass (limits for them are planned for 5.4).

## 5.3.2 - 2026-11-28

- `--repin` replaces the pin in `mcp-pins.json` (it held for the one session, and the next start wanted the old device).
- An answer hromada writes to a client stream that has just closed is dropped (it threw inside the stream's data
  handler).
- Shared files (mf1): at most 256 chunk requests wait for a read; more are answered "none" at once.

## 5.3.1 - 2026-11-28

- Every entry of `exports` has a `default` condition beside `import`, so CommonJS consumers resolve the package (tsx in
  CommonJS mode, `require` on Node 22.12 and later, which loads ES modules). `hromada/drop` included.

## 5.3.0 - 2026-11-28

Least privilege and tamper evidence for exposed MCP servers (`test/mcp53.test.ts`):

- **`--tools read_file,list_dir`** (`exposeMcp({ tools })`): only those tools can be called. Another `tools/call` is
  answered with an error by hromada and never reaches the server; the `tools/list` answer lists the exposed tools only.
  Fail closed: with a list, a JSON-RPC batch is refused whole and a line that is not JSON ends the session.
- **The server's tools are pinned on the client's side.** The bridge keeps the hash of every `tools/list` answer - every
  field of every tool, descriptions and input schemas included (`mcp-tools.json` beside the device pins). When it
  changes - a "rug pull" that rewrites a description to steer the model, or swaps a schema - the client gets an error
  instead of the new list, and calls in that session are held; `--accept-tools` (`acceptTools`) takes the new tools
  after a look. `pinTools: false` turns it off.
- **A log of calls**: who called which tool, and whether it was let through (`onCall`; on the command line to stderr,
  or `--audit FILE` as JSON lines, 0600). Arguments only with `--audit-args` (`auditArgs`): they can hold anything.
- The pin covers each page's `nextCursor` (an unchanged first page that suddenly points at a new page has changed);
  while the tools are pinned a batch or a line that is not JSON from the server ends the session, and a batch from the
  client is refused (either could carry a list past the pin); at most 64 tool lists followed at once, each freed by any
  answer (an error too); `--peer` is checked against the pin once the pinned device is connected (a fresh mesh refused
  the right device); empty lines are nothing.
- Both ends read MCP's newline-delimited JSON-RPC a message at a time; a line longer than 16 MB (`maxLine`) ends the
  session.

## 5.2.0 - 2026-11-28

MCP security review (docs/AUDIT-5.0.md, section "MCP, 5.2"; `test/mcpsec.test.ts`):

- **The bridge no longer goes to whichever member advertises the server.** Caps and names in `pvm-ad` are what a member
  says about itself: a hostile or compromised member could advertise `mcp:files` (and another device's name) and receive
  the AI client's whole session - prompts, file contents, tool arguments - and answer with tools of its own. Now the
  first device a server is used on is pinned (`mcp-pins.json` in the mesh folder) and only it is used; two devices on
  first use are refused (`ambiguous`); `--peer` / `peer` matches a device id or the credential's name only; `--repin`
  changes the pin.
- **An exposed server gets a safe environment.** It inherited all of the exposing process's environment (API keys,
  tokens) while any member may start it. Now it gets the variables the MCP SDK's own default keeps (PATH, HOME, USER...),
  plus the ones named with `--env KEY,KEY` / `envPass`; `env` still replaces the whole environment.
- **A member cannot make the exposing process hold unread input**: more than 16 MB its server has not read ends the
  session (it could stream gigabytes into memory). Sessions per member: 4 (`maxSessionsPerMember`), of 8 per server.
- The pin file is written whole under a lock (bridges an AI client starts at once never lose each other's pins); a
  damaged one is an error (`bad_state`), never taken as "no pins"; `--peer` against a pin is refused without `--repin`;
  server names such as `toString` are plain names. The bridge holds at most 16 MB the client has not read; the server's
  input counts what is about to be written. A server that ignores SIGTERM gets SIGKILL 3 s later; when the member
  leaves or is revoked its sessions' servers end at once (not 2 s later).

Second review before the release (`test/review52.test.ts`):

- `mesh.call`, `callAny({ name })` and `dropSend` address a member by device id or the name in its credential, never
  the name it advertises (a member calling itself "laptop" could receive what was meant for the laptop). New
  `Mesh.member(target)` and `MeshMember.credName`; `name` stays the advertised one, for display.
- **The private hello is on by default** in hromada/mesh: credentials never travel in the clear (peers from 3.6 answer
  it). `--hide-identity` on the command line (`hideIdentity`).
- The list of known members is taken from the founder only, and only device keys (any member could fill it with 256
  made-up ids and keep a device waiting in 256 relay rooms).
- A relay keeps one address to 64 clients and 16 waiting rooms (`perAddress`): one host could hold all 1000 rooms.

## 5.1.0 - 2026-11-28

- **hideIdentity** (hs3): the private hello with a pre-shared key - Noise XXpsk0, checked against every XXpsk vector of
  snow and cacophony. The responder checks the initiator holds the key on message 1, before it writes anything about
  itself: a stranger who connects learns nothing, not even the credential (the open item 1 of the 5.0 review). The
  hello carries a tag of the key that changes with every connection. Core option `psk` (`required` refuses peers
  without one); `createMesh({ hideIdentity: true })` derives it from the mesh's secret, gives each invite a key of its
  own, and passes the setting on to members that join. New refusal code `bad_psk`. Peers before 5.1 cannot connect to a
  node that requires it, so turn it on once every member runs 5.1.
- **hromada drop**: `hromada drop send <file> --to <member>` and `hromada drop receive [--into DIR] [--from a,b]`
  (`hromada/drop`: `dropSend`, `dropReceive`). The file is cut into content-defined chunks; the receiver cuts its earlier
  copy the same way and asks only for the chunks it lacks. 1000 bytes inserted into 8 MB: under 600 KB travel. Checked
  whole before it replaces the old copy; members only, `from` narrows who.
- **hromada relay** `[--port 41819] [--host H]`: a relay in one command, for any server both sides reach.
- **hromada invite --qr**: the invite as a QR code in the terminal (an encoder of its own - no new dependency -
  checked module for module against another implementation for versions 1-40).
- Review before the release: in hs3 the initiator takes the key the responder's tag names when it holds it, and the
  responder tries the initiator's and its own on message 1 (a founder that became the initiator used the mesh's key, which
  an invite's guest does not hold: about half of the joins failed); invites made by another process are read in when the
  state file changes (with hideIdentity they were refused). drop: a transfer that goes quiet (60 s), whose sender leaves
  or whose stream is cut lets go of its slot, its open file and its part (two of them made a member "busy" until a
  restart); the part is made in the offer, so a file system error is the answer (`io`), never a crash; no symbolic links;
  one transfer to a name at a time; 10 s for a stream's header; one stream for a transfer.
- `PeerNode.startDiscovery(port?)` is public (5.0.1 had it in the field check only).

## 5.0.1 - 2026-11-28

- The package is lighter: no source maps (they pointed at `src/`, which the package does not ship) - 48 files instead
  of 86, about 40 % less to unpack.
- `dist/cli.js` is executable in the package (published from GitHub Actions on Linux, with provenance).
- README links are absolute, so they work on npmjs.com too.
- `hromada members` prints to stdout (it can be piped); `hromada revoke` says what 5.0 does (disconnected at once, the
  signed list reaches every member).
- Docs name the sister library `@hromada/recpack`.

## 5.0.0 - 2026-11-28 (the first public release)

- The package is **hromada** (it was pvlink, never published): `npm i hromada`, the command `hromada` (`hromada init`,
  `invite`, `join`, `members`, `hromada mcp expose`, `hromada mcp bridge`), the folder `~/.hromada`. `HromadaError`;
  `PvlinkError` stays as a deprecated alias. Invites start `hromada://` (`pvlink://` ones from 4.3 are read too).
- **The wire is unchanged**: the tag `pv-lan/1`, every message type (`pvm-*` included) and the relay's room names, so
  peers of every version still meet.
- The crawl layer (`pvlink/crawl`, LanNode: tasks, pages, a crawl's standby copy) has left the package for the application
  it belongs to; its types (LanTask, TaskEnd, TaskCode, CrawlCopy) and options (onTask, onKeep, onUnkeep, onPages,
  onPagesAck) went with it. A layer of one's own is a subclass of PeerNode that registers its message types; `Conn`,
  `Msg`, `AppMsg`, `CORE_CHECKS`, `verdictOf`, `isObj`, `safely`, `devOf` are exported for it. The binary block frame
  (bin1) names its two numbers `tag` and `seq`.
- `bench/wire.ts` measures a stream (st1): about 500 MB/s with AES-256-GCM (504 and 543 MB/s, one run at 196), 134 MB/s
  with the JS XChaCha, two processes on one machine, 1 MB writes.
- **Security review** (docs/AUDIT-5.0.md, one test each in `test/audit5.test.ts`):
  - an invite's guest identity may only enrol: a new core option `restrict(peer)` limits a peer to a list of rpc methods
    (its streams, shared-file requests, file offers and messages are refused). Before, a pending or leaked invite could
    start an exposed MCP server;
  - `exposeMcp` serves members only; `allow` matches a device id or the credential's name, not the advertised one;
    a session's server ends with its whole process tree (on Windows `kill()` ended only the shell); `hromada mcp expose`
    ends its sessions on Ctrl+C; 10 s for a stream's header;
  - `revoke` takes every identity a member was enrolled with (it took one of eight), accepts a name, and works from a
    second process of the founder's computer; it returns a promise;
  - the founder makes member names unique (`laptop-2`); names never start with `~`; a known key is not enrolled again;
  - used invites stay used across processes and restarts (`spent` in the state, writes under `mesh.json.lock`);
    the state folder is 0700 and the file 0600 every time; an identity's lock still empty is held, not taken over;
  - a node that has stopped adopts and dials nothing (a dial that finished after `stop()` left a live connection);
  - the private beacon is keyed by the mesh's secret (new core option `beaconKey`), not by the issuer's public key that
    every invite carries;
  - an rpc handler's `HromadaError` code goes back to the caller (`refused`), anything else is still `failed`.
- **Second review** (`test/review2.test.ts`): the extra identities of an enrolment are checked against every key the
  mesh knows (a leaked invite could group another member's or the founder's slots with its own, and revoking it revoked
  them); a restricted peer's binary frames are dropped too; `revoke(name)` uses credential names only, refuses an
  ambiguous one, and disconnects at once (`PeerNode.disconnect`); a connection that ends ends only its own streams and
  shared-file waits (a losing duplicate cut the kept connection's streams); an invite address that is not IPv4:port is
  an error (`bad_addr`); `isUrlItem` and `MAX_LIST` (left from the crawl layer) are gone.
- Before the release: file transfers wait only on their own connection too (a relay -> direct upgrade mid-transfer
  left the sender waiting its 30 s timeout); `hromada mcp bridge` lets the answers in after the client closes its input
  (a piped one-shot request got none); `hromada top` without a terminal measures round trips once members are connected;
  `hromada --version`; the build writes LF line endings (`newLine: lf`, `.gitattributes`), so the command's shebang works
  on Linux and macOS whatever system built it; NOTICE names hromada.
- **Signed revocation list**: the founder signs `{ v: 1, mesh, seq, revoked }` with the issuer key; members check it and
  pass the newest one on in `pvm-ad` (field `rl`, ignored by older members), so a revocation reaches members that do not
  meet the founder.
- **Relay -> direct**: connections carry their link type (`direct`, `dht`, `relay`, `other`); with the new addition `lk1`
  a direct connection takes a relayed one's place on both sides. A peer connected directly is no longer dialled again at
  every LAN announcement (it was, every 3 s, with a private beacon). `near` is true only for private addresses.
- `PeerNode.startDiscovery(port?)`: LAN discovery for a node started without it (for instance once a relayed
  connection is up). `tools/field-check`: a one-file program (`build.cjs` makes a single executable with Node inside) that
  checks the relay -> direct upgrade between two real computers, one double-click on each.
- `hromada top`: members, link, round trip, MB/s each way, open streams; the founder revokes with `r`. `hromada revoke
  <name|device>`. `members`, `top`, `revoke` and `bridge` take a free identity (they run beside `expose`).
- `PeerNode.links()`, `Mesh.rtt(dev)`; `HromadaError.hint` and `ERROR_HINTS` (what to do, for every code); the command
  prints the hint.
- `test/compat.test.ts`: the core against 3.6.1, 3.9.0, 4.0.0 and 4.3.0 taken from git (handshake, app messages, rpc,
  streams).

## Pre-public history

Before the first public release the library lived inside the GLLmolfar app, and its versions were internal
milestones of that work (most of them in one long stretch), so they carry no dates here.

### 4.3.0

- `pvlink/mesh`: a mesh in three lines - `createMesh` founds one (or opens the one kept in a folder), `createInvite` gives
  one short string (a one-time guest identity, 264 characters), `joinMesh(invite)` gets a credential for a key made on
  that device. Members by name and by caps: `advertise`, `members()`, `call(name)`, `callAny({ cap })` (the least busy;
  the next one when one goes, times out or lacks the method). Local network, the founder's addresses, a relay (rooms by
  device ids and the mesh's secret) and the DHT (a private topic); addresses never pass between members. `revoke`
  (members drop the device too), eight identities a device for processes open at once, invites made by another process.
- `pvlink/mcp` and the `pvlink-mcp` command: a local stdio MCP server exposed to the mesh and used from another computer
  through a bridge, with no open port and no tunnel service.
- Fixed: a connection that replaced a duplicate took its place only after the old one had ended, so for that moment the
  peer looked gone - a layer was told so (`connEnded(c, true)`), file transfers to it ended, and a reconnecting node
  dialled once more (one more duplicate). A call is now bound to the connection it went over and ends with it.
- Fixed: a stream's bytes that came before anybody listened to "data" were lost (a handler that awaited something
  first); they are held, up to 16 MB, and "end" comes after them.
- `listenPort`: the port to listen on (a busy one falls back to any). `relayDial(..., { signal })` gives up its wait.

### 4.2.0

- The receive queue keeps an index of its first unread chunk instead of `shift()`, which copied the whole queue for every
  frame taken; with many small TCP reads waiting (a slow reader behind a fast link) a frame cost O(queue). Same wire speed
  on large blocks (606 MB/s).
- Chaos tests: a proxy that cuts the byte stream into pieces of 1-7 bytes with jitter (handshake, calls, a stream and a
  shared-file fetch arrive whole), and one that drops the connection during a call, a stream, a fetch and a file send -
  each ends within the same moment, and no call, wait or stream is left behind on either side.

### 4.1.0

- Discovery: announcements also go to every real IPv4 subnet's broadcast address (with a VPN, Docker or WSL up, the limited
  broadcast often leaves through a virtual adapter); `broadcastAddresses()`. `privateBeacon`: the announcement names a token
  that changes every minute (HMAC of the device id and the minute, keyed by the issuers) instead of the device id.
- `privateTopic(name, secret, "day" | "never")`: a DHT topic only an organisation's members can compute.
- `bye` before a node stops: peers end in-flight work at once. After a sleep (a gap of more than two beats) a peer gets
  five seconds to answer before the silence counts.
- `signManifest(desc, owner)`: a manifest from a description at hand (recpack's archive manifest), no file read again.
- From the second review (4.0.1): stream ids by side (the smaller device id opens odd ids) - before, both sides opened odd
  ids and two streams opened at once crossed; at most 64 incoming streams a peer; one drain wait however many writes. The
  relay answers both clients `OK\n` once paired and the client starts its handshake only then (a wait in a room longer
  than the handshake's 10 s no longer ends it); the first client is paused, not buffered; at most 4000 clients. Chunks of
  shared files: at most 16 reads at once and one handle per file; `fetchFile` refuses a link and an existing file unless
  `overwrite`. `frameParts` keeps a socket's "behind" from any of its writes.

### 4.0.0

**Breaking (the API, not the wire):** `pvlink` exports the core - `PeerNode`, the relay, files, streams, call/serve,
credentials, `swarmTopic`/`SwarmLink`. `LanNode` (GLLmolfar's crawl layer: tasks, pages, keep) moved to
`pvlink/crawl` with `MSG_CHECKS`, `CRAWL_CHECKS` and `checkMsg`. `SwarmLink` takes any `PeerNode`. Every older peer
still connects (tested against 2.0, 3.0, 3.1.0, 3.1.1, 3.4.0, 3.9.0).

- `mf1`: one file from several peers at once. `makeManifest(path, owner)` signs, with the owner's device key, the file's
  size, chunk size and the SHA-256 of every chunk and of the whole; `checkManifest`; `share(manifest, path, have?)` serves
  chunks (all, or those a partial copy has); `fetchFile(manifest, dest, peers, { window })` asks different peers for
  different chunks, checks each against the manifest as it arrives, remembers which chunks a peer lacks, drops a peer that
  sent a wrong one, writes `.part` and renames it once the whole file matches. Tested with three peers: a full copy, a
  partial one and one whose chunks were altered.
- `st1`: binary streams - `onStream(kind, handler)`, `openStream(dev, kind)` gives a `PvStream` (`write` with backpressure,
  `end`, events `data` and `end`); data as binary frames under the connection's encryption.
- A file wait on a connection that has already ended is answered at once (a race left it waiting 30 s); whoever waited
  for a socket to drain is released when the connection ends.

### 3.9.0

- `pvlink/relay`: `startRelay()` joins two clients that name the same room, byte for byte, for networks where holepunching
  fails; `relayRoom(devA, devB, secret?)` and `relayDial(node, host, port, room)`. The relay sees only ciphertext (with a
  private hello, not even who the two are); a bad first line, a full relay or a room that waits past 60 s is closed.
- `call(dev, method, body, { timeoutMs, signal })` and `serve(method, check, fn)` (`rpc1`): a request and its answer; the
  peer's refusals come back as codes (`no_method`, `bad_request`, `failed`), and `timeout`, `aborted`, `gone`,
  `unsupported` (a peer before 3.9) without waiting.

### 3.8.0

From a second outside review:

- Private hello: the peer's Noise static key is checked against its credential before this side answers - before, the
  initiator sent its own credential in message 3 and only then compared, so an active man in the middle holding someone
  else's valid credential received it. Message 1 must carry no payload.
- AES-GCM: a key also moves on after 16 GiB (frames and minutes alone allowed 100+ GB under one key at full speed).
- Files: a chunk must be exactly its size (a short one moved the whole prefix past a hole); a negative `contig` is ignored;
  `sendFile(..., { sha256 })` skips reading the whole file before the first byte when the caller knows the hash.
- Zero-copy sending and receiving: a frame's parts are encrypted and written as they are, corked (`Wire.cork`/`uncork`);
  no `Buffer.concat` around AES-GCM, no copy of a frame that arrived in one piece; file chunks sealed at once with aead2.
  `bench/wire.ts` (two processes, 1 MB blocks, no disk): 528 -> 589 MB/s with a window of 32, 630 MB/s with 64; the JS
  XChaCha path 129 MB/s.
- `reconnect`: a peer this node dialled is dialled again when it goes (1 s doubling to 60 s), `forget(dev)`,
  `rememberedPeers()`.

### 3.7.1

- `aead2` is AES-256-GCM, not ChaCha20-Poly1305: Electron's BoringSSL has no ChaCha20-Poly1305 in `createCipheriv`
  (checked in GLLmolfar's own Electron 45: "Unknown cipher"), so 3.7.0 would have broken connections inside the app. A
  node says `aead2` only when the cipher works where it runs (`AEAD2`). 3.7.0 was never in a released app.

### 3.7.0

From an outside review, each finding with a test (`test/review.test.ts`):

- `aead2`: frames sealed with node:crypto's ChaCha20-Poly1305 between current peers (replaced by AES-256-GCM in 3.7.1). 100 MB between two nodes in one
  process: 132 MB/s (42 before), 111 MB/s over a 50 ms round trip.
- Resume without holes: the note beside a part keeps `contig`, the bytes whole from its start, and a transfer that stops
  cuts its part to it; resuming at the part's size could skip a hole left by chunks in flight.
- Two transfers never share a path; a link at `.part.json` is refused; one failed chunk stops the other workers at once.
- Read backpressure: past 32 MB waiting, the socket is paused.
- Simultaneous open: both sides keep the connection with the smaller tie key instead of each closing a different one.
- A credential is checked with every heartbeat: `exp` during the session, and `isRevoked(peer)` (new code `revoked`).
- Announcements: the port checked (a bad one threw inside the UDP handler), at most 16 dials at once, 10 s each.
- Old keys are zeroed after a rekey.

### 3.6.1

- `ph1`: a peer says it answers a private hello; `stats().noPrivateHello` counts open peers that do not (3.5 and older
  speak hs2 but cannot). `privateHello` is turned on when that count stays at 0.

### 3.6.0

- The crawl protocol is a layer: `PeerNode` (node.ts) is the core - discovery, connections, limits, files, application
  message types, statistics - and knows nothing of crawling; `LanNode` (crawl.ts) is `PeerNode` plus GLLmolfar's crawl
  messages, registered the way any application registers its own. Its API is unchanged. `CORE_CHECKS`, `CRAWL_CHECKS`.
- `privateHello`: the first frame carries no credential; the credentials travel inside Noise XX (payloads of messages 2
  and 3). Tested with an observer on the path: no credential, device id or device name in the clear. It refuses peers
  without hs2, so it stays off until the telemetry shows no older peers.
- `limits`: unproved connections capped (32 in all, 4 per address), messages from a proved peer rate-limited (2000 a
  second, bursts of 4000), the frame after the handshake configurable. New refusal codes `too_many`, `rate`.

### 3.5.0

- `hs2`: between current peers the session keys come from Noise XX (`Noise_XX_25519_ChaChaPoly_SHA256`, `src/noise.ts`,
  byte for byte against the cacophony test vector), with both hellos as the prologue (a hello altered by one byte breaks
  it) and the X25519 forms of the device keys as the static keys (a credential used with another device's key cannot
  pass). Older peers keep the proof and kdf2 keys; the frames after the handshake are unchanged.
- Still open: the hello is in the clear. A private hello (Noise first, the credential encrypted) comes once the telemetry
  shows no older peers.

### 3.4.0

- Layers: `lan.ts` (850 lines) split by responsibility - `proto` (constants, options, codes, timings), `checks` (every
  message checked at the edge), `cred` (credentials), `conn` (framing, handshake, encryption, rekey, work budget),
  `files` (file transfer, `FileService`), `lan` (the node). `LanNode` keeps its whole API; the public names are the same.
- The application layer: `node.handle(type, check, on)` registers an application message type (a body that does not fit
  ends the connection; a peer without the handler ignores it) and `node.sendMsg(dev, type, body)` sends one. The library's
  own types cannot be taken. GLLmolfar's crawl messages (task, pages, keep) still live in `lan.ts`; new ones use `handle`.
- No change on the wire.

### 3.3.0

- `PvlinkError` with a stable `code`; the code types `FileCode` and `TaskCode`; no `any` left in the sources.
- `test/compat.test.ts`: the real code of v2.0.0, v3.0.0, v3.1.0 and v3.1.1, taken from git, connects to this version both
  ways and exchanges pages (and files with 3.1.x). Add each released tag to the list.
- Biome lint (`npm run lint`), clean.

### 3.2.0

- `timings` per node (`pingMs`, `silentMs`, `rekeyFrames`, `rekeyMs`); `lanTimings` and `rekeyTimings` are deprecated
  (they change the defaults of every node in the process).
- `stats()`: peers, legacy peers (no kdf2) and connections opened by the same split - the telemetry for deciding when to
  refuse 1.x -, frames, bytes, rekeys, refusals by code. No addresses.
- `pvlink/testing`: the test issuer, `testDevice`, `memoryPair` (two wires in memory, no sockets).
- Builds to `dist/` with types; `exports`: `pvlink`, `pvlink/hyperswarm`, `pvlink/testing`. `hyperswarm` is an optional
  peer dependency (only `pvlink/hyperswarm` needs it).
- Apache-2.0, a lockfile, CI on Windows, Linux and macOS with Node 22 and 24; PROTOCOL.md, SECURITY.md.
- No change on the wire.

### 3.1.1

- Every message checked at the edge; no downgrade of the hello's additions; `requireProto`.
- Files to `.part` and renamed when they check out; resumed only from their own part; existing files and links refused;
  limits; asynchronous file work; an 8 ms crypto budget per turn of the event loop.
- Task ids per peer; waits answered at once when a peer goes.

### 3.1.0

- Files of any kind (`file1`): offer, window, resume, SHA-256.

### 3.0.0

- `kdf2`, `bin1`, `rk1`; a 16 KiB frame limit before authentication; windowed block transfer.

### 2.0.0, 1.0.0

- The protocol as its own module; the application names its DHT topic.
