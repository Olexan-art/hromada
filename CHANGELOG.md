# Changelog

Package versions (semver of the API) and the wire protocol are separate: the protocol is `pv-lan/1` with negotiated
additions (PROTOCOL.md). A new version always talks to the older ones it lists as supported.

## 3.3.0 - 2026-11-28

- `PvlinkError` with a stable `code`; the code types `FileCode` and `TaskCode`; no `any` left in the sources.
- `test/compat.test.ts`: the real code of v2.0.0, v3.0.0, v3.1.0 and v3.1.1, taken from git, connects to this version both
  ways and exchanges pages (and files with 3.1.x). Add each released tag to the list.
- Biome lint (`npm run lint`), clean.

## 3.2.0 - 2026-11-28

- `timings` per node (`pingMs`, `silentMs`, `rekeyFrames`, `rekeyMs`); `lanTimings` and `rekeyTimings` are deprecated
  (they change the defaults of every node in the process).
- `stats()`: peers, legacy peers (no kdf2) and connections opened by the same split - the telemetry for deciding when to
  refuse 1.x -, frames, bytes, rekeys, refusals by code. No addresses.
- `pvlink/testing`: the test issuer, `testDevice`, `memoryPair` (two wires in memory, no sockets).
- Builds to `dist/` with types; `exports`: `pvlink`, `pvlink/hyperswarm`, `pvlink/testing`. `hyperswarm` is an optional
  peer dependency (only `pvlink/hyperswarm` needs it).
- Apache-2.0, a lockfile, CI on Windows, Linux and macOS with Node 22 and 24; PROTOCOL.md, SECURITY.md.
- No change on the wire.

## 3.1.1 - 2026-11-28

- Every message checked at the edge; no downgrade of the hello's additions; `requireProto`.
- Files to `.part` and renamed when they check out; resumed only from their own part; existing files and links refused;
  limits; asynchronous file work; an 8 ms crypto budget per turn of the event loop.
- Task ids per peer; waits answered at once when a peer goes.

## 3.1.0 - 2026-11-28

- Files of any kind (`file1`): offer, window, resume, SHA-256.

## 3.0.0 - 2026-11-28

- `kdf2`, `bin1`, `rk1`; a 16 KiB frame limit before authentication; windowed block transfer.

## 2.0.0, 1.0.0 - 2026-11-28

- The protocol as its own module; the application names its DHT topic.
