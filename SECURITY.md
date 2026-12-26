# Security

**hromada has had no external security audit.** It has had internal reviews (the latest: [docs/AUDIT-5.0.md](docs/AUDIT-5.0.md),
with its findings, fixes and open items). Until an independent review, do not rely on it where a capable, targeted
attacker is expected.

## What it protects

| Threat | Protected? | How, and the limits |
|---|---|---|
| Someone reading the traffic (Wi-Fi, ISP, relay) | Yes | Noise XX (`Noise_XX_25519_ChaChaPoly_SHA256`) for the keys; frames sealed with AES-256-GCM (JS XChaCha20-Poly1305 where AES-GCM is missing); keys renewed every 100 000 frames, 5 minutes or 16 GiB, one way |
| Someone changing or replaying traffic | Yes | Every frame authenticated with a counter; both hellos are the handshake's prologue, so a changed hello breaks the handshake; a downgrade to the older handshake is detected (`bad_hello`) |
| Someone pretending to be a member | Yes | A peer must hold a credential your issuer signed **and** the private key it names (the Noise static key is checked against it) |
| A leaked invite | Partly | Valid until used or expired (10 minutes by default). Whoever uses it first becomes a member for a year: revoke it (`hromada revoke`). Its guest identity can do nothing but enrol |
| A member that turns hostile | Partly | Every message is checked at the edge; limits on frames, message rate, files, streams; app callbacks that throw are caught. A member can still call what other members serve: check `member` in your handlers |
| A stolen device | Partly | The founder revokes it (all of its identities) and it is disconnected at once; the founder-signed revocation list travels member to member. A member that meets nobody who heard of it keeps accepting the device until its credential expires |
| Learning who is in a mesh | Yes, with `hideIdentity` (5.1; `--hide-identity`) - passive observers: always, the private hello is on by default (5.2) | A pre-shared key from the mesh's secret (Noise XXpsk0): a stranger who connects learns nothing, not even the credential. Without it: `privateHello` hides credentials from passive observers only, and a listening node reveals its credential to anyone who connects |
| Exposed MCP servers (hromada/mcp) | Partly | The session is end to end encrypted and bound to one authenticated device; there is no HTTP, no cookie, no session id to steal. 5.2: the bridge pins the device it first used (a member advertising the same server is never taken), the server gets a safe environment (no API keys unless passed with `--env`), unread input is capped. **Any member allowed by `--allow` can do everything the server's tools do**: a server with a shell or file tools is that much access to your computer. Tool descriptions and results are the server's word: hromada cannot vet them - but 5.3 limits which tools can be called (`--tools`: it limits `tools/list` and `tools/call` only - other MCP methods such as `resources/read` and `prompts/get` pass, so do not expose a server whose resources are private), pins the server's tool definitions on the client (a change holds calls until `--accept-tools`) and logs every call |
| Hiding IP addresses | **No** | A peer connected directly (LAN or TCP) sees your IP. Everyone on a DHT topic sees the others' IPs. A relay sees both sides' IPs and the timing. hromada itself never logs, reports or passes on an address |
| Malware on the same computer | **No** | Keys are in `~/.hromada/mesh.json` (0600 in a 0700 folder on Linux/macOS; the profile's ACL on Windows). No OS keychain |
| A stolen issuer key (the founder's `mesh.json`) | **No** | Whoever holds it can admit anyone. Back it up offline; it cannot be rotated in 5.0 |

## Limits (defaults)

| Resource | Default |
|---|---|
| Frame before the peer proved itself | 16 KiB |
| Frame after | 16 MiB (`limits.maxFrame`) |
| Unproved connections | 32 in all, 4 per address (`limits.maxPending`, `limits.perAddress`) |
| Messages from one proved peer | 2000 a second, bursts of 4000 (`limits.msgsPerSec`, `limits.burst`); 5.9: past it the peer is not read until there is room again |
| Bytes waiting to be read | 32 MB, then the socket is paused until under 8 MB |
| Dials from LAN announcements | 16 at once, 10 s each |
| Handshake | 10 s |
| Silence before a connection ends | 45 s (`timings.silentMs`) |
| Files coming in at once | 4 per peer, 16 in all (`maxFilesPerPeer`, `maxFiles`); one that goes quiet for 2 minutes is put aside (5.9) |
| Drops coming in at once (hromada/drop) | 2 per member, 8 in all |
| Largest file | 20 GB (`maxFileBytes`) |
| Incoming streams per peer | 64; 16 MB held before a listener reads |
| MCP sessions per exposed server | 8 (`maxSessions`); 10 s for a stream's header |

A connection over a cap is closed at once (`too_many`); a peer over the message limit is slowed down, and ends with `rate`
only on a transport that cannot be paused, past 32 MB waiting. Error codes never carry an address.

## Cryptography

X25519, Ed25519, HKDF-SHA256, ChaCha20-Poly1305 and XChaCha20-Poly1305 from the audited `@noble` libraries (exact
versions, lockfile); AES-256-GCM from Node's own `node:crypto`. 5.9: in the handshake, X25519, ChaCha20-Poly1305,
SHA-256, HMAC and Ed25519 verification run on `node:crypto` where it gives the known answers at start, else on `@noble`; a
shared secret of zeros is refused either way, and what `node:crypto` refuses `@noble` decides, so the rules are the same
everywhere. Peers before 3.5 use the library's older handshake (signed
ephemeral keys, PROTOCOL.md section 3); the combination of the two has not been reviewed independently.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this repository (Security -> Report a vulnerability), not a public
issue. You will get an answer within a week. Supported: the latest 5.x release.
