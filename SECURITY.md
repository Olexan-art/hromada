# Security

pvlink connects computers that prove who they are with a credential an issuer signed. A credential says **who** a peer
is, not **what it may do**: the application decides that in its callbacks (`onTask`, `onFileOffer`, `onPages`...).
The larger risk is not a broken cipher but a peer with a genuine credential sending hostile data.

## Threat model

| Who | Can | Must hold | Status (3.5) |
|---|---|---|---|
| A peer with a valid credential, anonymous ones included | Send any message, block or file | The node stays up; memory and disk are bounded; the app decides what is allowed | Every message checked (`checkMsg`); app callbacks caught; file limits |
| An active man in the middle | Change or cut bytes before encryption | No downgrade, no impersonation | hs2: both hellos are the Noise prologue (one byte changed breaks it); older peers: additions confirmed under the key |
| A passive observer on the path | Read traffic and UDP | Not learn who talks to whom | **Open:** the hello carries the credential in the clear (hs2 too). Planned: a private hello once no older peers remain |
| A participant of the DHT topic | Look the topic up | Limited exposure, said plainly | **Open:** the addresses of all participants are visible to each other, by the DHT's nature |
| A file sender | Choose name, size, content | No overwritten file, no full disk | `.part` then rename; existing files and links refused; free space checked; 4 per peer, 16 in all |
| A stolen device key | Act as the device | Revocable before expiry | **Open:** no revocation; a credential holds until `exp` |
| A dependency's publisher | A malicious version | Pinned and checked versions | Exact versions, a lockfile per repository |

Out of scope: malware on the same computer; a stolen issuer key.

## Limits

| Resource | Default |
|---|---|
| Frame before the peer proved itself | 16 KiB |
| Frame after | 16 MiB |
| Handshake | 10 s |
| Silence before a connection ends | 45 s (`timings.silentMs`) |
| Files coming in at once | 4 per peer, 16 in all (`maxFilesPerPeer`, `maxFiles`) |
| Largest file | 20 GB (`maxFileBytes`) |
| Task: addresses | 100 000 |
| Lists in messages | 1 000 000 items |

Planned: a cap on unauthenticated connections, a message rate per peer, a smaller frame after authentication.

## Cryptography

X25519, HKDF-SHA256, ChaCha20-Poly1305 / XChaCha20-Poly1305 and Ed25519 from the audited `@noble` libraries. Between
current peers (3.5 and later) the session keys come from Noise XX (`Noise_XX_25519_ChaChaPoly_SHA256`, checked against the
cacophony test vector), with both hellos as the prologue and the device keys as the static keys. With older peers the
library's own handshake is used (PROTOCOL.md section 3). The way the two are combined has not been reviewed independently
yet: until it is, do not use pvlink where a capable attacker on the path is expected.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this repository (Security → Report a vulnerability), not a public
issue. Supported: the latest 3.x release.
