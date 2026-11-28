// hromada's public names (index.ts exports this file): the core. The wire protocol is described in PROTOCOL.md.
export { AEAD2, ERROR_HINTS, HromadaError, LINK_RANK, LAN_DISCOVERY_PORT, LAN_PROTO, PEER_SILENT_MS, PING_MS, PROTO_CAPS, PvlinkError, REKEY_FRAMES, REKEY_MS, lanTimings, rekeyTimings, safeName } from "./proto.js";
export type { Block, BlockCodec, FileCode, FileMeta, FileResult, LanCode, LanLimits, LanOptions, LanSelf, LanStats, LanTimings, LinkType, PeerInfo } from "./proto.js";
/** For a layer on PeerNode (a subclass that registers its own message types): the checks, and the connection it is given. */
export { CORE_CHECKS, isObj, safely, verdictOf, type Check } from "./checks.js";
export { checkPeerCred, devOf } from "./cred.js";
export type { AppMsg, Conn, Msg, Wire } from "./conn.js";
export { PeerNode, type PeerLink } from "./node.js";
export { broadcastAddresses } from "./node.js";
export { checkManifest, makeManifest, signManifest, type FileManifest, type SwarmFetchResult } from "./swarmfile.js";
export { PvStream } from "./stream.js";
