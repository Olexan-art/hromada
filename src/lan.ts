// pvlink 4.0's public names (index.ts exports this file): the core. GLLmolfar's crawl layer (LanNode) is the subpath
// pvlink/crawl (crawl.ts). The wire protocol is described in PROTOCOL.md.
export { AEAD2, LAN_DISCOVERY_PORT, LAN_PROTO, PEER_SILENT_MS, PING_MS, PROTO_CAPS, PvlinkError, REKEY_FRAMES, REKEY_MS, lanTimings, rekeyTimings, safeName } from "./proto.js";
export type { Block, BlockCodec, FileCode, FileMeta, FileResult, LanCode, LanLimits, LanOptions, LanSelf, LanStats, LanTask, LanTimings, PeerInfo, TaskCode, TaskEnd } from "./proto.js";
export { CORE_CHECKS } from "./checks.js";
export { checkPeerCred } from "./cred.js";
export type { CrawlCopy, Wire } from "./conn.js";
export { PeerNode } from "./node.js";
export { broadcastAddresses } from "./node.js";
export { checkManifest, makeManifest, signManifest, type FileManifest, type SwarmFetchResult } from "./swarmfile.js";
export { PvStream } from "./stream.js";
