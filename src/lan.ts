// pvlink's public names (index.ts exports this file). The core node is PeerNode (node.ts); LanNode (crawl.ts) is the
// core node with GLLmolfar's crawl layer, the node GLLmolfar runs. The wire protocol is described in PROTOCOL.md.
export { AEAD2, LAN_DISCOVERY_PORT, LAN_PROTO, PEER_SILENT_MS, PING_MS, PROTO_CAPS, PvlinkError, REKEY_FRAMES, REKEY_MS, lanTimings, rekeyTimings, safeName } from "./proto.js";
export type { Block, BlockCodec, FileCode, FileMeta, FileResult, LanCode, LanLimits, LanOptions, LanSelf, LanStats, LanTask, LanTimings, PeerInfo, TaskCode, TaskEnd } from "./proto.js";
export { CORE_CHECKS } from "./checks.js";
export { checkPeerCred } from "./cred.js";
export type { CrawlCopy, Wire } from "./conn.js";
export { PeerNode } from "./node.js";
export { CRAWL_CHECKS, LanNode, MSG_CHECKS, checkMsg } from "./crawl.js";
