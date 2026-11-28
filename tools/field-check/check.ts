// hromada field check: two real computers, one double-click on each. It checks what tests on one machine cannot:
// two computers meet through a relay, then LAN discovery is turned on and the connection must move to a direct one
// (the lk1 upgrade) by itself, while calls keep working. Each window ends with PASS or FAIL and writes a log.
//
// Start it on one computer, then on the other. The first becomes the host (it runs the relay and founds a throwaway
// mesh in a temporary folder); the second finds the host on the local network by itself - nothing to copy or type.
// Build: tools/field-check/build.cjs (a single .exe with Node inside) or run: npx tsx tools/field-check/check.ts
import dgram from "node:dgram";
import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import { dirname, join } from "node:path";
import { randomBytes } from "node:crypto";
import { createMesh, joinMesh, type Mesh } from "../../src/mesh.js";
import { startRelay, type Relay } from "../../src/relay.js";
import { broadcastAddresses } from "../../src/node.js";

const KIT = "hromada-field-check", KIT_PORT = 41999, DISC_PORT = 41917, VERSION = 1;
const id = randomBytes(6).toString("hex"), startedAt = Date.now();
const here = (process as { isSea?: () => boolean }).isSea?.() || /hromada-check/i.test(process.execPath) ? dirname(process.execPath) : process.cwd();
const logFile = join(here, `hromada-check-${os.hostname()}.log`);
const t0 = Date.now();
const log = (s: string) => {
  const line = `[${((Date.now() - t0) / 1000).toFixed(1).padStart(5)} s] ${s}`;
  console.log(line);
  try { appendFileSync(logFile, line + "\n"); } catch { /* a read-only folder: the screen is enough */ }
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const big = (ok: boolean, why: string) => {
  const bar = "=".repeat(60);
  console.log(`\n${bar}\n   ${ok ? "PASS" : "FAIL"}   ${why}\n${bar}\n`);
  try { appendFileSync(logFile, `${ok ? "PASS" : "FAIL"}: ${why}\n`); } catch { /* as above */ }
};
const FIREWALL = "If Windows asked about network access, it must be allowed (Private networks). Both computers must be on the same network (the same Wi-Fi or router), and the Wi-Fi must not isolate its clients.";

type Beacon = { kit: string; v: number; role: "host"; id: string; startedAt: number; invite: string; relayPort: number };

/** The kit's own announcements (not the mesh's): the host says where its relay is and gives a one-time invite. */
function kitSocket(): Promise<dgram.Socket> {
  return new Promise((res) => {
    const u = dgram.createSocket({ type: "udp4", reuseAddr: true });
    u.on("error", (e) => log("UDP: " + (e as Error).message));
    u.bind(KIT_PORT, () => { try { u.setBroadcast(true); } catch { /* none */ } res(u); });
  });
}

async function main() {
  try { writeFileSync(logFile, `hromada field check v${VERSION}, ${os.hostname()}, ${os.platform()} ${os.release()}, Node ${process.version}, ${new Date().toISOString()}\n`); } catch { /* none */ }
  console.log("hromada field check - start it on the other computer too.\n");
  const udp = await kitSocket();
  let heard: { b: Beacon; from: string } | null = null;
  udp.on("message", (msg, rinfo) => {
    try { const b = JSON.parse(msg.toString()) as Beacon; if (b.kit === KIT && b.v === VERSION && b.role === "host" && b.id !== id) heard = { b, from: rinfo.address }; } catch { /* not ours */ }
  });
  log("looking for the other computer (4 s)...");
  for (let i = 0; i < 40 && !heard; i++) await sleep(100);
  if (heard) return guest(udp, heard as { b: Beacon; from: string });
  return host(udp, () => heard);
}

async function host(udp: dgram.Socket, other: () => { b: Beacon; from: string } | null) {
  const dir = mkdtempSync(join(os.tmpdir(), "hromada-check-"));
  const relay: Relay = await startRelay({ port: 0 });
  const mesh = await createMesh({ dir, name: "host-" + os.hostname().toLowerCase(), discoveryPort: 0, relay: { host: "127.0.0.1", port: relay.port } });
  const invite = mesh.createInvite({ ttl: "30m" });
  log(`HOST: relay on port ${relay.port}, mesh ${mesh.id}. Waiting for the other computer - start the check there now.`);
  const beacon = Buffer.from(JSON.stringify({ kit: KIT, v: VERSION, role: "host", id, startedAt, invite, relayPort: relay.port } satisfies Beacon));
  const tick = setInterval(() => { for (const to of broadcastAddresses()) udp.send(beacon, KIT_PORT, to, () => {}); }, 1000);
  // two hosts (the firewall held the first answers): the one started later steps down and becomes the guest
  for (let i = 0; i < 600 && !mesh.members().length; i++) {
    const o = other();
    if (o && (o.b.startedAt < startedAt || (o.b.startedAt === startedAt && o.b.id < id))) {
      log("the other computer started first: this one joins it instead");
      clearInterval(tick); await mesh.stop(); await relay.close(); rmSync(dir, { recursive: true, force: true });
      return guest(udp, o);
    }
    await sleep(500);
  }
  if (!mesh.members().length) { big(false, "the other computer never came (5 minutes). " + FIREWALL); return finish([mesh], [relay], dir); }
  await phases(mesh, "HOST");
  clearInterval(tick);
  return finish([mesh], [relay], dir);
}

async function guest(udp: dgram.Socket, h: { b: Beacon; from: string }) {
  udp.close();
  const dir = mkdtempSync(join(os.tmpdir(), "hromada-check-"));
  log(`GUEST: found the host at ${h.from}. Joining its mesh...`);
  let m0: Mesh;
  try { m0 = await joinMesh(h.b.invite, { dir, name: "guest-" + os.hostname().toLowerCase(), discoveryPort: 0, timeoutMs: 30_000 }); }
  catch (e) { big(false, `could not join the host's mesh (${(e as Error).message}). ${FIREWALL}`); return finish([], [], dir); }
  await m0.stop();
  // forget the host's addresses: the first connection must go through the relay
  const sf = join(dir, "mesh.json");
  writeFileSync(sf, JSON.stringify({ ...(JSON.parse(readFileSync(sf, "utf8")) as object), addrs: {} }));
  const mesh = await createMesh({ dir, discoveryPort: 0, relay: { host: h.from, port: h.b.relayPort } });
  log("joined; connecting through the host's relay only");
  await phases(mesh, "GUEST");
  return finish([mesh], [], dir);
}

async function phases(mesh: Mesh, who: string) {
  const linkOf = () => mesh.node.links().find((l) => mesh.members().some((m) => m.dev === l.dev));
  // 1. through the relay
  let l = linkOf();
  for (let i = 0; i < 180 && !l; i++) { await sleep(500); l = linkOf(); }
  if (!l) { big(false, `${who}: the two never met through the relay (90 s). ${FIREWALL}`); return; }
  if (l.link !== "relay") { big(false, `${who}: the first connection was ${l.link}, not through the relay - the check cannot show the upgrade`); return; }
  const peer = l.dev, name = l.name;
  log(`STEP 1 OK: connected to ${name} through the relay`);
  // calls all along, to see that the upgrade does not break them
  const calls = { ok: 0, failed: 0, relayMs: [] as number[], directMs: [] as number[] };
  let calling = true;
  const loop = (async () => {
    while (calling) {
      const link = linkOf()?.link, ms = await mesh.rtt(peer);
      if (ms === null) calls.failed++; else { calls.ok++; (link === "direct" ? calls.directMs : calls.relayMs).push(ms); }
      await sleep(300);
    }
  })();
  await sleep(4000);
  // 2. LAN discovery on: the direct connection must take the relayed one's place by itself
  await mesh.node.startDiscovery(DISC_PORT);
  log("STEP 2: LAN discovery is on - waiting for the direct connection (up to 60 s)...");
  const t = Date.now();
  for (let i = 0; i < 120 && linkOf()?.link !== "direct"; i++) await sleep(500);
  const upgraded = linkOf()?.link === "direct";
  if (upgraded) log(`STEP 2 OK: the connection is direct now, ${((Date.now() - t) / 1000).toFixed(1)} s after discovery started`);
  // 3. it stays direct, one connection, calls fine
  await sleep(6000);
  calling = false; await loop;
  const links = mesh.node.links().filter((x) => x.dev === peer);
  const avg = (a: number[]) => (a.length ? (a.reduce((x, y) => x + y, 0) / a.length).toFixed(1) + " ms" : "-");
  log(`calls: ${calls.ok} answered, ${calls.failed} failed; round trip through the relay ${avg(calls.relayMs)}, direct ${avg(calls.directMs)}`);
  log(`connections to ${name} now: ${links.map((x) => x.link).join(", ") || "none"}`);
  const ok = upgraded && links.length === 1 && links[0]!.link === "direct" && calls.failed <= 2;
  big(ok, ok ? `${who}: relay -> direct worked (${calls.failed} call(s) lost during the switch)`
    : !upgraded ? `${who}: the connection stayed on the relay. ${FIREWALL} (UDP ${DISC_PORT} must reach both computers.)`
    : `${who}: direct, but ${links.length} connection(s) and ${calls.failed} failed calls - send the log file`);
}

async function finish(meshes: Mesh[], relays: Relay[], dir: string) {
  console.log(`Log: ${logFile}`);
  console.log("Leave this window open until the other computer shows its result too, then press Enter to close.");
  // with no console (run from a script) stdin ends at once: wait 20 s anyway, so the other side still finishes its check
  await new Promise<void>((r) => { process.stdin.resume(); process.stdin.once("data", () => r()); process.stdin.once("end", () => setTimeout(r, 20_000)); });
  for (const m of meshes) await m.stop().catch(() => {});
  for (const r of relays) await r.close().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
  process.exit(0);
}

main().catch((e) => { big(false, "unexpected error: " + ((e as Error).stack ?? String(e))); void finish([], [], mkdtempSync(join(os.tmpdir(), "hromada-check-"))); });
