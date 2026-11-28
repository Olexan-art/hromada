// hromada top (5.0): a live view of a mesh in the terminal - who is connected, how (LAN, direct, DHT, relay), the round
// trip, MB/s each way, open streams; the founder can revoke the selected member. Built on mesh.members(), node.links()
// and mesh.rtt(). Never shows an address.
import type { Readable, Writable } from "node:stream";
import type { Mesh } from "./mesh.js";

export interface TopRow { dev: string; name: string; link: string; rttMs: number | null; inMBs: number; outMBs: number; streams: number; caps: string[] }

const pad = (s: string, n: number) => (s.length > n ? s.slice(0, n - 1) + "…" : s.padEnd(n));
const num = (v: number | null, d = 1) => (v === null ? "-" : v.toFixed(d));

/** The table as text (no colours or cursor moves: the caller adds them). `sel` marks the selected row. */
export function renderTop(head: { mesh: string; me: string; founder: boolean }, rows: TopRow[], sel = -1, note = ""): string {
  const out = [
    `hromada top - mesh ${head.mesh}, this computer "${head.me}"${head.founder ? " (founder)" : ""} - ${rows.length} connected`,
    "",
    `  ${pad("NAME", 18)} ${pad("DEVICE", 10)} ${pad("LINK", 7)} ${"RTT ms".padStart(7)} ${"IN MB/s".padStart(8)} ${"OUT MB/s".padStart(9)} ${"STREAMS".padStart(7)}  CAPS`,
  ];
  for (const [i, r] of rows.entries()) out.push(`${i === sel ? ">" : " "} ${pad(r.name, 18)} ${pad(r.dev.slice(0, 8), 10)} ${pad(r.link, 7)} ${num(r.rttMs).padStart(7)} ${num(r.inMBs, 2).padStart(8)} ${num(r.outMBs, 2).padStart(9)} ${String(r.streams).padStart(7)}  ${r.caps.join(",")}`);
  if (!rows.length) out.push("  nobody connected yet");
  out.push("", `  up/down select   ${head.founder ? "r revoke   " : ""}q quit${note ? "   " + note : ""}`);
  return out.join("\n");
}

/** One sample of the mesh: rows with MB/s from the bytes since `prev` (a map the caller keeps between samples). */
export function sampleTop(mesh: Mesh, prev: Map<string, { at: number; bytesIn: number; bytesOut: number }>, rtts: Map<string, number | null>): TopRow[] {
  const now = Date.now(), members = new Map(mesh.members().map((m) => [m.dev, m]));
  const rows: TopRow[] = [];
  for (const l of mesh.node.links()) {
    const m = members.get(l.dev); if (!m) continue; // an invite's guest is not a member
    const p = prev.get(l.dev), dt = p ? (now - p.at) / 1000 : 0;
    rows.push({
      dev: l.dev, name: m.name, link: l.link === "direct" ? (l.near ? "LAN" : "DIRECT") : l.link.toUpperCase(), rttMs: rtts.get(l.dev) ?? null,
      inMBs: p && dt > 0 ? (l.bytesIn - p.bytesIn) / dt / 1e6 : 0, outMBs: p && dt > 0 ? (l.bytesOut - p.bytesOut) / dt / 1e6 : 0, streams: l.streams, caps: m.caps,
    });
    prev.set(l.dev, { at: now, bytesIn: l.bytesIn, bytesOut: l.bytesOut });
  }
  return rows.sort((a, b) => a.name.localeCompare(b.name));
}

/**
 * Runs the view until q or Ctrl+C. Without a terminal (`input` not a TTY) it prints one sample after `onceAfterMs` and
 * returns - for scripts and tests.
 */
export async function runTop(mesh: Mesh, o: { input?: Readable & { isTTY?: boolean; setRawMode?: (b: boolean) => unknown }; output?: Writable; intervalMs?: number; onceAfterMs?: number } = {}): Promise<void> {
  const input = o.input ?? process.stdin, output = o.output ?? process.stdout;
  const prev = new Map<string, { at: number; bytesIn: number; bytesOut: number }>(), rtts = new Map<string, number | null>();
  const head = { mesh: mesh.id, me: mesh.name, founder: mesh.isFounder };
  const measure = () => { for (const m of mesh.members()) void mesh.rtt(m.dev).then((ms) => rtts.set(m.dev, ms)); };
  if (!input.isTTY || !input.setRawMode) {
    // 5.0: the round trips are measured once members had time to connect (measured at the start, there were none yet)
    const wait = o.onceAfterMs ?? 3000;
    sampleTop(mesh, prev, rtts);
    await new Promise((r) => setTimeout(r, wait * 0.6));
    measure();
    await new Promise((r) => setTimeout(r, wait * 0.4));
    output.write(renderTop(head, sampleTop(mesh, prev, rtts)) + "\n");
    return;
  }
  let sel = 0, rows: TopRow[] = [], note = "", confirm = "";
  const draw = () => { output.write("\x1b[H\x1b[2J" + renderTop(head, rows, sel, note) + "\n"); };
  const tick = () => { rows = sampleTop(mesh, prev, rtts); sel = Math.min(sel, Math.max(0, rows.length - 1)); draw(); };
  measure(); tick();
  const t1 = setInterval(tick, o.intervalMs ?? 1000), t2 = setInterval(measure, 2000);
  output.write("\x1b[?25l");
  input.setRawMode(true); input.resume();
  await new Promise<void>((done) => {
    const onKey = (d: Buffer) => {
      const k = d.toString();
      if (k === "q" || k === "\u0003") { input.off("data", onKey); return done(); }
      if (k === "\x1b[A") sel = Math.max(0, sel - 1);
      else if (k === "\x1b[B") sel = Math.min(rows.length - 1, sel + 1);
      else if (k === "r" && head.founder && rows[sel]) { confirm = rows[sel]!.dev; note = `revoke ${rows[sel]!.name}? y/n`; }
      else if (k === "y" && confirm) {
        const dev = confirm; confirm = "";
        note = "revoking...";
        mesh.revoke(dev).then(() => { note = "revoked"; }, (e: Error) => { note = "revoke failed: " + e.message; });
      } else if (confirm) { confirm = ""; note = ""; }
      draw();
    };
    input.on("data", onKey);
  });
  clearInterval(t1); clearInterval(t2);
  input.setRawMode(false); input.pause();
  output.write("\x1b[?25h");
}
