// A private "your build is done" message from a server to your laptop: no Telegram bot, no tokens, no open port.
// Run it: node examples/05-build-done-notify.mjs
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, joinMesh } from "hromada/mesh";

const tmp = mkdtempSync(join(tmpdir(), "hromada-notify-"));
const laptop = await createMesh({ dir: join(tmp, "laptop"), name: "laptop" });
const server = await joinMesh(laptop.createInvite(), { dir: join(tmp, "server"), name: "build-server" });

// on the laptop: what to do with a message (show a desktop notification, play a sound...)
laptop.serve("notify", (b) => typeof b?.event === "string", (from, b) => {
  console.log(`[${from.name}] ${b.event}: ${b.ok ? "ok" : "FAILED"} in ${b.seconds} s`);
  return "seen";
});

// on the server, at the end of the build script
const t0 = Date.now();
await new Promise((r) => setTimeout(r, 300)); // npm run build ...
await server.call("laptop", "notify", { event: "build-done", ok: true, seconds: (Date.now() - t0) / 1000 });

await server.stop();
await laptop.stop();
rmSync(tmp, { recursive: true, force: true });
