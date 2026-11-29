// Two AI workers share the jobs; when one dies mid-job, the job goes to the other by itself.
// Run it: node examples/04-two-workers-failover.mjs
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, joinMesh } from "hromada/mesh";

const tmp = mkdtempSync(join(tmpdir(), "hromada-workers-"));
const boss = await createMesh({ dir: join(tmp, "boss"), name: "boss" });
let crashed = false;
const workers = [];
for (const name of ["worker-a", "worker-b"]) {
  const w = await joinMesh(boss.createInvite(), { dir: join(tmp, name), name, caps: ["worker"] });
  w.serve("summarize", (b) => typeof b?.text === "string", async (_from, { text }) => {
    if (!crashed) { crashed = true; console.log(`${name} took the job and crashed`); setTimeout(() => w.stop(), 50); return new Promise(() => {}); }
    return { by: name, summary: text.split(" ").slice(0, 4).join(" ") + "..." };
  });
  workers.push(w);
}
while (boss.members().filter((m) => m.caps.includes("worker")).length < 2) await new Promise((r) => setTimeout(r, 50));

const r = await boss.callAny({ cap: "worker" }, "summarize", { text: "hromada connects your own computers into one mesh" });
console.log(`done by ${r.by}: ${r.summary}`);

// A job that must never run twice (a payment, a sent email): no second worker once it went out,
// and give it an id the worker checks, so a repeat is noticed.
// await boss.callAny({ cap: "worker" }, "charge", { id: "order-42" }, { retryOnTimeout: false, retryOnGone: false });

for (const w of workers) await w.stop();
await boss.stop();
rmSync(tmp, { recursive: true, force: true });
