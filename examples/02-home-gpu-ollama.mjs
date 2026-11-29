// Use the GPU on your home PC from your laptop: call a local LLM (Ollama) there like a normal function.
// Run it: node examples/02-home-gpu-ollama.mjs (for the demo both "computers" live here, in two folders)
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, joinMesh } from "hromada/mesh";

const tmp = mkdtempSync(join(tmpdir(), "hromada-gpu-"));
const laptop = await createMesh({ dir: join(tmp, "laptop"), name: "laptop" }); // founds the mesh
const invite = laptop.createInvite(); // one line, works once, for 10 minutes
const pc = await joinMesh(invite, { dir: join(tmp, "pc"), name: "home-pc", caps: ["gpu"] }); // on the home PC

pc.serve("ask", (body) => typeof body?.prompt === "string", async (from, { prompt }) => {
  // With Ollama running on the home PC, use this instead of the mock answer below:
  // const r = await fetch("http://127.0.0.1:11434/api/generate", { method: "POST",
  //   body: JSON.stringify({ model: "llama3.2", prompt, stream: false }) });
  // return { answer: (await r.json()).response };
  return { answer: `(mock model) "${prompt}" asked by ${from.name}` };
});

// any member that said it has "gpu"; with several, the least busy one, and the next one if it drops
const reply = await laptop.callAny({ cap: "gpu" }, "ask", { prompt: "Explain P2P in one line" }, { timeoutMs: 120_000 });
console.log(reply.answer);

await pc.stop();
await laptop.stop();
rmSync(tmp, { recursive: true, force: true });
