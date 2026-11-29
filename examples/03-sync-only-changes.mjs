// Send a file (a database, a video, a dataset) to another computer; after an edit only the changed part travels.
// Run it: node examples/03-sync-only-changes.mjs
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createMesh, joinMesh } from "hromada/mesh";
import { dropReceive, dropSend } from "hromada/drop";

const tmp = mkdtempSync(join(tmpdir(), "hromada-drop-"));
const laptop = await createMesh({ dir: join(tmp, "laptop"), name: "laptop" });
const nas = await joinMesh(laptop.createInvite(), { dir: join(tmp, "nas"), name: "nas" });
dropReceive(nas, { into: join(tmp, "inbox") }); // the NAS takes files members send it
while (!laptop.member("nas")) await new Promise((r) => setTimeout(r, 50));

const file = join(tmp, "shop.db"), data = Buffer.alloc(5 * 1024 * 1024); // 5 MB, the same bytes every run
for (let i = 0, x = 1; i < data.length; i++) { x ^= x << 13; x ^= x >>> 17; x ^= x << 5; data[i] = x & 255; }
writeFileSync(file, data);
const mb = (n) => (n / 1024 / 1024).toFixed(2);
let r = await dropSend(laptop, "nas", file);
console.log(`first send:  ${mb(r.sentBytes)} MB sent`);

data.fill(1, 2_000_000, 2_001_024); // edit 1 KB in the middle
writeFileSync(file, data);
r = await dropSend(laptop, "nas", file);
console.log(`after edit:  ${mb(r.sentBytes)} MB sent, ${r.reused} of ${r.chunks} chunks reused`);

await nas.stop();
await laptop.stop();
rmSync(tmp, { recursive: true, force: true });
