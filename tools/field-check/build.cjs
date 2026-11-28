// Builds hromada-check(.exe): the field check and Node itself in one file (Node's single executable applications).
//   node tools/field-check/build.cjs [outDir]       (default: ../field-check next to the repository)
// Needs esbuild (installed with the dev dependencies) and fetches postject with npx.
const { execFileSync } = require("node:child_process");
const { copyFileSync, mkdirSync, writeFileSync, rmSync } = require("node:fs");
const { join, resolve } = require("node:path");

const root = resolve(__dirname, "..", "..");
const out = resolve(process.argv[2] ?? join(root, "..", "field-check"));
const work = join(out, ".build");
mkdirSync(work, { recursive: true });
const exe = join(out, process.platform === "win32" ? "hromada-check.exe" : "hromada-check");

require("esbuild").buildSync({
  entryPoints: [join(__dirname, "check.ts")], bundle: true, platform: "node", format: "cjs", target: "node22",
  outfile: join(work, "check.cjs"), logLevel: "error",
});
writeFileSync(join(work, "sea.json"), JSON.stringify({ main: join(work, "check.cjs"), output: join(work, "sea.blob"), disableExperimentalSEAWarning: true }));
execFileSync(process.execPath, ["--experimental-sea-config", join(work, "sea.json")], { stdio: "inherit" });
copyFileSync(process.execPath, exe);
const npx = process.platform === "win32" ? "npx.cmd" : "npx";
execFileSync(npx, ["--yes", "postject@1.0.0-alpha.6", exe, "NODE_SEA_BLOB", join(work, "sea.blob"), "--sentinel-fuse", "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2",
  ...(process.platform === "darwin" ? ["--macho-segment-name", "NODE_SEA"] : [])], { stdio: "inherit", shell: process.platform === "win32" });
rmSync(work, { recursive: true, force: true });
console.log("built " + exe);
