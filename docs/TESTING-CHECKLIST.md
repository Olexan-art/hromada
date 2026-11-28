# Clean-machine checklist (before the first public release)

For 2-3 people with macOS or Linux machines that have never had hromada or recpack on them. About 30 minutes. Note
anything that surprised you, not only what failed: the README must work for someone who reads it once.

Report: OS and version, CPU, `node -v`, the step number, what you typed, what you saw (copy the output).

## 0. Setup

1. Install Node 22.15 or later (`node -v`). Nothing else.
2. Get the packages the maintainer sends you (two `.tgz` files from `npm pack`, until they are on npm):
   `mkdir try && cd try && npm init -y && npm i ./hromada-5.0.0.tgz ./recpack-1.10.0.tgz`
   - [ ] installs with no warnings about missing builds or native modules

## 1. hromada on one machine (two folders)

3. Save as `a.mjs` and run `node a.mjs`:
   ```js
   import { createMesh, joinMesh } from "hromada/mesh";
   const a = await createMesh({ dir: "./m-a", name: "a", discoveryPort: 0 });
   const b = await joinMesh(a.createInvite({ addrs: [`127.0.0.1:${a.port}`] }), { dir: "./m-b", name: "b", caps: ["echo"] });
   b.serve("echo", () => true, (_m, body) => body);
   console.log(await a.callAny({ cap: "echo" }, "echo", { hi: 1 }));
   await a.stop(); await b.stop();
   ```
   - [ ] prints `{ hi: 1 }` and exits by itself within a few seconds
   - [ ] `ls -l m-a/mesh.json` shows `-rw-------`, and `ls -ld m-a` shows `drwx------`

## 2. hromada between two computers on one Wi-Fi

4. Computer 1: `npx hromada init --name one`, then `npx hromada mcp expose --as echo --cmd "cat"` (keeps running).
5. Computer 1, a second terminal: `npx hromada invite` - copy the line.
6. Computer 2: `npx hromada join <the line> --name two`.
   - [ ] says `joined mesh ... as "two"`
7. Computer 2: `npx hromada members` - [ ] lists `one` with `mcp:echo` and `lan`.
8. Computer 2: `npx hromada top` - [ ] shows `one`, link `LAN`, a round trip in ms; `q` quits and the cursor comes back.
9. Computer 2: `printf '{"jsonrpc":"2.0","id":1}\n' | npx hromada mcp bridge --server echo`
   - [ ] prints the same line back (cat echoes it), then exits
   - [ ] on computer 1 the expose terminal logs `start (two)` and `end (two)`
10. Use the invite from step 5 again on a third folder (`--dir ./x`): - [ ] refused, with a "what to do" line.
11. Computer 1: Ctrl+C the expose. - [ ] it stops; `ps aux | grep cat` shows no leftover `cat`.
12. Computer 1: `npx hromada revoke two` (needs `expose` running again, or runs alone). Computer 2: `npx hromada members`
    - [ ] `one` is not listed any more (two was revoked).

## 3. Different networks (optional, needs a VPS or a phone hotspot)

13. On a server both reach: `node -e "import('hromada/relay').then(r => r.startRelay({ port: 4100 }))"`.
14. Repeat steps 4-9 with `--relay <server>:4100` on every command, one computer on a phone hotspot.
    - [ ] it connects; `top` shows `RELAY`
    - [ ] when both are back on one Wi-Fi, `top` shows `LAN` within about a minute (the relay -> direct upgrade has been
      tested on one machine only: please report what you see)

## 4. recpack

15. Save as `r.mjs` and run it:
    ```js
    import { pack, unpack, packTable, unpackTable, archiveFile, extractFile } from "recpack";
    import { writeFileSync } from "node:fs";
    const recs = Array.from({ length: 5000 }, (_, i) => ({ id: i, url: `https://example.org/p/${i % 300}`, at: new Date(1e12 + i * 6e4).toISOString(), ok: i % 7 !== 0 }));
    const b = pack(recs);
    console.log(JSON.stringify(unpack(b)) === JSON.stringify(recs), JSON.stringify(recs).length, b.bytes.length);
    const t = unpackTable(packTable({ id: recs.map((r) => r.id), ok: recs.map((r) => r.ok) }, { delta: ["id"] }));
    console.log(t.rows, t.cols.ok[7]);
    writeFileSync("z.bin", Buffer.alloc(50e6)); archiveFile("z.bin", "z.rpa");
    try { extractFile("z.rpa", "z.out", { maxBytes: 1e6 }); } catch (e) { console.log(e.name, e.message); }
    ```
    - [ ] first line `true` and a byte count at least 10x smaller than the JSON length
    - [ ] `5000 false`
    - [ ] `FormatError the archived file is 50000000 bytes, more than maxBytes (1000000)`, and no `z.out` file

## 5. Your impressions

- Was anything in the README wrong or unclear? Which command did you have to guess?
- Did any error message not tell you what to do?
