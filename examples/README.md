# hromada examples

Each `.mjs` file is a whole program of 20-30 lines. For the demo both "computers" run in one process, in two folders;
on two real computers each side keeps its half. Run one from the repository (after `npm ci && npm run build`):

```sh
node examples/02-home-gpu-ollama.mjs
```

In your own project: `npm i hromada`, copy the file, done (Node.js 22.15 or later).

| File | What it shows |
|---|---|
| [01-remote-mcp.md](01-remote-mcp.md) | Use the MCP server on your home PC from your laptop: three commands and one config block |
| [02-home-gpu-ollama.mjs](02-home-gpu-ollama.mjs) | Call a local LLM (Ollama) on the home PC from the laptop like a function |
| [03-sync-only-changes.mjs](03-sync-only-changes.mjs) | Send a 5 MB file, edit 1 KB, send again: under 0.1 MB travels |
| [04-two-workers-failover.mjs](04-two-workers-failover.mjs) | Two workers share jobs; one dies mid-job and the other finishes it |
| [05-build-done-notify.mjs](05-build-done-notify.mjs) | A private "build done" message from a server to the laptop |

## Use it with Cursor / Claude Code / Codex

Paste this into your AI coding agent:

```text
Read https://raw.githubusercontent.com/Olexan-art/hromada/main/llms.txt and
https://raw.githubusercontent.com/Olexan-art/hromada/main/AGENTS.md. Connect my local MCP server (or worker script)
between my desktop and laptop using hromada, with --allow and --hide-identity enabled.
```

The examples are run by the test suite on every change (`test/examples.test.ts`), so they keep working.
