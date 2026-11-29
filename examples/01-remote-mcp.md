# Use the MCP server on your home PC from your laptop in a cafe

No ngrok, no open port, no account. The MCP server keeps running at home with your files and keys; the AI client
on the laptop talks to it through the mesh, end-to-end encrypted.

## On the home PC (the one with the MCP server)

```sh
npx hromada init --name home-pc --hide-identity
npx hromada mcp expose --as files --cmd "python my_mcp_server.py" --allow laptop --tools read_file,list_dir
```

In a second terminal on the same PC:

```sh
npx hromada invite          # prints one line: hromada://...  (works once, for 10 minutes)
```

- `--allow laptop`: only the member named `laptop` may start the server; nobody else in the mesh.
- `--tools read_file,list_dir`: only these tools are listed and can be called, whatever else the server has.
- `--hide-identity`: someone who finds the PC on the network and connects learns nothing, not even who it is.
- Every call is logged to the terminal; `--audit calls.jsonl` writes them to a file.

## On the laptop (once)

```sh
npx hromada join hromada://...the-line-from-the-pc... --name laptop
```

## In the laptop's AI client config

Claude Desktop (`claude_desktop_config.json`), Cursor (`.cursor/mcp.json`) and most other clients take the same shape:

```json
{
  "mcpServers": {
    "home-files": {
      "command": "npx",
      "args": ["hromada", "mcp", "bridge", "--server", "files"]
    }
  }
}
```

Restart the client. The bridge finds the home PC wherever it is (same Wi-Fi, another network through NAT holepunching,
or a relay), and pins it: no other member that says it serves `files` ever gets your session. If the server's tools
change, calls are held until you run the bridge once with `--accept-tools`.

Both computers on different networks that cannot reach each other directly: run `npx hromada relay --token SECRET` on
any small server, and add `--relay host:41819 --relay-token SECRET` to the commands on both sides.
