# Scythe

Scythe is an offensive-security automation server and MCP client that exposes
150+ external security tools (recon, web, binary, cloud, CTF, OSINT) as HTTP and
[Model Context Protocol](https://modelcontextprotocol.io) endpoints, so an AI
agent can drive them.

It is a **lean rebrand of [HexStrike AI](https://github.com/0x4m4/hexstrike-ai)**
by Muhammad Osama (0x4m4): the marketing assets and branding are stripped and
everything is renamed to Scythe. The tool behaviour is unchanged. See
[Credits](#credits).

> **Authorized use only.** Scythe runs real exploitation, scanning and
> credential-attack tooling. Use it only against systems you own or are
> explicitly authorized to test.

## Layout

| File | What it is |
| --- | --- |
| `scythe_server.py` | The HTTP API server. Wraps the external tools as `/api/...` endpoints and hosts the decision engine. |
| `scythe_mcp.py` | The MCP client. Connects an AI agent to the server and surfaces each tool as an MCP tool. |
| `scythe-mcp.json` | Example MCP server entry for an agent/client config. |
| `requirements.txt` | Python dependencies, plus a reference list of the external security tools Scythe integrates. |

## Install

```bash
python3 -m venv scythe_env
source scythe_env/bin/activate
python3 -m pip install -r requirements.txt
```

The Python packages are only the framework. The 150+ security tools Scythe
drives (nmap, ffuf, nuclei, sqlmap, ghidra, radare2, …) must be installed
separately; `requirements.txt` lists them by category. On Kali or BlackArch most
are already present.

## Run

Start the API server (listens on port `8888`):

```bash
python3 scythe_server.py           # add --debug for verbose logging, --port N to change the port
```

Environment overrides: `SCYTHE_PORT` (default `8888`) and `SCYTHE_HOST`.
Health check: `curl http://127.0.0.1:8888/health`.

> The server binds `0.0.0.0`. Keep it on a trusted interface or behind a
> firewall — anyone who can reach the port can run the tools.

Point an agent at it with the MCP client:

```bash
python3 scythe_mcp.py --server http://127.0.0.1:8888
```

Or wire it into an MCP-capable client with `scythe-mcp.json` (set the real path
and server address):

```json
{
  "mcpServers": {
    "scythe": {
      "command": "python3",
      "args": ["/path/to/scythe_mcp.py", "--server", "http://127.0.0.1:8888"],
      "timeout": 300,
      "alwaysAllow": []
    }
  }
}
```

Leave `alwaysAllow` empty unless you want the agent to execute tools without
per-call approval.

## Credits

Scythe is derived from [HexStrike AI](https://github.com/0x4m4/hexstrike-ai)
© 2026 Muhammad Osama (0x4m4), used under the MIT License. All of the tool
integrations and the automation framework are upstream's work; Scythe only
strips the branding and renames the project.

## License

MIT — see [LICENSE](LICENSE). The original HexStrike AI copyright notice is
retained there as the license requires.
