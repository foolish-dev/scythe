<p align="center">
  <img src="assets/banner.png" alt="Scythe — offensive-security automation, HTTP + MCP" width="820">
</p>

# Scythe

Scythe is an offensive-security automation server and MCP client, written in
Rust. It exposes ~101 external security tools (recon, web, binary, cloud, CTF,
OSINT) as HTTP and [Model Context Protocol](https://modelcontextprotocol.io)
endpoints, so an AI agent can drive them.

It began as a lean rebrand of
[HexStrike AI](https://github.com/0x4m4/hexstrike-ai) by Muhammad Osama (0x4m4)
and is now a ground-up Rust rewrite of that project's core: the
command-execution engine, every tool endpoint, and the MCP bridge. See
[Credits](#credits).

> **Authorized use only.** Scythe runs real exploitation, scanning and
> credential-attack tooling. Use it only against systems you own or are
> explicitly authorized to test.

## What's here

| Crate item | What it is |
| --- | --- |
| `scythe-server` | The HTTP API server. Wraps the external tools as `/api/tools/<name>` endpoints over a shared execution engine (subprocess + timeout + cache + telemetry). |
| `scythe-mcp` | The MCP server. Speaks MCP over stdio and forwards each tool call to a running `scythe-server`. |
| `scythe` (lib) | `engine` (execution core), `tools` (the tool registry), `server` (the axum router). |
| `scythe-mcp.json` | Example MCP server entry for an agent/client config. |

This rewrite covers the execution core and the full tool set. The upstream
project's heuristic orchestrators (the "AI" payload/exploit generators, CTF
auto-solver, bug-bounty and vuln-intelligence workflows) are intentionally left
out. A few upstream `/api/tools/*` entries were not external CLIs but internal
browser / HTTP-framework engines (`browser-agent`, `burpsuite-alternative`, and
the non-`request` actions of `http-framework`); those are registered but return
a clear error rather than a fabricated command.

## Build

```bash
cargo build --release
# binaries: target/release/scythe-server and target/release/scythe-mcp
```

The ~101 security tools Scythe drives (nmap, ffuf, nuclei, sqlmap, ghidra,
radare2, hydra, …) must be installed separately; on Kali or BlackArch most are
already present. Scythe builds the command line and runs whatever is on `PATH`.

On an Arch-based system (Arch, CachyOS, …) you can pull them from the BlackArch
repo with the bundled script:

```bash
./scripts/install-tools.sh     # enables the BlackArch repo if needed, then pacman-installs the toolset
```

It needs sudo and checks each package against your repos first, skipping and
reporting anything it can't find rather than aborting.

## Run

Start the API server (listens on port `8888`):

```bash
scythe-server                 # --debug for verbose logs, --port N to change the port
```

Environment overrides: `SCYTHE_PORT` (default `8888`) and `SCYTHE_HOST`
(default `127.0.0.1`). Health check: `curl http://127.0.0.1:8888/health`.

> **Security.** The API runs shell commands with no authentication. The server
> binds loopback (`127.0.0.1`) by default; binding a routable address
> (`SCYTHE_HOST=0.0.0.0`) exposes an unauthenticated shell to the network, so
> do it only behind your own auth/firewall. The built-in `Host`-header guard
> (it refuses any request whose `Host` is not `127.0.0.0/8`, `localhost` or
> `::1`) only blocks browser DNS-rebinding — a network client can forge the
> header, so it is not a substitute for the loopback bind.

### HTTP API

```bash
# List the registered tools
curl -s http://127.0.0.1:8888/api/tools

# Run a tool: POST its parameters as JSON
curl -s -X POST http://127.0.0.1:8888/api/tools/nmap \
  -H 'content-type: application/json' \
  -d '{"target":"127.0.0.1","ports":"22,80","additional_args":"-T4 -Pn"}'

# Run an arbitrary command
curl -s -X POST http://127.0.0.1:8888/api/command \
  -H 'content-type: application/json' -d '{"command":"id"}'
```

Every tool returns the same result shape: `stdout`, `stderr`, `return_code`,
`success`, `timed_out`, `partial_results`, `execution_time`, `timestamp`.

Other endpoints: `/api/telemetry`, `/api/cache/stats`, `/api/cache/clear`,
`/api/files/{create,modify,delete,list}`,
`/api/processes/{list,status,terminate,pause,resume,dashboard}`,
`/api/python/{install,execute}`.

### MCP

Point an MCP-capable client at the server via stdio:

```bash
scythe-mcp --server http://127.0.0.1:8888   # env: SCYTHE_SERVER
```

Or wire it in with `scythe-mcp.json` (adjust the server address). Each security
tool is exposed as its own MCP tool, plus `run_command` and the file / process /
python / cache / telemetry management tools (`create_file`,
`list_active_processes`, `get_telemetry`, …). Leave `alwaysAllow` empty unless
you want the agent to execute tools without per-call approval.

## Credits

Scythe is derived from [HexStrike AI](https://github.com/0x4m4/hexstrike-ai)
© 2026 Muhammad Osama (0x4m4), used under the MIT License. The tool catalogue
and the server's design are upstream's work; this repository is an independent
Rust rewrite.

## License

MIT — see [LICENSE](LICENSE). The original HexStrike AI copyright notice is
retained there as the license requires.
