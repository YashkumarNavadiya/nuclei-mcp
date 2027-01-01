# nuclei-mcp

[![PyPI](https://img.shields.io/pypi/v/nuclei-mcp.svg)](https://pypi.org/project/nuclei-mcp/) [![CI](https://github.com/YashkumarNavadiya/nuclei-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/YashkumarNavadiya/nuclei-mcp/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-Published-38bdf8.svg)](https://registry.modelcontextprotocol.io/)

Token-efficient, zero-dependency MCP server for ProjectDiscovery Nuclei template scanning and triage.

## Highlights

- **Zero runtime dependencies** — pure Python standard library (`urllib`, `json`, `subprocess`, `ssl`), minimal supply-chain footprint.
- **Token-efficient output** — compact structured JSON responses designed to conserve LLM context.
- **Dual transport** — `stdio` (default for desktop clients) and `--http` (Streamable HTTP on `127.0.0.1:8000/mcp`).

## Quickstart & Client Configuration

### Claude Desktop / Cursor / VS Code (`uvx`)

```json
{
  "mcpServers": {
    "nuclei": {
      "command": "uvx",
      "args": [
        "nuclei-mcp"
      ],
      "env": {
        "NUCLEI_MCP_ALLOWED_ROOTS": "your-nuclei-mcp-allowed-roots",
        "NUCLEI_MCP_BIN": "your-nuclei-mcp-bin"
      }
    }
  }
}
```

### CLI Usage (`pip` / `pipx`)

```bash
pip install nuclei-mcp
nuclei-mcp           # stdio (default)
nuclei-mcp --http    # Streamable HTTP on 127.0.0.1:8000/mcp
```

## Tools (8)

| Tool | Description | Parameters |
|---|---|---|
| `nuclei_status` | Check nuclei binary availability and version | — |
| `nuclei_scan` | Run Nuclei template scan against a target URL or host (supports dry_run) | `target`*, `severity`, `templates`, `dry_run` |
| `nuclei_templates` | List or update Nuclei templates (supports dry_run) | `action`*, `tags`, `dry_run` |
| `nuclei_scan_list` | Scan a target list file with Nuclei (supports dry_run) | `list_path`*, `severity`, `dry_run` |
| `nuclei_batch` | Run multiple nuclei_scan steps in one MCP call | `steps`* |
| `nuclei_workflows` | Run a Nuclei workflow file (-w) against a target URL (supports dry_run) | `target`*, `workflow`*, `rate_limit`, `dry_run` |
| `nuclei_fuzz` | Run Nuclei DAST fuzzing (-dast) with custom headers/rate-limit (supports dry_run) | `target`*, `rate_limit`, `exclude_tags`, `dry_run` |
| `nuclei_stats` | Check Nuclei version and installed template stats (supports dry_run) | `dry_run` |

*Parameters marked with `*` are required.*

## Environment Variables

| Variable | Required | Secret | Description |
|---|---|---|---|
| `NUCLEI_MCP_ALLOWED_ROOTS` | No | No | Optional path-separated allowed root directories |
| `NUCLEI_MCP_BIN` | No | No | Optional path override for nuclei binary |

## Security & License

- Scanned with `bandit` and tested with `pytest` on every commit via GitHub Actions CI.
- Dependabot vulnerability alerts and automated security updates enabled.
- **License:** MIT — see [LICENSE](LICENSE).

<!-- mcp-name: io.github.YashkumarNavadiya/nuclei-mcp -->
