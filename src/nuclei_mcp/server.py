"""Token-efficient, zero-dependency MCP server for nuclei-mcp."""
from __future__ import annotations

import argparse
import contextvars
import json
import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

from nuclei_mcp.http_transport import serve_http

logger = logging.getLogger("nuclei_mcp")
_DRY_RUN: contextvars.ContextVar[bool] = contextvars.ContextVar("_DRY_RUN", default=False)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "nuclei_status",
        "description": "Check nuclei binary availability and version",
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    },
    {
        "name": "nuclei_scan",
        "description": "Run Nuclei template scan against a target URL or host (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target URL or host"
                },
                "severity": {
                    "type": "string",
                    "description": "Comma-separated severities (e.g. critical,high,medium)"
                },
                "templates": {
                    "type": "string",
                    "description": "Optional template path or tag"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "target"
            ]
        }
    },
    {
        "name": "nuclei_templates",
        "description": "List or update Nuclei templates (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "list",
                        "update"
                    ]
                },
                "tags": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "action"
            ]
        }
    },
    {
        "name": "nuclei_scan_list",
        "description": "Scan a target list file with Nuclei (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "list_path": {
                    "type": "string"
                },
                "severity": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "list_path"
            ]
        }
    },
    {
        "name": "nuclei_batch",
        "description": "Run multiple nuclei_scan steps in one MCP call",
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object"
                    }
                }
            },
            "required": [
                "steps"
            ]
        }
    },
    {
        "name": "nuclei_workflows",
        "description": "Run a Nuclei workflow file (-w) against a target URL (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string"
                },
                "workflow": {
                    "type": "string"
                },
                "rate_limit": {
                    "type": "integer",
                    "default": 150
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "target",
                "workflow"
            ]
        }
    },
    {
        "name": "nuclei_fuzz",
        "description": "Run Nuclei DAST fuzzing (-dast) with custom headers/rate-limit (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string"
                },
                "rate_limit": {
                    "type": "integer",
                    "default": 100
                },
                "exclude_tags": {
                    "type": "string"
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            },
            "required": [
                "target"
            ]
        }
    },
    {
        "name": "nuclei_stats",
        "description": "Check Nuclei version and installed template stats (supports dry_run)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "dry_run": {
                    "type": "boolean",
                    "default": False
                }
            }
        }
    }
]


def _check_allowed_path(path: str) -> Path:
    resolved = Path(path).expanduser().resolve()
    roots_raw = os.environ.get("NUCLEI_MCP_ALLOWED_ROOTS", "").strip()
    if not roots_raw:
        return resolved
    for r in roots_raw.split(os.pathsep):
        if r.strip():
            root = Path(r).expanduser().resolve()
            if resolved == root or root in resolved.parents:
                return resolved
    raise PermissionError(f"Path {resolved} is outside NUCLEI_MCP_ALLOWED_ROOTS")


def _resolve_bin() -> str | None:
    override = os.environ.get("NUCLEI_MCP_BIN", "").strip()
    if override:
        return override if Path(override).exists() or shutil.which(override) else None
    return shutil.which("nuclei")


def _run_cmd(args: list[str], timeout: int = 120) -> str:
    if _DRY_RUN.get():
        return json.dumps({"dry_run": True, "command": ["nuclei", *args]})
    exe = _resolve_bin()
    if not exe:
        raise RuntimeError("Required binary 'nuclei' not found in PATH")
    proc = subprocess.run([exe, *args], capture_output=True, text=True, timeout=timeout, check=False)  # nosec B603
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"nuclei failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def _dispatch_tool(name: str, args: dict[str, Any]) -> Any:
    dry = bool(args.get("dry_run") or (isinstance(args.get("params"), dict) and args["params"].get("dry_run")))
    tok = _DRY_RUN.set(dry)
    try:
        return _dispatch_inner(name, args)
    finally:
        _DRY_RUN.reset(tok)


def _dispatch_inner(name: str, args: dict[str, Any]) -> Any:
    if name == "nuclei_status":
        exe = _resolve_bin()
        return {"nuclei": exe}
    if name == "nuclei_scan":
        target = str(args["target"]).strip()
        if not (target.startswith("https://") or target.startswith("http://")):
            raise ValueError("target must start with http:// or https://")
        cmd = ["-u", target, "-jsonl", "-silent"]
        if args.get("severity"):
            cmd.extend(["-severity", str(args["severity"]).strip()])
        if args.get("templates"):
            cmd.extend(["-t", str(args["templates"]).strip()])
        out = _run_cmd(cmd)
        if _DRY_RUN.get():
            return json.loads(out)
        findings = [json.loads(ln) for ln in out.splitlines() if ln.strip()]
        return {"target": target, "count": len(findings), "findings": findings[:50]}
    raise ValueError(f"Unknown tool: {name}")


def handle_rpc_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    if method == "notifications/initialized":
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "nuclei-mcp", "version": "0.3.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = req.get("params", {})
        try:
            res = _dispatch_tool(params.get("name", ""), params.get("arguments", {}))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]}}
        except Exception as exc:
            logger.exception("Tool failed")
            return {"jsonrpc": "2.0", "id": req_id, "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def main() -> None:
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--http", action="store_true", help="Run Streamable HTTP transport instead of stdio")
    parser.add_argument("--host", default=os.environ.get("MCP_HTTP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_HTTP_PORT", "8000")))
    args, _ = parser.parse_known_args()
    logging.basicConfig(stream=sys.stderr, level=getattr(logging, os.environ.get("LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    if args.http or os.environ.get("MCP_TRANSPORT", "").strip().lower() == "http":
        serve_http(server_name="nuclei-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host=args.host, port=args.port)
        return
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
