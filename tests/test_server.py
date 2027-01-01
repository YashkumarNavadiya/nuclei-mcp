import json
from nuclei_mcp.server import TOOLS, handle_rpc_request


def test_initialize_ping_and_tools():
    assert handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "ping"})["result"] == {}
    tl = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(tl["result"]["tools"]) == len(TOOLS)


def test_nuclei_dry_run():
    r = handle_rpc_request({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nuclei_scan", "arguments": {"target": "https://example.com", "severity": "high,critical", "dry_run": True}}})
    data = json.loads(r["result"]["content"][0]["text"])
    assert data["dry_run"] is True and "nuclei" in data["command"]
