import json, threading, urllib.request
from nuclei_mcp.http_transport import create_http_server
from nuclei_mcp.server import TOOLS, handle_rpc_request


def test_http_health_and_rpc():
    srv = create_http_server(server_name="nuclei-mcp", tools_count=len(TOOLS), rpc_handler=handle_rpc_request, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
            assert json.loads(r.read().decode())["status"] == "ok"
    finally:
        srv.shutdown()
        srv.server_close()
