"""Drive an MCP stdio server: mcp.py CMD... ; prints each step."""
import json, subprocess, sys, time
t0 = time.monotonic()
p = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
n = 0
def call(method, params=None):
    global n; n += 1
    p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": n, "method": method, "params": params or {}}) + "\n"); p.stdin.flush()
    line = p.stdout.readline()
    if not line:
        print("EOF; stderr:", p.stderr.read()[-1500:]); sys.exit(1)
    return json.loads(line)
r = call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "spike", "version": "0"}})
print(f"initialize: {r['result']['serverInfo']} in {1000*(time.monotonic()-t0):.0f} ms")
p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"); p.stdin.flush()
print("tools:", len(call("tools/list")["result"]["tools"]))
for name, args in [("create_entities", {"entities": [{"name": "spike", "entityType": "t", "observations": ["one"]}]}),
                   ("add_observations", {"observations": [{"entityName": "spike", "contents": ["two"]}]}),
                   ("search_nodes", {"query": "spike"})]:
    res = call("tools/call", {"name": name, "arguments": args})
    res = res.get("result") or res
    print(name, "ERROR" if res.get("isError") or "error" in res else "ok", json.dumps(res)[:160])
p.stdin.close(); print("exit", p.wait(), "stderr:", p.stderr.read().strip()[-300:])
