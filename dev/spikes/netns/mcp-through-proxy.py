#!/usr/bin/env python3
"""Phase 6.1 spike: an MCP server in a can, behind the spike's proxy.

  mcp-through-proxy.py SPIKE CANT CAN --allow HOSTS [--tool NAME --args JSON]
                       [--env K=V ...] [--can-arg ARG ...] [--list]

Runs `SPIKE run --allow HOSTS --log LOG -- CANT run CAN CAN-ARGS...`, sends MCP initialize,
tools/list and (with --tool) one tools/call, then prints the result and the proxy log: which
host names went through CONNECT, and what was refused. --list prints each tool's name and
required arguments.
"""

import argparse
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading

TIMEOUT = 90


def main():
    p = argparse.ArgumentParser()
    p.add_argument("spike")
    p.add_argument("cant")
    p.add_argument("can")
    p.add_argument("--allow", required=True)
    p.add_argument("--tool")
    p.add_argument("--args", default="{}")
    p.add_argument("--env", action="append", default=[])
    p.add_argument("--can-arg", action="append", default=[])
    p.add_argument("--grant", action="append", default=[])
    p.add_argument("--list", action="store_true")
    a = p.parse_args()

    log = tempfile.NamedTemporaryFile(delete=False, suffix=".log").name
    env = dict(os.environ)
    for kv in a.env:
        k, _, v = kv.partition("=")
        env[k] = v
    cmd = [a.spike, "run", "--allow", a.allow, "--log", log, "--", a.cant, "run", *(f"--grant={g}" for g in a.grant), a.can, *a.can_arg]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=env, cwd=tempfile.mkdtemp())
    q = queue.Queue()
    threading.Thread(target=lambda: [q.put(l) for l in proc.stdout] + [q.put(None)], daemon=True).start()
    err_lines = []
    threading.Thread(target=lambda: [err_lines.append(l) for l in proc.stderr], daemon=True).start()

    def send(msg):
        try:
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
        except BrokenPipeError:
            pass  # the server exited; answer() reports it

    def answer(want):
        while True:
            try:
                line = q.get(timeout=TIMEOUT)
            except queue.Empty:
                return {"error": f"no answer to {want} within {TIMEOUT} s"}
            if line is None:
                return {"error": f"server exited ({proc.wait()}) before answering {want}"}
            try:
                m = json.loads(line)
            except json.JSONDecodeError:
                continue
            if m.get("id") == want:
                return m

    result = {}
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "netns-spike", "version": "0"}}})
        init = answer(1)
        result["initialize"] = "ok" if "result" in init else init.get("error")
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tools = answer(2).get("result", {}).get("tools", [])
        result["tools"] = len(tools)
        if a.list:
            for t in tools:
                req = t.get("inputSchema", {}).get("required", [])
                print(f"  {t['name']}({', '.join(req)})")
        if a.tool:
            send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": a.tool, "arguments": json.loads(a.args)}})
            r = answer(3)
            if "result" in r:
                text = " ".join(c.get("text", "") for c in r["result"].get("content", []))
                result["call"] = ("isError " if r["result"].get("isError") else "ok ") + text[:160].replace("\n", " ")
            else:
                result["call"] = f"error {str(r.get('error'))[:160]}"
    finally:
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
    print(json.dumps(result))
    with open(log) as f:
        print("proxy log:")
        for line in f:
            print("  " + line.rstrip())
    if not tools:
        print("stderr:", "".join(err_lines)[-600:])


main()
