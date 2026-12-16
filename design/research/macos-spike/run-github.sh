#!/bin/bash
cd "$(dirname "$0")"
"${CANT:-cant}" proxy --allow api.github.com --listen 127.0.0.1:18080 > dl/proxy.log 2>&1 & PP=$!; sleep 1
CAN=$PWD/can-github
/usr/bin/log stream --style compact --predicate 'sender == "Sandbox" AND eventMessage CONTAINS "github-mcp"' > dl/deny.txt 2>&1 & LP=$!; sleep 2
python3 mcp-go.py env -i HTTPS_PROXY=http://127.0.0.1:18080 GITHUB_PERSONAL_ACCESS_TOKEN=ghp_notarealtoken sandbox-exec -f profiles/github.sb -D CAN=$CAN -D PROG=$CAN/bin/github-mcp-server $CAN/bin/github-mcp-server stdio
sleep 2; kill $PP $LP; echo "--- proxy:"; grep -v listening dl/proxy.log | tail -3; echo "--- denials:"; grep deny dl/deny.txt | sed -E 's/^.*deny\([0-9]+\) //' | sort | uniq -c | sort -rn | head
