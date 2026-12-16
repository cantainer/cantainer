#!/bin/bash
cd "$(dirname "$0")"
"${CANT:-cant}" proxy --allow example.com --listen 127.0.0.1:18080 > dl/proxy.log 2>&1 & PP=$!; sleep 1
S=(env -i sandbox-exec -f profiles/net.sb /usr/bin/curl -s -o /dev/null -w "%{http_code} " --max-time 10)
echo "allowed host via proxy: $("${S[@]}" -x http://127.0.0.1:18080 https://example.com; echo "exit $?")"
echo "refused host via proxy: $("${S[@]}" -x http://127.0.0.1:18080 https://github.com; echo "exit $?")"
echo "direct, by name:        $("${S[@]}" https://example.com; echo "exit $?")"
echo "direct, by IP:          $("${S[@]}" https://1.1.1.1; echo "exit $?")"
echo "another loopback port:  $("${S[@]}" http://127.0.0.1:22; echo "exit $?")"
echo "control, no sandbox:    $(/usr/bin/curl -s -o /dev/null -w "%{http_code} " --max-time 10 https://example.com; echo "exit $?")"
kill $PP; grep -v listening dl/proxy.log | tail -4
