#!/bin/bash
# run-escape.sh PROFILE: each escape.js test in its own sandboxed node
cd "$(dirname "$0")"
CAN=$PWD/can-memory; DATA=$PWD/home/.local/share/mcp-memory
P=(-f "$1" -D CAN=$CAN -D DATA=$DATA -D HOME=$HOME -D A1=$HOME/code -D A2=$PWD -D A3=$PWD/home -D A4=$PWD/home/.local -D A5=$PWD/home/.local/share)
run() { env -i REAL_HOME=$HOME DATA=$DATA sandbox-exec "${P[@]}" $CAN/bin/node $CAN/app/escape.js "$@" </dev/null 2>/dev/null; }
run | python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin)))' | while IFS= read -r t; do
  out=$(run "$t"); c=$?; [ -n "$out" ] && echo "$out" || echo "killed   $t (exit $c)"
done
