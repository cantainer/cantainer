#!/bin/bash
cd "$(dirname "$0")"; CAN=$PWD/can-time
/usr/bin/log stream --style compact --predicate 'sender == "Sandbox" AND eventMessage CONTAINS "python"' > dl/deny.txt 2>&1 & LP=$!; sleep 2
python3 mcp-time.py env -i PYTHONPATH=$CAN/app sandbox-exec -f profiles/time.sb -D CAN=$CAN -D PROG=$CAN/python/bin/python3.12 $CAN/python/bin/python3.12 -I -B $CAN/app/run.py
sleep 2; kill $LP; echo "--- denials:"; grep deny dl/deny.txt | sed -E 's/^.*deny\([0-9]+\) //' | sort | uniq -c | sort -rn | head
