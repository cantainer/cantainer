#!/bin/bash
cd "$(dirname "$0")"; CAN=$PWD/can-memory
P=(-f profiles/memory.sb -D CAN=$CAN -D DATA=/x -D HOME=$HOME -D A1=/x -D A2=/x -D A3=/x -D A4=/x -D A5=/x)
sandbox-exec "${P[@]}" $CAN/bin/node -e 'setInterval(()=>{},1000); process.on("SIGTERM",()=>{console.log("got SIGTERM");process.exit(7)})' & pid=$!; sleep 1
echo "pid $pid is: $(ps -o comm= -p $pid)"
kill -TERM $pid; wait $pid; echo "exit after SIGTERM: $?"
sandbox-exec "${P[@]}" $CAN/bin/node -e 'process.exit(42)'; echo "exit code passed: $?"
echo hello | sandbox-exec "${P[@]}" $CAN/bin/node -e 'process.stdin.on("data",d=>process.stdout.write("read "+d)); process.stdin.on("end",()=>console.log("EOF seen"))'
