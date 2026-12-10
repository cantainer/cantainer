#!/usr/bin/env bash
# Phase 13.1 spike: every check on this machine, one results block on stdout
# (design/AI-CANS.md, "13.1 spike results").
#
#   run-matrix.sh CANT [RUNS]
#
# CANT is a cant binary; RUNS (default 5) the repetitions per timing. Needs fetch.sh's
# /opt/llama and /opt/models, strace, GNU time, python3 and sudo (to drop the page cache).
# Packs into $SPIKE_WORK (default: a new temporary directory); set SPIKE_WORK to a directory
# that already holds llama.can to skip its slow pack. Exits 0 even when a check fails.
set -uo pipefail

cant=$(realpath "${1:?usage: run-matrix.sh CANT [RUNS]}")
runs=${2:-5}
here=$(cd "$(dirname "$0")" && pwd)
model=/opt/models/Qwen3-0.6B-Q8_0.gguf
native=/opt/llama/bin/llama-completion
work=${SPIKE_WORK:-$(mktemp -d)}
mkdir -p "$work" && cd "$work" || exit 0
export XDG_DATA_HOME=$work/data
data=$XDG_DATA_HOME/cantainer
grants=(--grant /proc/stat --grant /sys/devices/system/cpu)
# The generation used everywhere: greedy, fixed seed and context, no prompt echo.
gen=(-c 2048 --temp 0 --seed 1 -no-cnv --no-display-prompt -p "Write one sentence about the sea.")

say() { printf '%s\n' "$*"; }
now_ns() { date +%s%N; }
drop_caches() { sync; echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null; }
# median MIN MAX of numbers on stdin
stats() { sort -n | awk '{a[NR]=$1} END {if (NR==0) {print "n/a"; exit} m=(NR%2)?a[(NR+1)/2]:(a[NR/2]+a[NR/2+1])/2; printf "median %s (min %s, max %s, n=%d)\n", m, a[1], a[NR], NR}'; }
threads() { grep -o 'n_threads = [0-9]* ([^)]*) / [0-9]*' | head -1; }

say "== machine"
say "date: $(date -u +%FT%TZ)"
say "kernel: $(uname -srm)"
say "cpu: $(lscpu | sed -n 's/^Model name: *//p' | head -1), $(nproc) online for this process, $(grep -c ^processor /proc/cpuinfo) in /proc/cpuinfo"
say "memory: $(free -m | awk '/^Mem:/ {print $2 " MiB"}')"
say "fs of the data dir: $(df --output=fstype "$work" | tail -1)"
say "cant: $("$cant" --version)"
say "llama.cpp: $("$native" --version 2>&1 | grep -m1 version)"
say "model: $(sha256sum "$model" | cut -c1-16)… $(stat -c %s "$model") bytes"

say "== pack"
for m in llama llama-arg llama-bench; do
  if [ -d "$m.can" ]; then say "$m: reusing $work/$m.can"; continue; fi
  /usr/bin/time -f "%e %M" -o time.txt "$cant" pack "$here/$m.toml" -o "$m.can" >pack.log 2>&1 \
    || { say "$m: PACK FAILED: $(tail -1 pack.log)"; continue; }
  read -r secs kb <time.txt
  say "$m: ${secs} s, peak RSS $((kb / 1024)) MiB, $(du -sh "$m.can" | cut -f1) on disk; $(grep -o '[0-9]* files.*compressed)' pack.log)"
done
big=$(find llama.can/blobs -type f -size +100M | head -1)
[ -n "$big" ] && say "model blob in the can: $(stat -c %s "$big") bytes (raw = $(stat -c %s "$model"))"

say "== install"
rm -rf "$XDG_DATA_HOME"
t=$(now_ns); "$cant" run ./llama.can "${gen[@]}" -n 1 </dev/null >/dev/null 2>&1; say "first run (install + run, -n 1): exit $?, $(( ($(now_ns) - t) / 1000000 )) ms"
t=$(now_ns); "$cant" run ./llama.can "${gen[@]}" -n 1 </dev/null >/dev/null 2>&1; say "second run (-n 1): exit $?, $(( ($(now_ns) - t) / 1000000 )) ms"
store_obj=$(find "$data/store" -type f -size +100M | head -1)
inst=$(find "$data/cans" -name '*.gguf' | head -1)
say "store object: inode $(stat -c '%i, links %h, mode %a' "$store_obj")"
say "installed:    inode $(stat -c '%i, links %h, mode %a' "$inst")"
say "disk: data dir $(du -sh "$data" | cut -f1), llama.can $(du -sh llama.can | cut -f1)"

say "== refusals (strace -f -Z, failed syscalls; futex and readlink noise left out)"
noise='futex\(|readlinkat\(.*(EINVAL|ENOENT)|TCGETS|TCSETS|ld\.so\.preload|ENOENT'
strace -f -Z -qq -o native.st "$native" -m "$model" "${gen[@]}" -n 4 </dev/null >/dev/null 2>native.err
strace -f -Z -qq -o can.st "$cant" run ./llama.can "${gen[@]}" -n 4 </dev/null >/dev/null 2>can.err
strace -f -Z -qq -o grants.st "$cant" run "${grants[@]}" ./llama.can "${gen[@]}" -n 4 </dev/null >/dev/null 2>grants.err
can_threads=$(threads <can.err | awk '{print $3}')
for f in native can grants; do
  say "-- $f: $(threads <"$f.err")"
  grep -v -E "$noise" "$f.st" | sed -E 's/^[0-9]+ +//; s/0x[0-9a-f]+/X/g' | sort | uniq -c | sort -rn | head -20
done
say "-- syscalls attempted at all in the can (perf, io_uring, affinity, mbind, hugetlb):"
strace -f -qq -o all.st "$cant" run ./llama.can "${gen[@]}" -n 4 </dev/null >/dev/null 2>&1
grep -o -E '(perf_event_open|io_uring_setup|sched_setaffinity|sched_getaffinity|mbind|set_mempolicy|madvise\([^,]*, [^,]*, MADV_[A-Z]+|MAP_HUGETLB|socket\([A-Z_]+)' all.st | sort | uniq -c

say "== mmap from the store"
memline() { grep -E '^(Rss|Pss|Pss_Anon|Pss_File):' "/proc/$1/smaps_rollup" | tr -s ' ' | paste -sd ' '; }
say "-- one run (default load mode, mmap):"
"$cant" run ./llama.can "${gen[@]}" -n 4000 </dev/null >/dev/null 2>&1 &
p=$!
sleep 2
say "gguf mappings: $(grep -c '\.gguf' /proc/$p/maps), file: $(grep -m1 '\.gguf' /proc/$p/maps | awk '{print $6}' | sed "s|$work|\$WORK|")"
memline $p
kill $p 2>/dev/null; wait $p 2>/dev/null
say "-- two concurrent runs:"
"$cant" run ./llama.can "${gen[@]}" -n 4000 </dev/null >/dev/null 2>&1 &
p1=$!
"$cant" run ./llama.can "${gen[@]}" -n 4000 </dev/null >/dev/null 2>&1 &
p2=$!
sleep 3
for p in $p1 $p2; do memline $p; done
kill $p1 $p2 2>/dev/null; wait $p1 $p2 2>/dev/null
say "-- control, -lm none (no mmap):"
"$cant" run ./llama.can -lm none "${gen[@]}" -n 4000 </dev/null >/dev/null 2>&1 &
p=$!
sleep 3
say "gguf mappings: $(grep -c '\.gguf' /proc/$p/maps)"
memline $p
kill $p 2>/dev/null; wait $p 2>/dev/null

say "== correctness (-n 64, greedy)"
"$native" -m "$model" "${gen[@]}" -n 64 </dev/null >native.out 2>/dev/null
"$cant" run ./llama.can "${gen[@]}" -n 64 </dev/null >can.out 2>/dev/null
"$cant" run "${grants[@]}" ./llama.can "${gen[@]}" -n 64 </dev/null >grants.out 2>/dev/null
"$cant" run ./llama-arg.can -m "$model" "${gen[@]}" -n 64 </dev/null >arg.out 2>/dev/null
for f in can grants arg; do
  if cmp -s native.out "$f.out"; then say "$f: identical to native ($(wc -c <native.out) bytes)"; else say "$f: DIFFERS from native"; fi
done
say "text: $(head -c 160 native.out | tr '\n' ' ')"

say "== timings ($runs runs each; ms)"
run_variant() {  # name, then the command
  local name=$1; shift
  local cold=() warm=() first=() rss=()
  for _ in $(seq "$runs"); do
    drop_caches
    read -r f t < <(python3 -I "$here/ttft.py" "$@" -n 32) && cold+=("$t") && first+=("$f")
  done
  for _ in $(seq "$runs"); do
    read -r f t < <(python3 -I "$here/ttft.py" "$@" -n 32) && warm+=("$t")
    /usr/bin/time -f %M -o rss.txt "$@" -n 32 </dev/null >/dev/null 2>&1 && rss+=("$(( $(cat rss.txt) / 1024 ))")
  done
  say "-- $name"
  say "cold, to exit (-n 32):       $(printf '%s\n' "${cold[@]}" | stats)"
  say "cold, to first token:        $(printf '%s\n' "${first[@]}" | stats)"
  say "warm, to exit (-n 32):       $(printf '%s\n' "${warm[@]}" | stats)"
  local wf=()
  for _ in $(seq "$runs"); do read -r f _ < <(python3 -I "$here/ttft.py" "$@" -n 32) && wf+=("$f"); done
  say "warm, to first token:        $(printf '%s\n' "${wf[@]}" | stats)"
  say "peak RSS, MiB:               $(printf '%s\n' "${rss[@]}" | stats)"
}
run_variant native "$native" -m "$model" "${gen[@]}"
run_variant "native -t $can_threads (the can's own count)" "$native" -m "$model" -t "$can_threads" "${gen[@]}"
run_variant can "$cant" run ./llama.can "${gen[@]}"
run_variant "can + grants" "$cant" run "${grants[@]}" ./llama.can "${gen[@]}"

say "-- cant's own overhead (--version, 50 runs, mean ms)"
mean_ms() { local t; t=$(now_ns); for _ in $(seq 50); do "$@" >/dev/null 2>&1; done; awk -v d="$(( $(now_ns) - t ))" 'BEGIN {printf "%.2f", d / 50000000}'; }
say "native: $(mean_ms "$native" --version)  can: $(mean_ms "$cant" run ./llama.can --version)"

say "== llama-bench (-p 128 -n 64 -r $runs; tokens/s)"
bench() { "$@" -m "$model" -p 128 -n 64 -r "$runs" -o csv 2>/dev/null | awk -F, 'NR>1 {gsub(/"/,""); print $(NF-1)}' | paste -sd ' '; }
say "header: $(/opt/llama/bin/llama-bench -m "$model" -p 1 -n 1 -r 1 -o csv 2>/dev/null | head -1 | tr -d '"' | awk -F, '{print $(NF-1)}')"
say "native (pp128 tg64): $(bench /opt/llama/bin/llama-bench)"
say "native -t $can_threads:         $(bench /opt/llama/bin/llama-bench -t "$can_threads")"
say "can (pp128 tg64):    $(bench "$cant" run ./llama-bench.can)"
say "can + grants:        $(bench "$cant" run "${grants[@]}" ./llama-bench.can)"

say "== rights"
echo secret >"$work/secret.txt"
"$cant" run ./llama.can "${gen[@]}" -n 4 --grammar-file "$work/secret.txt" </dev/null >/dev/null 2>rights.err
say "unnamed file (--grammar-file, not in [args]): exit $?: $(grep -m1 -i -E 'denied|failed|error' rights.err | cut -c1-140)"
"$cant" run ./llama-arg.can -m "$HOME/.ssh/id_ed25519" "${gen[@]}" -n 4 </dev/null >/dev/null 2>rights.err
say "protected path as -m: exit $?: $(head -1 rights.err | cut -c1-140)"
"$cant" run ./llama-arg.can "${gen[@]}" -n 4 </dev/null >/dev/null 2>rights.err
say "llama-arg without -m: exit $?: $(grep -m1 -i -E 'error|fail' rights.err | cut -c1-140)"
say "sockets attempted (strace, can): $(grep -c 'socket(' all.st)"
say "== done"
