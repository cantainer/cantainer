"""Time to the first byte on stdout, and to exit, of a command: `ttft.py CMD...` prints `FIRST_MS TOTAL_MS`.

Phase 13.1 spike helper. With llama-completion and --no-display-prompt, the first byte on stdout
is the first generated token, so FIRST_MS is process start + model load + prompt eval + one token.
"""
import subprocess
import sys
import time

t0 = time.monotonic()
p = subprocess.Popen(sys.argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
first = p.stdout.read(1)
t1 = time.monotonic()
p.stdout.read()
code = p.wait()
t2 = time.monotonic()
if not first or code != 0:
    print(f"error exit={code}")
    sys.exit(1)
print(f"{(t1 - t0) * 1000:.0f} {(t2 - t0) * 1000:.0f}")
