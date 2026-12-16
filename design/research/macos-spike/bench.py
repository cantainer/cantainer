import os, subprocess, time, statistics
CAN = os.path.abspath("can-memory"); H = os.environ["HOME"]
P = ["-f", "profiles/memory.sb", "-D", f"CAN={CAN}", "-D", "DATA=/x", "-D", f"HOME={H}"] + [a for i in range(1, 6) for a in ("-D", f"A{i}=/x")]
def t(cmd, n=100):
    xs = []
    for _ in range(n):
        s = time.perf_counter(); subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); xs.append(time.perf_counter() - s)
    print(f"median {1000*statistics.median(xs):6.2f} ms  {' '.join(cmd)[:90]}")
t(["/usr/bin/true"])
t(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true"])
t(["/usr/bin/sandbox-exec"] + P + ["/usr/bin/true"])
t([f"{CAN}/bin/node", "-e", "0"], 30)
t(["/usr/bin/sandbox-exec"] + P + [f"{CAN}/bin/node", "-e", "0"], 30)
