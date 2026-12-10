#!/usr/bin/env python3
"""Makes dist/cant-seccomp.json: Docker's default seccomp profile plus exactly one rule, allowing
`unshare` with no flags but CLONE_NEWUSER and CLONE_NEWNET, so `cant` can enforce host
allowlists in a container (design/NETWORK-ALLOWLIST.md §10.5). Mount, PID, IPC, UTS and cgroup
namespaces stay refused, as does everything else Docker refuses.

  dev/docker-seccomp.py MOBY_DEFAULT_JSON > dist/cant-seccomp.json

MOBY_DEFAULT_JSON: moby/profiles seccomp/default.json at a pinned commit (see SOURCE).
"""

import json
import sys

SOURCE = ("https://raw.githubusercontent.com/moby/profiles/"
          "9ee3204f0d0cfa19ca2c6a7b0fcf5a2b353954ae/seccomp/default.json")
CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
# unshare(flags) is allowed when (flags & MASK) == 0: no flag outside USER|NET.
MASK = 0xFFFFFFFFFFFFFFFF & ~(CLONE_NEWUSER | CLONE_NEWNET)

profile = json.load(open(sys.argv[1]))
profile["syscalls"].append({
    "names": ["unshare"],
    "action": "SCMP_ACT_ALLOW",
    "args": [{"index": 0, "value": MASK, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}],
    "comment": "cant: a user + network namespace only (host allowlists). Source: " + SOURCE,
})
json.dump(profile, sys.stdout, indent=1)
sys.stdout.write("\n")
