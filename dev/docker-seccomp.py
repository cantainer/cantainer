#!/usr/bin/env python3
"""Makes dist/cant-seccomp.json: Docker's default seccomp profile plus two rules:
- `unshare` with no flags but CLONE_NEWUSER, CLONE_NEWNET and CLONE_NEWNS, so `cant` can enforce
  host allowlists in a container (design/NETWORK-ALLOWLIST.md §10.5), mount package trees
  read-only and start a can's program itself (ARCHITECTURE.md, "Package-manager trees" and
  "Cans start their program itself");
- `mount`, which the kernel allows only in a mount namespace whose user namespace the process
  is privileged in: its own, never the container's (Docker grants no CAP_SYS_ADMIN).
PID, IPC, UTS and cgroup namespaces stay refused, as do `umount2`, `pivot_root` and everything
else Docker refuses. Where AppArmor's docker-default profile refuses mounts (Ubuntu hosts),
`cant` finds out and falls back as without this profile.

  dev/docker-seccomp.py MOBY_DEFAULT_JSON > dist/cant-seccomp.json

MOBY_DEFAULT_JSON: moby/profiles seccomp/default.json at a pinned commit (see SOURCE).
"""

import json
import sys

SOURCE = ("https://raw.githubusercontent.com/moby/profiles/"
          "9ee3204f0d0cfa19ca2c6a7b0fcf5a2b353954ae/seccomp/default.json")
CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000
CLONE_NEWNS = 0x00020000
# unshare(flags) is allowed when (flags & MASK) == 0: no flag outside USER|NET|NS.
MASK = 0xFFFFFFFFFFFFFFFF & ~(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS)

profile = json.load(open(sys.argv[1]))
profile["syscalls"].append({
    "names": ["unshare"],
    "action": "SCMP_ACT_ALLOW",
    "args": [{"index": 0, "value": MASK, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}],
    "comment": "cant: user, network and mount namespaces only (host allowlists, read-only "
               "package trees, cans starting themselves). Source: " + SOURCE,
})
profile["syscalls"].append({
    "names": ["mount"],
    "action": "SCMP_ACT_ALLOW",
    "comment": "cant: mounts in its own mount namespace (the kernel refuses others without "
               "CAP_SYS_ADMIN). Source: " + SOURCE,
})
json.dump(profile, sys.stdout, indent=1)
sys.stdout.write("\n")
