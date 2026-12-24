---
description: >-
  What cant check and cant's refusals mean and how to fix them: Landlock missing, user namespaces restricted, permission denied inside a cant.
---

# Troubleshooting

Start with `cant check`, which says what this kernel supports. For a specific run,
`cant run --explain ...` prints the policy without running anything.

## `cant check` says cants can't run

`landlock: not available (kernel without Landlock, or not in the lsm= list)`
:   The kernel was built without Landlock, or it isn't enabled. Most distribution kernels from
    Linux 6.2 on include it. If `cat /sys/kernel/security/lsm` doesn't list `landlock`, add it
    to the `lsm=` kernel boot parameter (keep the existing entries), or use a kernel that
    enables it.

`landlock: ABI 2 (too old: at least 3 / Linux 6.2 is required)`
:   The kernel is older than 6.2. `cant` refuses to run there rather than sandbox partly.

`seccomp: not supported on ...`
:   `cant` has no seccomp filters for this architecture. x86_64, aarch64 and riscv64 are
    supported.

## Host allow lists aren't enforced

A cant whose manifest names hosts (`network = { allow = [...] }`) runs in its own user and
network namespace. Where that isn't possible, `cant check`'s `netns` line says why, and
`cant run` limits the cant to the list's ports only, with a warning on every run. `canx`
refuses instead, unless you pass `--allow-ports-only`.

Ubuntu's AppArmor restricts user namespaces (`kernel.apparmor_restrict_unprivileged_userns = 1`)
:   Ubuntu 24.04 and later allow user namespaces only for programs with an AppArmor profile.
    The `.deb` installs one for `/usr/bin/cant`; if it isn't loaded, run
    `sudo apparmor_parser -r /etc/apparmor.d/cant` or reinstall the package. For a `cant`
    installed elsewhere, `sudo cant setup apparmor` gives it one, if root owns the file and
    every directory above it (otherwise whoever can replace the binary would get the profile's
    rights). See [Install](install.md#network-allow-lists-apparmor-and-docker).

this container's seccomp profile refuses it
:   Docker's default seccomp profile blocks `unshare`. Run the container with the profile from
    the release, `--security-opt seccomp=cant-seccomp.json`: Docker's default plus `unshare`
    with only `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWNS`, and `mount` in those namespaces.

user namespaces are turned off
:   `user.max_user_namespaces = 0` or `kernel.unprivileged_userns_clone = 0`. An administrator
    can turn them on; otherwise host allow lists stay ports-only on this machine.

## A program inside a cant gets "Permission denied"

That is usually the sandbox working. Find out what the program tried to reach:

1. `cant run --explain NAME ARGS...` lists everything the run may touch. If the file isn't
   there, the cant can't reach it.
2. If the file is one you name on the command line, check that the manifest declares that
   argument or option as a file (`[args]`), with the access it needs (`r` or `rw`).
3. For a fixed path the program always needs (its config, its data directory), add it to
   `fs.ro` or `fs.rw` in your copy of the manifest (`cant show NAME > ~/.config/cantainer/cants/NAME.toml`).
4. For one run, `--grant PATH:ACCESS` adds a path without changing the manifest.
5. `strace -f -e trace=%file cant run ...` shows the exact paths a program opens, if you need
   to dig.

Programs that load plugins with `dlopen` fail to load them unless the manifest grants the
plugin's files: `cant` finds a program's libraries by reading its ELF headers and can't know
what it will load later.

## `cant` refuses before running

`cant`'s own refusals start with `cant:` and exit with status 125. They say what was refused
and, where there is one, how to allow it:

```console
$ cant run cat ~/.ssh/known_hosts
cant: cat can't read ~/.ssh/known_hosts (~/.ssh is protected); to allow it anyway: cant run --grant ~/.ssh/known_hosts:r cat ...
```

Status 127 means the program wasn't found, and 126 that it couldn't be executed. Every other
status is the program's own. [Environment, files and exit codes](../reference/environment.md)
lists them.

## A registry can won't pull or run

- `no trust policy entry covers ...`: nothing in your [trust policy](../guides/using-cans.md#trust-policy)
  accepts cans from that repository. Add an entry naming who signs them.
- `not authorised (check CANT_REGISTRY_USER and CANT_REGISTRY_TOKEN)`: the registry needs a
  login. Set those two variables for `cant`; they are never passed on to a cant.
- A can that asks for rights you haven't approved runs only after you approve them on the
  terminal, or with `cant approve REF` beforehand. Without a terminal (an MCP client starting
  it), approve it first. See [Approval](../guides/using-cans.md#approval).

Still stuck? Open an issue at
[github.com/cantainer/cantainer](https://github.com/cantainer/cantainer/issues) with the output
of `cant check` and the command you ran.
