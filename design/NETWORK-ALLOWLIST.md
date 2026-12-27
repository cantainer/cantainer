# Network host allowlists: research and recommended approach

Status: **decided (ARCHITECTURE.md); 6.1 spike (§10), 6.2 and 6.3 (`cant-proxy`, 0.0.18) 6.4 (launch, ARCHITECTURE.md "As built") and 6.5 (AppArmor profile in the `.deb`, `cant setup apparmor`, `cant-seccomp.json`, CI on stock Ubuntu and in Docker) done, 6.6 next.** Written 2026-12-02 from a research session (five parallel
research tracks, source reading of the pinned recipe versions, two local measurements). It
revisits [CANS.md](CANS.md) Decision A (host allowlist backlogged) and §7.3 (the smallest
netns + proxy design). Per CLAUDE.md, the spike in §8 needs the maintainer's OK before it is
built, and the decision moves to [ARCHITECTURE.md](ARCHITECTURE.md) once it is made.

Claims marked **[unverified]** come from background knowledge or search snippets: several
primary sites (man7.org, docs.kernel.org, IANA, debian.org, Launchpad) were unreachable from
the research environment. Verify them before relying on them.

## 1. Summary

- **The mechanism is settled.** A rootless sandbox can enforce `api.github.com:443` for an
  unmodified program in one proven way: a user + network namespace containing only `lo`, and a
  filtering HTTP `CONNECT` proxy outside it whose listening socket sits *inside* the namespace.
  Anthropic's sandbox-runtime and OpenAI's Codex both ship this; Codex uses the exact
  socket-handoff trick §7.3 sketches. It costs about 0.4 ms per launch.
- **The deciding constraint is distribution, not kernel.** Ubuntu 24.04+ lets unconfined
  programs create a user namespace but strips every capability inside it. The design works on
  Ubuntu only for a `cant` binary covered by a root-installed AppArmor profile at a root-owned
  path: the `.deb`, not `cargo install` or `~/.local/bin`. Stock GitHub Actions Ubuntu runners
  are restricted too.
- **The alternatives don't replace it.** Landlock filters ports, seccomp can't read the
  `sockaddr`, and eBPF, BPF tokens and systemd `IPAddressAllow=` need a privileged party.
  seccomp user notification is genuinely rootless but enforces IPs, not names, and needs a
  resident syscall-emulating supervisor. It is a fallback, not a foundation.
- **The catalog works behind it.** All 12 networked recipes in `cantainer/cans` reach their
  main API through a `CONNECT` proxy, provided `cant` injects the proxy variables and
  `NODE_USE_ENV_PROXY=1`, and mcp-remote gets `--enable-proxy`. (Source reading; nothing has
  been run behind a proxy yet.)
- **Recommendation:** build netns + proxy for 0.2.0 on the existing watched-cant supervisor;
  ship an AppArmor profile in the `.deb`; where the namespace can't be created, run the can
  with the label showing **unrestricted network** (Decision A's honesty rule), never pretend.

## 2. Prior art

| Tool | Network policy | How traffic leaves |
|---|---|---|
| **OpenAI Codex** (`codex-rs/linux-sandbox`, read at 40f961b, 2026-12-02) | Host allowlist in its proxy | bwrap `--unshare-net`; a helper inside brings `lo` up (`SIOCSIFFLAGS`), binds `127.0.0.1:0`, sends the listener out over a `socketpair` with **SCM_RIGHTS**, waits for a ready byte, sets `HTTP(S)_PROXY`, then `exec`s. A host-side thread accepts and dials from the host namespace. seccomp then blocks new `AF_UNIX` sockets and `io_uring`. |
| **Codex transparent mode** | Host allowlist, for proxy-unaware programs | TUN device + smoltcp userspace TCP stack + DNS stub mapping names to fake `198.18.0.0/15` addresses. Needs `/dev/net/tun`; no UDP/QUIC/ICMP. |
| **Anthropic sandbox-runtime** (v0.0.83) | Domain allow/deny lists, HTTP + SOCKS5 proxies | bwrap `--unshare-net`; proxies on host loopback, bridged in through Unix sockets bind-mounted into the sandbox with `socat`. Needs a mount namespace, so it doesn't carry over to Cantainer. |
| bubblewrap, Flatpak | All or nothing | `--unshare-net` gives loopback only. |
| Firejail | `--netfilter`: iptables by IP/port | SUID program. |
| gVisor (rootless) | None | Its netstack is unsupported rootless; uses host networking. |
| slirp4netns, pasta | Coarse switches only (`--disable-host-loopback`, `--no-map-gw`) | TAP device forwarded to host sockets. |

The handoff works because the kernel binds a socket to the network namespace it was *created*
in (`current->nsproxy->net_ns` in `net/socket.c`; later operations use `sock_net(sk)`).
Verified first-hand on Linux 6.18.44: a listener created in a user + net namespace and passed
out by SCM_RIGHTS accepted a connection made inside the namespace, while the same port on the
host's loopback refused.

Cost (local, unpublished: 200 runs on a 4-vCPU Firecracker VM, p50/p95):
`unshare(CLONE_NEWUSER|CLONE_NEWNET)` 0.26/0.35 ms; bringing `lo` up and binding a listener
about 0.12 ms more. That is ~0.4 ms on top of the current ~1.4 ms launch overhead, and only for
cans with `network.allow`. Namespace teardown under churn was not measured.

## 3. Ubuntu and the other distributions

The restriction is an **Ubuntu kernel patch**: mainline `apparmor_userns_create()` returns 0
for unconfined processes, and the upstream sysctl table has no
`apparmor_restrict_unprivileged_userns`. Ubuntu added it opt-in in 23.10 and on by default in
**24.04 LTS** ("allows applications to use user namespaces but denies the capabilities used
inside them", 24.04 release notes). The mechanism is the `unprivileged_userns` profile, which
contains `audit deny capability`.

So for `cant`, `unshare(CLONE_NEWUSER|CLONE_NEWNET)` *succeeds* and the failure shows up a step
later: **writing `/proc/self/setgroups` fails with EACCES** (seen by the spike on Ubuntu 24.04
x86-64 and arm64 and on 26.04, §10), before the uid map is ever written.
`kernel.apparmor_restrict_unprivileged_unconfined=1` additionally closes the `aa-exec`
profile-borrowing bypass; it is 1 by default on 26.04 and 0 on 24.04 (§10; 25.04 not checked).

The standard fix is the profile podman, rootlesskit, Chrome, Flatpak and VS Code ship:

```
abi <abi/4.0>,
include <tunables/global>

profile cant /usr/bin/cant flags=(unconfined) {
  userns,

  include if exists <local/cant>
}
```

Profiles attach by **absolute executable path**, which decides everything:

| Install method | Ubuntu 24.04+ | What `cant` does |
|---|---|---|
| `.deb` (`/usr/bin/cant`) | Works when the package ships `/etc/apparmor.d/cant` and loads it in postinst (`dh_apparmor` or a guarded `apparmor_parser -r`) | Ship the profile |
| `/usr/local/bin/cant` | Works after `sudo cant setup apparmor` (new command: writes and loads the profile for that path) | Offer the command in the error |
| `cargo install`, Linuxbrew, static binary in `$HOME` | Cannot be covered | Clear error naming the remedies. **Never** attach a profile to a user-writable path: any same-uid process could swap the binary and inherit `userns` |
| `aa-exec -p podman cant …` | The bypass Ubuntu closed | Don't recommend it |
| Ubuntu 22.04 and older | No restriction | Don't install the profile (AppArmor 3 doesn't know `userns`; how it treats an ABI 4.0 profile is **[unverified]**) |
| Fedora, RHEL 8-10, Debian 11+, Arch, openSUSE, Alpine | Unprivileged userns allowed by default (Arch `linux-hardened` and RHEL 7 disable it) | Nothing. Verified on Fedora 42 (kernel 6.14) and Debian 13 (6.12, `unprivileged_userns_clone=1`), §10; the others **[unverified]** |
| WSL2 | Microsoft kernel, no Ubuntu patch: should work **[unverified]**; WSL1 has no userns | Nothing |
| Inside Docker (default seccomp) | `unshare` and namespace `clone` need CAP_SYS_ADMIN; `clone3` returns ENOSYS | Unrestricted-network fallback |

**Detection:** there is no reliable unprivileged flag. Probe in a forked child, about a
millisecond: `unshare(USER|NET)`, `setgroups` = deny, uid and gid maps, `lo` up; report the
step that failed. Use `/proc/sys/kernel/apparmor_restrict_unprivileged_userns` (readable without
privileges on Ubuntu 24.04 and 26.04, §10) and `/proc/self/attr/apparmor/current` only to
explain the error. `cant
check` should report this next to the Landlock ABI, since how `cant` was installed now decides
whether a label can be enforced.

**CI:** on the GitHub Actions `ubuntu-24.04` runner, `unshare` fails (actions/runner-images
#10443, closed without an image change), and `ubuntu-latest` moved to 26.04 in November 2026.
Cantainer's own netns tests need a job that installs the `.deb` or runs `sudo sysctl -w
kernel.apparmor_restrict_unprivileged_userns=0`; otherwise they only test the fallback. Keep a
second job on the stock runner to test the fallback on purpose.

## 4. Kernel alternatives

| Mechanism | Enforces | Needs | Verdict |
|---|---|---|---|
| Landlock net (ABI 4 TCP, Linux 6.7; ABI 10 UDP, reportedly 7.2 **[unverified]**) | Ports only; no address or host rules merged or proposed | Nothing | Already used. Inside the netns it becomes precise: "connect only to port P" reaches only the proxy, and a proxy-unaware connect fails with EACCES at once |
| seccomp (classic) | Syscall numbers and flat arguments; can't read `sockaddr` | Nothing | Already used for `network = false` |
| eBPF cgroup `connect4/6`, `sendmsg4/6` | IPs and ports; can redirect to a proxy | CAP_NET_ADMIN to attach, CAP_BPF to load; Ubuntu has `unprivileged_bpf_disabled=2` | Needs a privileged agent. Fits a managed fleet as an optional backend, not `cant run` |
| BPF tokens (6.9) | As above, delegated | Host root sets up a delegated bpffs | Same; whether a token covers the cgroup-attach check is **[unverified]** |
| systemd `IPAddressAllow=` | IPs/CIDRs only | BPF; under a user manager it runs units **without** the filter | Fails open: can't back a label |
| seccomp user notification | IPs and ports | Only `no_new_privs`; Linux 5.0, `pidfd_getfd` 5.6 | Rootless; see below |
| LD_PRELOAD, ptrace | Anything | Nothing | Bypassable (static binaries, raw syscalls) or slow |

**The race, precisely.** A supervisor that inspects the `sockaddr` and answers "continue" is
open to time-of-check/time-of-use: the program can rewrite the address in between. Injecting a
descriptor does not by itself fix that (the kernel docs say `ADDFD_FLAG_SEND` "does not provide
an argument snapshot or prevent TOCTOU"). What closes it is that **the supervisor performs the
connect itself** with an address it copied once, as CANS.md Decision A says: either it connects
its own socket and injects it with `SECCOMP_IOCTL_NOTIF_ADDFD`, or it duplicates the program's
socket with `pidfd_getfd` and connects that. Sandlock ships the `pidfd_getfd` variant (it traps
`connect`, `sendto`, `sendmsg`, `sendmmsg`, resolves and pins hostnames at start, no
wildcards).

| | netns + CONNECT proxy | seccomp-notify supervisor |
|---|---|---|
| Policy unit | **Hostname + port** (from the CONNECT line), IP-filtered after resolving | **IP + port**; names only by pinning or a DNS stub |
| Needs user namespaces | Yes | **No** |
| Proxy-unaware programs | Fail closed (no route) | Work |
| DNS | The can has no resolver: no DNS exfiltration channel | The can must resolve: DNS must be allowed or proxied |
| Trusted code | ~300-600 lines of proxy + fd handoff | Emulating `connect`/`send*` semantics (non-blocking `EINPROGRESS`, TCP Fast Open, `sockaddr` validation) |
| Process model | Supervisor holds the proxy | Resident supervisor holding the notification fd |
| Shared CDN IPs | Name checked; the tunnel still reaches any tenant on that IP | Worse: any name on an allowed IP passes; rotating IPs break pinning |

## 5. Runtimes and the recipes

Source reading of the exact pinned versions in `cantainer/cans` (16 recipes, 12 with
`network = true`):

| Recipe | HTTP client | Behind a CONNECT proxy |
|---|---|---|
| github-mcp-server 2.3.0, mcp-grafana 2.4.0, terraform-mcp-server 1.4.1 | Go `DefaultTransport` / `ProxyFromEnvironment` | Works (§10: github, grafana and the Terraform Registry through the spike's proxy; go-tfe's own client, used only with a `TFE_TOKEN`, **[unverified]**) |
| kubernetes-mcp-server 0.1.3 | client-go (`ProxyFromEnvironment`) | Works; the optional Kiali and NetObserv toolsets use a bare `http.Transport` and fail. A kubeconfig `proxy-url` overrides the environment |
| brave-search 2.2.0, supabase 0.21.0, exa 3.5.1 | Node global `fetch` | **Only with `NODE_USE_ENV_PROXY=1`.** exa's analytics (bundled axios 1.15.2) send absolute-form plain requests a CONNECT-only proxy refuses: analytics only |
| context7 4.9.1 | Its own undici `ProxyAgent` | Works |
| notion 2.6.1 | axios 1.21 (CONNECT tunnel) | Works |
| firecrawl 3.42.0 | axios 1.20.0 | Works (§10) |
| mcp-remote 0.17.2 | npm undici `fetch` | **With `NODE_USE_ENV_PROXY=1` or `--enable-proxy`**; with neither it fails (§10) |
| mcp-server-fetch 2026.11.27 | httpx, `trust_env=True` | Works; its private-address guard ignores lookup failures, so SSRF protection falls to the proxy |

Node 24.22.3 ignores `HTTPS_PROXY` by default. `NODE_USE_ENV_PROXY=1` (v24.0.0 / v22.21.0) and
`--use-env-proxy` (v24.5.0) turn on proxy support for `fetch` and `http`/`https`; both are
still "Stability 1.1 – Active development". Node prefers the lowercase variable when both cases
are set; Go's precedence is **[unverified]**, so set both to the same value.

Consequences for `cant`:

- **Inject, don't pass.** The recipes' `[env] pass` lists are inconsistent about proxy
  variables (seven pass none). For a can with `network.allow`, `cant` sets `HTTPS_PROXY`,
  `https_proxy`, `HTTP_PROXY`, `http_proxy` = `http://127.0.0.1:PORT`, `NO_PROXY`/`no_proxy` =
  `localhost,127.0.0.1,::1` and `NODE_USE_ENV_PROXY=1` itself, outside the pass filter, and
  overrides user values. A user's own corporate proxy becomes the cant proxy's upstream (the
  same chaining code as nesting, §7).
  *Since 0.0.21:* the upstream may be `http://` (`HTTPS_PROXY`) or SOCKS5 (`ALL_PROXY`,
  `socks5://` or `socks5h://`, the host name sent in the CONNECT, RFC 1928 address type 3), each
  with an optional login (Basic, RFC 1929); the user's `NO_PROXY` (Go's matching rules) sends
  matching hosts direct, after the allow-list check. When the user allows a loopback host,
  `NO_PROXY` is empty (Go's `httpproxy` never proxies `localhost` or loopback addresses whatever
  `NO_PROXY` says, so the port is also forwarded inside the namespace: see ARCHITECTURE.md).
- **No DNS in the can.** Proxy-aware clients send the hostname in CONNECT, so with an
  IP-literal proxy URL the can needs no resolver (confirmed for httpx and axios, and by the spike
  for Go, client-go, undici and Node's `fetch`: every CONNECT named the host, §10).
- **Recipe edits:** none needed for mcp-remote once `cant` sets `NODE_USE_ENV_PROXY=1` (§10);
  supabase needs `supabase.com` as well as `api.supabase.com`; document Kiali/NetObserv and exa
  telemetry as unsupported; replace `network = true` with real `allow` lists once enforced.

## 6. The proxy: rules for `cant proxy`

Stripe's smokescreen (an egress CONNECT proxy) had two CVEs, both from **name parsing**
(CVE-2022-24825: trailing dot and case; CVE-2022-29188: square brackets), none from its IP
check. sandbox-runtime does not deny RFC 1918 by default; Cantainer should, because a
developer's LAN is where printers, routers and dev servers live.

| Rule | Detail |
|---|---|
| Allowlist **before** DNS | A denied name never causes a query (no DNS exfiltration) |
| Resolve once, dial the checked address | Never pass the name to `TcpStream::connect`, never re-resolve; deny if **any** answer is non-global |
| Deny table (**ranges [unverified] against the IANA registries**) | IPv4: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.0.0/24, documentation nets, 192.168/16, 198.18/15, 224/4, 240/4. IPv6: ::/128, ::1, ::ffff:0:0/96 (unmap and re-check), 64:ff9b::/96, 64:ff9b:1::/48, 2002::/16, 2001::/32, fc00::/7 (includes AWS IMDS `fd00:ec2::254`), fe80::/10, fec0::/10, ff00::/8, 100::/64, 2001:db8::/32. Plus the host's own addresses and Azure's 168.63.129.16. An allowlist entry never overrides this table; a later `private_networks` opt-in may |
| Strict canonicalisation | `CONNECT host:port HTTP/1.x` only; head ≤ 8 KiB within 10 s; lowercase `[a-z0-9.-]`, labels ≤ 63, name ≤ 253; reject trailing dots, brackets, `%`, `@`, `_`, UTF-8 (Punycode only), IP literals and any name whose last label is all digits (`2130706433`, `0x7f.1`, `127.1`). One canonicaliser for manifests and requests, property-tested |
| Ports | Required in requests; a bare manifest host means `:443` |
| Wildcards | `*.suffix` matches subdomains only; reject `*`, `*.com`, `*.co.uk` at manifest validation |
| Limits | 64 tunnels, DNS 5 s, connect 10 s, idle 300 s, half-close on EOF |
| Logging | One line per decision (host:port, verdict, reason, IP, bytes, duration), never payload |
| Optional | First byte 0x16 (TLS ClientHello) on :443 refuses non-TLS tunnels (~10 lines) |
| Not built | TLS interception; SNI-vs-CONNECT checks (ECH, RFC 9849, would break them and they prove nothing); CONNECT-UDP (UDP/QUIC fail closed, clients fall back to TCP) |

**What the label may claim.** The proxy checks the name requested and the IP reached, not who
is served on that IP: domain fronting, shared CDNs, ECH and HTTP/2 coalescing get past any
non-decrypting proxy, and any allowed host that accepts writes (gists, issues, S3) can receive
data. So the label says "**can send data to** api.github.com", not "talks only to GitHub".

## 7. Nesting and attenuation

Proxy attenuation is enforced by topology, not computed. If a can with allowlist P runs a
nested can with allowlist C in its own namespace N2, the child's proxy dials from the parent's
namespace N1, whose only exit is the parent's proxy. The child proxy must therefore chain
(`CONNECT` upstream through `HTTPS_PROXY` instead of resolving), and traffic reaching the
internet is limited to C ∩ P. This holds if the child proxy can't dial directly, both hops
canonicalise the same way, and only the outermost hop resolves and IP-filters (sandbox-runtime's
`parentProxy` model). `cant-policy::intersect` needs a pattern intersection (exact ∩ wildcard,
per-port) for `--explain` and the label, with the same property test as paths.

**Conflict with the seccomp baseline:** it refuses `unshare`, `setns` and `clone` with any
`CLONE_NEW*` flag (`cant-launch/src/linux/seccomp.rs`), so a nested `cant` *cannot* create N2
today. Allowing it would not undo Landlock (domains survive into a nested user namespace, and
Cantainer's mounts, made before Landlock in the outer cant, stay: read-only package trees, a
can's direct start, the hosts file of §12), but it reopens kernel attack surface the baseline closes, and on
Ubuntu it depends on how AppArmor treats `/usr/bin/cant` exec'd from a process already labelled
`cant` **[unverified]**. Position for 0.2.0: a nested can may narrow file rights and turn the
network **off** (the seccomp `socket()` rule already works without a namespace), but **may not
narrow a host allowlist**: it runs with the parent's, and the label says so. A child that
inherits N1 without its own namespace gets all of P, which is why that must be labelled, not
hidden.

**As built (6.7, 2026-12-24, `cant` 0.0.54): narrowing without a second namespace.** Before
it, a nested allowlisted cant had no proxy and Landlock limited it to its list's ports, which
the enclosing namespace doesn't route: it reached nothing, while `--explain` said "any host"
(found in the 6.7 spike). Now:
- the outermost allowlisted cant reserves 8 free loopback ports inside its namespace (`netjoin::
  join`) and its program's Landlock rules allow connects to them besides its proxy's port; it
  tells nested cants in `CANT_NEST_PORTS` (`PROXY N1 ... N8`);
- a nested cant with a narrower list binds the first reserved port (refusing if it's taken),
  serves its list there with `cant-proxy` chained to the enclosing proxy (HTTP `CONNECT`, never
  resolving, no `NO_PROXY`), and starts `cant` again behind it (`CANT_NEST_SERVED`), whose
  program may connect only to that port and the deeper ones. Landlock stacks, so the enclosing
  proxy's port is out of reach: at most C ∩ P leaves, and only the outermost proxy resolves and
  filters addresses;
- the same list, or a wider one, keeps the enclosing proxy; Landlock below ABI 4 (the program
  could reach the enclosing proxy) or more than 8 levels run with the enclosing list, labelled
  and warned; with no enclosing proxy (an unrestricted or ports-only enclosing cant) the list's
  ports only, as before. `canx` refuses those two unless `--allow-ports-only`.

Forging `CANT_NEST_PORTS` only names ports the enclosing cant's rules don't allow. Rejected:
allowing `unshare(CLONE_NEWUSER|CLONE_NEWNET)` for nested cants (reopens what the seccomp
baseline closes, and on Ubuntu depends on AppArmor's view of a nested exec); a per-connection
identity at the enclosing proxy (a TCP connection inside one namespace doesn't say which
process made it).

## 8. Recommended approach

**Build on the watched-cant supervisor** (`crates/cantainer/src/supervise.rs`), which already
stays outside the sandbox, re-execs `cant` with `CANT_SUPERVISED`, forwards signals and passes
the exit status through. For a can with `network.allow`, the re-exec'd child, still
single-threaded:

1. `unshare(CLONE_NEWUSER|CLONE_NEWNET)`; `setgroups` = deny; uid/gid maps; `lo` up; bind
   `127.0.0.1:0`.
2. Send the listener to the supervisor over an inherited `socketpair` with SCM_RIGHTS; wait for
   a ready byte (Codex's variant).
3. Inject the proxy environment (§5).
4. Landlock: TCP connect only to the proxy port (ABI ≥ 4). seccomp: block datagram, raw, packet
   and netlink sockets, `AF_UNIX` per `unix_sockets`, `io_uring`, `setns`, `unshare`.
5. `exec`.

The supervisor accepts in the host namespace, runs the proxy on threads (`std::net`, no async
runtime), and, when the can isn't watched, restricts itself with Landlock to no files but its
log fd. One trusted binary, no daemon, one proxy per can, no `PR_SET_PDEATHSIG` choreography.

| Priority | Step | Why |
|---|---|---|
| **P0** | **Spike** on Ubuntu 24.04 and 26.04 (with and without the profile), Fedora, Debian 13, WSL2 and a default Docker container | Confirms where EPERM occurs, profile attachment, nested exec under the profile, sysctl readability, and the ~0.4 ms cost on bare metal including teardown under churn |
| **P0** | Probe and degrade: if the namespace is unavailable, the effective network is **unrestricted**, shown and recorded so, and `--approve-if-within` judges that | Keeps Decision A's honesty rule |
| P1 | `cant proxy` with the §6 rules, property-tested, with upstream chaining through an inherited `HTTPS_PROXY` | One code path for nested cans and corporate proxies |
| P1 | Environment injection; `--enable-proxy` for mcp-remote; document the unsupported toolsets | The 12 recipes' main traffic works |
| P1 | `.deb` ships `/etc/apparmor.d/cant` and loads it in postinst (skipped on AppArmor 3); `cant setup apparmor` for `/usr/local/bin`; precise errors for `$HOME` installs; `cant check` reports userns availability | Ubuntu is the main desktop and CI target |
| P1 | CI: netns tests in a job that installs the `.deb` or relaxes the sysctl; a second job on the stock runner tests the fallback | Otherwise CI tests only the fallback |
| P2 | Nested cans keep the parent's allowlist, labelled; revisit allowing `unshare(USER|NET)` for allowlisted children after the spike | Don't weaken the baseline before the AppArmor behaviour is known |
| P3 | TLS-ClientHello check; transparent mode (TUN + userspace stack, Codex-style); seccomp-notify fallback for hosts without user namespaces | Real work, narrower payoff |

**The spike must also show**, end to end with an empty `resolv.conf`: each of the 12 recipes
reaches its API through the proxy; proxy-unaware connects fail at once (ENETUNREACH or Landlock
EACCES) rather than hang; mcp-remote's dispatcher really uses the proxy; abstract Unix sockets
are per network namespace (confirmed, §10); and, in case the
seccomp-notify fallback is ever built, that `pidfd_getfd` and Yama behave as expected on the
target distributions.

**Rejected for the default path:** eBPF and systemd filters (need privileges; systemd fails
open), seccomp user notification as the primary mechanism (IP-shaped policy, large trusted
surface; kept as a fallback), TLS interception, and sandbox-runtime's bind-mounted Unix-socket
bridge (needs a mount namespace).

## 10. Spike results (2026-12-03, Phase 6.1)

The spike is `dev/spikes/netns` (its README says how to run it): a re-executed child enters a
user + network namespace, brings `lo` up, binds a listener and hands it out over SCM_RIGHTS; the
parent runs a minimal CONNECT proxy. `run-matrix.sh` ran the same checks everywhere; the
GitHub runs are `netns-spike.yml` run 47047141958.

### 10.1 Where the namespace can be made

| Environment | Kernel | Stock | AppArmor profile for the binary | sysctl off |
|---|---|---|---|---|
| Ubuntu 24.04, GitHub x86-64 and arm64 | 7.0 (aws, azure) | **No: EACCES writing `/proc/self/setgroups`** (`unshare` succeeds) | Yes (label `netns-spike (unconfined)`) | Yes |
| Ubuntu 26.04, GitHub x86-64 | 7.0 (azure) | No: same step, same error | Yes | Yes |
| Fedora 42, Lima | 6.14.0-63.fc42 | Yes | n/a | n/a |
| Debian 13, Lima | 6.12.115+deb13.1-cloud (`unprivileged_userns_clone=1`, AppArmor on, no restriction) | Yes | n/a | n/a |
| OrbStack (Ubuntu 26.04, Fedora 42, Debian 13 userspace) | OrbStack 7.2.12 | Yes | n/a | n/a |
| Docker, default seccomp (GitHub runners and OrbStack) | host's | **No: EPERM at `unshare`** (label `docker-default`) | n/a | n/a |

- The sysctls are readable without privileges where they exist:
  `apparmor_restrict_unprivileged_userns` = 1 on 24.04 and 26.04;
  `apparmor_restrict_unprivileged_unconfined` = 0 on 24.04, **1 on 26.04**.
- **Nested exec under the profile works:** the profiled spike created the namespace and exec'd
  `cant` 0.0.17 (no profile of its own) inside it; `cant run cat` ran normally.
- So on Ubuntu the design needs the profile on a root-owned `cant` (the `.deb`) or falls back,
  as §3 says; everywhere else tested it works out of the box.

### 10.2 Behaviour and cost (every environment where the namespace works)

- Allowed host: HTTP 200, logged by name (`allow CONNECT example.com:443 ip=…`). Not allowed:
  refused with 403 before any DNS query.
- Proxy-unaware connects fail at once: by name 3-14 ms (no resolver, or connect refused), by IP
  2-11 ms (`curl` exit 7). Nothing hangs.
- **DNS inside the namespace:** none on Ubuntu (resolver at `127.0.0.53` over UDP). **On Fedora
  42 and Debian 13 names still resolve**: `nsswitch.conf` has `resolve`, whose NSS module talks
  to systemd-resolved over the pathname socket `/run/systemd/resolve/io.systemd.Resolve` (mode
  0666), which no network namespace cuts off: a DNS exfiltration channel. **`cant` closes it
  today**: inside a cant, `curl-net` got "Could not resolve host" on both, because the seccomp
  baseline refuses `socket(AF_UNIX)` unless the label sets `unix_sockets`. A can with
  `network.allow` and `unix_sockets = true` would reopen it: 6.4 must deny that socket path or
  refuse the combination.
- Abstract Unix sockets are per network namespace: a host abstract socket refused the connection
  from inside (`ECONNREFUSED`) everywhere.
- Cost of the namespace (churn of 1,000 full launches, each a process start plus namespace and
  handoff, against the same start without it; p50): OrbStack +0.13-0.14 ms; Lima Fedora/Debian
  +0.14 ms; GitHub x86-64 +0.35 ms, arm64 and 26.04 +0.6-0.7 ms. No growth over the run (first
  and last tenth equal); with 8 in parallel 0.6-0.9 ms per launch. Entering alone (probe, p50):
  `unshare` 0.12 ms, the rest 0.03 ms. Around `cant run cat` the spike added 0.4-1.9 ms, most of
  it its own extra exec, which `cant`'s supervisor already does.

### 10.3 The 12 networked recipes behind the proxy (OrbStack Ubuntu 26.04, arm64, cant 0.0.17)

One real tool call each, with dummy keys: reaching the API is the test, not the answer.

| Recipe | Host(s) in CONNECT | Result |
|---|---|---|
| brave-search-mcp-server | api.search.brave.com | 422 from Brave (invalid token) |
| context7 | context7.com | OK (React found) |
| exa-mcp-server | api.exa.ai | 401 from Exa; its analytics `POST https://api.agnost.ai/...` (absolute form) refused, as §5 predicted |
| firecrawl-mcp | api.firecrawl.dev | 401 from Firecrawl |
| github-mcp-server | api.github.com | 401 from GitHub |
| mcp-server-fetch | example.com | OK (page fetched, robots.txt first) |
| notion-mcp-server | api.notion.com | 401 from Notion |
| supabase-mcp-server | **supabase.com** and api.supabase.com | 401 from Supabase; with only `api.supabase.com` allowed it starts with **0 tools** (it fetches from `supabase.com` at startup) |
| mcp-grafana | play.grafana.org | OK; its usage statistics to `stats.grafana.org` refused (not allowed) |
| terraform-mcp-server | registry.terraform.io | OK (modules found) |
| kubernetes-mcp-server | k8s.example.com (from the kubeconfig) | client-go used the proxy; the name doesn't resolve, so the proxy answered 502 |
| mcp-remote | mcp.deepwiki.com | OK (3 tools) |

- **`cant` must inject the proxy variables.** In the first run, the 8 recipes whose `[env] pass`
  lacks `HTTPS_PROXY` never reached the proxy (DNS errors inside): `cant` dropped the variables.
  Passing them (a local change to those recipes) made all 8 work. 6.4 sets them past the pass
  filter, as §5 said.
- **`NODE_USE_ENV_PROXY=1` is needed** for Node's `fetch` (brave without it: "fetch failed").
  mcp-remote works with it *or* with `--enable-proxy`, and fails with neither; no recipe change
  is needed once `cant` sets the variable.
- Not checked here: go-tfe with a real `TFE_TOKEN`, Kiali/NetObserv, Go's precedence of
  lowercase and uppercase variables (both were set to the same value).

### 10.4 Docker (2026-12-03, run 47060551459 and OrbStack)

`cant` itself works in a default container (Landlock and seccomp install normally); only the
namespace is refused, by Docker's seccomp profile (`unshare` needs CAP_SYS_ADMIN there).
`dist/cant-seccomp.json` is Moby's default profile (pinned commit) plus one rule: `unshare`
with no flags but `CLONE_NEWUSER|CLONE_NEWNET` (made by `dev/docker-seccomp.py`).

| `docker run` on Ubuntu 24.04 x86-64/arm64 and 26.04 hosts | AppArmor | User + net namespace | User + mount | `cant run` |
|---|---|---|---|---|
| default | `docker-default` | refused (EPERM at `unshare`) | refused | ok |
| `--security-opt seccomp=cant-seccomp.json` | `docker-default` | **works** | refused | ok |
| the same plus `--security-opt apparmor=unconfined` | unconfined | **refused** (EACCES at `setgroups`) | refused | ok |

OrbStack's Docker (no AppArmor) matches the first two rows. So the profile alone is the whole
fix, on Ubuntu hosts too: `docker-default` doesn't block user namespaces, and Ubuntu's
restriction applies to *unconfined* processes, so turning AppArmor off brings it back. The docs
must say not to add `apparmor=unconfined` (nor `seccomp=unconfined`, `SYS_ADMIN` or
`--privileged`, which also work but give far more).

### 10.5 Consequences for the next steps

- 6.2 probe: the failing step to report on Ubuntu is `setgroups` (EACCES); in containers,
  `unshare` (EPERM), and the fix to name is `--security-opt seccomp=cant-seccomp.json`. Read the
  two AppArmor sysctls for the message. Where nothing can be made, enforce ports only.
- 6.4 launch: inject the proxy environment past `[env] pass`; deny the systemd-resolved socket
  (or `unix_sockets`) for allowlisted cans.
- 6.5: the profile approach works as designed, nested exec included.
- 6.6 recipes: supabase's allow list needs `supabase.com`; mcp-remote needs no flag.

## 11. macOS (Phase 12.5, 2026-12-17)

macOS has no network namespaces, and needs none: Seatbelt can allow outbound connections to
one loopback port only (`(remote ip "localhost:PORT")`), so the proxy listens on this machine's
loopback and the cant's profile allows only that port (design/research/MACOS.md §3 for the
spike, ARCHITECTURE.md "macOS: native" for the build). Hosts are enforced on every Mac; there is
no ports-only fallback. Differences from Linux: the listener is reachable by unsandboxed local
programs while the cant runs (accepted by the maintainer); a direct connection to a loopback
host without `--allow-loopback` fails without a hint; libinfo stays reachable for user lookups.

## 12. TCP endpoints (0.0.56, 2026-12-25)

**Why.** Behind the proxy, a program that ignores `HTTPS_PROXY` can't connect at all, and
database drivers all ignore it (libpq/psycopg, mysql-connector, redis-py, MongoDB's driver,
Go's pgx). Phase 19.1's database servers (design/research/PHASE-19.1-TRIAGE.md) needed
`network = true`, which the plan's rules don't allow where an allow list should do.

**Decision (maintainer, 2026-12-25).**
- Every exact allowed name gets an endpoint: the label's names (not wildcards) and the names
  the user adds, except loopback hosts (forwarded as before) and IP addresses (the namespace has
  no route to them; name the host instead). Linux only for now.
- Each name gets its own address on the cant's loopback (127.0.0.2 upward, at most 64 names),
  given by a hosts file of the cant's own. `netjoin` sends the child `ADDR:PORT=NAME` entries
  with the forwarded ports. The child binds each listener inside the namespace and hands it to
  the supervisor, which serves it with `cant_proxy::Proxy::serve_endpoint`. That goes through
  the same `open` as a `CONNECT`: the allow-list check before any lookup, one lookup, the deny
  table, the user's upstream proxy and `NO_PROXY`, the log (`allow TCP name:port ...`).
- The hosts file (`localhost`, the endpoints, then this machine's lines that name none of them)
  is written to a new file in the temporary directory and bound read-only over `/etc/hosts` in
  the child's mount namespace, before Landlock and seccomp. The file is then unlinked. A memfd
  can't be the bind's source: it lives on a mount outside the namespace (EINVAL). Landlock lets
  the program connect to the endpoint ports (its TCP rules are port-only; inside the namespace
  only `lo` exists).
- `allow_env` reads database URLs (their logins accepted, never quoted) and a `{ host, port,
  default }` form. Grants from either are marked `direct`: their client won't use the proxy.
- Where the bind fails (mounts refused), the launch warns and runs without endpoints, unless a
  `direct` grant needs one: then it's refused. On macOS a `direct` grant is refused; other
  allowlisted cants work through the proxy as before.
- Nested cants get no endpoints of their own: they inherit the outer cant's hosts file, but
  Landlock allows only their own ports. They reach their hosts through the proxy.

**Rejected.**
- *Rewriting the env value to `127.0.0.1:PORT`.* It works for most drivers and on macOS too.
  But it breaks TLS checks of the server's name (`sslmode=verify-full`), changes what the
  program sees, and can't cover a label's own list.
- *Endpoints only for env and flag hosts.* That's a smaller change, but programs that ignore
  the proxy (Go without proxy support, raw sockets) would still fail for a label's own names.
- *A hosts file on macOS.* There are no mount namespaces, and lookups go through mDNSResponder,
  which reads the system's `/etc/hosts` and is closed to allowlisted cants. Only 127.0.0.1
  exists on `lo0` without root. A macOS design (an env rewrite, decided explicitly) is left for
  later.


**Plain `http://` (0.0.58, 2026-12-27).** The proxy speaks only `CONNECT`. A client that honours
`HTTP_PROXY` (Python's httpx, requests and urllib3, curl, Go) sends an `http://` request to the
proxy as a plain request with an absolute URL, which the proxy refuses (405), so before 0.0.58
plain HTTP to an allowed host never worked through the proxy; it surfaced with Qdrant's client
against `http://HOST:6333` (19.1 batch C) and affects published cans whose user-named host is
often `http://` (hass-mcp, mcp-searxng, mcp-grafana). Decided (maintainer, 2026-12-27): where a
cant has TCP endpoints, `HTTP_PROXY` and `http_proxy` are removed (`Plan::use_endpoints`), so
the client connects by name to the endpoint, under the same rules. `HTTPS_PROXY` stays. Still
not working, as before: `http://` to a wildcard entry (no endpoint), where mounts are refused
(no endpoints), on macOS (no endpoints yet), and from nested cants (proxy only). Rejected for
now: forwarding absolute-URL requests in `cant-proxy` (works everywhere, but a second HTTP
parsing path in the security boundary: keep-alive, one host per request).

## 9. Sources

Primary sources read during the research (others are cited inline above by name):

- OpenAI Codex `codex-rs/linux-sandbox` (`proxy_routing.rs`, `README.md`), commit 40f961b:
  https://github.com/openai/codex/tree/main/codex-rs/linux-sandbox
- Anthropic sandbox-runtime v0.0.83 (`linux-sandbox-utils.ts`, README):
  https://github.com/anthropic-experimental/sandbox-runtime
- Linux `net/socket.c`, `security/apparmor/lsm.c`: https://github.com/torvalds/linux
- Ubuntu 23.10 user-namespace restriction: https://ubuntu.com/blog/ubuntu-23-10-restricted-unprivileged-user-namespaces
- Ubuntu 24.04 release notes: https://discourse.ubuntu.com/t/ubuntu-24-04-lts-noble-numbat-release-notes/39890
- Understanding AppArmor user namespace restriction: https://discourse.ubuntu.com/t/understanding-apparmor-user-namespace-restriction/58007
- AppArmor profiles (`unprivileged_userns`, `podman`, extras `bwrap-userns-restrict`): https://gitlab.com/apparmor/apparmor/-/tree/master/profiles
- GitHub runner images: https://github.com/actions/runner-images/issues/10443, https://github.com/actions/runner-images/issues/14748
- moby default seccomp profile: https://github.com/moby/profiles/blob/main/seccomp/default.json
- Sandlock: https://github.com/multikernel/sandlock, https://arxiv.org/html/2605.26298
- Stripe smokescreen and its advisories: https://github.com/stripe/smokescreen, CVE-2022-24825, CVE-2022-29188
- Node.js `http.md` (v24.x) and `cli.md`: https://github.com/nodejs/node/tree/main/doc/api
- Go `net/http.ProxyFromEnvironment`: https://pkg.go.dev/net/http#ProxyFromEnvironment
- The pinned recipe sources (github-mcp-server v2.3.0, mcp-grafana v2.4.0, terraform-mcp-server
  v1.4.1, kubernetes-mcp-server v0.1.3, client-go v0.37.1, and the npm/PyPI packages at the
  versions in §5)
