# netns spike (Phase 6.1)

Throwaway code for [design/NETWORK-ALLOWLIST.md](../../../design/NETWORK-ALLOWLIST.md) §8: run a
program in a new user + network namespace whose only exit is a filtering HTTP CONNECT proxy.
The listener is created inside the namespace and handed to the proxy over SCM_RIGHTS. Not part
of `cant` and never shipped; its own Cargo workspace keeps it out of the main one. Results are
in NETWORK-ALLOWLIST.md §10.

```sh
cargo build --release                       # on Linux
target/release/netns-spike probe --repeat 200
target/release/netns-spike run --allow example.com,*.github.com:443 --log proxy.log -- curl https://example.com
target/release/netns-spike churn 1000 --parallel 8
target/release/netns-spike abstract
./run-matrix.sh target/release/netns-spike [path/to/cant]   # every check, one results block
```

`run` sets `HTTPS_PROXY`, `HTTP_PROXY` (both cases), `NO_PROXY` and `NODE_USE_ENV_PROXY=1`
(not with `SPIKE_NO_NODE_PROXY` set), then execs the command. The proxy accepts only
`CONNECT host:port` to allowed names (`host`, `host:port`, `*.suffix`; port 443 by default),
resolves once, refuses non-global addresses, and logs one line per decision.
