# 13.3a spike: a true `/proc/self/exe` in cans (Decision C v2)

Results and recommendation: [design/CANS.md, "Decision C v2: spike results"](../../../design/CANS.md).
The prototype is on the branch `spike/exe-launch` (not merged): `cant-launch` execs a can's
program directly when built with `CANT_SPIKE_EXE=mount` (A) or `CANT_SPIKE_EXE=fd` (B).

In the `cant-ubuntu` VM, from a checkout of that branch:

```sh
for m in base mount fd; do
  env $( [ $m = base ] || echo CANT_SPIKE_EXE=$m ) CARGO_TARGET_DIR=$HOME/spike-exe/t-$m \
    cargo build --release -p cantainer
done
```

1. **llama.cpp without a pinned CPU variant:** a `binary` Canfile with
   `llama-b13171-bin-ubuntu-arm64.tar.gz`, `run = "llama-b13171/llama-completion"`,
   `include = ["llama-b13171"]` and the Qwen3 resource (design/PLAN-MCP-CANS.md 13.2b), no
   `[env]`. Then
   `XDG_DATA_HOME=$HOME/spike-exe/data-$m ~/spike-exe/t-$m/release/cant run ./qwen3.can -p "The capital of France is" -n 8 --temp 0 -v`
   and look for `load_backend: loaded CPU backend from`.
2. **B needs the program patched:** `patch_interp.py FILE` rewrites `PT_INTERP` to
   `/proc/self/fd/9`. On an installed can, also re-record that file's `stat` in the can's
   `stamps.json` (spike only: the store rightly refuses a changed file).
3. **`/proc/self/exe` and a bundled helper:** `prog.c` prints its `/proc/self/exe` and, with the
   argument `helper`, `exec`s `helper` next to itself; packed with `cant pack` (`[pack]
   include` and `elf_roots` = its `bin`).
4. **uutils:** a manifest whose entrypoint is Ubuntu 26.04's `/usr/bin/cat`, packed and run on a
   file.
5. **Tests on A:** `CANT_SPIKE_EXE=mount CARGO_TARGET_DIR=… CANT_TEST_REGISTRY=127.0.0.1:5000
   cargo test -p cantainer --test sandbox --test build --test cli` (with `dev/registry.sh start`).
6. **Startup:** 500 runs of `cant run ./exetest.can` for each build, timed with `date +%s%N`.
7. **No user namespaces:** `sudo sysctl user.max_user_namespaces=0` for one run, then restore it.
