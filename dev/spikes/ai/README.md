# AI spike (Phase 13.1)

Throwaway tooling for [design/AI-CANS.md](../../../design/AI-CANS.md): llama.cpp (CPU only) and a
small GGUF model packed with `cant pack` and run under the current sandbox, with no changes to
`cant`. Not part of `cant` and never shipped. Results are in AI-CANS.md, "13.1 spike results".

Pinned inputs (in `fetch.sh`): llama.cpp `v1.1.1` (commit `1579b025`), built with
`GGML_NATIVE=OFF` and shared libraries with `$ORIGIN` RUNPATHs; `Qwen3-0.6B-Q8_0.gguf` from
`Qwen/Qwen3-0.6B-GGUF` at revision `23749fef` (Apache-2.0, sha256 `9465e63a…`).

```sh
# On Linux (cant-ubuntu, or a CI runner); needs git cmake g++ curl patchelf strace time jq.
dev/spikes/ai/fetch.sh                          # /opt/llama and /opt/models
dev/spikes/ai/run-matrix.sh path/to/cant        # one results block on stdout
```

Manifests:

| File | What it checks |
|---|---|
| `llama.toml` | `llama-completion` with the model inside the can (`$CAN/opt/models/…`), no network, no grants. |
| `llama-arg.toml` | No model in the can; the model is named with `-m` and granted by the powerbox. |
| `llama-bench.toml` | `llama-bench`, model named with `-m` (so packing it skips the slow xz pass over the model). |

"can + grants" runs add `--grant /proc/stat --grant /sys/devices/system/cpu` on the command line
instead of a second 640 MB can. `ttft.py` times the first byte on stdout (the first token, with
`--no-display-prompt`). Results blocks are in `results/`.

`run-matrix.sh` exits 0 even when a check fails, so every check runs; the block says which failed.
Cold-start runs drop the page cache, which needs `sudo`. `.github/workflows/ai-spike.yml` runs the
same on GitHub's amd64 and arm64 runners (manual trigger only).
