# AI in a Can

**Status: 13.1 done 2026-12-13 (assessment below, decisions for the maintainer at its end); the spike's fixes R1-R4 shipped in 0.0.27; 13.2 onward proposed, not built.** This is the brief
for [PLAN-MCP-CANS.md](PLAN-MCP-CANS.md) Phase 13, which turns it into steps. The brief (the
second part of this file) is kept as the maintainer wrote it. The first part is a first reading
of how it meets the code as of 0.0.25. It's to be verified in step 13.1, not relied on.

## First reading against 0.0.25 (to verify in 13.1)

What already fits:

- **A model is a can.** A can is one program, its libraries, its files and a manifest, with a
  per-file content-addressed store and signed OCI distribution. A llama.cpp binary plus a GGUF
  file is the same shape. The binary is `cant build`'s `binary` preset or `cant pack`, and the
  weights are files in the can.
- **The security defaults are already the defaults.** No network unless declared. Files only
  where the manifest or the command line grants them. Protected paths (credentials, SSH keys)
  can't be granted by any manifest. The environment is an allow list. `CANT_REGISTRY_*` is never
  passed. Exec targets are declared.
- **The distribution is there.** It covers signatures checked against a trust policy
  (0.0.24), approval of the rights a can asks for (0.0.25), a pull on first use, and tags
  pinned locally, so later runs don't touch the network (0.0.25). `canx qwen3-0.6b "…"` already
  has the right shape: a short name in `ghcr.io/cantainer`.
- **Pipelines work as for any cant.** stdin, stdout and stderr pass through, the exit status is
  the program's, and `canx` writes only to stderr.

Gaps, as far as a first reading goes:

- **A Canfile has one `url` source** (plus a license file). There is no list of extra pinned
  resources, which is §5 of the brief.
- **Bundle compression.** A can's files ship in per-package bundles, compressed (gzip, or xz
  since format 4). Compressing a GGUF file of several hundred MB with xz costs build and pull
  time for almost no gain. A resource probably needs its own layer, stored uncompressed or with
  a fast codec. That one decision also makes weights reusable across cans and architectures
  (the brief's "independent OCI layers").
- **How installed files are laid out.** A model should be memory-mapped from the store, not
  copied. Whether installing a can copies or hard-links store files decides the disk use and
  the page-cache sharing (also relevant to `cant gc`, 0.0.26).
- **No resource limits.** There is no memory, CPU, thread or time governance today (brief §9).
- **No hardware capabilities.** No device access beyond the runtime's `/dev/null` etc. (brief §8).
- **The seccomp baseline and Landlock rules haven't been tried against a multithreaded
  inference engine**, for example its `/proc` and `/sys` CPU-feature probes and huge pages. A
  spike will show it.

## 13.1 spike results (2026-12-07)

**The spike only.** The rest of 13.1 is still open: the code read, prior art, licensing and ADRs.
llama.cpp `v1.1.1` was built CPU-only with `GGML_NATIVE=OFF` and shared libraries. The model was
Qwen3-0.6B Q8_0 (639,446,688 bytes, Apache-2.0). It was packed with `cant pack` 0.0.25, with no
changes to `cant`, and run against the same binary natively. The tooling and raw results blocks
are in [dev/spikes/ai](../dev/spikes/ai/) (`results/`), and `.github/workflows/ai-spike.yml`
reruns them.

The test machines:
- **GitHub `ubuntu-24.04`:** amd64, Xeon 6975P, 4 vCPU, ext4.
- **GitHub `ubuntu-24.04-arm`:** Neoverse-V3, 4 vCPU, ext4.
- **OrbStack `cant-ubuntu`:** arm64, 26.04, 12 vCPU, btrfs. It is a VM on a Mac, so its "cold"
  runs still hit the host's cache.

### It works, unchanged

- **Output:** `cant run ./llama.can …` worked on the first try on all three machines. Greedy
  output was byte-identical to native for the model inside the can, the model given as a powerbox
  `-m`, and the can with grants.
- **Rights:**
  - An unnamed file (`--grammar-file`, not in `[args]`) fails to open.
  - `-m ~/.ssh/id_ed25519` is refused before launch (exit 125, protected path).
  - Only 2 sockets were attempted, both `AF_UNIX` and both refused (see F5).
- **Install hard-links, and mmap from the store works.** The store object and
  `cans/<digest>/root/opt/models/…gguf` are one inode (2 links, mode 0555), on both ext4 and btrfs.
  The running engine maps the file from there.
- **Page cache is shared between processes.** With two concurrent runs, each process's
  `Pss_File` halves (628 → 314 MB).
- **The model blob is the upstream file.** It is stored raw, and its digest is Hugging Face's
  LFS sha256 (`9465e63a…`).

### What the sandbox costs: nothing measurable once thread counts match

The GitHub arm64 runner is the clean case: native and the can choose the same 4 threads.

| arm64 runner, median of 5 | native | can | can + grants |
|---|---|---|---|
| warm, to exit (`-n 32`) | 1241 ms | 1232 ms | 1234 ms |
| warm, to first token | 668 ms | 672 ms | 669 ms |
| cold (caches dropped), to first token | 1931 ms | 1953 ms | 1959 ms |
| llama-bench pp128 / tg64, tokens/s | 147.7 / 61.5 | 148.2 / 61.9 | 148.6 / 62.0 |
| peak RSS | 1500 MiB | 1500 MiB | 1500 MiB |

`cant`'s own launch costs 1.2 ms on the arm64 runner (`--version`, mean of 50: 2.99 against
4.20 ms) and 1.4 ms on amd64 (3.46 against 4.90 ms). Model loading dominates everything else.
On a cold start it is about 1.3 s of the arm64 runner's 1.9 s to the first token.

### Findings

- **F1. `cant pack` refuses `$ORIGIN/../lib`. This is a bug.**
  - The ELF resolver handles `$ORIGIN/../lib` (`elf.rs` `expand_origin`, tested). But pack
    records the library at `opt/llama/bin/../lib/…` without normalizing it, and the tree
    validation rejects the `..`.
  - The rejection only comes after the whole xz pass, 319 s in.
  - `$ORIGIN/../lib` is the usual layout for CMake installs. The spike put the libraries next to
    the binaries instead (`$ORIGIN`), as llama.cpp's release archives do.
  - Proposed fix: normalize lexically after `$ORIGIN` expansion, and validate the tree before
    compressing.
- **F2. Packing a large model spends minutes on an xz pass whose result is thrown away.**
  - Every non-bundled file goes through xz preset 9. The GGUF compresses by about 2%, so it is
    stored raw.
  - Cost: 319 s (OrbStack), 340 s (arm64 runner) and 467 s (amd64 runner), single-threaded, at
    about 680 MiB peak RSS.
  - The same pack without the model takes 3.4-6.3 s.
  - This is the concrete case for 13.2's resource layer, stored uncompressed. Until then, a cheap
    fix is to compress a sample first and skip files that don't shrink.
- **F3. Landlock hides the CPU topology, so the engine's thread count differs from native.** It
  is sometimes faster and sometimes slower.
  - **What is denied:**
    - `/proc/stat` and `/sys/devices/system/cpu/{online,possible}`: glibc's `get_nprocs` and
      libgomp count CPUs from these.
    - `/sys/devices/system/cpu/cpu0/topology/thread_siblings` and `/proc/cpuinfo`: llama.cpp
      detects physical cores from these.
  - **amd64 runner:** native picks 2 threads (the SMT siblings detected) and the can picks 4.
    The can's generation is faster: 36.4 against 23.0 tokens/s.
  - **OrbStack:** native picks 12 threads and the can picks 5. The can is faster again, at 153
    against 42 tokens/s, because 12 threads oversubscribe that VM.
  - **arm64 runner:** both pick 4.
  - **Controls:**
    - With `-t` set to the can's count, native matches the can on every machine (warm to exit:
      1354 against 1338 ms on amd64, 445 against 437 ms on OrbStack).
    - `--grant /proc/stat --grant /sys/devices/system/cpu` gives back native's choice exactly.
      `/proc/cpuinfo` made no further difference.
  - **The difference is all in the engine's thread choice, not the sandbox.** But a can should
    make the same choice as native. Decided: R4, an allow list of the CPU files
    that carry the count and topology. `/proc/stat` and `/proc/cpuinfo` stay closed. Until R4
    ships, recipes grant `/sys/devices/system/cpu` in `fs.ro`.
- **F4. On arm64, mmap doesn't make the weights shared.**
  - llama.cpp's CPU REPACK copies Q8_0 weights into anonymous memory (about 910 MB per process,
    even with mmap). On amd64 it doesn't (290 MB anonymous with mmap, 908 MB with `-lm none`).
  - So per-process memory on arm64 is about 1.5 GB whether or not the file is shared.
  - That is an engine property, not something for `cant`, but it matters for 13.6's memory
    limits and for any "many concurrent runs" claim.
- **F5. The engine hit no seccomp rule.**
  - **What it did:** `madvise` (`MADV_HUGEPAGE`, `MADV_WILLNEED`, `MADV_GUARD`) and
    `sched_getaffinity` are allowed. It attempted no `perf_event_open`, `io_uring`,
    `sched_setaffinity` or `mbind`. Explicit affinity (`-C`) wasn't tried.
  - **What was refused:** `clone3` returns ENOSYS and glibc falls back to `clone`, as designed.
    `socket(AF_UNIX)` is refused twice: glibc's `getpwuid` tries nscd because `HOME` isn't
    passed, after `/etc/passwd` and `/etc/nsswitch.conf` were denied. Harmless: llama.cpp only
    wanted `~/.config/llama.cpp/config.ini`.
- **F6. `cant run ./x.can` keeps two copies of the model.**
  - The first run copies it into the store and verifies it, which takes 2.6-3.1 s more than a
    later run on the runners (first run 3.8 s against 0.7 s on arm64). The `.can` directory
    keeps its own copy: 630 MB of data dir plus 616 MB of `.can`.
  - A pulled can has no `.can` directory left behind; that is to verify in 13.2.
  - For local cans on the same filesystem, hard-linking raw blobs into the store would avoid the
    copy (proposal).

**Not covered by the spike:** interactive mode and the TTY, signals (Ctrl-C mid-generation), `-C`
affinity, a static build (not needed: the shared build packed fine with `$ORIGIN`), and pulling
from a registry.

### Recommended fixes (R1-R4 built 2026-12-09, for 0.0.27)

These are ordered by value against size. R1-R3 are small, generic and backward compatible. R4 was
decided on 2026-12-09. R5 needs no change to `cant`.

**Built, and measured again with the spike's model in the VM (release build):**
- **R1:** llama.cpp with its libraries in `lib/` and RUNPATH `$ORIGIN/../lib` packs and runs.
- **R2:** the 640 MB GGUF packs in 5 s with 82 MiB peak memory, against 5-8 minutes and about
  680 MiB. A deviation: the samples are eight 256 KiB slices, one from the middle of each eighth.
  The first version sampled start, middle and end, and the GGUF's tokenizer at its start made the
  model look compressible.
- **R3:** `cant run ./x.can` on btrfs added 19 MB to the volume instead of the model's 616 MB, and
  the store's copy of the model shares its extents.
- **R4:** llama.cpp picks 12 of 12 threads inside the can, as native does, without `fs.ro`. The
  CPU grants are runtime grants rather than a new `Origin`, so `CANT_POLICY` keeps its format for
  an older nested `cant`.

The proposals as written before they were built:

- **R1 (F1): normalize library paths in `cant pack`, and validate before compressing.** A bug fix.
  - **Paths:** in `Files::closure` (`crates/cant-pack/src/pack.rs`, the `r.found` loop), replace
    each found library's parent directory with its canonical form before `self.add` and before
    the parent joins `library_path`. Keep the file name, which may be a soname link. Canonical
    (physical) rather than lexical normalization is how the kernel resolves the `..` when the
    loader opens the path: with `bin` a symlink, `bin/../lib` is not `lib`. The result must still
    fall under the staging root or sysroot, as `Files::rel` already requires.
  - **Order:** check every path in `files.map` with the tree's path rules before the loop that
    calls `put_file_compressed`, so a bad path fails in milliseconds and not after the
    compression. This could be a `tree::validate_path` split out of `Tree::validate`.
  - **Tests:** a staged program with RUNPATH `$ORIGIN/../lib` packs, and its `library_path` is
    `opt/x/lib`. A `bin` symlink resolves the way the kernel would. A path whose `..` climbs out
    of the staging root is refused before any blob is written.
- **R2 (F2): don't compress what won't compress.** Generic, with no model-specific code.
  - **Where:** in `put_compressed` (`crates/cant-pack/src/layout.rs`), for files over a threshold
    (say 64 MiB).
  - **How:** first compress a sample (three 1 MiB slices: start, middle and end) at the same
    preset. If the sample stays above the existing 90% bar, store the file raw at once.
  - **Effect:** the 640 MB GGUF packs in seconds instead of 5-8 minutes and about 680 MiB of RSS.
  - **Risk:** a misjudged sample just leaves a compressible file raw. The can is still valid and
    only bigger, and the format doesn't change (raw layers exist today).
  - **Tests:** an incompressible 65 MiB file is stored raw without a full xz pass. A
    compressible one is still compressed. The threshold boundary.
- **R3 (F6): no second full copy when installing a local can.**
  - **Where:** in `install` (`crates/cant-pack/src/install.rs`, the raw-blob `store.put_file`
    branch).
  - **How:** try a reflink (`FICLONE`, `rustix::fs::ioctl_ficlone`, rustix 1.1.6) into the
    store's temporary file, then check the digest as now. Fall back to copying.
  - **Effect:** btrfs and XFS share the blocks copy-on-write; ext4 keeps copying. The hash, about
    2-3 s for 640 MB, stays: it is the verification.
  - **Not a hard link:** the `.can` directory is the user's and writable. A hard link would make
    the store object the same inode, so a later write to the `.can` would change the store.
  - **Tests:** a can on a reflink filesystem (a loop-mounted btrfs image in the sandbox CI job,
    or skipped where unavailable) installs with shared extents (`FIEMAP` or `filefrag`). The
    fallback copies.
- **R4 (F3): an allow list of CPU facts, file by file.** Decided by the maintainer on
  2026-12-09; it replaces the earlier proposal to open all of `/sys/devices/system/cpu`.
  - **Principle:** a cant reads only the system data it needs, and that data is named exactly.
    The real `/proc/stat` and `/proc/cpuinfo` stay closed.
  - **Evidence:** the data glibc and llama.cpp need is already in small sysfs files that hold
    nothing else. glibc counts CPUs from `online` and `possible`, and llama.cpp detects physical
    cores from `cpuN/topology`. With those readable, nothing tries `/proc/stat` (12 of 12
    threads on OrbStack). `online` and `possible` without `topology` give 6 of 12.
  - **The list:** `/sys/devices/system/cpu/{online,possible,present}` and each
    `/sys/devices/system/cpu/cpuN/topology/`, found at launch.
  - **Still closed:** CPU caches, `cpufreq`, `vulnerabilities`, microcode, `/proc/stat` (its
    per-IRQ counts are a known keystroke-timing side channel) and `/proc/cpuinfo` (not needed:
    llama.cpp falls back; it helps fingerprinting).
  - **Why Landlock file rules, not generated files:**
    - Landlock can only allow or deny a file. It can't change what a file holds or show
      another file in its place.
    - Seccomp can't read paths. Serving made-up files would need user notification, so a
      supervisor for every cant and a round trip on every `open`.
    - A mount namespace can put generated files over `/proc` and `/sys`, as LXCFS does, but
      only where unprivileged user namespaces work.
    - The CPU data needs none of that: it already sits in separate files.
  - **When generated files will be needed:** 13.6. A cant limited to 2 GB still reads the
    host's total in `/proc/meminfo`, and a CPU quota doesn't change `online`. Showing the limits
    takes content we write ourselves. The mount namespace route is decided there, with Phase 6's
    probe and fallback.
  - **Limits:** CPUs hot-plugged after launch aren't in the list. The rules are fixed when the
    cant starts.
  - **How:** a `CPU_FACTS` list in `cant-launch` and a new grant origin, so that `--explain`
    shows one line ("CPU count and topology") instead of one line per CPU. A sandbox test
    checks that `nproc` and `getconf _NPROCESSORS_CONF` inside a cant equal the host's, and
    that `/proc/stat`, `/proc/cpuinfo` and `cpu0/cache` stay refused.
  - **Without R4** (cants on 0.0.26 and earlier): recipes add
    `fs.ro = ["/sys/devices/system/cpu"]` themselves (see below).
- **R5 (F4, F5): no change to `cant`.**
  - F4 goes into 13.6: memory limits must count the engine's anonymous copy of the weights, which
    is about the model's size on arm64.
  - F5 is documented in the recipe notes: the `AF_UNIX`/`/etc/passwd` refusals are harmless, and
    granting `/etc/passwd` or passing `HOME` isn't needed.

### Packing a model today (recommendation, until 13.2)

The recommendation is one can per engine and model, made with `cant pack` from a staged
directory. Use `cant build` once 13.2 lets a Canfile list pinned resources; until then a Canfile
can't fetch both the engine and the model.

1. **Build the engine for portability, without a downloader.**
   - **CMake flags:** `GGML_NATIVE=OFF`, so the can runs on any CPU of the architecture, and
     `LLAMA_OPENSSL=OFF` (no `-hf` downloads). Build only the tools the can runs.
   - **CPU-variant backends:** don't use `GGML_BACKEND_DL`/`GGML_CPU_ALL_VARIANTS` yet. They load
     backends relative to the executable, and in a can `/proc/self/exe` is the loader. That is
     untested.
2. **Lay the libraries out with `$ORIGIN`.** Until R1, put them next to the binaries with
   RUNPATH `$ORIGIN` (`patchelf --set-rpath '$ORIGIN'`), as llama.cpp's own release archives do.
   A static build also works.
3. **Pin the model by digest and put it inside the can.**
   - **Fetch:** download a specific revision and check its sha256 before staging, then
     `[pack] include` it. Include its license file too.
   - **Locate it:** point the engine at `$CAN/...` in `entrypoint.args`.
   - **Why inside:** the can is then complete and signed, runs offline after one pull, and the
     user can't swap the weights by accident.
   - **What it costs:** nothing in duplication. The GGUF is stored raw, so its layer is the file
     itself, named by its sha256. The same model in another can, version or architecture is the
     same blob, pulled and stored once. That is most of 13.2's "own layer" already, for
     incompressible files.
   - **Until R2:** expect `cant pack` to spend minutes on the model.
4. **Grant nothing but CPU facts.** No `network`, no `exec`, no `[env] pass`, and
   `fs.ro = ["/sys/devices/system/cpu"]` only for `cant` 0.0.26 and older (R4 grants it from 0.0.27).
   - **`[args.options]`:** declare value options as `"value"`. Declare file options the engine
     reads (`-f`, `--file`, `--grammar-file`) as `"r"`, so naming a file grants exactly that
     file.
   - **Don't declare:** output options that write (`--prompt-cache`, `-o`) unless the can
     needs them, and then as `"rw"`.
5. **Ship an engine can with no model for "bring your own model".** It is small and quick to pack,
   and `-m` is declared `"r"` (`llama-arg.toml` in the spike). It complements the model cans; it
   doesn't replace them. Its weights are whatever file the user names, unsigned by us.
6. **Pack once per architecture**, and merge with `cant merge`; the model blob is shared between
   them. Check that native and can output are identical for a fixed seed (`run-matrix.sh`'s
   correctness check) before publishing.

A model can's manifest, as the spike used it (plus the CPU grant):

```toml
manifest_version = 2
name = "qwen3-0.6b"
version = "1.1.1-q8_0"
description = "Qwen3 0.6B (Q8_0) on llama.cpp, CPU"

[entrypoint]
path = "/opt/llama/bin/llama-completion"          # staged; libraries beside it, RUNPATH $ORIGIN
args = ["-m", "$CAN/opt/models/Qwen3-0.6B-Q8_0.gguf", "-no-cnv", "--no-display-prompt"]

[args.options]
"-p" = "value"
"-n" = "value"
"-c" = "value"
"-t" = "value"
"--temp" = "value"
"--seed" = "value"
"-f" = "r"
"--file" = "r"

[capabilities]
network = false
fs.ro = ["/sys/devices/system/cpu"]               # cant <= 0.0.26 only (R4); native's thread count

[pack]
include = ["/opt/models/Qwen3-0.6B-Q8_0.gguf", "/opt/models/LICENSE"]
```

## 13.1 assessment (2026-12-13, against 0.0.33)

The rest of 13.1, after the spike and R1-R4: the first reading checked against the code, the
numbers on a current release, an upstream-engine experiment, licensing, prior art, the proposal
for 13.2-13.3 with acceptance criteria, and the decisions left to the maintainer. Sources are
named where they're used; pages were read on 2026-12-13.

### The first reading, checked against the code

| Claim (first reading, 0.0.25) | In 0.0.33 |
|---|---|
| A model is a can: program, libraries, files, manifest; per-file store; signed OCI distribution | Holds. The spike packed one with no change to `cant`. |
| Security defaults: no network, files only where granted, protected paths, environment allow list, `CANT_REGISTRY_*` withheld, exec declared | Holds. The spike's denials (unnamed file, `~/.ssh` as `-m`, sockets) are in "It works, unchanged". |
| Distribution: signatures, approval, pull on first use, pinned tags, offline later runs | Holds, and since 2026-12-13 the official cans are public (10.3e). |
| A Canfile has one `url` source (plus a license file) | Still true: `Source` is `Npm`, `Pypi` or `Url` (`build/canfile.rs`). A Canfile can't fetch an engine **and** a model. **This is 13.2's gap.** |
| Compressing a GGUF costs build and pull time for nothing | Fixed by R2 (0.0.27): files over 64 MiB that don't compress are stored as they are. A raw file is its own layer (`application/vnd.cantainer.can.file.v1`), named by the file's sha256: the same model in two cans, versions or architectures is one blob. |
| Install should map, not copy | Holds: install hard-links store objects (`install.rs`), `FICLONE` for local cans (R3). |
| No resource limits | Still true: no `setrlimit` or cgroup code anywhere (13.6). |
| No hardware capabilities | Still true: the devices a cant may open are `/dev/null`, `zero`, `full`, `random`, `urandom`, `tty` (13.7). |
| The sandbox untried against an inference engine | Tried: F5, no seccomp rule hit; F3 fixed by R4. |

### Numbers on 0.0.33

The spike's matrix again (`ai-spike.yml`, run 49113236486), with `cant` 0.0.33 on GitHub's
runners: same llama.cpp (v1.1.1, `1579b02`), same model, median of 5 runs, 4 vCPUs. Raw results:
`dev/spikes/ai/results/*-0.0.33.txt`.

| | amd64 native | amd64 can | arm64 native | arm64 can |
|---|---|---|---|---|
| threads chosen | 2 of 4 | 2 of 4 | 4 of 4 | 4 of 4 |
| cold, to first token (ms) | 784 | 838 (+7%) | 1970 | 1981 (+1%) |
| warm, to first token (ms) | 495 | 505 (+2%) | 698 | 696 |
| warm, to exit, `-n 32` (ms) | 1812 | 1811 | 1273 | 1238 |
| prompt, pp128 (tokens/s) | 157.6 | 159.7 | 148.4 | 148.3 |
| generation, tg64 (tokens/s) | 24.3 | 24.3 | 61.9 | 58.8 (-5%) |
| peak RSS (MiB) | 901 | 900 | 1500 | 1500 |
| first run: install + run (ms) | | 3732 | | 4618 |
| second run (ms) | | 554 | | 769 |
| `cant` itself (`--version`, ms) | 3.54 | 5.14 | 3.27 | 4.62 |

- **R4 shows:** on amd64 the can now picks native's 2 threads (it picked 4 on 0.0.25, F3).
- **Packing** takes 7-9 s (5-8 minutes on 0.0.25, R2); the model blob is the upstream file.
- **Correctness and rights** as before: greedy output byte-identical to native for every
  variant, the unnamed file and `~/.ssh` refused, 2 `AF_UNIX` sockets refused (F5).
- **Unfavorable, reported as measured:** the can's cold first token is 54 ms (7%) slower on
  amd64, and its generation is 5% slower in arm64's llama-bench, while its warm run to exit is
  3% faster on the same runner. Single runs on shared runners; 13.4 repeats them with more runs
  before any of these is called a cost or noise. `cant`'s own launch is 1.4-1.6 ms.

### F7. An upstream llama.cpp archive in a can loads no CPU backend

**Resolved for 0.0.35 (13.3a, 2026-12-14):** cans now start their program itself where user
namespaces work, so ggml finds its variants next to the program and picks the best one, as
natively (spike: `armv8.2_2` on the VM, same output as native). Decision 5's pin isn't needed;
13.3's recipe set `own_exe = true`. **And for the loader launch (13.3b, 0.0.36):** the CPU
variants are also placed beside the can's loader (`beside_loader`), which is `/proc/self/exe`
there, so the can runs in Docker and without user namespaces too, with ggml's own choice of
variant (VM: identical output to native in all three). The text below is the finding as it was.

llama.cpp publishes CPU builds for Ubuntu on x64 and arm64 with every build tag
(`llama-b13171-bin-ubuntu-{x64,arm64}.tar.gz`, 24 and 19 MB, GitHub's asset digests but no
checksum file). They would let 13.3 use the `binary` preset instead of building llama.cpp, but
they are built with run-time loadable backends: `llama-completion` links `libggml`, and the CPU
code is in variants (`libggml-cpu-armv8.0_1.so` … `armv9.2_2.so` on arm64), of which ggml loads
the best one the CPU supports.

- **In a can it loads none** ("no backends are loaded"). ggml looks for variants in a
  compile-time `GGML_BACKEND_DIR`, the executable's directory and the current directory
  (`ggml/src/ggml-backend-reg.cpp` at b13171). The executable's directory comes from
  `/proc/self/exe`, which in a can is the loader (`$CAN/lib`, CANS.md Decision C), so the
  variants next to the program aren't found. Packing worked (27 files, 676 MB, 7 s).
- **`GGML_BACKEND_PATH` works around it** (`[env] set`, with `$CAN`): it loads the one file it
  names. The output was then byte-identical to native. But it pins one variant, and a variant
  the CPU lacks loads nothing (`armv8.6_2` on the VM), so a portable can must pin a low one.
- **What pinning costs**, llama-bench (`-p 128 -n 64 -r 3 -t 6`) on the OrbStack VM (Neoverse
  class, has `asimddp`, `i8mm`, `bf16`), each variant alone:

  | CPU variant | prompt, tokens/s | generation, tokens/s |
  |---|---|---|
  | automatic (native) | 1298 | 155 |
  | `armv8.0_1` (any arm64) | 637 | 153 |
  | `armv8.2_1` | 1260 | 159 |
  | `armv8.2_2` | 1309 | 155 |

  The most portable variant halves prompt processing; generation (memory-bound) doesn't care.
- **Ways out**, for the maintainer (decision 5 below):
  1. Build llama.cpp ourselves without loadable backends (`GGML_NATIVE=OFF`, as the spike did).
     Portable, but it's a baseline build too, and `cant build` doesn't compile: the cans CI
     would need a build step outside the recipe, which breaks "a recipe pins upstream sources".
  2. Upstream archive with a pinned variant per architecture (which CPUs `armv8.2_1` needs is
     to read from ggml's variant scores in 13.3; the Raspberry Pi 4, an Armv8.0 core, would be
     left out). No change anywhere,
     at most the prompt-speed cost above on CPUs below or above the pin.
  3. Ask upstream for a run-time search directory (an environment variable next to
     `GGML_BACKEND_PATH`): small, and useful to every relocating packager (Nix, Flatpak). Needs
     the maintainer's OK before any external issue or PR.
  4. Fix Decision C in `cant` (the program, not the loader, as `/proc/self/exe`): planned as
     "v2, with mount namespaces"; only where user namespaces work, so not a complete answer.

### Licensing (verified 2026-12-13)

- **Qwen3-0.6B and `Qwen/Qwen3-0.6B-GGUF`:** Apache-2.0 in both model cards, with the standard
  license text in the repository (`Copyright 2024 Alibaba Cloud`), no added terms, and no NOTICE
  file in the GGUF repository. The GGUF repository has one file, `Qwen3-0.6B-Q8_0.gguf` (639 MB);
  other quantizations are in third-party repositories, so Q8_0 is the official choice.
  Redistribution obligations: ship the license text, keep notices.
- **llama.cpp:** MIT (`The ggml authors`). What it vendors is permissive: `nlohmann/json` MIT,
  `cpp-httplib` MIT, `wuffs` MIT and Apache-2.0, `miniaudio` public domain or MIT-0,
  `sheredom/subprocess.h` Unlicense, the hash code BSD-2-Clause (xxhash). Nothing copyleft, so
  `cant push`'s source check has nothing to ask; the recipe ships `LICENSE` and sets `spdx = "MIT"`.
- Not legal advice: the maintainer decides (as in 10.3).

### Prior art (read 2026-12-13)

| | What it is | Isolation of the inference process | Model packaging | Signing | Daemon |
|---|---|---|---|---|---|
| **llamafile** (mozilla-ai, 0.10.7, Apache-2.0) | llama.cpp + Cosmopolitan in one executable, weights embedded or external | Self-imposed `pledge()` (seccomp) on by default; `unveil()` (Landlock) opt-in (`--confine-reads`); skipped with GPU backends and in the default combined mode | GGUF in the file, or downloaded (`-hf`) before the sandbox starts | None documented | No (optional `--server`) |
| **Ollama** (0.40.22, MIT) | Model runner with its own library | None documented | Its own registry | Not documented | Yes (REST server) |
| **Docker Model Runner** | Docker's model runner, llama.cpp, vLLM, Diffusers | A container on Linux; the API is unauthenticated | OCI artifact: config `application/vnd.docker.ai.model.config.v0.1+json`, one raw uncompressed file per layer (`application/vnd.docker.ai.gguf.v3`, `…ai.license`) | Not mentioned | Yes |
| **CNCF ModelPack** (spec, Apache-2.0) | Vendor-neutral OCI artifact spec for models | n/a (a format) | `artifactType` `application/vnd.cncf.model.manifest.v1+json`; weights `…weight.v1.raw` (recommended uncompressed), `.tar`, `.tar+gzip`, `.tar+zstd`; docs, code, datasets | Not in the spec | n/a |
| **KitOps** (CNCF, Apache-2.0) | ModelKits: model, data, code, docs as one OCI artifact, `Kitfile` | n/a (packaging) | Its own media types, ModelPack with `--use-model-pack` | cosign, keyless or key; attestations | No |
| **RamaLama** (0.26.0, MIT) | Runs models in rootless Podman/Docker containers with llama.cpp images | Container: model mounted read-only, `--network=none` for `run`, capabilities dropped | Transports: Ollama, Hugging Face, OCI images | Not documented | No (container engine) |
| **LocalAI** (5.0.0, MIT) | OpenAI-compatible server, backends as images | None documented for inference | Gallery, `huggingface://`, `ollama://`, `oci://` | Release checksums; "signed OCI galleries" | Yes |
| **ONNX Runtime** (1.32.0, MIT), **BentoML** (1.4.40, Apache-2.0) | An inference library; a serving framework | n/a | n/a | n/a | BentoML serves |

What this means for 13.2-13.3:
- **Already done elsewhere, not to redo:** the engines (llama.cpp), the weight format (GGUF), OCI
  as transport for models (Docker, ModelPack, KitOps), cosign for artifacts (KitOps).
- **Closest prior art for "a model as an executable":** llamafile. The difference: llamafile's
  sandbox is the program restricting itself (off with GPUs and in its default mode, reads open
  unless asked), and a llamafile from an untrusted source isn't verified by anything. A can is
  confined by a launcher that the program can't skip, with rights shown and approved before the
  first run, and signed. RamaLama gets network-off and read-only weights from containers, with
  a container engine.
- **Not claimed:** that kernel-confined model execution, or OCI-distributed models, are new.
  What Cantainer adds is the combination: one artifact for the engine, weights and rights;
  rights declared in a label and approved; per-file grants from the command line; no daemon
  and no container engine; the same mechanism as the MCP and CLI cans.
- **Interoperability, for free:** a raw layer's digest is the file's sha256 in all three
  formats (Docker's and ModelPack's raw layers, a can's raw file). The same GGUF is the same
  blob, so a registry can mount it across repositories instead of storing it twice, and the
  can's SBOM can name the upstream file by that digest. **Not proposed:** emitting Docker's or
  ModelPack's media types for a can, or reading their artifacts as cans; a model can is a can.
  Possible later: a 13.2 resource whose source is an OCI blob (`oci://REF@sha256:…`) instead
  of a URL.

### Proposal for 13.2-13.3

**13.2, resources in Canfiles (generic).** A recipe lists extra pinned files next to its one
source:

```toml
[[build.resources]]
url = "https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/23749fef…/Qwen3-0.6B-Q8_0.gguf"
sha256 = "9465e63a…"                 # required; the build refuses anything else
path = "models/Qwen3-0.6B-Q8_0.gguf"  # under the can's app directory
spdx = "Apache-2.0"                   # for the SBOM
license = "https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/23749fef…/LICENSE"
```

- Fetched at `--lock` and build time with the existing verified downloader and cache; pinned in
  `[lock.resources]`; in the SBOM with its URL, digest and license. The same file for every
  architecture unless `url` has `{arch}`.
- **No new layer kind and no format change:** R2 already stores an incompressible file raw as
  its own layer, named by its sha256. A small compressible resource goes into a bundle as now.
- Any preset, not only `binary`; nothing AI-specific (dictionaries, fonts and datasets are the
  same case).

**13.3, the first AI can.** A `binary` recipe: llama.cpp's upstream Ubuntu archive per
architecture, `llama-completion` (or `llama-cli` if its interactive mode works cleanly under the
sandbox), plus the Q8_0 GGUF and its license as resources; the CPU backend according to
decision 5.

**Acceptance criteria.**
- 13.2: a Canfile with two resources locks, builds and rebuilds to the same digest on Ubuntu and
  Fedora; a wrong `sha256` fails the build naming the resource; the resource appears in the SBOM
  with its license; the model blob is shared between the amd64 and arm64 builds after `cant merge`
  (one blob in the index) and between two cans that use it (one pull).
- 13.3, in the cans CI on amd64 and arm64:
  - Greedy output (`--temp 0`, fixed seed) equals the same engine's native output.
  - Prompt from `-p` and from a file granted with `-f`; output streamed to stdout; exit 0, a
    non-zero exit for a missing model option, 130 for SIGINT mid-generation.
  - Denied: a network connection, an unnamed file (`--grammar-file` not in `[args]`),
    `-m ~/.ssh/id_ed25519` (refused before launch), an environment variable not passed.
  - A second run with the network off works (pinned, pulled once).
  - Overhead against native, same thread count, warm: time to first token within 5% and
    generation tokens/s within 5% (the spike's arm64 numbers were within 1%); with decision 5's
    option 2, prompt tokens/s reported against native's automatic variant, not hidden.
  - The can is signed, its SBOM lists llama.cpp (MIT), the model (Apache-2.0) and the Debian
    libraries, and `cant push`'s source check passes.

### ADRs

Two records go into ARCHITECTURE.md when their steps are built, not before: "Resources in
Canfiles" (13.2, as proposed above) and the CPU-backend choice (13.3, decision 5). The one
architectural decision already made, "a model is a can", is recorded now (ARCHITECTURE.md, "AI
in a can: a model is a can").

### Decisions for the maintainer

Tracked in the project under 13.1 (#38): findings F1-F7 are #113-#119, these decisions #120-#124,
the upstream request #108; the planned steps' issues (13.2 #39, 13.3 cantainer/cans#14, 13.4 #40,
13.6 #42) carry the proposal and acceptance criteria above.

**All five approved by the maintainer on 2026-12-13, as recommended.**

The four from the plan, with a recommendation each, and one new:

1. **Order relative to Phases 7, 8 and 12.** Recommended: 13.2 and 13.3 next (small, and they
   give the README its demo), then 7 (reports), then 12; 8 when someone needs it.
2. **The first model and quantization.** Recommended: Qwen3-0.6B Q8_0 from `Qwen/Qwen3-0.6B-GGUF`,
   Apache-2.0, the only quantization Qwen publishes there (639 MB; about 1.5 GB resident on
   arm64, F4).
3. **A new layer kind for resources?** Recommended: no; resources are files, raw when they don't
   compress (R2), so no can format change.
4. **Short names like `summarize`:** recommended: arguments to one model can at first
   (`canx qwen3-0.6b -f prompt.txt`); cans of their own (a model plus a prompt template) only
   when one proves worth a name, since each is a separate signed artifact to keep current.
5. **(new) The CPU backend** (F7): recommended option 2 now (upstream archive, `armv8.2_1` on
   arm64 and the corresponding x64 variant, chosen by measurement in 13.3), and option 3 (an
   upstream request) in parallel, with your OK; option 4 stays Decision C's v2.

## The brief (maintainer, 2026-12-07)

### 1. Strategic vision

Cantainer is evolving beyond secure, portable executable packaging toward a unified execution
and distribution layer for AI-native software.

The next major phase is **AI in a Can**.

An AI model should be distributable and executable just like any other Unix utility. Its model
weights, inference engine, dependencies, configuration, provenance and security permissions
should form a self-contained, versioned, verifiable executable artifact.

An AI model should not necessarily require:

- A dedicated inference daemon.
- Docker or a separate container engine.
- A Python environment.
- A centralized model management service.
- An external API.
- Unrestricted access to the host system.
- Manual installation of inference dependencies.

The ultimate vision is an ecosystem in which AI models, MCP servers, autonomous agents and
traditional CLI tools are all distributed as Cans and executed under a consistent security and
permission model.

**AI models should become composable, capability-constrained Unix primitives.**

### 2. Existing architecture

Before making changes, thoroughly analyze the current state of:

- https://github.com/cantainer/cantainer
- https://github.com/cantainer/cans

Review the actual implementation, documentation, specifications, recent releases, build
pipelines and security architecture.

Pay particular attention to:

- Canfile specification.
- Can building and publishing.
- OCI artifact structure.
- Artifact storage, caching and deduplication.
- Runtime isolation.
- Landlock and seccomp policies.
- Permission manifests.
- Native executable loading.
- Architecture-specific artifacts.
- Existing MCP server implementations.
- CLI and execution interfaces.
- Integrity verification, signing and provenance.

Do not assume that previously documented functionality accurately reflects the current
implementation.

Build on the existing architecture. Avoid introducing parallel mechanisms where existing ones
can be extended.

### 3. Target developer experience

The following examples illustrate the desired experience. Adapt the syntax to the actual
Cantainer CLI conventions.

General-purpose local inference:

```bash
canx qwen3-0.6b "Explain quantum entanglement"
```

AI as a Unix pipeline component:

```bash
cat document.txt | canx summarize
git diff | canx code-review
cat message.txt | canx translate-hebrew
```

Specialized AI capabilities:

```bash
canx whisper recording.wav
canx embed document.txt
canx ocr image.png
```

Interactive inference:

```bash
canx qwen3-0.6b --interactive
```

The initial download may require network connectivity, but subsequent execution should be
capable of operating entirely offline.

The inference process itself should not require network permissions.

Support conventional Unix behavior:

- Standard input.
- Standard output.
- Standard error.
- Streaming output where appropriate.
- Meaningful exit codes.
- Signal handling.
- Machine-readable output where appropriate.
- Composition with other CLI tools and Cans.

Do not introduce AI-specific CLI commands unless they are genuinely necessary.

### 4. Architectural principles

#### 4.1. An AI model is a Can

An AI Can may contain:

- A native inference executable.
- Model weights.
- Tokenizer and model configuration.
- Required runtime libraries.
- Prompt templates.
- An executable entry point.
- A permission manifest.
- SBOM and provenance information.
- Model and runtime licensing information.

An AI Can should remain a regular Can, not a separate artifact category or execution subsystem.

The Cantainer runtime should remain agnostic to whether it is executing a language model, an MCP
server, a compiler or a conventional Unix utility.

#### 4.2. Immutable and reproducible distribution

Model weights and inference engines must be pinned to immutable versions or content digests.

Where applicable, use:

- Cryptographic content verification.
- OCI content-addressed storage.
- Artifact signing.
- Build provenance.
- Model licensing metadata.
- Upstream model identification.
- Dependency SBOMs.

A published Can should identify the exact model and inference engine it contains.

Never silently download or replace model weights at execution time.

#### 4.3. Security by default

AI inference is a particularly valuable use case for Cantainer's security architecture.

By default, a local inference Can should have:

- No network access.
- No access to unrelated host files.
- No access to credentials.
- No access to SSH keys.
- No access to host environment secrets.
- No unnecessary writable filesystem access.
- No ability to invoke arbitrary host executables.

Explicitly authorized input files and output destinations should remain accessible according to
the existing permission model.

Treat model weights, inference engines and model-generated content as potentially untrusted.

Investigate the security implications of malicious model artifacts, parser vulnerabilities,
prompt injection and tool invocation.

Distinguish runtime isolation from AI behavioral safety. Sandboxing limits what a compromised or
manipulated process can access; it does not make model-generated content trustworthy.

#### 4.4. No mandatory daemon

Preserve Cantainer's executable-first architecture.

The default execution model should be:

1. Resolve the artifact.
2. Retrieve it if necessary.
3. Verify its integrity.
4. Establish the sandbox.
5. Execute the inference process.
6. Return the result.
7. Terminate.

Persistent inference sessions and model servers may be supported in the future, but they must
not become mandatory architectural dependencies.

#### 4.5. Native performance

AI workloads are computationally intensive.

Cantainer should introduce minimal overhead compared with executing the same inference engine
directly on the host.

Investigate:

- Memory-mapped model loading.
- Multithreaded inference.
- SIMD instruction support.
- CPU-specific optimizations.
- OS page caching.
- Model initialization overhead.
- Efficient artifact retrieval and extraction.
- Avoidance of redundant model copies.

Do not sacrifice security guarantees for performance without explicitly documenting the
trade-off.

### 5. Generic resource packaging

AI models expose a general requirement that extends beyond AI: executable packages frequently
require large, immutable external resources.

Examples include:

- Model weights.
- Dictionaries.
- Fonts.
- Geospatial datasets.
- Static databases.
- Language resources.
- Compiler toolchains.

Evaluate whether the existing Canfile specification already supports this sufficiently.

If not, design a generic mechanism for packaging additional immutable resources.

Illustrative syntax only:

```toml
[[build.resources]]
name = "model"
url = "https://example.org/model.gguf"
path = "models/model.gguf"
sha256 = "..."
```

Requirements:

- Multiple resources per Can.
- Mandatory integrity verification for remote immutable resources.
- Deterministic destination paths.
- Build-time retrieval.
- Build caching.
- Support for large files.
- Clear failure behavior.
- Backward compatibility.
- No AI-specific fields unless unavoidable.

Investigate whether model weights can occupy independent OCI layers, enabling weight reuse
across multiple inference engines, Can versions and target architectures.

Prefer compatibility with existing OCI tooling over proprietary artifact formats.

Evaluate CNCF ModelPack and Docker Model Runner for potential interoperability, but do not
introduce unnecessary dependencies on either.

### 6. First proof of concept

Implement the first AI Can in `cantainer/cans`.

Suggested initial configuration:

| Component | Selection |
|---|---|
| Model | Qwen3 0.6B |
| Model format | Quantized GGUF |
| Inference engine | llama.cpp |
| Execution | Native CPU inference |
| Architectures | Linux amd64 and arm64 |
| Network access | Denied during inference |
| Distribution | Existing Cantainer OCI infrastructure |
| License | Verify redistribution rights before publishing |

Select an appropriate quantization variant that balances download size, memory consumption and
inference quality.

Use pinned, verified upstream sources.

The first implementation must demonstrate:

- Building and publishing an AI Can using the existing infrastructure.
- Running local inference without Python or Docker.
- Running inference without network access.
- Passing prompts through arguments and standard input.
- Streaming generated output.
- Interactive inference, if supported cleanly.
- Enforcing filesystem permissions.
- Executing on supported architectures.
- Reusing locally cached artifacts.
- Correct signal and exit-code handling.

Do not modify the core runtime unnecessarily. Identify the minimum generic improvements needed
to make this implementation possible.

### 7. Expand beyond language models

The long-term objective is not to create another LLM runner.

Cantainer should become a general distribution and execution platform for AI capabilities.

Evaluate subsequent reference implementations:

| Can | Capability |
|---|---|
| whisper | Offline speech recognition |
| embed | Text embeddings |
| rerank | Semantic ranking |
| ocr | Optical character recognition |
| translate | Offline machine translation |
| summarize | Text summarization |
| code-review | Local code analysis |
| vision | Image understanding |
| tts | Text-to-speech |
| image-generation | Local image generation |

Prioritize small, specialized models that naturally behave like Unix utilities.

Each implementation should validate a different aspect of the generic Cantainer architecture
rather than introducing special-purpose runtime functionality.

### 8. GPU and hardware acceleration

Design for future hardware acceleration, but do not make GPU support a prerequisite for the
first release.

Investigate:

- NVIDIA CUDA.
- AMD ROCm.
- Vulkan.
- Intel acceleration.
- Linux GPU device access.
- Host driver compatibility.
- Device permissions.
- GPU-related ioctl restrictions.
- Hardware capability discovery.
- CPU fallback.

Consider a generic hardware capability model rather than an AI-specific GPU permission.

Illustrative syntax only:

```toml
[capabilities.hardware]
gpu = ["compute"]
```

GPU access must be explicitly authorized.

Never implement GPU acceleration by granting unrestricted access to host devices or disabling
sandbox protections.

Document limitations of GPU isolation and the security implications of sharing host drivers.

### 9. Resource governance

AI workloads introduce a need for more explicit resource management.

Evaluate generic runtime controls for:

- Maximum memory.
- CPU allocation.
- Thread limits.
- Execution time.
- Temporary storage.
- Process limits.
- GPU memory, where technically enforceable.

Investigate appropriate Linux mechanisms, including cgroups and resource limits.

These controls should benefit all Cans, not exclusively AI workloads.

Do not promise resource enforcement that the underlying operating system cannot reliably
provide.

### 10. Integration with the AI agent ecosystem

The broader architectural vision is:

```text
                   AI Agent
                       |
           +-----------+-----------+
           |           |           |
        AI Models   MCP Servers  CLI Tools
           |           |           |
          Cans        Cans        Cans
           |           |           |
     +-----------------------------------+
     |             Cantainer             |
     |                                   |
     | Distribution                      |
     | Integrity and provenance          |
     | Capability-based permissions      |
     | Execution and isolation           |
     | Resource governance               |
     +-----------------------------------+
     |            Linux Kernel           |
     +-----------------------------------+
```

An agent should be able to invoke a local model, communicate with an MCP server and execute
conventional tools through a consistent Cantainer security architecture.

Investigate how existing and future Cantainer capabilities could support:

- Permission delegation.
- Explicit data sharing between Cans.
- Agent-controlled tool execution.
- Local inference.
- Sandboxed RAG pipelines.
- Specialized AI model composition.
- Human authorization for sensitive capabilities.
- Auditable execution chains.

Do not allow model-generated instructions to implicitly authorize additional capabilities.

The model must not be able to grant itself permissions or bypass authorization boundaries.

### 11. Competitive positioning

Research and compare relevant existing technologies:

- Ollama.
- llama.cpp.
- Hugging Face.
- Docker Model Runner.
- CNCF ModelPack.
- LocalAI.
- BentoML.
- ONNX Runtime.
- Existing sandboxed AI execution systems.
- OCI-based model distribution mechanisms.

Identify opportunities for interoperability and reuse.

Cantainer should not attempt to compete primarily as an inference engine or model-serving
platform.

Its differentiation should be:

- Executable-level AI packaging.
- Native Linux execution.
- Unix composability.
- Explicit capability-based permissions.
- Kernel-enforced isolation.
- Immutable, verifiable distribution.
- No mandatory daemon.
- A unified ecosystem for AI models, MCP servers and traditional tools.

Avoid unsupported novelty claims. Clearly distinguish existing prior art from Cantainer's
proposed architectural contribution.

### 12. Implementation roadmap

Phase 1, architecture and feasibility:

- Analyze both repositories.
- Identify existing capabilities and gaps.
- Research relevant prior art.
- Evaluate security and performance implications.
- Produce an architecture decision record.
- Define measurable acceptance criteria.

Phase 2, the first AI Can:

- Implement a CPU-based Qwen Can.
- Reuse the existing build and publishing infrastructure.
- Implement only necessary generic packaging improvements.
- Add integration tests.
- Validate offline execution and sandbox enforcement.

Phase 3, the AI utility ecosystem:

- Add speech recognition.
- Add embedding generation.
- Add OCR or translation.
- Demonstrate Unix pipelines.
- Demonstrate integration with existing MCP Cans.

Phase 4, performance and scale:

- Optimize large artifact handling.
- Improve model layer reuse.
- Benchmark inference performance.
- Investigate persistent inference sessions.
- Introduce generic resource governance where justified.

Phase 5, hardware acceleration:

- Introduce explicit hardware capabilities.
- Add supported GPU backends.
- Establish a GPU security model.
- Validate host compatibility and CPU fallback.

Phase 6, the AI-native execution ecosystem:

- Demonstrate agents consuming AI, MCP and CLI Cans.
- Establish secure composition and permission delegation.
- Develop reference AI workflows.
- Position Cantainer as an execution infrastructure layer for AI-native software.

### 13. Testing and benchmarking

Compare native execution of the inference engine against execution through Cantainer using
identical models, parameters and hardware.

Measure:

- Cold-start latency.
- Warm-start latency.
- Time to first token.
- Tokens per second.
- Peak resident memory.
- Artifact download size.
- Extracted storage size.
- Cache reuse.
- Repeated invocation overhead.
- Sandbox initialization overhead.

Separate model-loading overhead from Cantainer-specific overhead.

Add security regression tests covering denied network access, unauthorized filesystem access,
environment leakage and privilege escalation boundaries.

Publish actual measured results, including unfavorable findings. Do not fabricate benchmarks.

### 14. Engineering constraints

- Preserve backward compatibility.
- Preserve Cantainer's core Unix philosophy.
- Keep the core runtime model-agnostic.
- Prefer Rust and native executables where appropriate.
- Reuse established inference engines.
- Avoid reinventing existing model formats.
- Avoid mandatory external services.
- Avoid introducing Python into the core runtime.
- Avoid unnecessary architectural complexity.
- Do not weaken existing security guarantees.
- Keep changes within the existing Cantainer repositories.
- Do not create a separate AI-specific repository or product.
- Do not expand the initial proof of concept into a full inference platform.

### 15. Expected deliverables

1. A technical assessment of the current repositories.
2. A prior-art and competitive landscape analysis.
3. A documented architectural proposal.
4. Architecture decision records for significant changes.
5. A prioritized implementation roadmap.
6. Required generic Canfile and build-system improvements, if any.
7. A working reference AI Can.
8. Automated tests.
9. Security validation.
10. Reproducible performance benchmarks.
11. CI/CD integration.
12. Updated documentation and README examples.
13. A compelling end-to-end demonstration.
14. A documented list of limitations, risks and future improvements.

Begin with repository analysis and architectural assessment, then proceed with the smallest
viable implementation.

Make incremental, reviewable changes. Clearly document assumptions and distinguish implemented
functionality from proposed future functionality.

### Final vision

**Cantainer: secure, composable execution infrastructure for AI-native software.**

A world where AI models are executable artifacts, intelligence is composable through Unix
pipelines, and every AI capability operates within explicit, verifiable security boundaries.

**Everything is a Can. Intelligence is no exception.**
