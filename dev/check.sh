#!/usr/bin/env bash
# Run what CI runs, before pushing: fmt, clippy for every supported target, tests.
#
#   dev/check.sh
#
# Targets whose standard library isn't installed are skipped with a note; add them with
#   rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-gnu \
#     aarch64-unknown-linux-musl riscv64gc-unknown-linux-gnu
#
# The TLS crypto of the registry client (ring) contains C and assembly, so every target needs a
# C compiler for it (the dev container installs these; see design/ARCHITECTURE.md):
#   sudo apt-get install clang llvm musl-tools gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
#     gcc-riscv64-linux-gnu libc6-dev-riscv64-cross
set -euo pipefail
cd "$(dirname "$0")/.."

# aarch64 musl has no packaged cross compiler; clang targets it from other hosts (ring needs no
# libc headers). On an aarch64 host, musl-gcc is the native compiler, and x86_64 musl needs
# clang instead (musl-gcc there is an aarch64 compiler).
if [ "$(uname -m)" != aarch64 ]; then
  export CC_aarch64_unknown_linux_musl=${CC_aarch64_unknown_linux_musl:-clang}
  export AR_aarch64_unknown_linux_musl=${AR_aarch64_unknown_linux_musl:-llvm-ar}
else
  export CC_x86_64_unknown_linux_musl=${CC_x86_64_unknown_linux_musl:-clang}
  export AR_x86_64_unknown_linux_musl=${AR_x86_64_unknown_linux_musl:-llvm-ar}
fi

targets=(
  x86_64-unknown-linux-gnu
  x86_64-unknown-linux-musl
  aarch64-unknown-linux-gnu
  aarch64-unknown-linux-musl
  riscv64gc-unknown-linux-gnu
)
# macOS on Apple silicon (Phase 12): linted where it can be built, on a Mac.
if [ "$(uname -s)" = Darwin ]; then
  targets+=(aarch64-apple-darwin)
fi

cargo fmt --all -- --check
# CI builds with --locked from what is committed: a Cargo.lock changed here but not committed
# passes locally and fails there (2026-11-30, 9b936ae).
if git rev-parse --git-dir >/dev/null 2>&1 && [ -n "$(git status --porcelain -- Cargo.lock)" ]; then
    echo "check: Cargo.lock has uncommitted changes; commit it with the code that needs them" >&2
    exit 1
fi
# Signature checks use ring through our own provider (cant-registry/src/sigstore.rs); the
# sigstore crates' default aws-lc-rs is a C build every musl target would have to carry.
if cargo tree --workspace --locked -e normal -i aws-lc-sys >/dev/null 2>&1; then
  echo "check: aws-lc-sys is a dependency again (a default feature of a sigstore crate?)" >&2
  exit 1
fi
installed="$(rustup target list --installed 2>/dev/null || true)"
skipped=()
for t in "${targets[@]}"; do
  if grep -qx "$t" <<<"$installed"; then
    echo "check: clippy $t"
    cargo clippy --quiet --workspace --all-targets --locked --target "$t" -- -D warnings
  else
    skipped+=("$t")
  fi
done
cargo test --quiet --workspace --locked
if [ ${#skipped[@]} -gt 0 ]; then
  echo "check: passed, but NOT checked for: ${skipped[*]} (rustup target add ...)" >&2
else
  echo "check: passed for all targets"
fi
