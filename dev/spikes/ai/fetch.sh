#!/usr/bin/env bash
# Phase 13.1 spike: build llama.cpp (CPU only) into /opt/llama and fetch a pinned GGUF into
# /opt/models. Needs sudo (to create /opt/llama and /opt/models), git, cmake, g++, curl.
#
#   fetch.sh [--static]
#
# --static builds with BUILD_SHARED_LIBS=OFF into /opt/llama-static instead.
set -euo pipefail

LLAMA_TAG=v1.1.1
LLAMA_COMMIT=1579b02545274244eb159d204218d8dfab37baf0
MODEL_REV=23749fefcc72300e3a2ad315e1317431b06b590a
MODEL_FILE=Qwen3-0.6B-Q8_0.gguf
MODEL_SHA256=9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031

shared=ON
prefix=/opt/llama
if [ "${1:-}" = --static ]; then shared=OFF; prefix=/opt/llama-static; fi

src=${SPIKE_SRC:-$HOME/spike-ai/llama.cpp}
if [ ! -d "$src/.git" ]; then
  git clone --quiet --depth 1 --branch "$LLAMA_TAG" https://github.com/ggml-org/llama.cpp "$src"
fi
test "$(git -C "$src" rev-parse HEAD)" = "$LLAMA_COMMIT" || { echo "llama.cpp: unexpected commit" >&2; exit 1; }

build=$src/build-$shared
# GGML_NATIVE=OFF: one binary for the native and the can runs, not tuned to this exact CPU.
cmake -S "$src" -B "$build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=$shared \
  -DGGML_NATIVE=OFF -DLLAMA_OPENSSL=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=OFF \
  -DLLAMA_BUILD_SERVER=OFF -DLLAMA_BUILD_APP=OFF -DCMAKE_INSTALL_PREFIX="$prefix" >/dev/null
cmake --build "$build" -j"$(nproc)" --target llama-completion llama-bench >/dev/null
sudo mkdir -p "$prefix/bin"
sudo install -m 0755 "$build"/bin/llama-completion "$build"/bin/llama-bench "$prefix/bin/"
if [ "$shared" = ON ]; then
  # The build tree's RUNPATH points into the build directory: replace it with $ORIGIN (needs
  # patchelf). Libraries sit next to the binaries, as in llama.cpp's own release archives:
  # `$ORIGIN/../lib` would be the usual layout, but cant pack (0.0.25) keeps the `..` in the
  # can's tree and refuses it (spike finding F1).
  sudo cp -a "$build"/bin/lib*.so* "$prefix/bin/"
  sudo chown -h root:root "$prefix"/bin/*
  for f in "$prefix"/bin/*; do [ -L "$f" ] || sudo patchelf --set-rpath '$ORIGIN' "$f"; done
fi

sudo mkdir -p /opt/models
model=/opt/models/$MODEL_FILE
if [ ! -f "$model" ]; then
  tmp=$(mktemp)
  curl -sSfL -o "$tmp" "https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/resolve/$MODEL_REV/$MODEL_FILE"
  echo "$MODEL_SHA256  $tmp" | sha256sum -c --quiet
  sudo install -m 0644 "$tmp" "$model"
  rm -f "$tmp"
fi
echo "$MODEL_SHA256  $model" | sha256sum -c --quiet
echo "llama.cpp $LLAMA_TAG ($shared shared) in $prefix; model $model"
