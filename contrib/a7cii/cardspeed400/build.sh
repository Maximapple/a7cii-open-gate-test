#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Build libJit_c2_level{18,19,20}_cardspeed400_c2_v1.so via Zig's freestanding AArch64 C compiler.
set -e
H="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${OUT_DIR:-$H/../../../windows/tools/camera_tests/CT6_memory_read_check/helper_c2}"
PYTHON="${PYTHON:-python3}"
ZIG_CC=("$PYTHON" -m ziglang cc)
FLAGS=(-target aarch64-linux-gnu -std=gnu11 -O1 -Wall -Wextra -Werror -fPIC -shared -nostdlib -ffreestanding
       -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables -Wl,-soname,libJit.so
       -Wl,-z,now -g0 -s -Wl,-z,max-page-size=4096)

for L in 18 19 20; do
  OUT="$OUT_DIR/libJit_c2_level${L}_cardspeed400_c2_v1.so"
  "${ZIG_CC[@]}" "${FLAGS[@]}" -DLEVEL=$L -I"$H" "$H/c2cardspeed400.c" -o "$OUT"
  shasum -a 256 "$OUT"
done
