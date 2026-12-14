#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Sony A7C II (firmware 2.01): Put back FF 4K 60p/50p, 3.5K OG/HD & 5.8K PAL 50p (reverse order, 4 RAM steps).
VERSION="1.1"
printf '\033]0;%s\007' "Put back A7C II FF 4K 60p/50p & 5.8K 50p - kit $VERSION"
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --ff4k60-58k50-putback "$@"
