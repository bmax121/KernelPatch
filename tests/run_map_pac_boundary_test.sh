#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
TMP=$(mktemp -d)
trap 'rm -f -- "$TMP/preset.h" "$TMP/map-pac-test"; rmdir -- "$TMP"' EXIT HUP INT TERM
# Use tools/ for preset.h. Adding kernel/include via -I would shadow libc headers.
cp kernel/include/preset.h "$TMP/preset.h"
"${CC:-cc}" -std=c11 -g -Wall -Wextra -Werror -Wno-unused-parameter \
    -Wno-unused-function -ffunction-sections -fdata-sections \
    -fsanitize=address,undefined -Wl,--gc-sections -Itools -I"$TMP" \
    tests/map_pac_boundary_test.c -o "$TMP/map-pac-test"
"$TMP/map-pac-test"
