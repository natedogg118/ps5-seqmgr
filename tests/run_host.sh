#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d "${TMPDIR:-/tmp}/seqmgr-checks.XXXXXX")
printf 'Host fixtures retained in %s\n' "$out"
"${HOST_CC:-clang}" -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -pthread tests/host.c -o "$out/host"
(cd "$out" && ./host)
python3 tests/check_output.py "$out"
