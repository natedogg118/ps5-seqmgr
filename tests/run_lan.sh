#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp -d "${TMPDIR:-/tmp}/seqmgr-lan-test.XXXXXX")
printf 'Host test executable retained in %s\n' "$out"
"${HOST_CC:-clang}" -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -pthread \
    -Isrc -Ivendor/mbedtls-3.6.8/include -DMBEDTLS_CONFIG_FILE='"lan_tls_config.h"' \
    tests/lan_host.c vendor/mbedtls-3.6.8/library/*.c -o "$out/lan_host"
python3 -B tests/check_lan.py "$out/lan_host" "$@"
