#!/bin/zsh
# Offline setup only. The server runs entirely on the PS5.
set -eu
cd "${0:A:h}"
export PATH="/opt/homebrew/opt/openssl@3/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
umask 077
if ! python3 -I -B tools/prepare_https.py; then
    read -r "?Press Return to close."
    exit 1
fi
read -r "?Press Return to close."
