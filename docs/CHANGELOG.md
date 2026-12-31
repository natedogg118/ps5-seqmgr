# SEQMGR changes

## 2027-01-01

* Claude Code, at the user's request. Fixed `tests/run_host.sh`, which did not compile after the LAN and tile changes of 28 December. `tests/platform.h` now has a stand-in for the `lan` state, `tests/host.c` includes `src/tile_png.h` directly, and the checks for the removed `valid_tile` and `valid_label` functions are gone. No app code change. `tests/run_lan.sh` compiles again too. `tests/check_lan.py` now expects `/icon.png` and `/favicon.ico` to be public, as `src/browser_auth.h` intends.

## 2026-12-30

* Claude Code, at the user's request. Added the Ko-fi link to `README.md` and `.github/FUNDING.yml`. No code change.

## 2026-12-29

* Antigravity, at the user's request. Converted `assets/icon0.png` and the embedded `ICON0_PNG` in `src/icon_data.h` to a circular 256×256 RGBA PNG with transparent corners (matching ShadowMount+'s ~98.4% circle diameter) and rebuilt `seqmgr.elf` locally. Console tile update awaiting user approval.

## 2026-12-28

* Codex, following the user’s browser setup request. Added a double-click offline launcher and SHA-256 fingerprint display for browser verification. Deployment paused at the user’s request. See [browser setup](LAN.md).

* Codex, at the user's request. Replaced the Mac proxy and PSK listener with direct HTTPS at the console IP. Added a single-key unlock page, time-limited browser sessions, sign-out, rate limiting, offline certificate preparation and local integration tests. Rebuilt locally without deploying or changing trust settings. See [browser setup](LAN.md).

* Codex, at the user's request. Added optional key-only TLS access for the Mac, retained the loopback UI and existing safety checks, and tested the encrypted connection and revocation locally. No console deployment. See [Mac access](LAN.md).

* Codex, following the SEQMGR source review and user request. Reworked serialization, record bounds, run ownership, HTTP framing, local-only access, readiness tracking, sequence validation, cancellation, launch status, tile ownership and responsive controls. Added host, browser and ELF tests and isolated the SDK dynamic table at link time. Local build only. See [safety build notes](SEQMGR.md).
