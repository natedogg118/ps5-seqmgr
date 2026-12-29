<p align="center">
  <img src="./assets/icon0.png" width="128" />
</p>
<h1 align="center">SEQMGR — PS5 Payload Sequencer</h1>

<p align="center">A modern, web-based payload sequencer, config editor, and game launcher for jailbroken PS5 consoles.</p>

## Features
- **Web-Based Dashboard**: Configure and run payload sequences from your PC/phone over HTTPS (`:8788` with a 6-digit pairing code shown on the PS5) or directly on the PS5 (`http://127.0.0.1:8787/`).
- **Ordered Payload Sequences & Delays**: Chain payloads from your local Payload Manager catalog with configurable per-step or standalone delays (`100–60000 ms`), plus an optional final **Launch Game** step.
- **Kernel-Panic & Duplicate Safeguards**:
  - **Mutual Exclusion & Prerequisite Rules**: Prevent conflicting payloads (e.g., incompatible framegen/mount payloads) or missing prerequisites from being added or executed together.
  - **Duplicate & Boot-Ledger Protection**: Detects already-running payload processes and tracks boot-session sends so the same payload isn't loaded twice.
  - **Active-Game Guard**: Blocks payload injection while a game (`eboot.bin`) is active.
- **Payload Config Editor**: Auto-detects and edits payload configuration files on `/data/` (`.ini`, `.txt`, `.toml`) with inline descriptions parsed directly from the config comments on your PS5.
- **PS5 Home Screen App**: Registers the `SEQMGR` tile (`SEQM00001`) on the PS5 dashboard for quick access from the console.

## Installation

### Using an Autoloader (Recommended)
Add `seqmgr.elf` to your autoloader (`autoload.txt`) alongside Payload Manager (`pldmgr.elf`) and `elfldr.elf` so `SEQMGR` starts automatically after jailbreak.

### Standalone / Manual Loading
Download `seqmgr.elf` from the [Releases](https://github.com/natedogg118/ps5-seqmgr/releases) page and send it to `elfldr` on port `9021`.

Once running:
1. A PS5 notification displays the 6-digit **Pairing Code**.
2. Open `https://<PS5_IP>:8788/` in your browser (or launch the **SEQMGR** tile on the PS5).
3. Enter the pairing code to unlock the web UI.

## Sequences & Safeguards
- **Available Payloads**: Discovers payloads installed under Payload Manager (`/data/pldmgr/payloads/`).
- **Launch Game**: Optionally append one installed PS5/PS4 title as the final step of a sequence (with a 3-second confirmation window before launch).
- **Conflict & Order Rules**: Define **Mutual Exclusion** (blocks conflicting payloads in the same sequence or when one is already running) and **Prerequisite** rules in Settings.

## Disclaimer
- **Firmware Compatibility**: This software has **only been tested on PS5 firmware 13.42**. Behavior on other firmware versions is unverified and may cause instability.
- **No Warranty / Use at Your Own Risk**: Efforts have been made to detect and avoid payload conflicts, duplicate loads, and unsafe states, but **your use of this software is strictly at your own risk**. Provided "as is" without warranty of any kind (see [LICENSE](LICENSE)). The author is not liable for any crashes, kernel panics, data loss, or damage caused by this software.
- **Backups**: Always back up your save data and configuration files before running payloads or editing payload configurations.
- **No Affiliation / Lawful Use**: This project is an independent homebrew utility and is not affiliated with, endorsed by, or associated with Sony Interactive Entertainment. It is intended strictly for lawful homebrew and system management on consoles you own.

## Support
If SEQMGR is useful to you, you can support its development on [Ko-fi](https://ko-fi.com/natedogg118).

## Credits
- **[itsPLK](https://github.com/itsPLK)** — huge inspiration for this project; SEQMGR integrates directly with [PS5 Payload Manager](https://github.com/itsPLK/ps5-payload-manager) and takes design inspiration from it.
- [John Törnblom](https://github.com/john-tornblom) — for the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk).
- Everyone contributing to the PS5 homebrew scene.

## Development
For build instructions and verification details, see [DEVELOPMENT.md](DEVELOPMENT.md).
