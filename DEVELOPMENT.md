# Development

## Prerequisites
- [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk) (`PS5_PAYLOAD_SDK`)
- LLVM/Clang (`LLVM_CONFIG` pointing to `llvm-config`, e.g. `/opt/homebrew/opt/llvm/bin/llvm-config` on macOS)
- Python 3 (for `tests/verify_elf.py`)

## Build & Verify
```sh
export PS5_PAYLOAD_SDK=/path/to/ps5-payload-sdk
export LLVM_CONFIG=/opt/homebrew/opt/llvm/bin/llvm-config
make
```

`make` compiles `seqmgr.elf` (linking `vendor/mbedtls-3.6.8` for HTTPS on `:8788`) and runs `python3 tests/verify_elf.py seqmgr.elf` to verify the ELF64 x86-64 headers, `PT_DYNAMIC`, runtime SPRX dependencies, and symbol hygiene.

## Deploy
Send `seqmgr.elf` to your PS5's ELF loader on port `9021`:
```sh
nc -q 0 <PS5_IP> 9021 < seqmgr.elf
```
