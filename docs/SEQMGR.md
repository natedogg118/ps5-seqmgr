# SEQMGR safety build

## What changed for users

* The service listens on the console at `http://127.0.0.1:8787/`. Mac access is optional through the console’s HTTPS address and a key-entry page. See [browser access](LAN.md). The PS5 browser needs a way to open that local address, such as the existing main shortcut. Startup no longer writes to the app directory. A shortcut opens a review screen. Press Run to start.
* The browser must support same-origin Fetch, including Origin and custom request headers. GET cannot change the console. There is no remote quit or process termination endpoint. The process list is read-only. Close the WebView normally. SEQMGR never force-closes a system dialog.
* Default safety groups are mandatory. Remove dependents before removing a prerequisite. Duplicate aliases, ordinary replacement of elfldr or SEQMGR, conflicting resource hints and invalid launch steps are blocked. Runs recheck current state. A launch is the only allowed final game action. Explicit delays before launch are kept. A plan of delays alone cannot run.
* Abort is scoped to the current run. Countdown and pending launch last three seconds each. Cancellation cannot undo a transfer. Sent indicates transport completion only. A process match is a heuristic. A previous attempt with no matching resident process blocks a retry for this boot, including one-shot payloads. A prerequisite whose readiness cannot be observed can stop a dependent plan, including a one-shot prerequisite in the legacy NeoEnabler example.
* A failed boot identity check, unparseable configuration, incomplete catalog or unknown process layout blocks execution. Preserve existing files for inspection. Configuration files still live in `/data/seqmgr`. The 24 sequence, 16 step, 32 rule and 64 boot-entry limits remain. The rule count includes four mandatory rules. When upgrading an older configuration, review any warnings before using it.
* New custom tiles use a reserved ID and an ownership marker. Older unmarked tiles can still open their URL. Editing or removing them is refused. A missing or unsuccessful private service can leave a pending registration or files to inspect. There is no automatic cleanup of unknown titles. AppInstUtil's registration operation can have broader scope than a single title. Treat it as a firmware-dependent action.
* The process screen and game guard use bounded SDK records. The old private app-info output buffer is gone. A custom executable name can still escape a name-based check. Do not rely on a clean scan as evidence of a clean boot. Hook detection samples strings from the first 2 MiB. Unknown hooks, aliases and processes that already exited are not reliably observable. Do not use both mounters in one boot.

## Build and local verification

The full project contains icon bytes omitted from the original review ZIP. On the development Mac, set the local SDK and LLVM paths and use the SDK toolchain.

```sh
cd ~/Agents/projects/ps5-seqmgr
export PS5_PAYLOAD_SDK="$PWD/sdk/ps5-payload-sdk"
export LLVM_CONFIG=/opt/homebrew/opt/llvm/bin/llvm-config
make -B
sh tests/run_host.sh
sh tests/run_lan.sh
python3 tests/verify_elf.py seqmgr.elf
```

Make creates a project-local linker script under `build/`. It prevents unrelated sections from extending PT_DYNAMIC, preserving the SDK's segment permissions and 16 KiB layout. The SDK uses an executable, writable text segment. Keep this limitation in mind when evaluating the runtime. Do not mix stdout from a build with binary file transfer. Verify the file itself.

Host tests use simulated platform services, a Unix socket pair and a disabled loader path. The tests retain temporary fixtures and never contact a console. To run the optional browser test with Playwright installed, set `CHROME` to the Chrome executable and run `node tests/browser.cjs`. All page requests use intercepted mock responses. The test checks seven widths, confirmation, keyboard focus and abort.

## Compatibility status

The user reports that an earlier build ran on their PS5. The exact bytes of that build are unknown. The old local file had a compiler command before its ELF header. Its original bytes are preserved in `seqmgr.elf.bak-pre-hardening-20261228`.

This new build has only been verified locally. No console deployment or firmware certification was performed. The service records the SDK firmware value and compiled record size for diagnosis. Only layouts that match the compiled SDK record size are accepted. Exact size alone cannot verify an ABI. A 32-byte launch argument and private AppInstUtil identifiers remain assumptions. Dynamic library resolution, user service initialization, tile registration and game launch still need hardware validation.

For each firmware, including 13.42 and each proposed 14.xx build, record the exact SDK revision, binary digest, startup result, process enumeration, game detection, shortcut navigation, user visibility and service results independently. Check idle, active and unknown states. Start with read-only checks. Tests that change the console require separate approval.
