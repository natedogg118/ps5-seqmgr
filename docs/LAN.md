# SEQMGR in a Mac browser

After provisioning, open `https://<PS5_IP>:8788/` and enter your access key. Bookmark the exact HTTPS address including port 8788. Closing the preparation window leaves everything you need in the browser and on the console.

## One-time setup at deployment

1. Save a random access key of 32–96 letters and digits in your password manager. Double-click **Prepare SEQMGR.command** in the project folder. Enter the key twice in the hidden prompts. The launcher uses Python 3 and OpenSSL 3 on this Mac and automatically creates the IP certificate. It opens Finder with the private provisioning file selected.
2. Keep the dated folder under `~/Library/Application Support/SEQMGR/` private. At approved deployment, use a trusted offline or encrypted method to place **https.bin** at `/data/seqmgr/https.bin` on the console with mode 0600. The file contains the TLS private key and a verifier for the access key. Start the matching SEQMGR build after the file is in place.
3. The console uses a self-signed certificate. On the first visit, use a browser that supports a site exception, such as Firefox. Open the certificate details from the warning page. Verify the IP address, dates and the **complete SHA-256 fingerprint** against the value shown during preparation. Only after an exact match, allow that specific certificate for this site in the browser. Stop if the certificate differs. See [Mozilla’s certificate warning guidance](https://support.mozilla.org/en-US/kb/what-does-your-connection-is-not-secure-mean).
4. Enter the saved access key on the unlock page. A browser may repeat the warning when an exception expires, the certificate changes or a different profile is used. Verify each time before entering the key. The setup leaves macOS Keychain alone. Warning-free access depends on browser trust.

To check the public fingerprint again, open Terminal in the dated folder and run `openssl x509 -inform DER -in SEQMGR.cer -noout -fingerprint -sha256`. The public certificate stays on the Mac. The console interface uses `http://127.0.0.1:8787/` locally.

## Behavior and recovery

* Only the configured private console IP listens on TCP 8788. Do not forward the port to the internet. A missing, invalid or publicly readable bundle leaves the loopback interface available. Mac address changes have no effect. If the PS5 IP changes, prepare a new bundle and trust the matching public certificate.
* Certificates last 365 days. Repeat the setup before expiry. Remove old browser exceptions and verify the new fingerprint.
* **Sign out** invalidates this browser session on the console. Closing a tab alone does not sign out. Sessions expire after four hours even while polling. Up to four sessions can be open. A fifth replaces the oldest. The key is never placed in the URL, Web Storage or a cookie. The browser may offer to save it in your password manager.
* Removing or replacing the bundle or making it publicly readable disables the listener. A dispatched operation may finish. Reprovision and restart SEQMGR to load a replacement. If either the key or bundle is exposed, rotate both. Do not reuse the old key.
* Every LAN request uses certificate-based TLS 1.2 with ECDHE-ECDSA and authenticated encryption. The only public pages are the key form and its script. All dashboard data and actions require a valid session. The session cookie is host-only, Secure, HttpOnly and SameSite=Strict. Mutations also require the matching origin and a per-session request token. Repeated failed unlocks trigger a shared cooldown of up to 32 seconds. The authenticated browser and console use the same sequence and execution checks.
* Access to the console and other services on it remains a separate trust boundary. Anyone with the access key can use the web controls. Other local console processes can access the existing loopback UI.

## Local checks

Run `sh tests/run_lan.sh` on the development Mac. The test builds the actual HTTPS dispatcher with a disabled payload sender and mock console services. It uses ephemeral loopback ports, a temporary certificate and a disposable key. It checks certificate verification, access denial, throttling, session expiry with a shortened test clock, sign-out, protected mutations and bundle removal.

For a Chrome test, provide Playwright via Node's module search path and set `CHROME` to the executable. Run `sh tests/run_lan.sh --browser`. The isolated profile accepts only the temporary test certificate's public key as an extra trust exception. It does not modify the Mac keychain. The test drives the real form on loopback and replaces the timed expiry test. See [build notes](SEQMGR.md) for the remaining checks.

The project uses [Mbed TLS 3.6.8](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-3.6.8). Review dependency support before March 2027. Real console TLS performance, browser trust on the intended Mac and specific firmware behavior still need verification after deployment.
