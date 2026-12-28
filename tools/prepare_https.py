#!/usr/bin/env python3
"""One-time offline provisioning. Never starts a network service or changes trust."""
import argparse
import datetime
import getpass
import hashlib
import hmac
import ipaddress
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import warnings


def openssl(*args, data=b""):
    exe = shutil.which("openssl")
    if not exe:
        raise RuntimeError("OpenSSL is required to prepare the certificate")
    return subprocess.run([exe, *args], input=data, check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def create_bundle(folder, address, key):
    ip = ipaddress.IPv4Address(address)
    if not 32 <= len(key) <= 96 or not key.isascii() or not key.isalnum():
        raise ValueError("Use 32–96 random ASCII letters and digits from a password manager")
    if len(set(key)) < 12:
        raise ValueError("Use a randomly generated key with at least 12 distinct characters")
    verifier = hashlib.sha256(key.encode("ascii")).digest()
    private = openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1")
    der = openssl("pkey", "-outform", "DER", data=private)
    cert = openssl("req", "-new", "-x509", "-key", "/dev/stdin", "-sha256", "-days", "365",
                   "-subj", f"/CN=SEQMGR {ip}", "-config", os.devnull,
                   "-addext", "basicConstraints=critical,CA:FALSE",
                   "-addext", "keyUsage=critical,digitalSignature",
                   "-addext", "extendedKeyUsage=serverAuth",
                   "-addext", f"subjectAltName=IP:{ip}", "-outform", "DER", data=private)
    bundle = struct.pack(">4s4s32sHH", b"SQH1", ip.packed, verifier, len(cert), len(der)) + cert + der
    if len(bundle)>4096:
        raise ValueError("Unexpected certificate size")
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, contents in (("SEQMGR.cer", cert), ("https.bin", bundle)):
        with os.fdopen(os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(contents)
            f.flush()
            os.fsync(f.fileno())


def fingerprint(cert):
    digest = hashlib.sha256(cert).hexdigest().upper()
    return ":".join(digest[i:i+2] for i in range(0, len(digest), 2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ip", type=ipaddress.IPv4Address, default="192.168.1.100")
    ip = parser.parse_args().ip
    if not any(ip in ipaddress.ip_network(net) for net in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):
        raise ValueError("Choose a private LAN IPv4 address")
    if not sys.stdin.isatty():
        raise ValueError("Run in Terminal with hidden keyboard input")
    warnings.simplefilter("error", getpass.GetPassWarning)
    print("Save a random 32–96 character alphanumeric key in your password manager first.")
    key = getpass.getpass("Access key (hidden): ")
    if not key.isascii() or not hmac.compare_digest(key.encode(), getpass.getpass("Repeat key: ").encode()):
        raise ValueError("Keys must match and use only ASCII letters and digits")
    folder = (Path.home() / "Library/Application Support/SEQMGR" /
              datetime.datetime.now().strftime("https-%Y%m%d-%H%M%S"))
    create_bundle(folder, ip, key)
    del key
    public = (folder / "SEQMGR.cer").read_bytes()
    print("Prepared files in", folder)
    print("Console certificate SHA-256 fingerprint")
    print(fingerprint(public))
    print("Before entering the access key, compare this value with the browser certificate.")
    print("Keep https.bin private. The public fingerprint can be checked again in Finder.")
    print("After provisioning, open", f"https://{ip}:8788/")
    if sys.platform == "darwin":
        subprocess.run(["/usr/bin/open", "-R", str(folder / "https.bin")], check=False)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, RuntimeError) as e:
        sys.exit(str(e))
    except (OSError, subprocess.CalledProcessError, getpass.GetPassWarning, EOFError):
        sys.exit("Could not prepare HTTPS. Check Terminal, OpenSSL and directory permissions.")
