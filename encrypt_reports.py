#!/usr/bin/env python3
"""Create an authenticated AES-256-GCM encrypted report bundle."""
from __future__ import annotations
import hashlib, os, sys, zipfile
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"TSE1"

def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: python encrypt_reports.py REPORTS_DIR OUTPUT.tse", file=sys.stderr)
        return 2
    source, output = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve()
    secret = os.environ.get("REPORT_ENCRYPTION_KEY", "")
    if len(secret) < 32:
        raise SystemExit("REPORT_ENCRYPTION_KEY missing or shorter than 32 characters.")
    if not source.is_dir():
        raise SystemExit("Reports directory does not exist.")
    files = [p for p in source.rglob("*") if p.is_file() and not p.is_symlink()]
    if not files:
        raise SystemExit("No report files found.")
    output.parent.mkdir(parents=True, exist_ok=True)
    temp_zip = output.with_suffix(".zip.tmp")
    try:
        with zipfile.ZipFile(temp_zip, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for p in files:
                z.write(p, p.relative_to(source).as_posix())
        key = hashlib.sha256(secret.encode("utf-8")).digest()
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, temp_zip.read_bytes(), MAGIC)
        output.write_bytes(MAGIC + nonce + ciphertext)
        os.chmod(output, 0o600)
        print(f"Encrypted {len(files)} report files.")
    finally:
        if temp_zip.exists():
            temp_zip.unlink()
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
