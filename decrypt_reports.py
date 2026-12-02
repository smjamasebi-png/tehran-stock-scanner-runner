#!/usr/bin/env python3
"""Decrypt a .tse bundle locally; the key is entered without echo."""
from __future__ import annotations
import getpass, hashlib, sys, zipfile
from io import BytesIO
from pathlib import Path, PurePosixPath
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"TSE1"

def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: python decrypt_reports.py INPUT.tse OUTPUT_DIR")
        return 2
    source, destination = Path(sys.argv[1]), Path(sys.argv[2])
    secret = getpass.getpass("REPORT_ENCRYPTION_KEY: ")
    if len(secret) < 32:
        raise SystemExit("Key must contain at least 32 characters.")
    blob = source.read_bytes()
    if len(blob) < 32 or blob[:4] != MAGIC:
        raise SystemExit("Invalid encrypted report file.")
    key = hashlib.sha256(secret.encode("utf-8")).digest()
    plain = AESGCM(key).decrypt(blob[4:16], blob[16:], MAGIC)
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(BytesIO(plain)) as z:
        root = destination.resolve()
        for item in z.infolist():
            name = PurePosixPath(item.filename)
            if name.is_absolute() or ".." in name.parts:
                raise SystemExit("Unsafe path in archive.")
            target = (destination / Path(*name.parts)).resolve()
            if root not in target.parents and target != root:
                raise SystemExit("Unsafe extraction path.")
        z.extractall(destination)
    print(f"Reports decrypted into: {destination}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
