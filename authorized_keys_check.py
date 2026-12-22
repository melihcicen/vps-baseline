"""Flags weak or overly broad entries in authorized_keys files."""

import base64
import os
import struct

WEAK_TYPES = {"ssh-dss"}
MIN_RSA_BITS = 2048


def rsa_bits(blob):
    """Modulus size of an ssh-rsa public key blob, or None if it cannot be read."""
    try:
        raw = base64.b64decode(blob, validate=True)
        fields, pos = [], 0
        while pos < len(raw):
            (size,) = struct.unpack(">I", raw[pos : pos + 4])
            fields.append(raw[pos + 4 : pos + 4 + size])
            pos += 4 + size
        return int.from_bytes(fields[2], "big").bit_length()
    except (ValueError, struct.error, IndexError):
        return None


def audit_authorized_keys(text):
    issues, seen = [], {}
    for num, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if not parts or parts[0].startswith("#"):
            continue
        idx = next((i for i, p in enumerate(parts) if p.startswith(("ssh-", "ecdsa-", "sk-"))), None)
        if idx is None or idx + 1 >= len(parts):
            issues.append(f"line {num}: not a recognizable key")
            continue
        kind, blob = parts[idx], parts[idx + 1]
        if kind in WEAK_TYPES:
            issues.append(f"line {num}: {kind} is no longer considered safe")
        if kind == "ssh-rsa":
            bits = rsa_bits(blob)
            if bits is not None and bits < MIN_RSA_BITS:
                issues.append(f"line {num}: RSA key is only {bits} bits")
        if blob in seen:
            issues.append(f"line {num}: duplicate of line {seen[blob]}")
        seen.setdefault(blob, num)
    return issues


def audit_file(path):
    issues = []
    if os.stat(path).st_mode & 0o022:
        issues.append("file is writable by group or others")
    with open(path, encoding="utf-8", errors="replace") as fh:
        return issues + audit_authorized_keys(fh.read())
