"""Inspect OpenSSH public key records and calculate their SHA-256 fingerprints."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

KEY_TYPE = re.compile(r"^(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[A-Za-z0-9-]+|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-[A-Za-z0-9-]+@openssh\.com)$")


def parse_line(line: str, line_no: int) -> dict[str, str] | str | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    fields = stripped.split()
    if len(fields) < 2:
        return f"line {line_no}: expected key type and base64 blob"
    key_type, encoded = fields[0], fields[1]
    if not KEY_TYPE.fullmatch(key_type):
        return f"line {line_no}: unsupported or invalid key type: {key_type}"
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (ValueError, base64.binascii.Error):
        return f"line {line_no}: invalid base64 key blob"
    if len(blob) < 4:
        return f"line {line_no}: truncated SSH wire-format key blob"
    size = int.from_bytes(blob[:4], "big")
    if size == 0 or 4 + size > len(blob):
        return f"line {line_no}: invalid SSH wire-format algorithm field"
    try:
        embedded_type = blob[4:4 + size].decode("ascii")
    except UnicodeDecodeError:
        return f"line {line_no}: key blob algorithm name is not ASCII"
    if embedded_type != key_type:
        return f"line {line_no}: declared key type does not match blob algorithm"
    fingerprint = base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return {"line": str(line_no), "keyType": key_type, "fingerprint": f"SHA256:{fingerprint}"}


def inspect(text: str) -> tuple[list[dict[str, str]], list[str]]:
    records: list[dict[str, str]] = []
    errors: list[str] = []
    seen: dict[str, int] = {}
    # OpenSSH records are separated by LF. Unicode separators can appear in the
    # ignored comment field and must not be mistaken for another key record.
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for line_no, line in enumerate(lines, 1):
        result = parse_line(line, line_no)
        if result is None:
            continue
        if isinstance(result, str):
            errors.append(result)
            continue
        fingerprint = result["fingerprint"]
        if fingerprint in seen:
            errors.append(f"line {line_no}: duplicate public key fingerprint (first seen on line {seen[fingerprint]})")
        else:
            seen[fingerprint] = line_no
        records.append(result)
    return records, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect public OpenSSH key records; private keys are not accepted or needed.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        text = args.file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"ERROR: cannot read key file: {exc}", file=sys.stderr)
        return 2
    records, errors = inspect(text)
    if args.json:
        print(json.dumps({"keys": records, "errors": errors}, ensure_ascii=False, indent=2))
    else:
        for record in records:
            print(f"line {record['line']}: {record['keyType']} {record['fingerprint']}")
        for error in errors:
            print(f"ERROR: {error}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
