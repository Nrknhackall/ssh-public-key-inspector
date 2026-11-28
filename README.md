# ssh-public-key-inspector

Local inspector for OpenSSH public key records. It checks the textual key type against the SSH wire-format algorithm field, computes SHA-256 fingerprints, and detects duplicate public keys. It does not accept private-key files or print comments/key material.

## Requirements

Python 3.11 or newer. Standard library only.

## Usage

```powershell
python ssh_key_inspector.py .ssh/authorized_keys
python ssh_key_inspector.py .ssh/authorized_keys --json
```

Supports common OpenSSH public key types in bare `type base64 [comment]` form. Key options and certificate records are outside this focused parser. Tests use synthetic blobs only. Exit codes: 0 valid, 1 malformed/duplicate entries, 2 unreadable file.

## Tests

```powershell
python -m unittest -v
```

## License

MIT. See [LICENSE](LICENSE).
