import base64
import json
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ssh_key_inspector import inspect, main, parse_line


def public_key(algorithm="ssh-ed25519", body=b"synthetic-test-key"):
    blob = struct.pack(">I", len(algorithm)) + algorithm.encode("ascii") + body
    return f"{algorithm} {base64.b64encode(blob).decode()} synthetic-comment"


class SSHKeyInspectorTests(unittest.TestCase):
    def test_valid_synthetic_public_key(self):
        result = parse_line(public_key(), 1)
        self.assertEqual(result["keyType"], "ssh-ed25519")
        self.assertTrue(result["fingerprint"].startswith("SHA256:"))
        self.assertNotIn("synthetic-comment", str(result))

    def test_comments_and_blank_lines(self):
        self.assertEqual(inspect("# example\n\n"), ([], []))

    def test_bad_base64_and_truncated_blob(self):
        self.assertIn("invalid base64", parse_line("ssh-ed25519 !!!", 1))
        self.assertIn("truncated", parse_line("ssh-ed25519 " + base64.b64encode(b"x").decode(), 2))

    def test_mismatched_type(self):
        value = public_key("ssh-ed25519").replace("ssh-ed25519 ", "ssh-rsa ", 1)
        self.assertIn("does not match", parse_line(value, 1))

    def test_duplicate_key_detection(self):
        records, errors = inspect(public_key() + "\n" + public_key())
        self.assertEqual(len(records), 2)
        self.assertTrue(any("duplicate public key" in item for item in errors))

    def test_unicode_separators_in_comments_do_not_start_new_records(self):
        separators = ("\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
        for separator in separators:
            with self.subTest(separator=repr(separator)):
                records, errors = inspect(public_key() + separator + "comment continuation\n")
                self.assertEqual(len(records), 1)
                self.assertEqual(errors, [])

    def test_cli_json_and_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "authorized_keys"
            path.write_text(public_key(), encoding="utf-8")
            with patch("sys.stdout") as output:
                self.assertEqual(main([str(path), "--json"]), 0)
                report = json.loads("".join(call.args[0] for call in output.write.call_args_list))
            self.assertEqual(len(report["keys"]), 1)
            self.assertNotIn("synthetic-comment", str(report))
            self.assertEqual(main([str(Path(tmp) / "missing")]), 2)


if __name__ == "__main__":
    unittest.main()
