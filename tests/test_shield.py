"""Unit and CLI tests for shield (stdlib unittest only)."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from shield.cli import main
from shield.engine import mask_text, unmask_text
from shield.store import MappingStore, clear_store, load_store, save_store


class TestMaskEngine(unittest.TestCase):
    def test_repeated_values_reuse_same_placeholder(self) -> None:
        store = MappingStore()
        sample = " ".join(["203.0.113.10"] * 5) + " and 198.51.100.7"
        masked = mask_text(sample, store)

        self.assertEqual(
            masked.text,
            "<IP_1> <IP_1> <IP_1> <IP_1> <IP_1> and <IP_2>",
        )
        self.assertEqual(masked.stats, {"IP": 6})
        self.assertEqual(unmask_text(masked.text, store).text, sample)

    def test_skips_loopback_unspecified_and_invalid_ips(self) -> None:
        store = MappingStore()
        sample = (
            "local=127.0.0.1 loop6=::1 any=0.0.0.0 any6=:: "
            "bad=999.999.1.1 real=203.0.113.20 real6=2001:db8::1"
        )
        masked = mask_text(sample, store)

        self.assertIn("local=127.0.0.1", masked.text)
        self.assertIn("loop6=::1", masked.text)
        self.assertIn("any=0.0.0.0", masked.text)
        self.assertIn("any6=::", masked.text)
        self.assertIn("bad=999.999.1.1", masked.text)
        self.assertIn("real=<IP_1>", masked.text)
        self.assertIn("real6=<IP_2>", masked.text)

    def test_headers_preserve_name_and_mask_only_value(self) -> None:
        store = MappingStore()
        sample = (
            "Authorization: Bearer secret-bearer-token-123\n"
            "Cookie: session=abc123; theme=dark\n"
            "Set-Cookie: sid=xyz789; HttpOnly\n"
        )
        masked = mask_text(sample, store)

        self.assertIn("Authorization: Bearer <AUTH_1>\n", masked.text)
        self.assertIn("Cookie: <COOKIE_1>\n", masked.text)
        self.assertIn("Set-Cookie: <COOKIE_2>\n", masked.text)
        self.assertEqual(unmask_text(masked.text, store).text, sample)

    def test_jwt_tokens_and_emails_are_masked(self) -> None:
        store = MappingStore()
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        )
        openai_key = "sk-proj-1234567890abcdefghijklmnop"
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        email = "admin@example.org"
        sample = f"jwt={jwt}\nkey={openai_key}\naws={aws_key}\nmail={email}"

        masked = mask_text(sample, store)
        self.assertNotIn(jwt, masked.text)
        self.assertNotIn(openai_key, masked.text)
        self.assertNotIn(aws_key, masked.text)
        self.assertNotIn(email, masked.text)
        self.assertIn("<JWT_1>", masked.text)
        self.assertIn("<TOKEN_1>", masked.text)
        self.assertIn("<TOKEN_2>", masked.text)
        self.assertIn("<EMAIL_1>", masked.text)
        self.assertEqual(unmask_text(masked.text, store).text, sample)

    def test_same_secret_across_rules_keeps_single_placeholder(self) -> None:
        store = MappingStore()
        token = "sk-ant-api03-abcdefghijklmnopqrstuv"
        sample = f"Authorization: Bearer {token}\nX-Backup: {token}"

        masked = mask_text(sample, store)
        self.assertEqual(
            masked.text,
            "Authorization: Bearer <AUTH_1>\nX-Backup: <AUTH_1>",
        )
        self.assertEqual(unmask_text(masked.text, store).text, sample)

    def test_masking_is_idempotent_for_existing_placeholders(self) -> None:
        store = MappingStore()
        sample = "Authorization: Bearer my-super-secret\nFrom: dev@example.com\nIP: 203.0.113.5"

        first = mask_text(sample, store)
        second = mask_text(first.text, store)

        self.assertEqual(first.text, second.text)
        self.assertEqual(second.total, 0)

    def test_unmask_handles_ip1_vs_ip10_without_collision(self) -> None:
        store = MappingStore()
        ips = [f"203.0.113.{i}" for i in range(1, 13)]
        sample = " | ".join(ips)

        masked = mask_text(sample, store)
        self.assertIn("<IP_1>", masked.text)
        self.assertIn("<IP_10>", masked.text)
        self.assertIn("<IP_12>", masked.text)

        restored = unmask_text(masked.text, store)
        self.assertEqual(restored.text, sample)
        self.assertEqual(restored.count, 12)


class TestStore(unittest.TestCase):
    def test_save_load_clear_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            map_path = Path(tmpdir) / ".shield_map.json"
            store = MappingStore(
                mappings={"<IP_1>": "203.0.113.10"},
                counters={"IP": 1},
            )
            save_store(store, map_path)

            # Ensure no temporary files remain in the target directory.
            leftovers = list(Path(tmpdir).glob(".shield_tmp_*"))
            self.assertEqual(leftovers, [])

            loaded = load_store(map_path)
            self.assertEqual(loaded.mappings, store.mappings)
            self.assertEqual(loaded.counters, store.counters)

            self.assertTrue(clear_store(map_path))
            self.assertFalse(clear_store(map_path))

    def test_load_corrupted_json_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            map_path = Path(tmpdir) / ".shield_map.json"
            map_path.write_text("{not valid json", encoding="utf-8")

            with self.assertRaises(ValueError):
                load_store(map_path)


class TestCLI(unittest.TestCase):
    def test_cli_file_roundtrip_with_utf8(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            map_path = base / ".shield_map.json"
            src = base / "log.txt"
            masked_file = base / "masked.txt"
            restored_file = base / "restored.txt"

            original = (
                "Kullanıcı: çağrı@örnek.com\n"  # ASCII email check below
                "Admin: admin@example.com — hedef 203.0.113.42 üzerinden bağlandı.\n"
                "Authorization: Bearer gizli-token-degeri\n"
            )
            src.write_text(original, encoding="utf-8")

            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                rc = main(["mask", "-i", str(src), "-o", str(masked_file), "--map", str(map_path)])
            self.assertEqual(rc, 0)
            masked_content = masked_file.read_text(encoding="utf-8")
            self.assertIn("hedef <IP_1> üzerinden bağlandı.", masked_content)
            self.assertIn("Authorization: Bearer <AUTH_1>", masked_content)

            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                rc = main(["unmask", "-i", str(masked_file), "-o", str(restored_file), "--map", str(map_path)])
            self.assertEqual(rc, 0)
            self.assertEqual(restored_file.read_text(encoding="utf-8"), original)

            # unmask must not auto-delete the mapping file
            self.assertTrue(map_path.exists())

            with redirect_stderr(io.StringIO()):
                rc = main(["clear", "--map", str(map_path)])
            self.assertEqual(rc, 0)
            self.assertFalse(map_path.exists())

    def test_cli_stdin_stdout_mask(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            map_path = Path(tmpdir) / ".shield_map.json"
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()

            with (
                patch("sys.stdin", io.StringIO("Hedef: 198.51.100.99\n")),
                redirect_stdout(stdout_buf),
                redirect_stderr(stderr_buf),
            ):
                rc = main(["mask", "--map", str(map_path)])

            self.assertEqual(rc, 0)
            self.assertEqual(stdout_buf.getvalue(), "Hedef: <IP_1>\n")

    def test_cli_unmask_missing_or_corrupt_map_returns_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_map = Path(tmpdir) / "missing.json"
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                rc = main(["unmask", "--map", str(missing_map)])
            self.assertEqual(rc, 1)
            self.assertIn("not found", stderr_buf.getvalue())

            corrupt_map = Path(tmpdir) / "corrupt.json"
            corrupt_map.write_text("[1, 2, 3]", encoding="utf-8")
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                rc = main(["unmask", "--map", str(corrupt_map)])
            self.assertEqual(rc, 1)
            self.assertIn("error", stderr_buf.getvalue().lower())

    def test_cli_clip_roundtrip_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            map_path = Path(tmpdir) / ".shield_map.json"
            clipboard = {"text": "Hedef: 203.0.113.55\nAuthorization: Bearer gizli-abc\n"}

            def fake_read() -> str:
                return clipboard["text"]

            def fake_write(value: str) -> None:
                clipboard["text"] = value

            with (
                patch("shield.cli.read_clipboard", side_effect=fake_read),
                patch("shield.cli.write_clipboard", side_effect=fake_write),
                redirect_stderr(io.StringIO()),
            ):
                rc = main(["mask", "--clip", "--map", str(map_path)])
                self.assertEqual(rc, 0)
                self.assertEqual(
                    clipboard["text"],
                    "Hedef: <IP_1>\nAuthorization: Bearer <AUTH_1>\n",
                )

                rc = main(["unmask", "--clip", "--map", str(map_path)])
                self.assertEqual(rc, 0)
                self.assertEqual(
                    clipboard["text"],
                    "Hedef: 203.0.113.55\nAuthorization: Bearer gizli-abc\n",
                )

    def test_cli_clip_rejects_file_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            map_path = Path(tmpdir) / ".shield_map.json"
            src = Path(tmpdir) / "in.txt"
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                rc = main(["mask", "--clip", "-i", str(src), "--map", str(map_path)])
            self.assertEqual(rc, 1)
            self.assertIn("--clip", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
