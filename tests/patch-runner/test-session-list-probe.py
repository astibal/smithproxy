#!/usr/bin/env python3
"""Regression tests for authenticated CLI prompt framing."""
import pathlib
import sys
import unittest


HARNESS = pathlib.Path(__file__).parent / "harness"
sys.path.insert(0, str(HARNESS))
import admin_cli


class PromptRecognitionTest(unittest.TestCase):
    def test_rejects_session_output_ending_in_privilege_marker(self):
        transcript = b"MitM|187|certificate subject: CN=# "
        self.assertIsNone(admin_cli.PROMPT.search(transcript))

    def test_accepts_plain_decorated_and_colored_prompts(self):
        prompts = (
            b"rows\r\nsmithproxy(lab)# ",
            b"rows\r\nsmithproxy(lab)<*><!># ",
            b"rows\r\nsmithproxy(lab)(config:/settings/tls)# ",
            (b"rows\r\n\x1b[36msmithpr\x1b[0m\x1b[32m\xe2\x8c\x80"
             b"\x1b[0m\x1b[36mxy\x1b[0m(\x1b[33mlab\x1b[0m)"
             b"\x1b[31m# \x1b[0m"),
        )
        for prompt in prompts:
            with self.subTest(prompt=prompt):
                plain = admin_cli.AdminCli._plain(prompt)
                self.assertIsNotNone(admin_cli.PROMPT.search(plain))

    def test_honors_expected_privilege_marker(self):
        prompt = b"smithproxy(lab)> "
        self.assertIsNotNone(admin_cli.PROMPT.search(prompt))

    def test_strips_terminal_decoration_before_matching(self):
        decorated = b"\x1b[36msmithproxy(lab)\x1b[0m# "
        plain = admin_cli.AdminCli._plain(decorated)
        self.assertEqual(plain, b"smithproxy(lab)# ")
        self.assertIsNotNone(admin_cli.PROMPT.search(plain))


if __name__ == "__main__":
    unittest.main()
