#!/usr/bin/env python3
"""Offline unit tests for smoke_test.py helper utilities."""

import unittest

import smoke_test


class SmokeTestHelpersUnitTest(unittest.TestCase):
    def test_parse_sse_frames_handles_split_utf8_and_crlf(self) -> None:
        raw = (
            b": keepalive\r\n\r\n"
            b'event: meta\r\ndata: {"request_id":"req-1"}\r\n\r\n'
            + 'event: delta\ndata: {"text":"中文流式"}\n\n'.encode("utf-8")
            + b'event: done\ndata: {"status":"completed"}\n\n'
        )
        idx = raw.index(b"\xe4") + 1
        frames = smoke_test.parse_sse_frames([raw[:idx], raw[idx:]])
        self.assertEqual(
            frames,
            [
                ("meta", '{"request_id":"req-1"}'),
                ("delta", '{"text":"中文流式"}'),
                ("done", '{"status":"completed"}'),
            ],
        )

    def test_w3c_trace_id_validation(self) -> None:
        self.assertTrue(smoke_test.is_valid_w3c_trace_id("0123456789abcdef0123456789abcdef"))
        self.assertFalse(smoke_test.is_valid_w3c_trace_id("0" * 32))
        self.assertFalse(smoke_test.is_valid_w3c_trace_id("ABCDEF" + "0" * 26))
        self.assertFalse(smoke_test.is_valid_w3c_trace_id("short"))

    def test_secret_leak_detector(self) -> None:
        smoke_test.assert_no_secret_leak('{"ok":true}', {"K": "super-secret-value"})
        with self.assertRaises(AssertionError):
            smoke_test.assert_no_secret_leak(
                '{"leaked":"super-secret-value"}', {"K": "super-secret-value"}
            )

    def test_multipart_form_encoding(self) -> None:
        body, ctype = smoke_test.encode_multipart_form_data(
            {"tenant_id": "tenant-local"},
            "file",
            "sample.md",
            b"# Hello\n",
        )
        self.assertIn("multipart/form-data; boundary=", ctype)
        self.assertIn(b'name="tenant_id"', body)
        self.assertIn(b'filename="sample.md"', body)
        self.assertIn(b"# Hello\n", body)

    def test_parse_sse_frames_replaces_invalid_utf8_without_dropping_frame(self) -> None:
        raw = b'event: delta\ndata: {"text":"bad:\xff\xfe\xfd\xfc:ok"}\n\n'
        frames = smoke_test.parse_sse_frames([raw])
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0][0], "delta")
        self.assertIn(":ok", frames[0][1])

    def test_invalid_suite_returns_nonzero(self) -> None:
        rc = smoke_test.main(["--suite", "nonexistent_suite"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
