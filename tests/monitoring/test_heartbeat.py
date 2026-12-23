import contextlib
import io
import os
import sys
import tempfile
import unittest
import urllib.error

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "roles", "monitoring_agent", "files"))
from vpsmon import heartbeat  # noqa: E402


class FakeResp:
    def __init__(self, status):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class HeartbeatTests(unittest.TestCase):
    def test_missing_file_means_no_url(self):
        self.assertIsNone(heartbeat.read_url("/nonexistent/x"))

    def test_only_https_urls_accepted(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "u")
            for text, want in (("https://hc.example/abc\n", "https://hc.example/abc"), ("http://insecure.example/x", None), ("", None)):
                with open(p, "w") as fh:
                    fh.write(text)
                self.assertEqual(heartbeat.read_url(p), want)

    def test_a_file_that_is_not_one_plain_link_is_refused_without_printing_it(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "u")
            for text in ("https://hc.example/S3CRET\n# my check\n", '"https://hc.example/S3CRET"', "https://hc.example/S3CRET x"):
                with open(p, "w") as fh:
                    fh.write(text)
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertIsNone(heartbeat.read_url(p), text)
                self.assertIn("not one plain https link", err.getvalue())
                self.assertNotIn("S3CRET", err.getvalue())

    def test_ping_success_and_failure(self):
        self.assertTrue(heartbeat.ping("https://x", opener=lambda req, timeout: FakeResp(200)))
        self.assertFalse(heartbeat.ping("https://x", opener=lambda req, timeout: FakeResp(500)))

        def boom(req, timeout):
            raise urllib.error.URLError("down")
        self.assertFalse(heartbeat.ping("https://x", opener=boom))


if __name__ == "__main__":
    unittest.main()
