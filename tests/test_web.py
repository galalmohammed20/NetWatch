"""HTTP integration tests for the actual local application entry points."""
import http.client
import json
import threading
import unittest
from pathlib import Path
from netwatch.web import LocalServer

DEMO = Path(__file__).resolve().parents[1] / "examples" / "synthetic-demo.pcap"


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = LocalServer(0)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, raw=None, extra=None):
        headers = {"Origin": self.server.origin, "X-NetWatch-Token": self.server.token}
        headers.update(extra or {})
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            connection.request(method, path, raw, headers)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            connection.close()

    def test_page_assets(self):
        for path in ("/", "/style.css", "/app.js"):
            status, headers, body = self.request("GET", path)
            self.assertEqual(status, 200)
            self.assertIn("no-store", headers["Cache-Control"])
            self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
            self.assertTrue(body)
        self.assertIn(self.server.token.encode(), self.request("GET", "/")[2])

    def test_demo_counts(self):
        status, _, body = self.request("POST", "/api/demo")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["report"]["packet_count"], 26)
        self.assertEqual(len(data["report"]["indicators"]), 3)
        self.assertIn("NetWatch Report", data["html"])

    def test_upload_and_no_path_interpretation(self):
        status, _, body = self.request("POST", "/api/analyze", DEMO.read_bytes(), {
            "Content-Type": "application/octet-stream", "X-Capture-Name": "../%3Cscript%3E.pcap"})
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["report"]["capture"], "<script>.pcap")
        self.assertIn("&lt;script&gt;.pcap", data["html"])
        self.assertNotIn("<script>", data["html"])

    def test_invalid_data(self):
        status, _, body = self.request("POST", "/api/analyze", b"invalid"*5, {"Content-Type":"application/octet-stream"})
        self.assertEqual(status, 400)
        self.assertIn("PCAP", json.loads(body)["error"])

    def test_bounds(self):
        self.assertEqual(self.request("POST", "/api/analyze", b"x", {"Content-Type":"application/octet-stream"})[0], 413)

    def test_thresholds(self):
        status, _, body = self.request("POST", "/api/demo?syn=20&ports=20&dns=20")
        self.assertEqual(status, 200)
        self.assertEqual(len(json.loads(body)["report"]["indicators"]), 0)
        self.assertEqual(self.request("POST", "/api/demo?syn=0")[0], 400)

    def test_origin_token_host_and_path(self):
        for headers in ({"Origin":"http://example.test"}, {"X-NetWatch-Token":"wrong"}, {"Host":"example.test"}):
            self.assertEqual(self.request("POST", "/api/demo", extra=headers)[0], 403)
        self.assertEqual(self.request("GET", "/../README.md")[0], 404)

    def test_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
