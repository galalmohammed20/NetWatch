"""Local-only web application; captures are temporary and never sent off-device."""
import argparse
import hmac
import json
import re
import secrets
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from urllib.parse import unquote, urlsplit, parse_qs

from . import __version__
from .analyzer import Config, analyze
from .pcap import CaptureError, MAX_CAPTURE
from .report import render

ASSETS = files("netwatch").joinpath("web_assets")


class LocalServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port=8765):
        super().__init__(("127.0.0.1", port), Handler)
        self.token = secrets.token_urlsafe(32)
        self.origin = f"http://127.0.0.1:{self.server_port}"

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(15)
        return connection, address


class Handler(BaseHTTPRequestHandler):
    server_version = "NetWatch"
    sys_version = ""

    def log_message(self, *_):
        # Don't log any capture names, request URLs, or metadata.
        pass

    def reply(self, status, body, mime="application/json; charset=utf-8"):
        if isinstance(body, dict):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(body)

    def error(self, status, message):
        self.reply(status, {"error": message})

    def local_host(self):
        return self.headers.get("Host") == self.server.origin.removeprefix("http://")

    def do_GET(self):
        if not self.local_host():
            return self.error(403, "Use the displayed loopback URL.")
        routes = {"/": ("index.html", "text/html; charset=utf-8"),
                  "/style.css": ("style.css", "text/css; charset=utf-8"),
                  "/app.js": ("app.js", "text/javascript; charset=utf-8")}
        entry = routes.get(self.path)
        if not entry:
            return self.error(404, "Not found.")
        name, mime = entry
        body = ASSETS.joinpath(name).read_bytes()
        if name == "index.html":
            body = body.replace(b"__SESSION_TOKEN__", self.server.token.encode("ascii"))
        self.reply(200, body, mime)

    def do_POST(self):
        if not self.local_host() or self.headers.get("Origin") != self.server.origin:
            return self.error(403, "Only same-origin local requests are allowed.")
        token = self.headers.get("X-NetWatch-Token", "")
        if not hmac.compare_digest(token.encode("utf-8"), self.server.token.encode("ascii")):
            return self.error(403, "Invalid session token. Refresh the page.")
        path = urlsplit(self.path)
        if path.path not in ("/api/analyze", "/api/demo"):
            return self.error(404, "Not found.")
        try:
            fields = parse_qs(path.query, max_num_fields=3, strict_parsing=True) if path.query else {}
            if any(k not in ("syn", "ports", "dns") or len(v) != 1 for k, v in fields.items()):
                raise ValueError("Invalid threshold parameters.")
            vals = [int(fields.get(k, [d])[0]) for k, d in (("syn", 10), ("ports", 8), ("dns", 5))]
            if not all(1 <= v <= 200000 for v in vals):
                raise ValueError("Thresholds must be integers between 1 and 200,000.")
            cfg = Config(*vals)
            if path.path == "/api/demo":
                if self.headers.get("Content-Length", "0") != "0":
                    return self.error(400, "Demo request must not include a body.")
                filename = "synthetic-demo.pcap"
                raw = ASSETS.joinpath("demo.pcap").read_bytes()
            else:
                if self.headers.get("Transfer-Encoding"):
                    return self.error(400, "Chunked uploads are not supported.")
                lengths = self.headers.get_all("Content-Length", [])
                if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0]):
                    return self.error(411, "A valid content length is required.")
                length = int(lengths[0])
                if not 24 <= length <= MAX_CAPTURE:
                    return self.error(413, "Select a classic PCAP between 24 bytes and 64 MiB.")
                if self.headers.get_content_type() != "application/octet-stream":
                    return self.error(415, "Expected a binary PCAP file.")
                filename = unquote(self.headers.get("X-Capture-Name", "capture.pcap"))
                # Display label only, never use it as a filesystem path.
                filename = filename.replace("\\", "/").split("/")[-1]
                filename = "".join(c for c in filename if c.isprintable())[:150] or "capture.pcap"
                raw = self.rfile.read(length)
                if len(raw) != length:
                    return self.error(400, "Incomplete upload.")
            with tempfile.TemporaryDirectory(prefix="netwatch-") as folder:
                capture = Path(folder) / "capture.pcap"
                capture.write_bytes(raw)
                del raw
                report = analyze(capture, cfg)
            report["capture"] = filename
            self.reply(200, {"report": report, "html": render(report)})
        except (CaptureError, ValueError) as exc:
            self.error(400, str(exc))
        except OSError:
            self.error(400, "Could not read the capture. Try again with a smaller file.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run NetWatch's offline local web dashboard.")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("Port must be 1â€“65535.")
    try:
        with LocalServer(args.port) as server:
            print(f"NetWatch is running at {server.origin}/", flush=True)
            print("Open this URL in your browser. Press Ctrl+C to stop.", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass
    except OSError as error:
        parser.exit(2, f"Could not start NetWatch: {error}. Try another port.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

