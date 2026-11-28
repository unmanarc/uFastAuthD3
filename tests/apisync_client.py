"""Verify APISync HTTP serialization and response handling without external services."""

import http.server
import json
import subprocess
import sys
import threading
import urllib.parse
import tempfile
from pathlib import Path


class Fixture(http.server.BaseHTTPRequestHandler):
    """Record client requests and return endpoint-specific JSON responses."""

    requests = []

    def log_message(self, *_args):
        """Keep successful fixture traffic quiet."""

    def do_POST(self):
        """Return realistic success, authentication failure and malformed responses."""
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        url = urllib.parse.urlsplit(self.path)
        self.requests.append((url, body, self.headers))
        endpoint = url.path.rsplit("/", 1)[-1]
        status = 200
        response = {}
        if body.get("APIKEY") != "fixture-secret":
            status = 401
            response = {"error": "unauthorized"}
        elif endpoint == "getApplicationJWTConfig":
            response = {"tokensConfiguration": {"signAlgorithm": "HS256"}}
        elif endpoint == "getApplicationJWTValidationKey":
            response = "fixture-validation-secret"
        data = b"invalid-json" if endpoint == "invalidResponse" else json.dumps(response).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    """Run the compiled client and validate wire-level patch and credential semantics."""
    with tempfile.TemporaryDirectory() as directory, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
        key = Path(directory) / "local.key"
        key.write_text("fixture-local-secret")
        key.chmod(0o600)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            subprocess.run([sys.argv[1], str(server.server_port), str(key)], check=True, timeout=20)
        finally:
            server.shutdown()
            thread.join()
    requests = Fixture.requests
    assert len(requests) == 15, len(requests)
    for url, body, headers in requests:
        assert urllib.parse.parse_qs(url.query) == {"APP": ["Fixture & app/+"]}
        assert headers["Content-Type"] == "application/json"
        assert headers["Host"].startswith("127.0.0.1:")
        assert body["APIKEY"] in ("fixture-secret", "wrong")
    patches = [body["branding"] for url, body, _ in requests if url.path.endswith("updateApplicationBranding")]
    assert patches[:3] == [
        {"icon": "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+/6S8AAAAASUVORK5CYII=", "logo": None}, {}, {"logo": None}
    ]
    for url, body, _ in requests:
        if url.path.endswith("updateAccessControlContext"):
            assert body == {"APIKEY": "fixture-secret", "scopes": [], "roles": [], "activities": []}
        elif "JWT" in url.path:
            assert body in ({"APIKEY": "fixture-secret"}, {"APIKEY": "wrong"})


if __name__ == "__main__":
    main()
