"""WebPosture against a badly configured site on localhost."""
import http.server
import json
import threading

import pytest

from webposture import cli


class Bad(http.server.BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29"
    sys_version = ""

    def log_message(self, *a):
        pass

    def send(self, status, body, extra=None):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "PHP/7.2.1")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def do_GET(self):
        o = self.headers.get("Origin")
        extra = {"Set-Cookie": "PHPSESSID=abc123; path=/"}
        if o:
            extra.update({"Access-Control-Allow-Origin": o, "Access-Control-Allow-Credentials": "true"})
        host = self.headers.get("Host", "")
        if self.path.startswith("/") and "%ff" in self.path:
            return self.send(500, "<b>Fatal error</b>: Uncaught Exception in /var/www/index.php:12")
        self.send(200, '<html><title>Login</title><a href="http://%s/next">n</a><input type="password"></html>' % host, extra)

    def do_OPTIONS(self):
        self.send(200, "", {"Allow": "GET, POST, PUT, DELETE, OPTIONS, TRACE"})

    def do_TRACE(self):
        lines = "".join("%s: %s\r\n" % kv for kv in self.headers.items())
        self.send(200, "TRACE %s HTTP/1.1\r\n%s" % (self.path, lines))


class Good(Bad):
    server_version = "nginx"

    def do_GET(self):
        self.send(200, "<html><title>Home</title></html>", {
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer", "Set-Cookie": "sid=1; Secure; HttpOnly; SameSite=Lax"})

    def do_OPTIONS(self):
        self.send(200, "", {"Allow": "GET, HEAD"})

    def do_TRACE(self):
        self.send(405, "")


def serve(h):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), h)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


@pytest.fixture(scope="module")
def sites():
    a, b = serve(Bad), serve(Good)
    yield "http://127.0.0.1:%d/" % a.server_address[1], "http://127.0.0.1:%d/" % b.server_address[1]
    a.shutdown()
    b.shutdown()


def test_posture(sites, tmp_path):
    out = tmp_path / "o.json"
    assert cli.main(list(sites) + ["-q", "-o", str(out), "--format", "json", "--no-legacy-tls", "-t", "3"]) == 0
    doc = json.loads(out.read_text())
    bad_port = int(sites[0].rsplit(":", 1)[1].strip("/"))
    bad = {f["check"]: f["severity"] for f in doc["findings"] if f["port"] == bad_port}
    good = {f["check"] for f in doc["findings"] if f["port"] != bad_port}
    assert bad["web-cors-reflect"] == "high"
    assert bad["web-trace"] == "low" and "web-risky-methods" in bad
    assert bad["web-host-header"] == "medium"
    assert bad["web-verbose-errors"] == "medium"
    assert bad["web-cookie-flags"] == "medium"
    assert "web-clickjacking" in bad and "web-version-disclosure" in bad and "web-missing-headers" in bad
    assert not good & {"web-cors-reflect", "web-trace", "web-host-header", "web-cookie-flags", "web-clickjacking", "web-missing-headers"}
    grades = {r["url"]: r["grade"] for r in doc["results"]}
    assert grades[sites[1]] < grades[sites[0]]     # 'A' sorts before 'D'/'F'


def test_passive_only(sites, tmp_path):
    out = tmp_path / "o.json"
    assert cli.main([sites[0], "-q", "-o", str(out), "--format", "json", "--no-active", "--no-legacy-tls", "-t", "3"]) == 0
    checks = {f["check"] for f in json.loads(out.read_text())["findings"]}
    assert "web-cors-reflect" not in checks and "web-trace" not in checks and "web-clickjacking" in checks
