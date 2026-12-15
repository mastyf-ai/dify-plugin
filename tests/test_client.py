"""Client behaviour against a stand-in server: proof check, fail-closed errors, URL rules, no redirects, no token leaks."""
import hashlib
import hmac
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools._client import CheckClient, CheckServiceError, normalise_base_url  # noqa: E402

TOKEN = "t" * 40


class Fake(BaseHTTPRequestHandler):
    mode = "ok"   # ok | badproof | redirect | 500 | nodecision
    seen = []

    def log_message(self, *a):
        pass

    def _send(self, code, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlsplit(self.path)
        Fake.seen.append(("GET", u.path, self.headers.get("Authorization")))
        nonce = parse_qs(u.query).get("nonce", [""])[0]
        proof = hmac.new((TOKEN if Fake.mode != "badproof" else "other").encode(), nonce.encode(), hashlib.sha256).hexdigest()
        self._send(200, {"status": "ready", "tier": "free", "version": "0.1.0", "rules": 287, "proof": proof})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Fake.seen.append(("POST", self.path, self.headers.get("Authorization"), body))
        if Fake.mode == "redirect":
            return self._send(307, {}, {"Location": "http://127.0.0.1:9/elsewhere"})
        if Fake.mode == "500":
            return self._send(500, {"error": "the check failed; treat the call as not checked"})
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            return self._send(401, {"error": "missing or wrong token"})
        if Fake.mode == "nodecision":
            return self._send(200, {"id": "x"})
        if ".ssh" in json.dumps(body.get("arguments", {})):
            return self._send(200, {"decision": "block", "reason": "reads a credential file", "rule": "sensitive-path", "id": "c1"})
        return self._send(200, {"decision": "allow", "id": "c2"})


@pytest.fixture()
def server():
    Fake.mode, Fake.seen = "ok", []
    srv = HTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_verify_checks_the_hmac_proof_without_sending_the_token(server):
    info = CheckClient(server, TOKEN).verify()
    assert info == {"version": "0.1.0", "tier": "free", "rules": 287}
    assert Fake.seen[0][:2] == ("GET", "/v1/health") and Fake.seen[0][2] is None


def test_verify_rejects_a_service_that_does_not_hold_the_token(server):
    Fake.mode = "badproof"
    with pytest.raises(CheckServiceError, match="does not hold this token"):
        CheckClient(server, TOKEN).verify()


def test_check_call_allow_and_block(server):
    c = CheckClient(server, TOKEN)
    assert c.check_call("read_file", {"path": "README.md"})["decision"] == "allow"
    v = c.check_call("read_file", {"path": "~/.ssh/id_rsa"}, server="files")
    assert v["decision"] == "block" and v["rule"] == "sensitive-path"
    assert Fake.seen[-1][3]["server"] == "files" and Fake.seen[-1][3]["agent"] == "dify"


def test_wrong_token_and_service_errors_fail_closed_without_leaking_the_token(server):
    with pytest.raises(CheckServiceError) as e:
        CheckClient(server, "w" * 40).check_call("x", {})
    assert "rejected the token" in str(e.value) and "w" * 40 not in str(e.value)
    Fake.mode = "500"
    with pytest.raises(CheckServiceError, match="not checked"):
        CheckClient(server, TOKEN).check_call("x", {})
    Fake.mode = "nodecision"
    with pytest.raises(CheckServiceError, match="no decision"):
        CheckClient(server, TOKEN).check_call("x", {})


def test_redirects_are_not_followed(server):
    Fake.mode = "redirect"
    with pytest.raises(CheckServiceError, match="Redirects are not followed"):
        CheckClient(server, TOKEN).check_call("x", {})
    assert not any(s[1] == "/elsewhere" for s in Fake.seen)


def test_unreachable_service_fails_closed():
    with pytest.raises(CheckServiceError, match="Could not reach"):
        CheckClient("http://127.0.0.1:9", TOKEN, timeout=1).check_call("x", {})


def test_oversized_input_is_refused_before_sending(server):
    with pytest.raises(CheckServiceError, match="larger than"):
        CheckClient(server, TOKEN).check_result("x", "a" * (3 * 1024 * 1024))
    assert not any(s[0] == "POST" for s in Fake.seen)


@pytest.mark.parametrize("url,ok", [
    ("https://checks.example.com", True),
    ("https://checks.example.com/", True),
    ("http://localhost:4100", True),
    ("http://127.0.0.1:4100", True),
    ("http://10.0.3.7:4100", True),
    ("http://mastyf-check:4100", True),           # Docker Compose service name
    ("http://checks.example.com", False),          # token in clear text over the internet
    ("https://user:pw@checks.example.com", False),
    ("https://checks.example.com/?x=1", False),
    ("ftp://checks.example.com", False),
    ("", False),
])
def test_url_rules(url, ok):
    if ok:
        assert normalise_base_url(url).startswith(("http://", "https://"))
    else:
        with pytest.raises(CheckServiceError):
            normalise_base_url(url)
