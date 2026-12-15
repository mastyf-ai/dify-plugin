"""Client behaviour against a stand-in server: proof check, fail-closed errors, URL rules, no redirects, no token leaks."""
import hashlib
import hmac
import json
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools import _client  # noqa: E402
from tools._client import CheckClient, CheckServiceError, normalise_base_url  # noqa: E402

TOKEN = "t" * 40


class Fake(BaseHTTPRequestHandler):
    mode = "ok"   # ok | badproof | redirect | 500 | 400 | nodecision | longreason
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
        if Fake.mode == "400":
            return self._send(400, {"error": "INTERNAL-DETAIL-FROM-SOME-OTHER-SERVICE"})
        if Fake.mode == "longreason":
            return self._send(200, {"decision": "block", "reason": "r" * 5000, "id": "c3"})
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
    ("http://10.0.3.7:4100", True),
    ("http://192.168.1.20:4100", True),
    ("http://mastyf-check:4100", True),           # Docker Compose service name
    ("http://checks.example.com", False),          # token in clear text over the internet
    ("https://user:pw@checks.example.com", False),
    ("https://checks.example.com/?x=1", False),
    ("ftp://checks.example.com", False),
    ("", False),
    # never a check service: loopback (inside Dify), link-local, metadata, unspecified, multicast
    ("http://localhost:4100", False),
    ("http://127.0.0.1:4100", False),
    ("http://[::1]:4100", False),
    ("https://app.localhost", False),
    ("http://169.254.169.254", False),             # AWS / GCP / Azure metadata
    ("https://169.254.169.254/latest", False),
    ("http://[fd00:ec2::254]", False),              # AWS metadata over IPv6
    ("https://100.100.100.200", False),             # Alibaba Cloud metadata
    ("http://[::ffff:169.254.169.254]", False),     # IPv4-mapped IPv6
    ("http://[fe80::1]:4100", False),
    ("http://0.0.0.0:4100", False),
    ("http://0.1.2.3:4100", False),
    ("https://224.0.0.1", False),
])
def test_url_rules(url, ok):
    if ok:
        assert normalise_base_url(url).startswith(("http://", "https://"))
    else:
        with pytest.raises(CheckServiceError):
            normalise_base_url(url)


def test_loopback_only_when_running_on_the_developer_machine(monkeypatch, tmp_path):
    assert normalise_base_url("http://127.0.0.1:4100", allow_loopback=True) == "http://127.0.0.1:4100"
    monkeypatch.chdir(tmp_path)   # away from any developer .env
    monkeypatch.delenv("INSTALL_METHOD", raising=False)
    with pytest.raises(CheckServiceError, match="loopback"):
        CheckClient("http://127.0.0.1:4100", TOKEN)
    monkeypatch.setenv("INSTALL_METHOD", "local")      # installed in Dify
    with pytest.raises(CheckServiceError, match="loopback"):
        CheckClient("http://localhost:4100", TOKEN)
    monkeypatch.setenv("INSTALL_METHOD", "remote")     # Dify remote debugging on the developer's machine
    assert CheckClient("http://127.0.0.1:4100", TOKEN).allow_loopback is True


def _resolve_to(monkeypatch, *addresses, port=None):
    """Make every DNS lookup answer `addresses`; record lookups and socket connects."""
    monkeypatch.setattr(_client.urllib.request, "getproxies", lambda: {})
    lookups, connects = [], []
    real_socket = socket.socket

    def fake_getaddrinfo(host, p, *a, **kw):
        lookups.append(host)
        return [(socket.AF_INET6 if ":" in a_ else socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 (a_, port or p, 0, 0) if ":" in a_ else (a_, port or p)) for a_ in addresses]

    class RecordingSocket(real_socket):
        def connect(self, addr):
            connects.append(addr)
            return super().connect(addr)
    monkeypatch.setattr(_client.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(_client.socket, "socket", RecordingSocket)
    return lookups, connects


@pytest.mark.parametrize("address", ["169.254.169.254", "fd00:ec2::254", "::ffff:169.254.169.254", "127.0.0.1",
                                     "0.0.0.0", "2002:a9fe:a9fe::1", "64:ff9b::a9fe:a9fe", "2001:0:4136:e378::1"])
def test_a_name_resolving_to_a_refused_address_gets_no_connection(monkeypatch, address):
    lookups, connects = _resolve_to(monkeypatch, address)
    c = CheckClient("https://metadata.example.com", TOKEN, allow_loopback=False)
    for call in (c.verify, lambda: c.check_call("x", {})):
        with pytest.raises(CheckServiceError):
            call()
    assert lookups and not connects


def test_one_bad_address_among_good_ones_is_refused(monkeypatch):
    lookups, connects = _resolve_to(monkeypatch, "93.184.216.34", "169.254.169.254")
    with pytest.raises(CheckServiceError, match="metadata"):
        CheckClient("https://mixed.example.com", TOKEN).check_call("x", {})
    assert not connects


def test_the_connection_goes_to_the_checked_address_with_one_lookup(monkeypatch, server):
    """No second DNS lookup between check and connect (DNS rebinding): the name is resolved once per request
    and the socket connects to exactly that address."""
    port = int(server.rsplit(":", 1)[1])
    lookups, connects = _resolve_to(monkeypatch, "127.0.0.1", port=port)
    c = CheckClient(f"http://mastyf-check:{port}", TOKEN, allow_loopback=True)
    assert c.check_call("read_file", {"path": "README.md"})["decision"] == "allow"
    assert lookups == ["mastyf-check"] and connects == [("127.0.0.1", port)]


@pytest.mark.parametrize("url", ["http://[2002:a9fe:a9fe::1]", "http://[64:ff9b::a9fe:a9fe]",
                                 "http://[64:ff9b:1::a9fe:a9fe]", "http://[2001:0:4136:e378::1]", "http://[fec0::1]"])
def test_ipv4_hidden_in_ipv6_is_judged_as_ipv4(url):
    with pytest.raises(CheckServiceError):
        normalise_base_url(url)


def test_nat64_of_a_public_address_is_allowed_over_https():
    assert normalise_base_url("https://[64:ff9b::808:808]").startswith("https://")


def test_a_name_that_does_not_resolve_fails_closed(monkeypatch):
    monkeypatch.setattr(_client.urllib.request, "getproxies", lambda: {})

    def fail(*a, **kw):
        raise socket.gaierror("no such host")
    monkeypatch.setattr(_client.socket, "getaddrinfo", fail)
    with pytest.raises(CheckServiceError, match="Could not reach"):
        CheckClient("https://nowhere.example.com", TOKEN).check_call("x", {})


def test_error_bodies_are_never_shown(server):
    Fake.mode = "400"
    with pytest.raises(CheckServiceError) as e:
        CheckClient(server, TOKEN).check_call("x", {})
    assert "INTERNAL-DETAIL" not in str(e.value) and "HTTP 400" in str(e.value)


def test_a_long_reason_is_capped(server):
    Fake.mode = "longreason"
    v = CheckClient(server, TOKEN).check_call("x", {})
    assert v["decision"] == "block" and len(v["reason"]) == _client.MAX_REASON_CHARS
