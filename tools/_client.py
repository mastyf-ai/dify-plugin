"""Client for a Mastyf check service (`npx @mastyf_ai/check serve`, or its Docker image) that the user runs themselves.

Security rules:
- The token is sent only to the URL the user configured, never echoed in errors or logs.
- HTTPS is required unless the host is private (a private IP or a single-label Docker/Kubernetes host).
- Never to link-local or cloud metadata addresses, or to addresses that can't host a service (IPv4 carried
  in IPv6 - mapped, 6to4, NAT64 - is judged as IPv4). The host name is resolved once per connection, every
  address is checked, and the socket connects to a checked address: no second lookup, so no DNS rebinding.
  HTTPS certificates are still verified against the host name. Through a configured proxy (such as
  Dify's SSRF proxy) the proxy connects and applies its own policy.
- Never to loopback: inside Dify, 127.0.0.1 is the plugin's own runtime. Allowed only when the plugin
  runs on the developer's machine (Dify remote debugging, INSTALL_METHOD=remote).
- Redirects are never followed, so the token can't be forwarded elsewhere.
- Error messages are fixed texts: nothing from a response body is shown, except a decision's reason.
- Every failure raises CheckServiceError; callers treat it as "not allowed" (fail closed).
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import secrets
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_TIMEOUT = 10.0
MAX_BODY_BYTES = 2 * 1024 * 1024   # the check service's default request limit
MAX_REASON_CHARS = 500

# Cloud metadata endpoints outside the link-local range (AWS IPv6, Alibaba Cloud).
_METADATA = {ipaddress.ip_address("fd00:ec2::254"), ipaddress.ip_address("100.100.100.200")}
# 0.0.0.0/8 means "this host" and can reach local services on Linux.
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")
# NAT64 prefixes embed an IPv4 address in the last 32 bits.
_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
_UNREACHABLE = "Could not reach the Mastyf check service. Check the URL and that the service is running."


class CheckServiceError(Exception):
    """The check could not be completed. The message is safe to show to users."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):   # noqa: D102
        return None   # urllib then raises HTTPError for the 3xx response


def loopback_allowed_by_default() -> bool:
    """Loopback is only meaningful when the plugin runs on the developer's own machine (remote debugging).
    Read the install method the way the SDK does: the environment first, then the plugin's .env file
    (the SDK reads .env without exporting it to the environment)."""
    try:
        from dify_plugin import DifyPluginEnv
        method = DifyPluginEnv().INSTALL_METHOD.value
    except Exception:   # noqa: BLE001 - SDK missing or unreadable settings: fall back to the environment
        method = os.environ.get("INSTALL_METHOD", "")
    return str(method).strip().lower() == "remote"


def _ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an address; an IPv6 address that carries an IPv4 one (mapped, 6to4, NAT64) is judged by that IPv4."""
    try:
        ip = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return ip.ipv4_mapped
        if ip.sixtofour:
            return ip.sixtofour
        if any(ip in net for net in _NAT64):
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def _refusal(ip, allow_loopback: bool) -> str | None:
    """Why this address can't be a check service, or None if it can."""
    if isinstance(ip, ipaddress.IPv6Address) and (ip.teredo or ip.is_site_local):
        return "The check service URL points at an address that can't host a service."
    if ip in _METADATA or ip.is_link_local:
        return "The check service URL points at a link-local or cloud metadata address, which is not allowed."
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip in _THIS_NETWORK:
        return "The check service URL points at an address that can't host a service."
    if ip.is_loopback and not allow_loopback:
        return ("The check service URL points at this machine (loopback). Inside Dify that is the plugin's own "
                "runtime, not your service: use the address of the machine or container that runs it.")
    return None


def _is_private_host(host: str) -> bool:
    if host == "localhost" or "." not in host:   # single-label names: Docker Compose services, k8s short names
        return True
    ip = _ip(host)
    return bool(ip and (ip.is_loopback or ip.is_private))


def normalise_base_url(url: str, allow_loopback: bool = False) -> str:
    """Validate the configured service URL and return it without a trailing slash."""
    url = (url or "").strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise CheckServiceError("The check service URL must start with https:// (or http:// for a private address).")
    if parts.username or parts.password:
        raise CheckServiceError("Put the token in the token field, not in the URL.")
    if parts.query or parts.fragment:
        raise CheckServiceError("The check service URL must not contain a query string or fragment.")
    host = parts.hostname
    if host == "localhost" or host.endswith(".localhost"):
        if not allow_loopback:
            raise CheckServiceError(_refusal(ipaddress.ip_address("127.0.0.1"), False))
    elif (ip := _ip(host)) is not None and (why := _refusal(ip, allow_loopback)):
        raise CheckServiceError(why)
    if parts.scheme == "http" and not _is_private_host(host):
        raise CheckServiceError("Use https:// for a check service on a public address, so the token is never sent in clear text.")
    return url.rstrip("/")


def _uses_proxy(scheme: str, host: str) -> bool:
    proxies = urllib.request.getproxies()
    return bool(proxies.get(scheme)) and not urllib.request.proxy_bypass(host)


def safe_addresses(host: str, port: int, allow_loopback: bool) -> list[tuple[int, tuple]]:
    """Resolve once and return (family, sockaddr) pairs, refusing if ANY address is one a service can't be at."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        raise CheckServiceError(_UNREACHABLE) from None
    out = []
    for family, _type, _proto, _canon, sockaddr in infos:
        ip = _ip(str(sockaddr[0]))
        if ip is None:
            raise CheckServiceError(_UNREACHABLE)
        why = _refusal(ip, allow_loopback)
        if why:
            raise CheckServiceError(why)
        out.append((family, sockaddr))
    if not out:
        raise CheckServiceError(_UNREACHABLE)
    return out


def _connect_pinned(host: str, port: int, timeout, allow_loopback: bool) -> socket.socket:
    """Connect to an address checked by safe_addresses: no second DNS lookup, so no rebinding in between."""
    if timeout is socket._GLOBAL_DEFAULT_TIMEOUT:   # noqa: SLF001
        timeout = DEFAULT_TIMEOUT
    last: OSError | None = None
    for family, sockaddr in safe_addresses(host, port, allow_loopback):
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(sockaddr)
            return sock
        except OSError as e:
            sock.close()
            last = e
    raise last or OSError("could not connect")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *a, allow_loopback: bool = False, **kw):
        super().__init__(*a, **kw)
        self._allow_loopback = allow_loopback

    def connect(self):
        self.sock = _connect_pinned(self.host, self.port, self.timeout, self._allow_loopback)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *a, allow_loopback: bool = False, **kw):
        super().__init__(*a, **kw)
        self._allow_loopback = allow_loopback

    def connect(self):
        sock = _connect_pinned(self.host, self.port, self.timeout, self._allow_loopback)
        # The certificate is still verified against the host name in the URL.
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, allow_loopback: bool):
        super().__init__()
        self.allow_loopback = allow_loopback

    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req, allow_loopback=self.allow_loopback)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, allow_loopback: bool):
        super().__init__()
        self.allow_loopback = allow_loopback

    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context, allow_loopback=self.allow_loopback)


def _opener(scheme: str, host: str, allow_loopback: bool) -> urllib.request.OpenerDirector:
    """Direct connections are pinned to checked addresses. Through a configured proxy (such as Dify's SSRF
    proxy) the proxy makes the connection and applies its own policy."""
    if _uses_proxy(scheme, host):
        return urllib.request.build_opener(_NoRedirect)
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect,
                                       _PinnedHTTPHandler(allow_loopback), _PinnedHTTPSHandler(allow_loopback))


class CheckClient:
    def __init__(self, base_url: str, token: str, timeout: float = DEFAULT_TIMEOUT, allow_loopback: bool | None = None):
        self.allow_loopback = loopback_allowed_by_default() if allow_loopback is None else allow_loopback
        self.base = normalise_base_url(base_url, self.allow_loopback)
        self.token = (token or "").strip()
        if not self.token:
            raise CheckServiceError("The check service token is missing.")
        self.timeout = timeout

    # ---- requests ----
    def _request(self, method: str, path: str, body: dict | None = None, auth: bool = True) -> dict:
        parts = urllib.parse.urlsplit(self.base)
        opener = _opener(parts.scheme, parts.hostname, self.allow_loopback)
        data = None
        headers = {"Accept": "application/json", "User-Agent": "mastyf-dify-plugin"}
        if body is not None:
            data = json.dumps(body, ensure_ascii=False, default=str).encode("utf-8")
            if len(data) > MAX_BODY_BYTES:
                raise CheckServiceError("This input is larger than the check service accepts (2 MB).")
            headers["Content-Type"] = "application/json"
        if auth:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_BODY_BYTES + 1)
        except urllib.error.HTTPError as e:
            raise CheckServiceError(self._explain(e)) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise CheckServiceError("Could not reach the Mastyf check service. Check the URL and that the service is running.") from None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise CheckServiceError("The check service returned an unreadable answer.") from None
        if not isinstance(parsed, dict):
            raise CheckServiceError("The check service returned an unexpected answer.")
        return parsed

    @staticmethod
    def _explain(e: urllib.error.HTTPError) -> str:
        if 300 <= e.code < 400:
            return "The check service URL redirects elsewhere; enter its final address. Redirects are not followed."
        if e.code == 401:
            return "The check service rejected the token."
        if e.code == 404:
            return "No Mastyf check service at this URL (404)."
        if e.code == 413:
            return "This input is larger than the check service accepts."
        if e.code == 400:
            return "The check service could not read the request (HTTP 400); see the service's log for the reason."
        return f"The check failed on the service (HTTP {e.code}); treat the call as not checked."

    # ---- API ----
    def verify(self) -> dict:
        """Confirm the URL is a Mastyf check service that knows this token, without sending the token:
        the service answers a random nonce with HMAC-SHA256(token, nonce)."""
        nonce = secrets.token_urlsafe(24)
        info = self._request("GET", "/v1/health?nonce=" + nonce, auth=False)
        if info.get("status") != "ready":
            raise CheckServiceError("The service at this URL is not a ready Mastyf check service.")
        expected = hmac.new(self.token.encode("utf-8"), nonce.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(info.get("proof") or ""), expected):
            raise CheckServiceError("The check service at this URL does not hold this token.")
        return {k: info.get(k) for k in ("version", "tier", "rules")}

    def check_call(self, tool: str, arguments: dict[str, Any], server: str | None = None, session: str | None = None) -> dict:
        body: dict[str, Any] = {"tool": tool, "arguments": arguments, "agent": "dify"}
        if server:
            body["server"] = server
        if session:
            body["session"] = session
        return self._verdict(self._request("POST", "/v1/check/call", body))

    def check_result(self, tool: str, result: Any, arguments: dict[str, Any] | None = None,
                     server: str | None = None, session: str | None = None) -> dict:
        body: dict[str, Any] = {"tool": tool, "result": result, "agent": "dify"}
        if arguments is not None:
            body["arguments"] = arguments
        if server:
            body["server"] = server
        if session:
            body["session"] = session
        return self._verdict(self._request("POST", "/v1/check/result", body))

    @staticmethod
    def _verdict(v: dict) -> dict:
        if v.get("decision") not in ("allow", "block", "redact"):
            raise CheckServiceError("The check service returned no decision; treat the call as not checked.")
        for key in ("reason", "rule", "id"):
            if v.get(key) is not None:
                v[key] = str(v[key])[:MAX_REASON_CHARS]
        return v
