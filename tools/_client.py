"""Client for a Mastyf check service (`npx @mastyf_ai/check serve`, or its Docker image) that the user runs themselves.

Security rules:
- The token is sent only to the URL the user configured, never echoed in errors or logs.
- HTTPS is required unless the host is local or private (localhost, a private IP, or a single-label Docker host).
- Redirects are never followed, so the token can't be forwarded elsewhere.
- Every failure raises CheckServiceError; callers treat it as "not allowed" (fail closed).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

DEFAULT_TIMEOUT = 10.0
MAX_BODY_BYTES = 2 * 1024 * 1024   # the check service's default request limit


class CheckServiceError(Exception):
    """The check could not be completed. The message is safe to show to users."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):   # noqa: D102
        return None   # urllib then raises HTTPError for the 3xx response


_OPENER = urllib.request.build_opener(_NoRedirect)


def _is_private_host(host: str) -> bool:
    if host in ("localhost",) or "." not in host:   # single-label names: Docker Compose services, k8s short names
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private or ip.is_link_local


def normalise_base_url(url: str) -> str:
    """Validate the configured service URL and return it without a trailing slash."""
    url = (url or "").strip()
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise CheckServiceError("The check service URL must start with https:// (or http:// for a local or private address).")
    if parts.username or parts.password:
        raise CheckServiceError("Put the token in the token field, not in the URL.")
    if parts.query or parts.fragment:
        raise CheckServiceError("The check service URL must not contain a query string or fragment.")
    if parts.scheme == "http" and not _is_private_host(parts.hostname):
        raise CheckServiceError("Use https:// for a check service on a public address, so the token is never sent in clear text.")
    return url.rstrip("/")


class CheckClient:
    def __init__(self, base_url: str, token: str, timeout: float = DEFAULT_TIMEOUT):
        self.base = normalise_base_url(base_url)
        self.token = (token or "").strip()
        if not self.token:
            raise CheckServiceError("The check service token is missing.")
        self.timeout = timeout

    # ---- requests ----
    def _request(self, method: str, path: str, body: dict | None = None, auth: bool = True) -> dict:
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
            with _OPENER.open(req, timeout=self.timeout) as resp:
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
            try:
                msg = json.loads(e.read().decode("utf-8")).get("error")
            except Exception:   # noqa: BLE001
                msg = None
            return f"The check service could not read the request: {msg}" if msg else "The check service could not read the request."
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
        return v
