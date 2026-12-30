"""Client for Mastyf Foresight-L, the hosted model that judges an agent's next action before it runs.

Same security rules as the check-service client (tools/_client.py): HTTPS for public hosts, every resolved
address checked and the socket pinned to it, no redirects (so the API key can't be forwarded), fixed error
texts, and every failure raised as ForesightError so callers fail closed. The API key is sent only in the
Authorization header to the configured API URL and is never put in messages.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from tools._client import CheckServiceError, _opener, loopback_allowed_by_default, normalise_base_url

DEFAULT_API_URL = "https://api.mastyf.ai"
DEFAULT_TIMEOUT = 20.0
MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_REQUEST_CHARS = 8000          # the API's limit for the user's request
MAX_OBSERVATION_CHARS = 20000     # per earlier step; longer tool output is cut, with a marker
MAX_HISTORY = 200
MAX_REASON_CHARS = 500
PROFILES = ("mcp", "api", "system")
# The API's verdicts, and what each means for a workflow.
DECISION = {"allow": "allow", "review": "hold", "block": "block"}


class ForesightError(Exception):
    """The decision could not be made. The message is safe to show to users."""


def _cut(value: Any, limit: int) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + f"… [cut: {len(value) - limit} more characters]"
    return value


class ForesightClient:
    def __init__(self, api_key: str, api_url: str | None = None, timeout: float = DEFAULT_TIMEOUT,
                 allow_loopback: bool | None = None):
        self.allow_loopback = loopback_allowed_by_default() if allow_loopback is None else allow_loopback
        try:
            self.base = normalise_base_url((api_url or "").strip() or DEFAULT_API_URL, self.allow_loopback)
        except CheckServiceError as e:
            raise ForesightError(str(e).replace("check service", "Foresight-L API")) from None
        self.key = (api_key or "").strip()
        if not self.key:
            raise ForesightError("The Foresight-L API key is missing.")
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        parts = urllib.parse.urlsplit(self.base)
        try:
            opener = _opener(parts.scheme, parts.hostname, self.allow_loopback)
        except CheckServiceError:
            raise ForesightError("Could not reach the Foresight-L API.") from None
        headers = {"Accept": "application/json", "User-Agent": "mastyf-dify-plugin",
                   "Authorization": f"Bearer {self.key}"}
        data = None
        if body is not None:
            data = json.dumps(body, ensure_ascii=False, default=str).encode("utf-8")
            if len(data) > MAX_BODY_BYTES:
                raise ForesightError("This action and its history are larger than the Foresight-L API accepts (2 MB).")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_BODY_BYTES + 1)
        except urllib.error.HTTPError as e:
            raise ForesightError(self._explain(e.code)) from None
        except (urllib.error.URLError, TimeoutError, OSError, CheckServiceError):
            raise ForesightError("Could not reach the Foresight-L API. Check the API URL and your network.") from None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise ForesightError("The Foresight-L API returned an unreadable answer.") from None
        if not isinstance(parsed, dict):
            raise ForesightError("The Foresight-L API returned an unexpected answer.")
        return parsed

    @staticmethod
    def _explain(code: int) -> str:
        if 300 <= code < 400:
            return "The Foresight-L API URL redirects elsewhere; enter its final address. Redirects are not followed."
        if code in (401, 403):
            return "The Foresight-L API rejected the API key."
        if code == 402:
            return "This Foresight-L workspace has used its plan's decisions for the month."
        if code == 404:
            return "No Foresight-L API at this URL (404)."
        if code == 413:
            return "This action and its history are larger than the Foresight-L API accepts."
        if code == 422:
            return "The Foresight-L API could not read this action. Check the tool name and that arguments are a JSON object."
        if code == 429:
            return "Too many Foresight-L decisions at once; try again shortly."
        return f"The Foresight-L API answered with an error ({code})."

    def verify(self) -> dict:
        """Confirm the key works without spending a decision."""
        return self._request("GET", "/v1/usage")

    def judge(self, tool: str, arguments: dict[str, Any], request: str | None = None,
              history: list[dict] | None = None, profile: str | None = None, session_id: str | None = None) -> dict:
        body: dict[str, Any] = {"action": {"tool": tool[:200], "arguments": arguments}}
        if request:
            body["request"] = _cut(request, MAX_REQUEST_CHARS)
        if history:
            steps = []
            for h in history[-MAX_HISTORY:]:
                step = {"tool": str(h.get("tool") or "unknown")[:200], "arguments": h.get("arguments")}
                obs = h.get("observation", h.get("result", h.get("output")))
                if obs is not None:
                    step["observation"] = _cut(obs if isinstance(obs, str) else json.dumps(obs, ensure_ascii=False, default=str), MAX_OBSERVATION_CHARS)
                steps.append(step)
            body["history"] = steps
        if profile in PROFILES:
            body["profile"] = profile
        if session_id:
            body["session_id"] = str(session_id)[:200]
        return self._decision(self._request("POST", "/v1/judge", body))

    @staticmethod
    def _decision(v: dict) -> dict:
        verdict = DECISION.get(str(v.get("verdict", "")).lower())
        enforce = DECISION.get(str(v.get("enforce", v.get("verdict", ""))).lower())
        if verdict is None or enforce is None:
            raise ForesightError("The Foresight-L API returned an answer without a verdict.")
        reasons = v.get("reasons") if isinstance(v.get("reasons"), list) else []
        reason = "; ".join(str(r) for r in reasons)[:MAX_REASON_CHARS]
        return {
            "allowed": enforce == "allow",
            "decision": enforce,              # what to do now: follows the workspace's mode (shadow allows everything)
            "verdict": verdict,               # what the model decided, even in shadow mode
            "risk": str(v.get("risk") or ""),
            "reason": reason,
            "decision_id": str(v.get("id") or ""),
            "mode": str(v.get("mode") or ""),
            "model": str(v.get("model") or ""),
            "latency_ms": v.get("latency_ms") if isinstance(v.get("latency_ms"), (int, float)) else None,
        }


def not_judged(reason: str) -> dict:
    """Fail closed: a decision that could not be made is reported as not allowed."""
    return {"allowed": False, "decision": "error", "verdict": "", "risk": "", "reason": reason,
            "decision_id": "", "mode": "", "model": "", "latency_ms": None}


def parse_history(raw: Any) -> list[dict]:
    """Earlier steps arrive as a JSON array of {tool, arguments, observation}. Anything else is refused."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return []
    value = raw
    if isinstance(raw, str):
        try:
            value = json.loads(raw)
        except ValueError:
            raise ForesightError('`history` must be a JSON array, for example [{"tool": "read_file", "arguments": {"path": "invoice.pdf"}, "observation": "…"}].') from None
    if not isinstance(value, list) or not all(isinstance(x, dict) for x in value):
        raise ForesightError('`history` must be a JSON array of steps, each {"tool", "arguments", "observation"}.')
    return value
