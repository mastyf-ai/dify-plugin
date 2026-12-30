"""Shared helpers for the Mastyf tools: credentials → client, argument parsing, and fail-closed outcomes."""
from __future__ import annotations

import json
from typing import Any

from tools._client import CheckClient, CheckServiceError


def client_from(runtime_credentials: dict[str, Any]) -> CheckClient:
    if not str(runtime_credentials.get("check_service_url") or "").strip():
        raise CheckServiceError("No check service is configured for this plugin. Add its URL and token in the Mastyf plugin settings, or use Judge action (Foresight-L).")
    return CheckClient(runtime_credentials.get("check_service_url", ""), runtime_credentials.get("check_service_token", ""))


def parse_arguments(raw: Any) -> dict[str, Any]:
    """Tool arguments arrive as a JSON string (or already as an object). Anything else is refused, not guessed."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        raise CheckServiceError("`arguments` must be a JSON object, for example {\"path\": \"README.md\"}.") from None
    if not isinstance(value, dict):
        raise CheckServiceError("`arguments` must be a JSON object, for example {\"path\": \"README.md\"}.")
    return value


def not_checked(reason: str) -> dict[str, Any]:
    """Fail closed: a check that could not run is reported as not allowed."""
    return {"decision": "error", "reason": reason, "id": ""}


def summary(v: dict[str, Any], allowed_decisions: tuple[str, ...]) -> dict[str, Any]:
    """`allowed_decisions` is per tool: a call is allowed only on "allow" (it would run with its original
    arguments); a result is also allowed on "redact", because only the cleaned result is passed on."""
    decision = v.get("decision", "error")
    return {
        "allowed": decision in allowed_decisions,
        "decision": decision,
        "reason": v.get("reason") or "",
        "rule": v.get("rule") or "",
        "check_id": v.get("id") or "",
        "observed": bool(v.get("observed")),
    }


def text_result(v: Any) -> str:
    if isinstance(v, str):
        return v
    return json.dumps(v, ensure_ascii=False, default=str)
