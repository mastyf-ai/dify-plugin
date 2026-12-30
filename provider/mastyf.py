from __future__ import annotations

from typing import Any

from dify_plugin import ToolProvider
from dify_plugin.errors.tool import ToolProviderCredentialValidationError

from tools._client import CheckClient, CheckServiceError
from tools._foresight import ForesightClient, ForesightError


def _filled(credentials: dict[str, Any], *keys: str) -> bool:
    return any(str(credentials.get(k) or "").strip() for k in keys)


class MastyfProvider(ToolProvider):
    """Two independent ways to check actions; at least one must be configured, and whatever is filled in must work.

    - Foresight-L: the API key is checked against the usage endpoint, which spends no decision.
    - Self-hosted check service: verified with the service's nonce/HMAC proof, so the token is not sent.
    Secrets never appear in error messages."""

    def _validate_credentials(self, credentials: dict[str, Any]) -> None:
        use_foresight = _filled(credentials, "foresight_api_key")
        use_check = _filled(credentials, "check_service_url", "check_service_token")
        if not use_foresight and not use_check:
            raise ToolProviderCredentialValidationError(
                "Enter a Foresight-L API key, or a check service URL and token (or both).")
        try:
            if use_foresight:
                ForesightClient(credentials.get("foresight_api_key", ""), credentials.get("foresight_api_url")).verify()
            if use_check:
                CheckClient(credentials.get("check_service_url", ""), credentials.get("check_service_token", "")).verify()
        except (ForesightError, CheckServiceError) as e:
            raise ToolProviderCredentialValidationError(str(e)) from None
