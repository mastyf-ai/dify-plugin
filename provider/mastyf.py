from __future__ import annotations

from typing import Any

from dify_plugin import ToolProvider
from dify_plugin.errors.tool import ToolProviderCredentialValidationError

from tools._client import CheckClient, CheckServiceError


class MastyfProvider(ToolProvider):
    """Validates that the configured URL is a Mastyf check service holding the configured token.

    The check uses the service's nonce/HMAC proof, so the token is not sent during validation, and the token never
    appears in error messages."""

    def _validate_credentials(self, credentials: dict[str, Any]) -> None:
        try:
            CheckClient(credentials.get("check_service_url", ""), credentials.get("check_service_token", "")).verify()
        except CheckServiceError as e:
            raise ToolProviderCredentialValidationError(str(e)) from None
