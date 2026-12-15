from __future__ import annotations

from collections.abc import Generator
from typing import Any

from dify_plugin import Tool
from dify_plugin.entities.tool import ToolInvokeMessage

from tools._client import CheckServiceError
from tools._common import client_from, not_checked, parse_arguments, summary


class CheckToolCallTool(Tool):
    """Ask the Mastyf check service whether a tool call may run. Never reports 'allowed' when the check fails."""

    def _invoke(self, tool_parameters: dict[str, Any]) -> Generator[ToolInvokeMessage, None, None]:
        name = str(tool_parameters.get("tool_name") or "").strip()
        try:
            if not name:
                raise CheckServiceError("`tool_name` is required.")
            args = parse_arguments(tool_parameters.get("arguments"))
            v = client_from(self.runtime.credentials).check_call(
                name, args, server=(tool_parameters.get("server_name") or None))
        except CheckServiceError as e:
            v = not_checked(str(e))
        s = summary(v, allowed_decisions=("allow",))

        if s["decision"] == "allow" and s["observed"]:
            text = f"ALLOWED (observe mode): `{name}` may run. In block mode Mastyf would stop it: {s['reason'] or s['rule']}."
        elif s["decision"] == "allow":
            text = f"ALLOWED: `{name}` may run."
        elif s["decision"] == "block":
            text = (f"BLOCKED by Mastyf: {s['reason'] or 'this call breaks your policy'}"
                    f"{' (rule ' + s['rule'] + ')' if s['rule'] else ''}. Do not run this tool call.")
        elif s["decision"] == "redact":
            text = (f"NOT ALLOWED AS IS: Mastyf flagged sensitive content in the arguments of `{name}` "
                    f"({s['reason'] or s['rule'] or 'redact'}). Do not run this tool call with these arguments.")
        else:
            text = f"NOT CHECKED: {s['reason']} Do not run this tool call until it can be checked."

        yield self.create_text_message(text)
        yield self.create_json_message(s)
        for key in ("allowed", "decision", "reason", "rule", "check_id"):
            yield self.create_variable_message(key, s[key])
