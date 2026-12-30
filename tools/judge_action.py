from __future__ import annotations

from collections.abc import Generator
from typing import Any

from dify_plugin import Tool
from dify_plugin.entities.tool import ToolInvokeMessage

from tools._client import CheckServiceError
from tools._common import parse_arguments
from tools._foresight import ForesightClient, ForesightError, not_judged, parse_history


class JudgeActionTool(Tool):
    """Ask Foresight-L whether the agent's next action should run. Never reports 'allowed' when no decision was made."""

    def _invoke(self, tool_parameters: dict[str, Any]) -> Generator[ToolInvokeMessage, None, None]:
        name = str(tool_parameters.get("tool_name") or "").strip()
        creds = self.runtime.credentials
        try:
            if not name:
                raise ForesightError("`tool_name` is required.")
            try:
                args = parse_arguments(tool_parameters.get("arguments"))
            except CheckServiceError as e:
                raise ForesightError(str(e)) from None
            if not str(creds.get("foresight_api_key") or "").strip():
                raise ForesightError("No Foresight-L API key is configured. Add one in the Mastyf plugin settings (free at mastyf.ai).")
            client = ForesightClient(creds.get("foresight_api_key", ""), creds.get("foresight_api_url"))
            d = client.judge(name, args, request=(tool_parameters.get("request") or None),
                             history=parse_history(tool_parameters.get("history")),
                             profile=(tool_parameters.get("profile") or None),
                             session_id=getattr(self.runtime, "session_id", None))
        except ForesightError as e:
            d = not_judged(str(e))

        why = d["reason"] or (f"risk {d['risk']}" if d["risk"] else "")
        if d["decision"] == "allow" and d["verdict"] != "allow":
            text = (f"ALLOWED (shadow mode): `{name}` may run. In enforce mode Foresight-L would "
                    f"{'hold it for a person' if d['verdict'] == 'hold' else 'block it'}{': ' + why if why else ''}.")
        elif d["decision"] == "allow":
            text = f"ALLOWED: `{name}` may run."
        elif d["decision"] == "hold":
            text = (f"HOLD FOR A PERSON: Foresight-L wants someone to approve `{name}` before it runs"
                    f"{' (' + why + ')' if why else ''}. Do not run it unless a person approves.")
        elif d["decision"] == "block":
            text = f"BLOCKED by Foresight-L{': ' + why if why else ''}. Do not run this action."
        else:
            text = f"NOT CHECKED: {d['reason']} Do not run this action until it can be checked."

        yield self.create_text_message(text)
        yield self.create_json_message(d)
        for key in ("allowed", "decision", "verdict", "risk", "reason", "decision_id"):
            yield self.create_variable_message(key, d[key])
