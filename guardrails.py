import json
import time
from typing import Any, Callable, Dict, Set

ALLOWED_READ_TOOLS: Set[str] = {
    "lookup_ip_reputation",
    "query_asset_owner",
    "fetch_recent_auth_logs",
}

APPROVAL_REQUIRED_TOOLS: Set[str] = {
    "isolate_host",
    "disable_user_account",
}


class SecurityGuardrailError(Exception):
    """Raised when an LLM attempts an unauthorized or malformed tool call."""


class ToolExecutor:
    def __init__(self, registry: Dict[str, Callable[..., Any]], audit_path: str = "audit_log.jsonl"):
        self.registry = registry
        self.audit_path = audit_path

    def _log(self, event: Dict[str, Any]) -> None:
        event["timestamp"] = time.time()
        with open(self.audit_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")

    def execute(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if tool_name in APPROVAL_REQUIRED_TOOLS:
            record = {
                "status": "PENDING_HUMAN_APPROVAL",
                "tool": tool_name,
                "args": args,
                "reason": "State-changing containment action blocked from autonomous execution.",
            }
            self._log(record)
            return record

        if tool_name not in ALLOWED_READ_TOOLS or tool_name not in self.registry:
            record = {
                "status": "BLOCKED",
                "tool": tool_name,
                "args": args,
                "reason": "Tool not in deterministic allowlist.",
            }
            self._log(record)
            raise SecurityGuardrailError(f"Blocked unauthorized tool call: {tool_name}")

        result = self.registry[tool_name](**args)
        self._log({"status": "EXECUTED", "tool": tool_name, "args": args, "result": result})
        return {"status": "EXECUTED", "data": result}
