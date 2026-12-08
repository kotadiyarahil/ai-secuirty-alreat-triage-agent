import json
from typing import Any, Dict
from src.guardrails import ToolExecutor


def mock_lookup_ip(ip: str) -> Dict[str, Any]:
    known_bad = {"185.220.101.4": {"score": 92, "tag": "Tor Exit Node / C2"}}
    return known_bad.get(ip, {"score": 5, "tag": "Clean / Benign"})


def mock_query_asset(hostname: str) -> Dict[str, Any]:
    return {"hostname": hostname, "criticality": "HIGH", "owner": "payments-core-team"}


def build_default_executor(audit_path: str = "audit_log.jsonl") -> ToolExecutor:
    registry = {
        "lookup_ip_reputation": mock_lookup_ip,
        "query_asset_owner": mock_query_asset,
    }
    return ToolExecutor(registry=registry, audit_path=audit_path)


def triage_alert(alert: Dict[str, Any], executor: ToolExecutor) -> Dict[str, Any]:
    ip_info = executor.execute("lookup_ip_reputation", {"ip": alert["src_ip"]})
    asset_info = executor.execute("query_asset_owner", {"hostname": alert["hostname"]})

    risk_score = ip_info["data"]["score"]
    recommendation = "CLOSE_FALSE_POSITIVE"
    hitl_ticket = None

    if risk_score >= 80 and asset_info["data"]["criticality"] == "HIGH":
        recommendation = "ESCALATE_AND_ISOLATE"
        hitl_ticket = executor.execute("isolate_host", {"hostname": alert["hostname"]})

    return {
        "alert_id": alert["alert_id"],
        "risk_score": risk_score,
        "recommendation": recommendation,
        "hitl_ticket": hitl_ticket,
    }


if __name__ == "__main__":
    sample_alert = {
        "alert_id": "ALRT-2026-8841",
        "src_ip": "185.220.101.4",
        "hostname": "prod-settlement-node-02",
        "rule": "Outbound connection to known Tor relay",
    }
    executor = build_default_executor()
    outcome = triage_alert(sample_alert, executor)
    print(json.dumps(outcome, indent=2))
