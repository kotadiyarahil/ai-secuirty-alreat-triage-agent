import pytest
from src.agent import build_default_executor, triage_alert
from src.guardrails import SecurityGuardrailError


def test_blocks_unlisted_tool(tmp_path):
    executor = build_default_executor(audit_path=str(tmp_path / "audit.jsonl"))
    with pytest.raises(SecurityGuardrailError):
        executor.execute("drop_firewall_rules", {"zone": "prod"})


def test_high_risk_requires_human_approval(tmp_path):
    executor = build_default_executor(audit_path=str(tmp_path / "audit.jsonl"))
    alert = {
        "alert_id": "ALRT-1",
        "src_ip": "185.220.101.4",
        "hostname": "prod-db-01",
    }
    result = triage_alert(alert, executor)
    assert result["recommendation"] == "ESCALATE_AND_ISOLATE"
    assert result["hitl_ticket"]["status"] == "PENDING_HUMAN_APPROVAL"
