# AI Security Alert Triage Agent

An autonomous yet deterministically guarded SOC alert triage pipeline built in Python. It ingests raw SIEM/EDR security alerts, enriches IOCs via strictly allowlisted read-only tools, classifies severity and MITRE ATT&CK tactics, and enforces human-in-the-loop (HITL) approval gates before any containment action.

## Architecture & Security Controls
- **Deterministic Tool Allowlist (`src/guardrails.py`):** Blocks unauthorized LLM function calls and validates parameter schemas.
- **Human-in-the-Loop Gate:** High-impact actions (host isolation, account disablement) generate a signed approval ticket rather than executing automatically.
- **Structured Audit Trail (`audit_log.jsonl`):** Every prompt, tool invocation, decision, and approval state is logged immutably.
- **Offline Deterministic Testing (`tests/test_triage.py`):** Uses mocked LLM responses with `pytest` to verify guardrail enforcement without live API keys.

## Quickstart
```bash
pip install -r requirements.txt
pytest
python -m src.agent
```
