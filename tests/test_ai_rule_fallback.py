"""Rule-based AI fallback produces structured triage without API keys."""

from app.ai.fallback import build_rule_based_triage


def test_fallback_includes_summary_and_purview_next_steps():
    result = build_rule_based_triage(
        {
            "title": "Endpoint DLP: sensitive files copied to USB",
            "severity": "High",
            "source": "Purview",
            "category": "Data",
            "risk_score": 80,
            "mitre_techniques": [{"technique_id": "T1052"}],
        }
    )
    assert "rule-based" in result["summary"]
    assert result["provider"] == "rule_based_fallback"
    assert result["next_steps"]["recommendations"]
