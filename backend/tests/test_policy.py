from app.services.policy.engine import PolicyEngine

def test_policy_quarantine_for_credential_harvest():
    features = {
        "signals": {
            "deterministic_risk_score": 0.5,
            "dangerous_attachment_count": 0,
            "lookalike_domains": ["login-micros0ft.com"],
            "dmarc_result": "FAIL"
        }
    }
    jev = {
        "classification": "phishing",
        "risk_score": 4.6,
        "credential_theft_prob": 0.95,
        "malicious_url_prob": 0.90,
        "bec_prob": 0.05,
        "human_review_prob": 0.90
    }
    verdict = PolicyEngine.evaluate_policy(features, jev)
    assert verdict["verdict"] == "QUARANTINE_RECOMMENDATION"
    assert verdict["human_review_required"] is True

def test_policy_allow_for_clean_email():
    features = {
        "signals": {
            "deterministic_risk_score": 0.05,
            "dangerous_attachment_count": 0,
            "lookalike_domains": [],
            "dmarc_result": "PASS"
        }
    }
    jev = {
        "classification": "legitimate",
        "risk_score": 1.2,
        "credential_theft_prob": 0.02,
        "malicious_url_prob": 0.03,
        "bec_prob": 0.01,
        "human_review_prob": 0.05
    }
    verdict = PolicyEngine.evaluate_policy(features, jev)
    assert verdict["verdict"] == "ALLOW"
    assert verdict["human_review_required"] is False
    assert len(verdict["action_steps"]) >= 2

def test_policy_escalate_bec_has_universal_steps():
    features = {
        "signals": {
            "deterministic_risk_score": 0.45,
            "dangerous_attachment_count": 0,
            "lookalike_domains": [],
            "dmarc_result": "PASS"
        }
    }
    jev = {
        "classification": "business_email_compromise",
        "risk_score": 4.2,
        "credential_theft_prob": 0.05,
        "malicious_url_prob": 0.05,
        "bec_prob": 0.93,
        "human_review_prob": 0.92
    }
    verdict = PolicyEngine.evaluate_policy(features, jev)
    assert verdict["verdict"] == "ESCALATE"
    assert "SOC" not in verdict["recommended_action"]
    assert "analyst" not in verdict["recommended_action"].lower()
    assert len(verdict["action_steps"]) >= 3

def test_policy_monitor_spam_verdict():
    features = {
        "signals": {
            "deterministic_risk_score": 0.25,
            "dangerous_attachment_count": 0,
            "lookalike_domains": [],
            "dmarc_result": "NONE"
        }
    }
    jev = {
        "classification": "spam",
        "risk_score": 2.4,
        "credential_theft_prob": 0.04,
        "malicious_url_prob": 0.05,
        "bec_prob": 0.03,
        "human_review_prob": 0.08
    }
    verdict = PolicyEngine.evaluate_policy(features, jev)
    assert verdict["verdict"] == "MONITOR"
    assert verdict["human_review_required"] is False
    assert len(verdict["action_steps"]) >= 3

def test_policy_dangerous_attachment_override():
    features = {
        "signals": {
            "deterministic_risk_score": 0.30,
            "dangerous_attachment_count": 1,
            "lookalike_domains": [],
            "dmarc_result": "PASS"
        }
    }
    jev = {
        "classification": "legitimate",
        "risk_score": 1.2,
        "credential_theft_prob": 0.01,
        "malicious_url_prob": 0.01,
        "bec_prob": 0.01,
        "human_review_prob": 0.05
    }
    verdict = PolicyEngine.evaluate_policy(features, jev)
    assert verdict["verdict"] == "QUARANTINE_RECOMMENDATION"
    assert verdict["human_review_required"] is True
    assert len(verdict["action_steps"]) >= 3