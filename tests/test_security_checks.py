from datetime import datetime, timedelta, timezone
from auditor.security_checks import audit_user, audit_attached_policies

NOW = datetime(2026, 12, 12, tzinfo=timezone.utc)

def test_flags_missing_mfa_and_old_active_key():
    user = {"UserName": "demo"}
    key = {
        "Status": "Active",
        "CreateDate": NOW - timedelta(days=120),
    }
    findings = audit_user(user, [], [key], now=NOW)
    checks = {item["check"] for item in findings}
    assert "MFA_NOT_ENABLED" in checks
    assert "OLD_ACTIVE_ACCESS_KEY" in checks

def test_does_not_flag_recent_key_or_registered_mfa():
    user = {"UserName": "demo"}
    key = {
        "Status": "Active",
        "CreateDate": NOW - timedelta(days=10),
    }
    findings = audit_user(user, [{"SerialNumber": "virtual-mfa"}], [key], now=NOW)
    assert findings == []

def test_flags_administrator_access_policy():
    findings = audit_attached_policies(
        "demo", [{"PolicyName": "AdministratorAccess"}]
    )
    assert findings[0]["check"] == "ADMINISTRATOR_POLICY_ATTACHED"
