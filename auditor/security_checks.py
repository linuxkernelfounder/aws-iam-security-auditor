from datetime import datetime, timezone

def _days_since(timestamp, now=None):
    now = now or datetime.now(timezone.utc)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return max(0, (now - timestamp).days)

def audit_user(user, mfa_devices, access_keys, password_last_used=None,
               now=None, key_age_days=90, password_age_days=90):
    """Return read-only findings for one IAM user."""
    findings = []
    username = user["UserName"]

    if not mfa_devices:
        findings.append({
            "severity": "HIGH",
            "check": "MFA_NOT_ENABLED",
            "resource": username,
            "message": "No MFA device is registered for this IAM user.",
        })

    for key in access_keys:
        age = _days_since(key["CreateDate"], now)
        if key.get("Status") == "Active" and age >= key_age_days:
            findings.append({
                "severity": "MEDIUM",
                "check": "OLD_ACTIVE_ACCESS_KEY",
                "resource": username,
                "message": f"Active access key is {age} days old (threshold: {key_age_days}).",
            })

    if password_last_used:
        age = _days_since(password_last_used, now)
        if age >= password_age_days:
            findings.append({
                "severity": "LOW",
                "check": "OLD_CONSOLE_PASSWORD_USE",
                "resource": username,
                "message": f"Console password was last used {age} days ago (threshold: {password_age_days}).",
            })

    return findings

def audit_attached_policies(username, policies):
    findings = []
    for policy in policies:
        name = policy.get("PolicyName", "")
        if name == "AdministratorAccess":
            findings.append({
                "severity": "HIGH",
                "check": "ADMINISTRATOR_POLICY_ATTACHED",
                "resource": username,
                "message": "The AWS-managed AdministratorAccess policy is attached; review whether full access is required.",
            })
    return findings
