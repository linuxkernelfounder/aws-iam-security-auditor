from .security_checks import audit_user, audit_attached_policies

class IAMAuditor:
    """Collect IAM configuration using read-only IAM API operations."""

    def __init__(self, iam_client, key_age_days=90, password_age_days=90):
        self.iam = iam_client
        self.key_age_days = key_age_days
        self.password_age_days = password_age_days

    def run(self):
        findings = []
        paginator = self.iam.get_paginator("list_users")

        for page in paginator.paginate():
            for user in page.get("Users", []):
                username = user["UserName"]
                mfa = self.iam.list_mfa_devices(UserName=username).get("MFADevices", [])
                keys = self.iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])

                password_last_used = None
                if user.get("PasswordLastUsed"):
                    password_last_used = user["PasswordLastUsed"]

                findings.extend(audit_user(
                    user=user,
                    mfa_devices=mfa,
                    access_keys=keys,
                    password_last_used=password_last_used,
                    key_age_days=self.key_age_days,
                    password_age_days=self.password_age_days,
                ))

                attached = self.iam.list_attached_user_policies(
                    UserName=username
                ).get("AttachedPolicies", [])
                findings.extend(audit_attached_policies(username, attached))

        return findings
