# AWS IAM Security Auditor

A read-only Python tool for reviewing selected AWS IAM security settings and producing JSON/CSV reports.

## Safety
- Uses AWS APIs that inspect configuration; it does not create, update, or delete AWS resources.
- Never asks for or stores AWS access keys.
- Uses the normal AWS credential chain (AWS CLI profile, environment, SSO, or instance role).
- Start with a non-production account or a dedicated read-only role.
- Findings are indicators for human review, not proof of compromise or unused access.

## Checks in this starter release
- IAM users and whether MFA devices are registered
- Access key age and status
- Password last-used age (where AWS returns it)
- Attached managed policies with broad `AdministratorAccess` naming

## Requirements
- Python 3.10+
- AWS credentials configured outside this application
- IAM read permissions for the APIs listed in `docs/iam-policy.example.json`

## Install
```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
```

## Run
Use an existing AWS CLI profile. The tool makes no changes.

```bash
python -m auditor.main --profile YOUR_PROFILE --region us-east-1 --format json --output report.json
python -m auditor.main --profile YOUR_PROFILE --region us-east-1 --format csv --output report.csv
```

IAM is a global service; `--region` is used only to create the boto3 session and can be any enabled region in your account.

You can also rely on the default AWS credential chain by omitting `--profile`.

## Test (no AWS account required)
```bash
pip install -r requirements-dev.txt
pytest
```

## Limitations
- Access-key age is calculated from key creation date, not last use.
- Password age is reported only when AWS provides a password last-used timestamp.
- This version does not inspect CloudTrail, permission boundaries, SCPs, resource policies, or effective permissions.
- Policy-name matching is a simple signal and can miss equivalent custom administrator policies.
- The tool does not determine whether a user or key is safe to delete.

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). Please use synthetic fixtures; never commit credentials, account identifiers, customer data, or internal company information.

## License
MIT. See [LICENSE](LICENSE).
