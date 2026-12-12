import argparse
import boto3
from botocore.exceptions import BotoCoreError, ClientError
from .iam_auditor import IAMAuditor
from .reporter import write_csv, write_json

def parse_args():
    parser = argparse.ArgumentParser(description="Read-only AWS IAM security auditor")
    parser.add_argument("--profile", help="Existing AWS CLI profile name")
    parser.add_argument("--region", default="us-east-1", help="AWS region for the boto3 session")
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    parser.add_argument("--output", default="iam-audit-report.json")
    parser.add_argument("--key-age-days", type=int, default=90)
    parser.add_argument("--password-age-days", type=int, default=90)
    return parser.parse_args()

def main():
    args = parse_args()
    if args.key_age_days < 1 or args.password_age_days < 1:
        raise SystemExit("Age thresholds must be positive integers.")

    try:
        session = boto3.Session(profile_name=args.profile, region_name=args.region)
        iam = session.client("iam")
        findings = IAMAuditor(
            iam,
            key_age_days=args.key_age_days,
            password_age_days=args.password_age_days,
        ).run()
        if args.format == "json":
            write_json(findings, args.output)
        else:
            write_csv(findings, args.output)
        print(f"Audit complete: {len(findings)} finding(s). Report: {args.output}")
    except (BotoCoreError, ClientError) as exc:
        raise SystemExit(f"AWS audit failed: {exc}") from exc

if __name__ == "__main__":
    main()
