# Architecture

The CLI creates a boto3 session using the standard AWS credential chain, creates
an IAM client, and passes it to `IAMAuditor`. The auditor paginates through users,
collects MFA devices, access-key metadata, and attached managed policies, then
passes records to pure check functions. The reporter writes JSON or CSV.

No remediation path is implemented. The sample IAM policy is limited to the
four list operations used by this starter release.
