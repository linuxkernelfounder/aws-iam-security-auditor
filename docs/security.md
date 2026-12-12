# Security notes

- Prefer AWS IAM Identity Center / SSO or an assumed read-only role.
- Do not place credentials in source files, `.env` files, command history, or reports.
- Review the sample IAM policy before use; attach it only to a dedicated audit identity.
- Reports may contain usernames and security posture details. Store and share them carefully.
- The tool does not make a deletion or modification recommendation automatically.
- Findings need human validation and should be interpreted in the context of account controls.
