# Security

- This tool is **offline**: it reads export files you supply and never connects
  to an SAP system, never asks for credentials, and never changes access.
- Exports contain sensitive authorization data. Store them like audit evidence,
  share reports with `--anonymise`, and delete raw exports when done.
- Findings are analysis, not proof of misuse. Review evidence chains with the
  role owner before removing access.
- Report vulnerabilities via GitHub issues (no sensitive data in the issue).
