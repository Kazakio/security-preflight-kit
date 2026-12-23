# Security Policy

All tools in `security-preflight-kit` are **strictly defensive, read-only auditors or pre-execution guardrails**:
- `sentinel/` never prints raw matched secret values (all findings are automatically redacted).
- `scripts/win-net-audit.ps1` and `scripts/win-quick-triage.ps1` make zero modifications to Windows Registry, Firewall, or services (strictly read-only; pass `-Sanitize` to redact hostname in exports).
- `hooks/safety-guard.cjs` fails safe and requires explicit user confirmation before public-IP active scanning or destructive commands.

If you identify a bypass, false negative, or bug, please open a GitHub issue with sanitized reproduction steps.
