# security-preflight-kit

[![Security CI](https://github.com/Kazakio/security-preflight-kit/actions/workflows/security-ci.yml/badge.svg)](https://github.com/Kazakio/security-preflight-kit/actions/workflows/security-ci.yml)

Local pre-check scripts I run before pushing a repo to GitHub, installing a third-party AI skill/markdown file, or troubleshooting a Windows box. No npm packages or external runtimes beyond Node.js and Windows PowerShell.

## What's inside

- **`sentinel/`** (`sentinel/src/cli.js`): Scans a repo or skill folder for accidentally committed API keys/tokens/PEM files, missing `.env` entries in `.gitignore`, hidden prompt-injection patterns in markdown files (HTML comments, zero-width/bidi Unicode, piped shell downloads), and `npm audit` issues.
- **`scripts/pre-push-gate.ps1`**: Wrapper I use instead of raw `git push`. Rejects staged `.env`/`.key`/`.pem`/`.pcap` files, runs `sentinel --fail-on high`, runs `gitleaks` if installed, runs any Python/Node tests in the repo, and only pushes if everything passes.
- **`scripts/win-net-audit.ps1`**: Read-only Windows posture check (firewall profiles, `0.0.0.0` listening ports + owning process, SMBv1/RDP state, active DNS servers).
- **`scripts/win-quick-triage.ps1`**: Read-only first-minute Windows workstation check (uptime, physical vs virtual NICs, APIPA/DHCP issues, WinINET/WinHTTP proxy settings, `hosts` file overrides, recent System errors). Supports `-Sanitize` to redact machine names/IPs before sharing output.
- **`hooks/safety-guard.cjs`**: Local command guard hook that blocks destructive/risky commands (remote piped scripts, force-push to `main`, credential dumps) and asks for confirmation before public-IP active scans or disabling the firewall.

## Quick usage

```powershell
# Run tests
npm test

# Scan a folder or third-party AI skill before trusting it
node sentinel/src/cli.js scan . --fail-on high

# Read-only Windows host & network triage
.\scripts\win-net-audit.ps1
.\scripts\win-quick-triage.ps1 -Sanitize

# Gate + commit + push another repo
.\scripts\pre-push-gate.ps1 -RepoPath "..\network-security-labs" -Push -CommitMessage "Update lab notes"
```

## Notes

- `win-net-audit.ps1` and `win-quick-triage.ps1` are read-only and tested on Windows PowerShell 5.1.
- Secret patterns in `sentinel/` are intentionally lightweight regexes for fast local feedback; CI still runs `gitleaks` in [`.github/workflows/security-ci.yml`](.github/workflows/security-ci.yml) alongside `npm test`, a Sentinel self-scan, and PowerShell syntax checks.
