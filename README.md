<p align="center">
  <img src="assets/banner.svg" alt="security-preflight-kit" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Kazakio/security-preflight-kit/actions/workflows/security-ci.yml"><img src="https://github.com/Kazakio/security-preflight-kit/actions/workflows/security-ci.yml/badge.svg" alt="Security CI" /></a>
  <img src="https://img.shields.io/badge/Node.js-zero--deps-339933?style=flat-square&logo=nodedotjs&logoColor=white" alt="Node.js zero deps" />
  <img src="https://img.shields.io/badge/PowerShell-5.1%2B-5391FE?style=flat-square&logo=powershell&logoColor=white" alt="PowerShell" />
  <img src="https://img.shields.io/badge/license-MIT-lightgrey?style=flat-square" alt="MIT license" />
</p>

Zero-dependency defensive security checks designed to run **before** you push code to GitHub, install an AI skill/MCP package, run an active network scan, or deploy on a Windows host. Built as the DevSecOps companion to [`Kazakio/network-security-labs`](https://github.com/Kazakio/network-security-labs).

## Components

| Component | Runs Before You... | What It Checks |
| :--- | :--- | :--- |
| **[`sentinel/`](sentinel/src/cli.js)** | Install an AI skill or commit a repo | **Indirect Prompt Injection (IDPI)** in markdown/skill files (hidden HTML comments, zero-width/bidi Unicode, exfil commands, obfuscated exec), **redacted secret scanning** (API keys, GitHub/AWS/Slack tokens, PEM keys), **`.gitignore` `.env` hygiene**, and **npm audit / KEV checks** |
| **[`scripts/pre-push-gate.ps1`](scripts/pre-push-gate.ps1)** | Run `git push` to GitHub | Blocks staged `.env`/`.pem`/`.key`/`.pcap` files, runs Sentinel (`--fail-on high`), runs `gitleaks` if installed, executes Python & Node unit tests, and only commits/pushes if every check passes |
| **[`scripts/win-net-audit.ps1`](scripts/win-net-audit.ps1)** | Run lab workloads on Windows | Read-only host & network posture check: Windows Firewall profiles, wildcard TCP listeners + owning processes, legacy SMBv1/RDP exposure, and active DNS resolvers (Markdown/JSON export) |
| **[`scripts/win-quick-triage.ps1`](scripts/win-quick-triage.ps1)** | Troubleshoot a Windows workstation ticket | Read-only first-60-seconds triage: uptime/reboot check, active NICs & APIPA/DHCP detection, WinINET/WinHTTP proxy hijack check, `hosts` file overrides, DNS sanity, and recent Critical/Error System events (`-Sanitize`, Markdown/JSON) |
| **[`hooks/safety-guard.cjs`](hooks/safety-guard.cjs)** | Let an AI agent execute a shell command | `PreToolUse` command firewall: hard-denies remote pipe-to-shell scripts, raw credential dumps, force-push to `main`, and disk/SSH erasure; enforces confirmation before active scans targeting public IPs or disabling host firewall |

## Quick Start

```powershell
# 1. Run all unit tests (Sentinel + Safety Guard)
npm test

# 2. Scan any repository or AI skills directory before committing / installing
node sentinel/src/cli.js scan . --fail-on high

# 3. Run read-only Windows host & network pre-flight check or workstation triage
.\scripts\win-net-audit.ps1
.\scripts\win-quick-triage.ps1 -Sanitize

# 4. Run full pre-push security gate before pushing updates to GitHub
.\scripts\pre-push-gate.ps1 -RepoPath "..\network-security-labs" -Push -CommitMessage "Update lab verification"
```

## Pre-Commit / CI Integration

Pair this kit with standard open-source security gates:
- **Secrets:** `gitleaks`, `trufflehog`
- **Dependencies & IaC:** `trivy`, `osv-scanner`, `checkov`
- **Code & Workflows:** `semgrep`, `bandit`, `zizmor`
- **Network & Crypto:** [`network-security-labs/tools`](https://github.com/Kazakio/network-security-labs/tree/main/tools) (`cisco_audit.py`, `acl_lint.py`, `pcap_triage.py`, `net_preflight.py`), `ssh-audit`, `batfish`

Every push and pull request to this repository runs [`.github/workflows/security-ci.yml`](.github/workflows/security-ci.yml) (Node tests, Sentinel self-scan, PowerShell parser check, and Gitleaks).
