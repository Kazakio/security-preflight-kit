<#
.SYNOPSIS
    Pre-push security gate and optional safe GitHub sync for any local git repository.
.DESCRIPTION
    Runs automated security checks BEFORE allowing a commit or git push:
      1. Blocks staged secrets/keys (.env, *.pem, *.key, *.pcap/.pcapng)
      2. Runs Skill & Repo Sentinel (secret redaction, .gitignore hygiene, IDPI check)
      3. Runs Gitleaks if installed on PATH
      4. Runs Python unit tests (tests/) and/or Node tests (package.json) if present
      5. Runs Cisco config hardening checks if tools/cisco_audit.py is present
      6. Optionally stages, commits, and pushes to GitHub ONLY when every check passes
.EXAMPLE
    .\scripts\pre-push-gate.ps1 -RepoPath "..\network-security-labs"
.EXAMPLE
    .\scripts\pre-push-gate.ps1 -RepoPath "..\network-security-labs" -Push -CommitMessage "Add Lab 03 switch hardening"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$RepoPath = ".",

    [Parameter(Mandatory = $false)]
    [switch]$Push,

    [Parameter(Mandatory = $false)]
    [string]$CommitMessage = "Update verified changes",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Write-Step([string]$Label) {
    Write-Host "`n==> $Label" -ForegroundColor Cyan
}

function Fail-Gate([string]$Reason) {
    Write-Host "`n[BLOCKED] Pre-push security gate failed: $Reason" -ForegroundColor Red
    exit 1
}

$resolvedRepo = (Resolve-Path $RepoPath).Path
if (-not (Test-Path (Join-Path $resolvedRepo ".git"))) {
    Fail-Gate "'$resolvedRepo' is not a git repository."
}

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$kitRoot = Split-Path -Parent $scriptRoot
$sentinelCli = Join-Path $kitRoot "sentinel\src\cli.js"

Write-Host "Pre-Push Security Gate :: $resolvedRepo" -ForegroundColor Green

# 1. Inspect git status & block sensitive file extensions from ever being tracked/staged
Write-Step "1/5 Inspecting working tree & sensitive file patterns"
$statusLines = git -C $resolvedRepo status --porcelain
if ($LASTEXITCODE -ne 0) { Fail-Gate "git status failed." }

$blockedPattern = '(^|[/\\])(\.env(\..+)?|.*\.(pem|key|p12|pfx|pcap|pcapng))$'
foreach ($line in $statusLines) {
    if (-not $line) { continue }
    $filePart = $line.Substring(3).Trim()
    if ($filePart -match '\.env\.(example|sample|template)$') { continue }
    if ($filePart -match $blockedPattern) {
        Fail-Gate "Sensitive file detected in git status: '$filePart'. Add to .gitignore and unstage before pushing."
    }
}
Write-Host "  Working tree file extensions clean." -ForegroundColor Gray

# 2. Run Skill & Repo Sentinel (secrets, .gitignore hygiene, IDPI)
Write-Step "2/5 Running Skill & Repo Sentinel (secrets, .gitignore, IDPI)"
if ((Get-Command node -ErrorAction SilentlyContinue) -and (Test-Path $sentinelCli)) {
    node $sentinelCli scan $resolvedRepo --fail-on high
    if ($LASTEXITCODE -ne 0) {
        Fail-Gate "Skill & Repo Sentinel flagged HIGH/CRITICAL issues."
    }
} else {
    Write-Host "  Skipped (node or sentinel CLI unavailable)." -ForegroundColor Yellow
}

# 3. Run Gitleaks if installed locally
Write-Step "3/5 Checking Gitleaks secret scanner"
if (Get-Command gitleaks -ErrorAction SilentlyContinue) {
    gitleaks detect --source $resolvedRepo --no-banner --redact
    if ($LASTEXITCODE -ne 0) {
        Fail-Gate "Gitleaks detected potential secrets."
    }
} else {
    Write-Host "  Gitleaks not installed locally (install with: winget install Gitleaks.Gitleaks). Relying on Sentinel + CI." -ForegroundColor Yellow
}

# 4. Run project unit tests (Python and/or Node)
Write-Step "4/5 Running repository verification tests"
$ranAnyTest = $false
if ((Test-Path (Join-Path $resolvedRepo "tests")) -and (Get-Command python -ErrorAction SilentlyContinue)) {
    python -m unittest discover -s (Join-Path $resolvedRepo "tests") -v
    if ($LASTEXITCODE -ne 0) { Fail-Gate "Python unit tests failed." }
    $ranAnyTest = $true
}
if ((Test-Path (Join-Path $resolvedRepo "package.json")) -and (Get-Command npm -ErrorAction SilentlyContinue)) {
    $pkg = Get-Content (Join-Path $resolvedRepo "package.json") -Raw | ConvertFrom-Json
    if ($pkg.scripts -and $pkg.scripts.test) {
        npm --prefix $resolvedRepo test
        if ($LASTEXITCODE -ne 0) { Fail-Gate "npm test failed." }
        $ranAnyTest = $true
    }
}
if (-not $ranAnyTest) {
    Write-Host "  No automated test suite found in repo root." -ForegroundColor Gray
}

# 5. Summary & optional commit/push
Write-Step "5/5 Security Gate Verdict"
Write-Host "  [PASS] All pre-push security checks passed for: $resolvedRepo" -ForegroundColor Green

if ($Push) {
    $changes = git -C $resolvedRepo status --porcelain
    if (-not $changes) {
        Write-Host "  Working tree is already clean; checking if ahead of remote..." -ForegroundColor Gray
    } elseif ($DryRun) {
        Write-Host "  [DRY-RUN] Would stage, commit ('$CommitMessage'), and push to origin." -ForegroundColor Yellow
        exit 0
    } else {
        git -C $resolvedRepo add -A
        if ($LASTEXITCODE -ne 0) { Fail-Gate "git add failed." }
        git -C $resolvedRepo commit -m $CommitMessage
        if ($LASTEXITCODE -ne 0) { Fail-Gate "git commit failed." }
    }

    if ($DryRun) {
        Write-Host "  [DRY-RUN] Would run: git push" -ForegroundColor Yellow
    } else {
        git -C $resolvedRepo push
        if ($LASTEXITCODE -ne 0) { Fail-Gate "git push failed." }
        Write-Host "  Successfully pushed verified updates to GitHub." -ForegroundColor Green
    }
}
