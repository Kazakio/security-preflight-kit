<#
.SYNOPSIS
    Read-only Windows host & network security pre-flight audit script.
.DESCRIPTION
    Inspects local Windows security posture before lab work or deployments:
      - Windows Defender Firewall profile states (Domain, Private, Public)
      - Listening TCP ports bound to 0.0.0.0 / :: with owning process names
      - High-risk exposed ports check (Telnet 23, FTP 21, SMB 445, RDP 3389, WinRM 5985)
      - RDP & SMBv1 registry configuration posture
      - Active network interface DNS servers
    Makes zero system modifications (strictly read-only).
.EXAMPLE
    .\scripts\win-net-audit.ps1
.EXAMPLE
    .\scripts\win-net-audit.ps1 -MarkdownOut ".\host-audit.md"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$MarkdownOut,

    [Parameter(Mandatory = $false)]
    [string]$JsonOut
)

$ErrorActionPreference = "SilentlyContinue"

$findings = @()
function Add-Finding([string]$Id, [string]$Severity, [string]$Status, [string]$Detail) {
    $script:findings += [PSCustomObject]@{
        RuleId   = $Id
        Severity = $Severity
        Status   = $Status
        Detail   = $Detail
    }
}

# 1. Windows Defender Firewall profiles
$fwProfiles = Get-NetFirewallProfile
foreach ($prof in $fwProfiles) {
    if ($prof.Enabled) {
        Add-Finding "WIN-FW-$($prof.Name.ToUpper())" "HIGH" "PASS" "Windows Firewall profile '$($prof.Name)' is enabled (DefaultInbound=$($prof.DefaultInboundAction))."
    } else {
        Add-Finding "WIN-FW-$($prof.Name.ToUpper())" "CRITICAL" "FAIL" "Windows Firewall profile '$($prof.Name)' is DISABLED."
    }
}

# 2. Listening TCP sockets exposed on all interfaces (0.0.0.0 or ::)
$riskyPorts = @{
    21   = "FTP (cleartext)"
    23   = "Telnet (cleartext)"
    139  = "NetBIOS"
    445  = "SMB"
    3389 = "RDP"
    5985 = "WinRM HTTP"
}

$listeners = Get-NetTCPConnection -State Listen | Where-Object {
    $_.LocalAddress -in @("0.0.0.0", "::")
} | Sort-Object LocalPort -Unique

$exposedSummary = @()
foreach ($conn in $listeners) {
    $procName = (Get-Process -Id $conn.OwningProcess).ProcessName
    if (-not $procName) { $procName = "PID:$($conn.OwningProcess)" }
    $exposedSummary += [PSCustomObject]@{
        Address = $conn.LocalAddress
        Port    = $conn.LocalPort
        Process = $procName
    }
    if ($riskyPorts.ContainsKey([int]$conn.LocalPort)) {
        $label = $riskyPorts[[int]$conn.LocalPort]
        $sev = if ($conn.LocalPort -in @(21, 23)) { "CRITICAL" } else { "MEDIUM" }
        Add-Finding "WIN-PORT-$($conn.LocalPort)" $sev "WARN" "Exposed wildcard listener on $($conn.LocalAddress):$($conn.LocalPort) ($label, process=$procName)."
    }
}

if (-not ($findings | Where-Object { $_.RuleId -like "WIN-PORT-*" })) {
    Add-Finding "WIN-PORTS-01" "MEDIUM" "PASS" "No high-risk legacy ports (FTP/Telnet/SMB/RDP/WinRM) exposed on wildcard addresses."
}

# 3. RDP deny setting check
$rdpKey = Get-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections"
if ($null -ne $rdpKey -and $rdpKey.fDenyTSConnections -eq 1) {
    Add-Finding "WIN-RDP-01" "MEDIUM" "PASS" "Remote Desktop (RDP) connections are disabled."
} elseif ($null -ne $rdpKey -and $rdpKey.fDenyTSConnections -eq 0) {
    Add-Finding "WIN-RDP-01" "MEDIUM" "WARN" "Remote Desktop (RDP) is enabled; ensure NLA and firewall scope restrictions are enforced."
}

# 4. SMBv1 server check
$smb1 = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1"
if ($null -ne $smb1 -and $smb1.SMB1 -eq 1) {
    Add-Finding "WIN-SMB1-01" "CRITICAL" "FAIL" "Legacy SMBv1 server protocol is explicitly enabled."
} else {
    Add-Finding "WIN-SMB1-01" "HIGH" "PASS" "Legacy SMBv1 server protocol is not explicitly enabled."
}

# 5. Active DNS resolvers
$dnsServers = Get-DnsClientServerAddress -AddressFamily IPv4 |
    Where-Object { $_.ServerAddresses.Count -gt 0 } |
    Select-Object InterfaceAlias, @{ Name = "DNS"; Expression = { $_.ServerAddresses -join ", " } }

# Print terminal report
Write-Host "Windows Host & Network Pre-Flight Audit (Read-Only)" -ForegroundColor Cyan
Write-Host ("-" * 82)
foreach ($f in $findings) {
    $color = switch ($f.Status) {
        "PASS" { "Green" }
        "WARN" { "Yellow" }
        default { "Red" }
    }
    Write-Host ("[{0,-4}] {1,-16} ({2,-8}) {3}" -f $f.Status, $f.RuleId, $f.Severity, $f.Detail) -ForegroundColor $color
}
Write-Host "`nWildcard TCP Listeners ($($exposedSummary.Count)):" -ForegroundColor Cyan
$exposedSummary | Format-Table -AutoSize

$reportObj = [PSCustomObject]@{
    Timestamp        = (Get-Date).ToUniversalTime().ToString("o")
    Findings         = $findings
    WildcardListeners = $exposedSummary
    DnsResolvers     = $dnsServers
}

if ($JsonOut) {
    $reportObj | ConvertTo-Json -Depth 5 | Set-Content -Path $JsonOut -Encoding UTF8
}

if ($MarkdownOut) {
    $md = @(
        "# Windows Host & Network Pre-Flight Audit",
        "",
        "- **Timestamp (UTC):** $($reportObj.Timestamp)",
        "",
        "| Status | Rule ID | Severity | Detail |",
        "| :---: | :--- | :---: | :--- |"
    )
    foreach ($f in $findings) {
        $md += "| $($f.Status) | ``$($f.RuleId)`` | ``$($f.Severity)`` | $($f.Detail) |"
    }
    $md -join "`n" | Set-Content -Path $MarkdownOut -Encoding UTF8
}

if ($findings | Where-Object { $_.Status -eq "FAIL" }) {
    exit 1
}
exit 0
