<#
.SYNOPSIS
    Read-only Windows workstation network & system quick-triage script.
.DESCRIPTION
    Collects first-60-seconds troubleshooting evidence on Windows without making
    any system changes — ideal for IT support, client interventions, and tickets:
      1. OS build & system uptime (flags long uptime / likely pending reboot)
      2. Active NICs, link speed, IPv4/DHCP posture, gateway & APIPA (169.254.x.x) check
      3. WinINET & WinHTTP proxy / PAC hijack check
      4. Windows hosts file custom override check
      5. DNS Client service & resolution sanity check
      6. Recent Critical/Error System Event Log summary (last 24h by default)
.EXAMPLE
    .\scripts\win-quick-triage.ps1
.EXAMPLE
    .\scripts\win-quick-triage.ps1 -TestHost github.com -MarkdownOut .\triage.md -Sanitize
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$TestHost = "github.com",

    [Parameter(Mandatory = $false)]
    [int]$Hours = 24,

    [Parameter(Mandatory = $false)]
    [int]$MaxEvents = 8,

    [Parameter(Mandatory = $false)]
    [switch]$Sanitize,

    [Parameter(Mandatory = $false)]
    [string]$MarkdownOut,

    [Parameter(Mandatory = $false)]
    [string]$JsonOut
)

$ErrorActionPreference = "SilentlyContinue"

$checks = @()
function Add-Check([string]$Id, [string]$Status, [string]$Severity, [string]$Detail) {
    $script:checks += [PSCustomObject]@{
        CheckId  = $Id
        Status   = $Status
        Severity = $Severity
        Detail   = $Detail
    }
}

# 1. OS & Uptime
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$hostLabel = if ($Sanitize) { "[REDACTED-HOST]" } else { $env:COMPUTERNAME }
$osCaption = if ($os) { "$($os.Caption) ($($os.Version))" } else { "Windows" }
$uptimeHours = if ($os -and $os.LastBootUpTime) {
    [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
} else {
    -1
}

if ($uptimeHours -ge 336) {
    Add-Check "WIN-UPTIME-01" "WARN" "MEDIUM" "Host uptime is $([math]::Round($uptimeHours / 24, 1)) days ($uptimeHours h) — check for pending reboot/updates."
} elseif ($uptimeHours -ge 0) {
    Add-Check "WIN-UPTIME-01" "PASS" "INFO" "Host uptime is $([math]::Round($uptimeHours / 24, 1)) days ($uptimeHours h)."
} else {
    Add-Check "WIN-UPTIME-01" "WARN" "LOW" "Could not determine system uptime."
}

# 2. Active Network Adapters, IPv4, DHCP & APIPA check (distinguish physical vs virtual NICs)
$upAdapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
$nicRows = @()
$physicalApipa = @()
$virtualApipa = @()
$virtualRegex = 'VMware|VMnet|vEthernet|VirtualBox|Hyper-V|WSL|Loopback|Tailscale|ZeroTier|WireGuard|TAP-Windows'

foreach ($nic in $upAdapters) {
    $ipCfg = Get-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 | Select-Object -First 1
    $netCfg = Get-NetIPConfiguration -InterfaceIndex $nic.ifIndex
    $ipAddr = if ($ipCfg) { "$($ipCfg.IPAddress)/$($ipCfg.PrefixLength)" } else { "none" }
    $origin = if ($ipCfg) { [string]$ipCfg.PrefixOrigin } else { "none" }
    $gw = if ($netCfg -and $netCfg.IPv4DefaultGateway) { $netCfg.IPv4DefaultGateway.NextHop } else { "-" }
    $dns = if ($netCfg -and $netCfg.DNSServer) {
        ($netCfg.DNSServer | Where-Object { $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses }) -join ", "
    } else { "" }
    if (-not $dns) { $dns = "-" }

    $isVirtual = ($nic.Virtual -eq $true) -or ($nic.Name -match $virtualRegex) -or ($nic.InterfaceDescription -match $virtualRegex)
    if ($ipCfg -and $ipCfg.IPAddress -like "169.254.*") {
        if ($isVirtual) { $virtualApipa += $nic.Name } else { $physicalApipa += $nic.Name }
    }

    $nicRows += [PSCustomObject]@{
        Interface = $nic.Name
        Type      = if ($isVirtual) { "Virtual" } else { "Physical" }
        LinkSpeed = $nic.LinkSpeed
        IPv4      = $ipAddr
        Origin    = $origin
        Gateway   = $gw
        DNS       = $dns
    }
}

$physicalUp = @($nicRows | Where-Object { $_.Type -eq "Physical" })
if ($nicRows.Count -eq 0) {
    Add-Check "WIN-NIC-01" "FAIL" "CRITICAL" "No active ('Up') network adapters found."
} elseif ($physicalApipa.Count -gt 0) {
    Add-Check "WIN-NIC-01" "FAIL" "HIGH" "APIPA address (169.254.x.x) on physical adapter(s): $($physicalApipa -join ', ') — DHCP lease failed."
} elseif ($virtualApipa.Count -gt 0 -and $physicalUp.Count -gt 0) {
    Add-Check "WIN-NIC-01" "PASS" "INFO" "$($physicalUp.Count) physical NIC(s) healthy (virtual adapter(s) on link-local APIPA ignored: $($virtualApipa -join ', '))."
} else {
    Add-Check "WIN-NIC-01" "PASS" "INFO" "$($nicRows.Count) active network adapter(s) up with valid non-APIPA IPv4."
}

# 3. Proxy / PAC Hijack Check (WinINET + WinHTTP)
$inetKey = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$proxyEnabled = ($null -ne $inetKey -and $inetKey.ProxyEnable -eq 1)
$proxyServer = if ($inetKey) { [string]$inetKey.ProxyServer } else { "" }
$autoConfig = if ($inetKey) { [string]$inetKey.AutoConfigURL } else { "" }

if ($proxyEnabled -or $autoConfig) {
    $parts = @()
    if ($proxyEnabled) { $parts += "ProxyServer='$proxyServer'" }
    if ($autoConfig) { $parts += "AutoConfigURL='$autoConfig'" }
    Add-Check "WIN-PROXY-01" "WARN" "MEDIUM" "User WinINET proxy configured ($($parts -join '; ')) — verify intentional (stale/malicious proxies break web traffic)."
} else {
    Add-Check "WIN-PROXY-01" "PASS" "INFO" "No WinINET user proxy or PAC AutoConfigURL active."
}

$winhttpOut = (netsh winhttp show proxy | Out-String)
if ($winhttpOut -match "Direct access") {
    Add-Check "WIN-PROXY-02" "PASS" "INFO" "WinHTTP system proxy is Direct Access (no system proxy)."
} elseif ($winhttpOut.Trim()) {
    Add-Check "WIN-PROXY-02" "WARN" "MEDIUM" "Non-direct WinHTTP system proxy detected — verify via 'netsh winhttp show proxy'."
}

# 4. Hosts File Override Check
$hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
$customHosts = @()
if (Test-Path $hostsPath) {
    $customHosts = Get-Content -Path $hostsPath | Where-Object {
        $t = $_.Trim()
        $t -and (-not $t.StartsWith("#"))
    }
}
if ($customHosts.Count -gt 0) {
    Add-Check "WIN-HOSTS-01" "WARN" "MEDIUM" "$($customHosts.Count) active custom entry/entries found in hosts file — verify no stale or hijacked DNS overrides."
} else {
    Add-Check "WIN-HOSTS-01" "PASS" "INFO" "No custom overrides in Windows hosts file."
}

# 5. DNS Client Service & Resolution Sanity
$dnsSvc = Get-Service -Name "Dnscache"
if ($dnsSvc -and $dnsSvc.Status -eq "Running") {
    Add-Check "WIN-DNS-01" "PASS" "INFO" "Windows DNS Client service (Dnscache) is Running."
} else {
    Add-Check "WIN-DNS-01" "WARN" "HIGH" "Windows DNS Client service (Dnscache) is not running."
}

if ($TestHost) {
    $resolved = Resolve-DnsName -Name $TestHost -Type A -QuickTimeout
    $ips = @($resolved | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress -Unique)
    if ($ips.Count -gt 0) {
        Add-Check "WIN-DNS-02" "PASS" "INFO" "Resolved '$TestHost' -> $($ips -join ', ')."
    } else {
        Add-Check "WIN-DNS-02" "FAIL" "HIGH" "Failed to resolve '$TestHost' via configured Windows DNS."
    }
}

# 6. Recent Critical / Error System Event Log Entries
$since = (Get-Date).AddHours(-1 * $Hours)
$rawEvents = Get-WinEvent -FilterHashtable @{
    LogName   = "System"
    Level     = @(1, 2)
    StartTime = $since
} -MaxEvents $MaxEvents

$eventRows = @()
foreach ($ev in $rawEvents) {
    $msg = ([string]$ev.Message -replace "\r?\n", " ").Trim()
    if ($msg.Length -gt 110) { $msg = $msg.Substring(0, 107) + "..." }
    $eventRows += [PSCustomObject]@{
        Time     = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm")
        Level    = $ev.LevelDisplayName
        Id       = $ev.Id
        Provider = $ev.ProviderName
        Message  = $msg
    }
}

if ($eventRows.Count -eq 0) {
    Add-Check "WIN-EVT-01" "PASS" "INFO" "Zero Critical/Error events in System log over the last $Hours hour(s)."
} else {
    Add-Check "WIN-EVT-01" "WARN" "MEDIUM" "$($eventRows.Count) Critical/Error System event(s) recorded in the last $Hours hour(s) (inspect table below)."
}

# Verdict
$failCount = @($checks | Where-Object { $_.Status -eq "FAIL" }).Count
$warnCount = @($checks | Where-Object { $_.Status -eq "WARN" }).Count
$verdict = if ($failCount -gt 0) { "FAULT" } elseif ($warnCount -gt 0) { "ATTENTION" } else { "HEALTHY" }

# Terminal Output
Write-Host "Windows Workstation Quick Triage (Read-Only) :: $hostLabel" -ForegroundColor Cyan
Write-Host "OS: $osCaption | Verdict: $verdict (FAIL=$failCount WARN=$warnCount)" -ForegroundColor Gray
Write-Host ("-" * 86)

foreach ($c in $checks) {
    $color = switch ($c.Status) {
        "PASS" { "Green" }
        "WARN" { "Yellow" }
        default { "Red" }
    }
    Write-Host ("[{0,-4}] {1,-14} ({2,-8}) {3}" -f $c.Status, $c.CheckId, $c.Severity, $c.Detail) -ForegroundColor $color
}

if ($nicRows.Count -gt 0) {
    Write-Host "`nActive Network Interfaces:" -ForegroundColor Cyan
    $nicRows | Format-Table -AutoSize
}

if ($eventRows.Count -gt 0) {
    Write-Host "Recent System Errors (last $Hours h, max $MaxEvents):" -ForegroundColor Yellow
    $eventRows | Format-Table Time, Id, Provider, Message -AutoSize
}

$reportObj = [PSCustomObject]@{
    TimestampUtc = (Get-Date).ToUniversalTime().ToString("o")
    Host         = $hostLabel
    OS           = $osCaption
    UptimeHours  = $uptimeHours
    Verdict      = $verdict
    Checks       = $checks
    Interfaces   = $nicRows
    SystemErrors = $eventRows
}

if ($JsonOut) {
    $reportObj | ConvertTo-Json -Depth 5 | Set-Content -Path $JsonOut -Encoding UTF8
}

if ($MarkdownOut) {
    $md = @(
        "# Windows Workstation Quick Triage Report",
        "",
        "- **Timestamp (UTC):** $($reportObj.TimestampUtc)",
        "- **Host:** ``$hostLabel`` · **OS:** $osCaption",
        "- **Verdict:** **$verdict** (FAIL=$failCount, WARN=$warnCount)",
        "",
        "## Triage Checks",
        "",
        "| Status | Check ID | Severity | Detail |",
        "| :---: | :--- | :---: | :--- |"
    )
    foreach ($c in $checks) {
        $md += "| $($c.Status) | ``$($c.CheckId)`` | ``$($c.Severity)`` | $($c.Detail) |"
    }
    if ($nicRows.Count -gt 0) {
        $md += @("", "## Active Interfaces", "", "| Interface | Type | Link | IPv4 | Origin | Gateway | DNS |", "| :--- | :---: | :--- | :--- | :--- | :--- | :--- |")
        foreach ($n in $nicRows) {
            $md += "| $($n.Interface) | $($n.Type) | $($n.LinkSpeed) | ``$($n.IPv4)`` | $($n.Origin) | ``$($n.Gateway)`` | ``$($n.DNS)`` |"
        }
    }
    if ($eventRows.Count -gt 0) {
        $md += @("", "## Recent System Critical/Error Events (Last $Hours h)", "", "| Time | Event ID | Provider | Message |", "| :--- | :---: | :--- | :--- |")
        foreach ($e in $eventRows) {
            $safeMsg = $e.Message -replace "\|", "\|"
            $md += "| $($e.Time) | ``$($e.Id)`` | $($e.Provider) | $safeMsg |"
        }
    }
    $md -join "`n" | Set-Content -Path $MarkdownOut -Encoding UTF8
}

if ($failCount -gt 0) { exit 1 }
exit 0
