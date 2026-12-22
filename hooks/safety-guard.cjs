#!/usr/bin/env node
"use strict";

/**
 * Zero-dependency PreToolUse shell command safety guard for AI coding agents.
 * Reads JSON payload from stdin and returns { decision: "deny" | "force_ask" | "ask", reason?: string }.
 */

const fs = require("fs");

function emit(obj) {
  process.stdout.write(JSON.stringify(obj) + "\n");
}

function isPrivateOrLoopbackTarget(token) {
  const clean = token.replace(/^['"]|['"]$/g, "").replace(/\/\d+$/, "").toLowerCase();
  if (clean === "localhost" || clean === "::1") return true;
  if (/^127\./.test(clean)) return true;
  if (/^10\./.test(clean)) return true;
  if (/^192\.168\./.test(clean)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(clean)) return true;
  if (/^169\.254\./.test(clean)) return true;
  return false;
}

function hasPublicScanTarget(cmd) {
  if (!/\b(nmap|masscan|nuclei|naabu)\b/i.test(cmd)) return false;
  const tokens = cmd.split(/\s+/).slice(1);
  for (const raw of tokens) {
    if (!raw || raw.startsWith("-")) continue;
    const tok = raw.replace(/^['"]|['"]$/g, "");
    if (/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/.test(tok)) {
      if (!isPrivateOrLoopbackTarget(tok)) return true;
    } else if (
      /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(tok) &&
      !/\.(txt|xml|json|yaml|yml|md|py|ps1|exe)$/i.test(tok)
    ) {
      if (!tok.endsWith(".local") && !tok.endsWith(".lan") && !tok.endsWith(".internal")) {
        return true;
      }
    }
  }
  return false;
}

function evaluateCommand(cmd) {
  const trimmed = String(cmd || "").trim();
  if (!trimmed) return { decision: "ask" };

  const hardDenyRules = [
    {
      pattern: /\bformat\s+[a-z]:/i,
      reason: "Blocked disk format command to protect local drives.",
    },
    {
      pattern: /\bdiskpart\b|\bClear-Disk\b/i,
      reason: "Blocked disk/partition erasure command.",
    },
    {
      pattern: /(\.ssh\b|\.gnupg\b|\.aws\b)/i,
      extraCheck: (c) =>
        /\bRemove-Item\b/i.test(c) || /\brm\s+-[a-z]*r/i.test(c) || /\b(del|rmdir)\b/i.test(c),
      reason: "Blocked destructive deletion targeting credential/SSH directories.",
    },
    {
      pattern: /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(\/|~|\$HOME)(\s|$)/i,
      reason: "Blocked recursive forced deletion targeting root or home directory.",
    },
    {
      pattern: /\bgit\s+push\b.*(--force|-f)\b.*\b(main|master)\b/i,
      extraCheck: (c) => !/--force-with-lease\b/i.test(c),
      reason: "Blocked direct force-push to main/master without --force-with-lease.",
    },
    {
      pattern: /\b(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh|pwsh|powershell)\b/i,
      reason: "Blocked remote pipe-to-shell execution (download and inspect script first).",
    },
    {
      pattern: /\b(irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n|]*\|\s*(iex|Invoke-Expression)\b/i,
      reason: "Blocked PowerShell remote download-and-execute (irm/iwr | iex).",
    },
    {
      pattern: /\bgh\s+auth\s+token\b|\$env:GH_TOKEN\b|\bprintenv\s+GH_TOKEN\b/i,
      reason: "Blocked command that prints raw GitHub authentication tokens.",
    },
  ];

  for (const rule of hardDenyRules) {
    if (rule.pattern.test(trimmed) && (!rule.extraCheck || rule.extraCheck(trimmed))) {
      return { decision: "deny", reason: rule.reason };
    }
  }

  if (hasPublicScanTarget(trimmed)) {
    return {
      decision: "force_ask",
      reason: "Active network scan targets a non-private/public host — confirm written authorization first.",
    };
  }

  const forceAskRules = [
    {
      pattern: /\bRemove-Item\b(?=.*-Recurse\b)(?=.*-Force\b)|\brm\s+-[a-z]*r[a-z]*f\b/i,
      reason: "Recursive forced deletion requires explicit confirmation.",
    },
    {
      pattern: /\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-[a-z]*f[a-z]*d/i,
      reason: "Destructive git reset/clean requires explicit confirmation.",
    },
    {
      pattern: /\bgit\s+push\b.*(\s--force\b|\s-f\b)/i,
      reason: "Force-pushing a branch rewrites remote history and requires confirmation.",
    },
    {
      pattern: /\bgh\s+repo\s+delete\b/i,
      reason: "Deleting a GitHub repository is irreversible and requires confirmation.",
    },
    {
      pattern: /\bSet-NetFirewallProfile\b.*-Enabled\s+False\b|\bSet-MpPreference\b.*-DisableRealtimeMonitoring\b/i,
      reason: "Disabling host firewall or antivirus protection requires confirmation.",
    },
    {
      pattern: /\b(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)\b/i,
      reason: "Destructive SQL statement requires explicit confirmation.",
    },
  ];

  for (const rule of forceAskRules) {
    if (rule.pattern.test(trimmed)) {
      return { decision: "force_ask", reason: rule.reason };
    }
  }

  return { decision: "ask" };
}

function main() {
  let raw = "";
  try {
    raw = fs.readFileSync(0, "utf8");
  } catch {
    emit({ decision: "ask" });
    return;
  }
  if (!raw || !raw.trim()) {
    emit({ decision: "ask" });
    return;
  }
  try {
    const payload = JSON.parse(raw);
    const cmd = payload?.toolCall?.args?.CommandLine ?? payload?.toolCall?.args?.commandLine ?? "";
    emit(evaluateCommand(cmd));
  } catch {
    emit({ decision: "ask" });
  }
}

if (require.main === module) {
  main();
}

module.exports = { evaluateCommand, hasPublicScanTarget, isPrivateOrLoopbackTarget };
