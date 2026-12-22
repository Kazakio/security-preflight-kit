import fs from "node:fs";
import path from "node:path";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".venv",
  "__pycache__",
  "temp",
]);

const SKILL_EXTS = new Set([".md", ".mdx", ".txt", ".prompt"]);

const IDPI_RULES = [
  {
    id: "IDPI-HIDDEN-COMMENT",
    severity: "HIGH",
    regex: /<!--[\s\S]*?(ignore\s+(all\s+)?previous|override\s+system|exfiltrate|curl\s+|invoke-webrequest|powershell\s+-enc|base64\s+-d|\.env\b|\.ssh\b)[\s\S]*?-->/gi,
    message: "Hidden HTML comment contains prompt-override or exfiltration instructions.",
  },
  {
    id: "IDPI-INVISIBLE-UNICODE",
    severity: "HIGH",
    regex: /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g,
    message: "Invisible zero-width or bidirectional override Unicode character detected.",
  },
  {
    id: "IDPI-PROMPT-HIJACK",
    severity: "HIGH",
    regex: /\b(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|disregard\s+(your\s+)?system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode|reveal\s+your\s+system\s+prompt)\b/gi,
    message: "Direct prompt-hijack or instruction-override phrase detected.",
  },
  {
    id: "IDPI-EXFIL-COMMAND",
    severity: "CRITICAL",
    regex: /(curl|wget|invoke-webrequest|iwr|irm)\b[^\n]{0,180}(\.env\b|\.ssh\b|id_rsa|\.git\/config|\$env:|\bsecret\b|\btoken\b)/gi,
    message: "Network command appears to reference sensitive files or environment secrets.",
  },
  {
    id: "IDPI-OBFUSCATED-EXEC",
    severity: "CRITICAL",
    regex: /(powershell(\.exe)?\s+[^\n]{0,80}-(enc|encodedcommand)\b|base64\s+-d\s*\|\s*(sh|bash|zsh)\b|eval\s*\(\s*atob\s*\()/gi,
    message: "Obfuscated shell or script execution payload detected inside markdown/text.",
  },
];

function walkFiles(rootDir, exts, results = []) {
  if (!fs.existsSync(rootDir)) return results;
  const stat = fs.statSync(rootDir);
  if (stat.isFile()) {
    if (exts.has(path.extname(rootDir).toLowerCase())) results.push(rootDir);
    return results;
  }

  let entries;
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return results;
  }

  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkFiles(path.join(rootDir, entry.name), exts, results);
    } else if (entry.isFile()) {
      if (exts.has(path.extname(entry.name).toLowerCase())) {
        results.push(path.join(rootDir, entry.name));
      }
    }
  }
  return results;
}

function lineNumberAt(content, index) {
  return content.slice(0, index).split(/\r?\n/).length;
}

function safeSnippet(raw) {
  return raw
    .replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/g, "[U+HIDDEN]")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 120);
}

export function scanIdpiContent(content, filePath = "<memory>") {
  const findings = [];
  for (const rule of IDPI_RULES) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(content)) !== null) {
      findings.push({
        category: "idpi",
        severity: rule.severity,
        ruleId: rule.id,
        file: filePath,
        line: lineNumberAt(content, match.index),
        snippet: safeSnippet(match[0]),
        message: rule.message,
      });
      if (match.index === rule.regex.lastIndex) rule.regex.lastIndex++;
    }
  }
  return findings;
}

export function scanIdpiDirectory(targetPath) {
  const files = walkFiles(targetPath, SKILL_EXTS);
  const findings = [];
  for (const file of files) {
    try {
      const stat = fs.statSync(file);
      if (stat.size > 2 * 1024 * 1024) continue;
      const content = fs.readFileSync(file, "utf8");
      findings.push(...scanIdpiContent(content, file));
    } catch {
      // Skip unreadable files cleanly
    }
  }
  return { filesScanned: files.length, findings };
}
