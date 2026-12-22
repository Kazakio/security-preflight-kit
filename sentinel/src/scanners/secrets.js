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

const SKIP_FILES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  ".env.example",
  ".env.sample",
  ".env.template",
]);

const TEXT_EXTS = new Set([
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".json",
  ".yml",
  ".yaml",
  ".toml",
  ".ini",
  ".ps1",
  ".sh",
  ".bat",
  ".cmd",
  ".py",
  ".env",
  ".txt",
  ".md",
]);

const SECRET_RULES = [
  {
    id: "SECRET-OPENAI-KEY",
    severity: "CRITICAL",
    regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g,
    message: "Potential OpenAI API key detected.",
  },
  {
    id: "SECRET-GOOGLE-API-KEY",
    severity: "CRITICAL",
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    message: "Potential Google / Gemini API key detected.",
  },
  {
    id: "SECRET-GITHUB-TOKEN",
    severity: "CRITICAL",
    regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,})\b/g,
    message: "Potential GitHub personal access token detected.",
  },
  {
    id: "SECRET-AWS-ACCESS-KEY",
    severity: "CRITICAL",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    message: "Potential AWS Access Key ID detected.",
  },
  {
    id: "SECRET-SLACK-TOKEN",
    severity: "HIGH",
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
    message: "Potential Slack token detected.",
  },
  {
    id: "SECRET-PRIVATE-KEY-PEM",
    severity: "CRITICAL",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
    message: "Private key PEM block detected in repository file.",
  },
];

export function redactSecret(raw) {
  if (!raw) return "***";
  if (raw.startsWith("-----BEGIN")) return "-----BEGIN [REDACTED PRIVATE KEY]-----";
  const prefixLen = Math.min(6, Math.max(2, Math.floor(raw.length / 6)));
  return `${raw.slice(0, prefixLen)}***[REDACTED:${raw.length}chars]`;
}

function lineNumberAt(content, index) {
  return content.slice(0, index).split(/\r?\n/).length;
}

export function scanSecretsContent(content, filePath = "<memory>") {
  const findings = [];
  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    let match;
    while ((match = rule.regex.exec(content)) !== null) {
      findings.push({
        category: "secret",
        severity: rule.severity,
        ruleId: rule.id,
        file: filePath,
        line: lineNumberAt(content, match.index),
        snippet: redactSecret(match[0]),
        message: rule.message,
      });
      if (match.index === rule.regex.lastIndex) rule.regex.lastIndex++;
    }
  }
  return findings;
}

function isLikelyTestOrExample(filePath) {
  const base = path.basename(filePath).toLowerCase();
  if (SKIP_FILES.has(base)) return true;
  if (
    base.endsWith(".test.js") ||
    base.endsWith(".test.cjs") ||
    base.endsWith(".spec.js") ||
    base.endsWith(".test.ts")
  ) {
    return true;
  }
  return false;
}

function walkRepo(rootDir, state) {
  let entries;
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkRepo(full, state);
    } else if (entry.isFile()) {
      const lower = entry.name.toLowerCase();
      if (lower === ".env" || (lower.startsWith(".env.") && !SKIP_FILES.has(lower))) {
        state.envFiles.push(full);
      }
      if (isLikelyTestOrExample(full)) continue;
      const ext = path.extname(lower);
      if (!TEXT_EXTS.has(ext) && lower !== ".env") continue;
      state.files.push(full);
    }
  }
}

export function checkGitignoreHygiene(projectDir) {
  const findings = [];
  const gitignorePath = path.join(projectDir, ".gitignore");
  if (!fs.existsSync(gitignorePath)) {
    findings.push({
      category: "hygiene",
      severity: "MEDIUM",
      ruleId: "HYGIENE-MISSING-GITIGNORE",
      file: projectDir,
      line: 0,
      snippet: ".gitignore missing",
      message: "Project root is missing a .gitignore file.",
    });
    return findings;
  }

  const content = fs.readFileSync(gitignorePath, "utf8");
  const hasEnvRule = /(^|\r?\n)\s*\.env(\*|\.\*)?\s*($|\r?\n)/m.test(content);
  if (!hasEnvRule) {
    findings.push({
      category: "hygiene",
      severity: "HIGH",
      ruleId: "HYGIENE-ENV-NOT-IGNORED",
      file: gitignorePath,
      line: 1,
      snippet: ".env missing from .gitignore",
      message: ".gitignore does not explicitly ignore .env files.",
    });
  }
  return findings;
}

export function scanSecretsDirectory(targetDir, { checkTopLevelProjects = false } = {}) {
  const state = { files: [], envFiles: [] };
  walkRepo(targetDir, state);

  const findings = [];
  for (const file of state.files) {
    try {
      const stat = fs.statSync(file);
      if (stat.size > 1024 * 1024) continue;
      const content = fs.readFileSync(file, "utf8");
      findings.push(...scanSecretsContent(content, file));
    } catch {
      // Skip unreadable files
    }
  }

  for (const envFile of state.envFiles) {
    findings.push({
      category: "hygiene",
      severity: "LOW",
      ruleId: "HYGIENE-LOCAL-ENV-PRESENT",
      file: envFile,
      line: 1,
      snippet: path.basename(envFile),
      message: "Local .env file present—confirm it is excluded from version control and backups.",
    });
  }

  if (checkTopLevelProjects) {
    const entries = fs.readdirSync(targetDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory() && !SKIP_DIRS.has(entry.name)) {
        findings.push(...checkGitignoreHygiene(path.join(targetDir, entry.name)));
      }
    }
  } else {
    findings.push(...checkGitignoreHygiene(targetDir));
  }

  return { filesScanned: state.files.length, findings };
}
