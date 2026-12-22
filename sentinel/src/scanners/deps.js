import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".venv",
  "__pycache__",
]);

function findPackageDirs(rootDir, found = []) {
  let entries;
  try {
    entries = fs.readdirSync(rootDir, { withFileTypes: true });
  } catch {
    return found;
  }

  const hasPkg = entries.some((e) => e.isFile() && e.name === "package.json");
  if (hasPkg) found.push(rootDir);

  for (const entry of entries) {
    if (entry.isDirectory() && !SKIP_DIRS.has(entry.name)) {
      findPackageDirs(path.join(rootDir, entry.name), found);
    }
  }
  return found;
}

export function parseNpmAuditJson(stdout) {
  if (!stdout || !stdout.trim()) return null;
  try {
    const data = JSON.parse(stdout);
    const v = data?.metadata?.vulnerabilities;
    if (!v) return null;
    return {
      info: Number(v.info || 0),
      low: Number(v.low || 0),
      moderate: Number(v.moderate || 0),
      high: Number(v.high || 0),
      critical: Number(v.critical || 0),
      total: Number(v.total || 0),
    };
  } catch {
    return null;
  }
}

export function scanDependencies(targetDir, { runNpmAudit = false } = {}) {
  const pkgDirs = findPackageDirs(targetDir);
  const packages = [];
  const findings = [];

  for (const dir of pkgDirs) {
    const pkgPath = path.join(dir, "package.json");
    const lockPath = path.join(dir, "package-lock.json");
    let pkg;
    try {
      pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
    } catch {
      continue;
    }

    const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    const hasLock = fs.existsSync(lockPath);
    const usesVite = Boolean(allDeps.vite);
    let auditSummary = null;

    if (usesVite) {
      findings.push({
        category: "dependency",
        severity: "MEDIUM",
        ruleId: "DEP-VITE-KEV-CHECK",
        file: pkgPath,
        line: 1,
        snippet: `vite: ${allDeps.vite}`,
        message: "Project depends on Vite—verify patched against recent CISA KEV advisories.",
      });
    }

    if (runNpmAudit && hasLock) {
      const res =
        process.platform === "win32"
          ? spawnSync("cmd.exe", ["/d", "/s", "/c", "npm", "audit", "--prefix", dir, "--omit=dev", "--json"], {
              encoding: "utf8",
              timeout: 30000,
              windowsVerbatimArguments: false,
            })
          : spawnSync("npm", ["audit", "--prefix", dir, "--omit=dev", "--json"], {
              encoding: "utf8",
              timeout: 30000,
            });
      auditSummary = parseNpmAuditJson(res.stdout);
      if (auditSummary && auditSummary.total > 0) {
        const sev =
          auditSummary.critical > 0
            ? "CRITICAL"
            : auditSummary.high > 0
              ? "HIGH"
              : "MEDIUM";
        findings.push({
          category: "dependency",
          severity: sev,
          ruleId: "DEP-NPM-AUDIT",
          file: lockPath,
          line: 1,
          snippet: `critical=${auditSummary.critical}, high=${auditSummary.high}, moderate=${auditSummary.moderate}, low=${auditSummary.low}`,
          message: `npm audit (--omit=dev) reported ${auditSummary.total} production vulnerability(ies).`,
        });
      }
    }

    packages.push({
      name: pkg.name || path.basename(dir),
      dir,
      hasLock,
      usesVite,
      auditSummary,
    });
  }

  return { packagesScanned: packages.length, packages, findings };
}
