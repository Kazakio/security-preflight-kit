#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { scanIdpiDirectory } from "./scanners/idpi.js";
import { scanSecretsDirectory } from "./scanners/secrets.js";
import { scanDependencies } from "./scanners/deps.js";
import { formatMarkdownReport, formatTerminalSummary, summarizeSeverities } from "./report.js";

const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function parseArgs(argv) {
  const args = {
    command: argv[0] || "help",
    targetPath: null,
    skillsPath: null,
    audit: false,
    multiProject: false,
    json: false,
    out: null,
    failOn: null,
  };

  for (let i = 1; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === "--skills" && argv[i + 1]) {
      args.skillsPath = argv[++i];
    } else if (tok === "--out" && argv[i + 1]) {
      args.out = argv[++i];
    } else if (tok === "--fail-on" && argv[i + 1]) {
      args.failOn = argv[++i].toUpperCase();
    } else if (tok === "--audit") {
      args.audit = true;
    } else if (tok === "--multi-project") {
      args.multiProject = true;
    } else if (tok === "--json") {
      args.json = true;
    } else if (!tok.startsWith("-") && !args.targetPath) {
      args.targetPath = tok;
    }
  }
  return args;
}

export function runScan({ targetPath, skillsPath = null, audit = false, multiProject = false }) {
  const resolvedTarget = path.resolve(targetPath);
  const secretRes = scanSecretsDirectory(resolvedTarget, { checkTopLevelProjects: multiProject });
  const repoIdpi = scanIdpiDirectory(resolvedTarget);
  const skillIdpi = skillsPath
    ? scanIdpiDirectory(path.resolve(skillsPath))
    : { filesScanned: 0, findings: [] };
  const depRes = scanDependencies(resolvedTarget, { runNpmAudit: audit });

  const findings = [
    ...repoIdpi.findings,
    ...skillIdpi.findings,
    ...secretRes.findings,
    ...depRes.findings,
  ];

  return {
    timestamp: new Date().toISOString(),
    targetPath: resolvedTarget,
    skillsPath: skillsPath ? path.resolve(skillsPath) : null,
    stats: {
      secretFilesScanned: secretRes.filesScanned,
      idpiFilesScanned: repoIdpi.filesScanned + skillIdpi.filesScanned,
      packagesScanned: depRes.packagesScanned,
    },
    packages: depRes.packages,
    counts: summarizeSeverities(findings),
    findings,
  };
}

export function exceedsThreshold(findings, failOn) {
  if (!failOn || !SEVERITY_RANK[failOn]) return false;
  const minRank = SEVERITY_RANK[failOn];
  return findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= minRank);
}

function printUsage() {
  console.log(`Usage:
  node sentinel/src/cli.js scan <target-dir> [--skills <skills-dir>] [--multi-project] [--audit] [--fail-on critical|high|medium|low] [--out <report.md>] [--json]

Examples:
  node sentinel/src/cli.js scan . --fail-on high
  node sentinel/src/cli.js scan ./workspace --multi-project --skills ./skills --audit --out ./report.md`);
}

if (process.argv[1]?.endsWith("cli.js")) {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.command !== "scan" || !opts.targetPath) {
    printUsage();
    process.exit(opts.command === "help" ? 0 : 1);
  }

  const result = runScan(opts);
  if (opts.out) {
    const outPath = path.resolve(opts.out);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, formatMarkdownReport(result), "utf8");
  }

  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(formatTerminalSummary(result));
    if (opts.out) console.log(`\nSaved Markdown report: ${path.resolve(opts.out)}`);
  }

  if (exceedsThreshold(result.findings, opts.failOn)) {
    process.exit(1);
  }
}
