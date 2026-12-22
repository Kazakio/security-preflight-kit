const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

export function summarizeSeverities(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, total: findings.length };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }
  return counts;
}

export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const diff = (SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99);
    if (diff !== 0) return diff;
    return String(a.file).localeCompare(String(b.file));
  });
}

export function formatMarkdownReport(result) {
  const counts = summarizeSeverities(result.findings);
  const sorted = sortFindings(result.findings);
  const lines = [
    `# Skill & Repo Sentinel Report`,
    ``,
    `- **Timestamp:** ${result.timestamp}`,
    `- **Target Path:** \`${result.targetPath}\``,
    result.skillsPath ? `- **Skills Path:** \`${result.skillsPath}\`` : null,
    `- **Files Scanned:** ${result.stats.secretFilesScanned} repo files · ${result.stats.idpiFilesScanned} markdown/skill files · ${result.stats.packagesScanned} npm packages`,
    ``,
    `## Severity Summary`,
    ``,
    `| CRITICAL | HIGH | MEDIUM | LOW | Total |`,
    `| :---: | :---: | :---: | :---: | :---: |`,
    `| **${counts.CRITICAL}** | **${counts.HIGH}** | ${counts.MEDIUM} | ${counts.LOW} | **${counts.total}** |`,
    ``,
  ].filter((l) => l !== null);

  if (sorted.length === 0) {
    lines.push(`## Findings`, ``, `No issues detected across scanned targets.`);
  } else {
    lines.push(
      `## Findings`,
      ``,
      `| Severity | Rule | Location | Detail |`,
      `| :--- | :--- | :--- | :--- |`
    );
    for (const f of sorted) {
      const loc = f.line > 0 ? `\`${f.file}:${f.line}\`` : `\`${f.file}\``;
      const detail = `${f.message} (\`${String(f.snippet).replace(/\|/g, "\\|")}\`)`;
      lines.push(`| **${f.severity}** | \`${f.ruleId}\` | ${loc} | ${detail} |`);
    }
  }

  return lines.join("\n") + "\n";
}

export function formatTerminalSummary(result) {
  const counts = summarizeSeverities(result.findings);
  const lines = [
    `=== Skill & Repo Sentinel ===`,
    `Target : ${result.targetPath}`,
    result.skillsPath ? `Skills : ${result.skillsPath}` : null,
    `Scanned: ${result.stats.secretFilesScanned} repo files, ${result.stats.idpiFilesScanned} skill/md files, ${result.stats.packagesScanned} packages`,
    `Counts : CRITICAL=${counts.CRITICAL} HIGH=${counts.HIGH} MEDIUM=${counts.MEDIUM} LOW=${counts.LOW} (Total=${counts.total})`,
  ].filter(Boolean);

  for (const f of sortFindings(result.findings).slice(0, 20)) {
    const loc = f.line > 0 ? `${f.file}:${f.line}` : f.file;
    lines.push(`  [${f.severity}] ${f.ruleId} @ ${loc} — ${f.message}`);
  }
  return lines.join("\n");
}
