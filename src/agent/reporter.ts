import type { AuditReport, Finding, RepoSummary, Severity } from "./types";

const SEV_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const SEV_WEIGHT: Record<Severity, number> = {
  critical: 24,
  high: 12,
  medium: 5,
  low: 1.5,
};

const SARIF_LEVEL: Record<Severity, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

export function dedupeAndSortFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = `${f.file}:${f.line}:${f.ruleId}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  out.sort((a, b) => {
    const sd = SEV_ORDER[a.severity] - SEV_ORDER[b.severity];
    if (sd !== 0) return sd;
    if (b.confidence !== a.confidence) return b.confidence - a.confidence;
    return a.file.localeCompare(b.file) || a.line - b.line;
  });
  return out;
}

export function computeCounts(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export function computeRiskScore(counts: Record<Severity, number>): number {
  const raw =
    counts.critical * SEV_WEIGHT.critical +
    counts.high * SEV_WEIGHT.high +
    counts.medium * SEV_WEIGHT.medium +
    counts.low * SEV_WEIGHT.low;
  return Math.min(100, Math.round(raw));
}

export function buildSarif(repo: RepoSummary, findings: Finding[]): Record<string, unknown> {
  const ruleMap = new Map<string, Finding>();
  for (const f of findings) {
    if (!ruleMap.has(f.ruleId)) ruleMap.set(f.ruleId, f);
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "patchscope",
            version: "1.0.0",
            informationUri: "https://github.com/shlndra/patchscope",
            rules: Array.from(ruleMap.values()).map((f) => ({
              id: f.ruleId,
              shortDescription: { text: f.title },
              fullDescription: { text: f.summary },
              defaultConfiguration: { level: SARIF_LEVEL[f.severity] },
              properties: f.cwe ? { tags: [f.cwe, f.category] } : { tags: [f.category] },
            })),
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              repository: `${repo.owner}/${repo.repo}`,
              branch: repo.branch,
              filesScanned: repo.filesScanned,
            },
          },
        ],
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: SARIF_LEVEL[f.severity],
          message: {
            text: `${f.title}. ${f.rootCause}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: {
                  startLine: f.line,
                  endLine: Math.max(f.line, f.endLine),
                },
              },
            },
          ],
        })),
      },
    ],
  };
}

export function buildMarkdownReport(
  repo: RepoSummary,
  riskScore: number,
  counts: Record<Severity, number>,
  findings: Finding[]
): string {
  const lines: string[] = [
    `# Audit Report — ${repo.owner}/${repo.repo}`,
    "",
    `- **Branch:** \`${repo.branch}\``,
    `- **Files scanned:** ${repo.filesScanned} / ${repo.totalFilesInTree} (${repo.linesScanned.toLocaleString()} lines)`,
    `- **Risk score:** ${riskScore}/100`,
    `- **Findings:** ${counts.critical} critical · ${counts.high} high · ${counts.medium} medium · ${counts.low} low`,
    "",
  ];

  if (findings.length === 0) {
    lines.push("No issues detected across scanned files.");
    return lines.join("\n");
  }

  lines.push("| Severity | Rule | Location | Finding |");
  lines.push("|---|---|---|---|");
  for (const f of findings) {
    lines.push(
      `| ${f.severity.toUpperCase()} | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.title} |`
    );
  }
  lines.push("");

  for (const f of findings) {
    lines.push(`## [${f.severity.toUpperCase()}] ${f.title}`);
    lines.push(`\`${f.ruleId}\` · \`${f.file}:${f.line}\`${f.cwe ? ` · ${f.cwe}` : ""} · confidence ${(f.confidence * 100).toFixed(0)}%`);
    lines.push("");
    lines.push(f.summary);
    lines.push("");
    lines.push(`**Root cause:** ${f.rootCause}`);
    lines.push("");
    lines.push("**Remediation:**");
    for (const step of f.remediationSteps) lines.push(`- ${step}`);
    if (f.unifiedDiff) {
      lines.push("");
      lines.push("```diff");
      lines.push(f.unifiedDiff);
      lines.push("```");
    }
    lines.push("");
  }

  return lines.join("\n");
}

export function buildIssueMarkdown(finding: Finding, repo: RepoSummary): string {
  const parts = [
    `### [${finding.severity.toUpperCase()}] ${finding.title}`,
    "",
    `**Location:** \`${finding.file}:${finding.line}\` (${repo.owner}/${repo.repo}@\`${repo.branch}\`)  `,
    `**Rule:** \`${finding.ruleId}\`${finding.cwe ? ` (${finding.cwe})` : ""}  `,
    `**Confidence:** ${(finding.confidence * 100).toFixed(0)}%`,
    "",
    "#### Why this breaks",
    finding.rootCause,
    "",
    "#### How to resolve",
    ...finding.remediationSteps.map((s, i) => `${i + 1}. ${s}`),
  ];
  if (finding.unifiedDiff) {
    parts.push("", "#### Proposed patch", "```diff", finding.unifiedDiff, "```");
  }
  return parts.join("\n");
}

export function finalizeReport(
  params: Omit<AuditReport, "riskScore" | "counts" | "sarif" | "markdownReport">
): AuditReport {
  const sorted = dedupeAndSortFindings(params.findings);
  const counts = computeCounts(sorted);
  const riskScore = computeRiskScore(counts);
  return {
    ...params,
    findings: sorted,
    riskScore,
    counts,
    sarif: buildSarif(params.repo, sorted),
    markdownReport: buildMarkdownReport(params.repo, riskScore, counts, sorted),
  };
}
