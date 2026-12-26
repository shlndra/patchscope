import { runAuditAgent } from "../src/agent/orchestrator";

async function main() {
  const args = process.argv.slice(2);
  const target = args.find((a) => !a.startsWith("--")) ?? "demo/payments-api";
  const maxFilesArg = args.find((a) => a.startsWith("--max-files="));
  const maxFiles = maxFilesArg ? Number(maxFilesArg.split("=")[1]) : 25;
  const jsonOut = args.includes("--json");

  const report = await runAuditAgent({
    repoUrl: target,
    maxFiles: Number.isFinite(maxFiles) ? maxFiles : 25,
    githubToken: process.env.GITHUB_TOKEN,
  });

  if (jsonOut) {
    console.log(JSON.stringify(report.sarif, null, 2));
    return;
  }

  console.log(`\npatchscope — ${report.repo.owner}/${report.repo.repo}@${report.repo.branch}`);
  console.log(
    `Scanned ${report.repo.filesScanned}/${report.repo.totalFilesInTree} files (${report.repo.linesScanned.toLocaleString()} lines) in ${report.durationMs.toFixed(0)}ms`
  );
  console.log(
    `Risk score: ${report.riskScore}/100 | critical=${report.counts.critical} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low}\n`
  );

  for (const f of report.findings) {
    console.log(`[${f.severity.toUpperCase().padEnd(8)}] ${f.ruleId.padEnd(16)} ${f.file}:${f.line} — ${f.title}`);
  }
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
