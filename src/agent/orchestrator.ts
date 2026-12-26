import { analyzeConfigFile } from "./analyzers/config";
import { runCrossFileAsyncCheck, type ParsedTSSummary } from "./analyzers/cross-file";
import { analyzePythonFile } from "./analyzers/python";
import { analyzeTypeScriptFile } from "./analyzers/ts-ast";
import { DEMO_FILES, DEMO_REPO_META } from "./demo-fixture";
import {
  fetchGitHubFileRaw,
  fetchGitHubRepoMeta,
  fetchGitHubTree,
  parseGitHubRepoUrl,
} from "./github";
import { runOptionalLLMReview } from "./llm";
import { rankFilesByRisk } from "./planner";
import { finalizeReport } from "./reporter";
import type {
  AuditReport,
  AuditRequestOptions,
  FileRiskEntry,
  Finding,
  RepoSummary,
  SourceFile,
  StreamEvent,
  TraceEvent,
} from "./types";

function now(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}

export async function runAuditAgent(
  options: AuditRequestOptions,
  onEvent?: (event: StreamEvent) => void
): Promise<AuditReport> {
  const agentStart = now();
  const trace: TraceEvent[] = [];
  let stepCounter = 1;

  const emitTrace = (
    tool: TraceEvent["tool"],
    status: TraceEvent["status"],
    detail: string,
    durationMs: number,
    target?: string
  ) => {
    const evt: TraceEvent = {
      id: `t-${stepCounter}`,
      step: stepCounter++,
      tool,
      status,
      target,
      detail,
      durationMs,
    };
    trace.push(evt);
    onEvent?.({ type: "trace", event: evt });
  };

  const maxFiles = Math.max(5, Math.min(40, options.maxFiles ?? 25));
  const isDemo =
    options.repoUrl.trim().toLowerCase() === "demo/payments-api" ||
    options.repoUrl.trim().toLowerCase().includes("github.com/demo/payments-api");

  emitTrace(
    "plan",
    "ok",
    `Initialize audit plan (maxFiles=${maxFiles}, crossFileAsync=true, llm=${options.llmApiKey ? options.llmProvider ?? "openai" : "off"})`,
    0.1
  );

  let repoSummary: RepoSummary;
  let fileRisks: FileRiskEntry[] = [];
  let loadedFiles: SourceFile[] = [];

  if (isDemo) {
    const tRank = now();
    fileRisks = rankFilesByRisk(
      DEMO_FILES.map((f) => ({ path: f.path, size: f.sizeBytes })),
      maxFiles
    );
    loadedFiles = [...DEMO_FILES];
    emitTrace(
      "list_repo_tree",
      "ok",
      `Loaded local fixture ${DEMO_REPO_META.owner}/${DEMO_REPO_META.repo} (${DEMO_FILES.length} blobs)`,
      now() - tRank,
      "demo/payments-api"
    );
    emitTrace(
      "rank_risk_files",
      "ok",
      `Prioritized ${fileRisks.filter((f) => f.selected).length}/${fileRisks.length} files by attack surface`,
      0.4
    );

    const languages: Record<string, number> = {};
    let linesScanned = 0;
    for (const f of loadedFiles) {
      languages[f.language] = (languages[f.language] ?? 0) + 1;
      linesScanned += f.content.split(/\r?\n/).length;
    }

    repoSummary = {
      ...DEMO_REPO_META,
      isDemo: true,
      totalFilesInTree: DEMO_FILES.length,
      filesScanned: loadedFiles.length,
      linesScanned,
      languages,
    };
    onEvent?.({ type: "meta", repo: repoSummary });
  } else {
    const tParse = now();
    const parsed = parseGitHubRepoUrl(options.repoUrl, options.branch);
    emitTrace(
      "parse_repo",
      "ok",
      `Validated GitHub target ${parsed.owner}/${parsed.repo}${parsed.branch ? `@${parsed.branch}` : ""}`,
      now() - tParse,
      `${parsed.owner}/${parsed.repo}`
    );

    const tMeta = now();
    const meta = await fetchGitHubRepoMeta(parsed.owner, parsed.repo, options.githubToken);
    const branch = parsed.branch || meta.defaultBranch;
    const tree = await fetchGitHubTree(parsed.owner, parsed.repo, branch, options.githubToken);
    emitTrace(
      "list_repo_tree",
      "ok",
      `Listed ${tree.length} eligible blob(s) on branch "${branch}"`,
      now() - tMeta,
      `${parsed.owner}/${parsed.repo}@${branch}`
    );

    const tRank = now();
    fileRisks = rankFilesByRisk(tree, maxFiles);
    const selected = fileRisks.filter((f) => f.selected);
    emitTrace(
      "rank_risk_files",
      selected.length > 0 ? "ok" : "warn",
      `Selected top ${selected.length} of ${fileRisks.length} analyzable files (skipped lockfiles/tests/assets)`,
      now() - tRank
    );

    // Fetch selected files in bounded concurrent batches of 6
    const batchSize = 6;
    for (let i = 0; i < selected.length; i += batchSize) {
      const slice = selected.slice(i, i + batchSize);
      const batchResults = await Promise.all(
        slice.map(async (entry) => {
          const tf = now();
          const content = await fetchGitHubFileRaw(
            parsed.owner,
            parsed.repo,
            branch,
            entry.path,
            options.githubToken
          );
          return { entry, content, ms: now() - tf };
        })
      );

      for (const r of batchResults) {
        if (r.content !== null) {
          loadedFiles.push({
            path: r.entry.path,
            language: r.entry.language,
            content: r.content,
            sizeBytes: r.content.length,
          });
          emitTrace(
            "read_file",
            "ok",
            `Fetched ${r.entry.path} (${r.content.split(/\r?\n/).length} lines, risk=${r.entry.score})`,
            r.ms,
            r.entry.path
          );
        } else {
          emitTrace("read_file", "skip", `Skipped ${r.entry.path} (unreadable or binary)`, r.ms, r.entry.path);
        }
      }
    }

    const languages: Record<string, number> = {};
    let linesScanned = 0;
    for (const f of loadedFiles) {
      languages[f.language] = (languages[f.language] ?? 0) + 1;
      linesScanned += f.content.split(/\r?\n/).length;
    }

    repoSummary = {
      owner: parsed.owner,
      repo: parsed.repo,
      branch,
      url: `https://github.com/${parsed.owner}/${parsed.repo}`,
      isDemo: false,
      description: meta.description,
      stars: meta.stars,
      totalFilesInTree: tree.length,
      filesScanned: loadedFiles.length,
      linesScanned,
      languages,
    };
    onEvent?.({ type: "meta", repo: repoSummary });
  }

  // Analysis phase
  const allFindings: Finding[] = [];
  const tsSummaries: ParsedTSSummary[] = [];

  for (const file of loadedFiles) {
    const tf = now();
    if (file.language === "typescript" || file.language === "javascript") {
      const res = analyzeTypeScriptFile(file);
      tsSummaries.push({ file, exportedAsyncFns: res.exportedAsyncFns, calls: res.calls });
      for (const f of res.findings) {
        allFindings.push(f);
        onEvent?.({ type: "finding", finding: f });
      }
      emitTrace(
        "ast_analyze",
        res.findings.length > 0 ? "warn" : "ok",
        `Parsed AST (${res.findings.length} finding${res.findings.length === 1 ? "" : "s"}, ${res.exportedAsyncFns.length} async export${res.exportedAsyncFns.length === 1 ? "" : "s"})`,
        now() - tf,
        file.path
      );
    } else if (file.language === "python") {
      const findings = analyzePythonFile(file);
      for (const f of findings) {
        allFindings.push(f);
        onEvent?.({ type: "finding", finding: f });
      }
      emitTrace(
        "static_analyze",
        findings.length > 0 ? "warn" : "ok",
        `Python static checks (${findings.length} finding${findings.length === 1 ? "" : "s"})`,
        now() - tf,
        file.path
      );
    } else {
      const findings = analyzeConfigFile(file);
      for (const f of findings) {
        allFindings.push(f);
        onEvent?.({ type: "finding", finding: f });
      }
      emitTrace(
        "config_analyze",
        findings.length > 0 ? "warn" : "ok",
        `Config/CI/container audit (${findings.length} finding${findings.length === 1 ? "" : "s"})`,
        now() - tf,
        file.path
      );
    }
  }

  // Cross-file async caller check
  const tCross = now();
  const crossFindings = runCrossFileAsyncCheck(tsSummaries);
  for (const f of crossFindings) {
    allFindings.push(f);
    onEvent?.({ type: "finding", finding: f });
  }
  emitTrace(
    "cross_ref_async",
    crossFindings.length > 0 ? "warn" : "ok",
    `Cross-referenced async exports across ${tsSummaries.length} TS/JS modules (${crossFindings.length} unawaited caller${crossFindings.length === 1 ? "" : "s"})`,
    now() - tCross
  );

  // Optional BYOK semantic LLM review
  let llmEnhanced = false;
  let llmNote: string | null = null;
  if (options.llmApiKey?.trim()) {
    const tLlm = now();
    const provider = options.llmProvider ?? "openai";
    const llmRes = await runOptionalLLMReview(provider, options.llmApiKey, loadedFiles, allFindings);
    llmNote = llmRes.note;
    if (llmRes.findings.length > 0) {
      llmEnhanced = true;
      for (const f of llmRes.findings) {
        allFindings.push(f);
        onEvent?.({ type: "finding", finding: f });
      }
    }
    emitTrace("llm_review", llmEnhanced ? "ok" : "skip", llmRes.note, now() - tLlm);
  }

  // Dedupe, score, generate SARIF + Markdown
  const tFinal = now();
  const report = finalizeReport({
    id: `audit_${Date.now()}`,
    generatedAt: new Date().toISOString(),
    repo: repoSummary,
    findings: allFindings,
    fileRisks,
    trace,
    durationMs: now() - agentStart,
    llmEnhanced,
    llmNote,
  });
  emitTrace(
    "verify_dedupe",
    "ok",
    `Deduplicated to ${report.findings.length} verified finding(s) (riskScore=${report.riskScore}/100)`,
    now() - tFinal
  );
  emitTrace(
    "build_report",
    "ok",
    `Generated unified diffs, SARIF 2.1.0 payload, and Markdown issue report`,
    0.2
  );

  // Ensure final trace list matches emitted trace events
  report.trace = trace;
  onEvent?.({ type: "report", report });
  return report;
}
