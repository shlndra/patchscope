import { extractSnippet, getIndent, makeUnifiedDiff } from "../patch";
import type { Finding, SourceFile } from "../types";

export interface ParsedTSSummary {
  file: SourceFile;
  exportedAsyncFns: string[];
  calls: Array<{ name: string; line: number; awaited: boolean; inTry: boolean; inAsync: boolean }>;
}

/**
 * Multi-file reasoning pass:
 * Collects all exported `async function` declarations across the scanned repo, then
 * flags callers in OTHER files that invoke them inside an async function without `await`
 * (especially inside `try { ... }`, where the rejected promise escapes the catch block).
 */
export function runCrossFileAsyncCheck(summaries: ParsedTSSummary[]): Finding[] {
  const asyncSymbols = new Map<string, string>(); // fnName -> defining file path
  for (const s of summaries) {
    for (const fn of s.exportedAsyncFns) {
      if (fn.length >= 4 && !asyncSymbols.has(fn)) {
        asyncSymbols.set(fn, s.file.path);
      }
    }
  }

  const findings: Finding[] = [];
  for (const s of summaries) {
    const lines = s.file.content.split(/\r?\n/);
    for (const call of s.calls) {
      const defFile = asyncSymbols.get(call.name);
      if (!defFile || defFile === s.file.path) continue;
      if (!call.inAsync || call.awaited) continue;

      const raw = lines[call.line - 1] ?? "";
      const indent = getIndent(raw);
      // Skip fire-and-forget intentionally prefixed with `void`
      if (/^\s*void\s+/.test(raw)) continue;

      const patched = raw.replace(new RegExp(`\\b${call.name}\\(`), `await ${call.name}(`);
      findings.push({
        id: `${s.file.path}:XFILE-ASYNC-001:${call.line}:${call.name}`,
        ruleId: "XFILE-ASYNC-001",
        title: `Missing await on async "${call.name}()" (defined in ${defFile})`,
        severity: call.inTry ? "high" : "medium",
        category: "async",
        confidence: 0.87,
        file: s.file.path,
        line: call.line,
        endLine: call.line,
        language: s.file.language,
        summary: `Cross-file analysis found "${call.name}" exported as async in ${defFile}, but called here without await.`,
        rootCause: call.inTry
          ? "Inside a try/catch block, an unawaited Promise rejection bypasses catch completely and becomes an unhandled rejection."
          : "Caller proceeds before the async operation finishes, risking race conditions and unhandled Promise rejections.",
        remediationSteps: [
          `Add \`await\` before \`${call.name}(...)\`.`,
          "If intentional background execution is desired, mark explicitly with `void` and attach `.catch(...)`.",
        ],
        snippet: extractSnippet(lines, call.line, call.line),
        unifiedDiff: patched !== raw
          ? makeUnifiedDiff(s.file.path, lines, call.line, 1, [patched])
          : `${indent}+ await ${raw.trim()}`,
        source: "cross-file",
      });
    }
  }

  return findings;
}
