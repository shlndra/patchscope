import { extractSnippet } from "./patch";
import type { Category, Finding, Severity, SourceFile } from "./types";

interface LLMFindingRaw {
  file?: string;
  line?: number;
  title?: string;
  severity?: Severity;
  category?: Category;
  summary?: string;
  rootCause?: string;
  remediationSteps?: string[];
  unifiedDiff?: string;
}

/**
 * Optional BYOK semantic deep-review pass (OpenAI or Gemini).
 * Runs only when the user explicitly provides an API key for the current request.
 * Keys are never persisted or logged.
 */
export async function runOptionalLLMReview(
  provider: "openai" | "gemini",
  apiKey: string,
  files: SourceFile[],
  existingFindings: Finding[]
): Promise<{ findings: Finding[]; note: string }> {
  const trimmedKey = apiKey.trim();
  if (!trimmedKey) {
    return { findings: [], note: "No API key provided." };
  }

  // Send compact snippets of the top 4 highest-risk source files (bounded token budget)
  const targetFiles = files
    .filter((f) => f.language === "typescript" || f.language === "javascript" || f.language === "python")
    .slice(0, 4);

  if (targetFiles.length === 0) {
    return { findings: [], note: "No source files eligible for semantic review." };
  }

  const filePayload = targetFiles
    .map((f) => `FILE: ${f.path}\n${f.content.slice(0, 3500)}`)
    .join("\n\n---\n\n");
  const knownRules = existingFindings
    .slice(0, 12)
    .map((f) => `${f.file}:${f.line} [${f.ruleId}] ${f.title}`)
    .join("\n");

  const prompt = [
    "You are a senior security and reliability engineer reviewing repository source files.",
    "Identify up to 3 genuine logic, concurrency, edge-case, or security bugs NOT already listed below.",
    "Return ONLY a JSON array of objects with keys:",
    'file, line (number), title, severity ("critical"|"high"|"medium"|"low"), category ("security"|"correctness"|"async"|"react"|"reliability"|"config"|"ci"), summary, rootCause, remediationSteps (string[]), unifiedDiff (string).',
    "If there are no additional real bugs, return [].",
    "",
    "ALREADY REPORTED:",
    knownRules || "(none)",
    "",
    "FILES:",
    filePayload,
  ].join("\n");

  try {
    let rawText = "";
    if (provider === "openai") {
      const res = await fetch("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${trimmedKey}`,
        },
        body: JSON.stringify({
          model: "gpt-4o-mini",
          temperature: 0.1,
          messages: [{ role: "user", content: prompt }],
        }),
        signal: AbortSignal.timeout(15000),
      });
      if (!res.ok) return { findings: [], note: `OpenAI API returned HTTP ${res.status}.` };
      const data = (await res.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      rawText = data.choices?.[0]?.message?.content ?? "[]";
    } else {
      const res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${encodeURIComponent(trimmedKey)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            contents: [{ parts: [{ text: prompt }] }],
            generationConfig: { temperature: 0.1 },
          }),
          signal: AbortSignal.timeout(15000),
        }
      );
      if (!res.ok) return { findings: [], note: `Gemini API returned HTTP ${res.status}.` };
      const data = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      rawText = data.candidates?.[0]?.content?.parts?.[0]?.text ?? "[]";
    }

    const jsonBlock = rawText.match(/\[[\s\S]*\]/)?.[0] ?? "[]";
    const parsed = JSON.parse(jsonBlock) as LLMFindingRaw[];
    const fileMap = new Map(files.map((f) => [f.path, f]));

    const valid: Finding[] = [];
    parsed.slice(0, 4).forEach((item, idx) => {
      if (!item.file || !item.title || !item.rootCause) return;
      const src = fileMap.get(item.file);
      const lines = src ? src.content.split(/\r?\n/) : [];
      const ln = Math.max(1, Math.min(lines.length || 1, Number(item.line) || 1));
      valid.push({
        id: `llm:${item.file}:${ln}:${idx}`,
        ruleId: `LLM-${provider.toUpperCase()}-001`,
        title: item.title,
        severity:
          item.severity === "critical" ||
          item.severity === "high" ||
          item.severity === "medium" ||
          item.severity === "low"
            ? item.severity
            : "medium",
        category: item.category ?? "correctness",
        confidence: 0.78,
        file: item.file,
        line: ln,
        endLine: ln,
        language: src?.language ?? "typescript",
        summary: item.summary ?? item.title,
        rootCause: item.rootCause,
        remediationSteps: Array.isArray(item.remediationSteps)
          ? item.remediationSteps
          : ["Review and apply the proposed patch."],
        snippet: lines.length > 0 ? extractSnippet(lines, ln, ln) : [],
        unifiedDiff: typeof item.unifiedDiff === "string" ? item.unifiedDiff : "",
        source: "llm",
      });
    });

    return {
      findings: valid,
      note: `BYOK ${provider} semantic pass added ${valid.length} finding${valid.length === 1 ? "" : "s"}.`,
    };
  } catch (err) {
    return {
      findings: [],
      note: `BYOK ${provider} review skipped (${err instanceof Error ? err.message : "timeout"}).`,
    };
  }
}
