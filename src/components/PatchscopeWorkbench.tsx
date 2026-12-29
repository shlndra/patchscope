"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { buildIssueMarkdown } from "@/agent/reporter";
import type {
  AuditReport,
  Finding,
  RepoSummary,
  Severity,
  StreamEvent,
  TraceEvent,
} from "@/agent/types";
import { DiffViewer } from "./DiffViewer";

type TabId = "findings" | "trace" | "export";

const SEVERITY_STYLE: Record<Severity, { text: string; bg: string; border: string }> = {
  critical: { text: "text-[#9f1239]", bg: "bg-[#fcf4f6]", border: "border-[#e6c4cc]" },
  high: { text: "text-[#b84a27]", bg: "bg-[#fbf2ee]", border: "border-[#eac9bc]" },
  medium: { text: "text-[#9a5b13]", bg: "bg-[#fcf7eb]", border: "border-[#e8d5ad]" },
  low: { text: "text-[#52524e]", bg: "bg-[#f3f2ee]", border: "border-[#d8d5ce]" },
};

const PRESET_REPOS = [
  { label: "demo/payments-api", value: "demo/payments-api" },
  { label: "shlndra/tiny-gpt", value: "https://github.com/shlndra/tiny-gpt" },
  { label: "shlndra/tiny-rag", value: "https://github.com/shlndra/tiny-rag" },
];

export function PatchscopeWorkbench() {
  const [activeTab, setActiveTab] = useState<TabId>("findings");
  const [repoInput, setRepoInput] = useState<string>("demo/payments-api");
  const [branch, setBranch] = useState<string>("");
  const [maxFiles, setMaxFiles] = useState<number>(25);
  const [showAuth, setShowAuth] = useState<boolean>(false);
  const [githubToken, setGithubToken] = useState<string>("");
  const [llmProvider, setLlmProvider] = useState<"openai" | "gemini">("openai");
  const [llmApiKey, setLlmApiKey] = useState<string>("");

  const [running, setRunning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [trace, setTrace] = useState<TraceEvent[]>([]);
  const [repoMeta, setRepoMeta] = useState<RepoSummary | null>(null);
  const [streamFindings, setStreamFindings] = useState<Finding[]>([]);
  const [report, setReport] = useState<AuditReport | null>(null);

  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [searchFilter, setSearchFilter] = useState<string>("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);
  const inspectorRef = useRef<HTMLElement | null>(null);

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      // Clipboard may be unavailable
    }
  };

  const downloadFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const runAudit = useCallback(
    async (overrideRepo?: string) => {
      const target = (overrideRepo ?? repoInput).trim();
      if (!target) return;

      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      setRunning(true);
      setError(null);
      setTrace([]);
      setStreamFindings([]);
      setReport(null);
      setRepoMeta(null);
      setSelectedId(null);

      try {
        const res = await fetch("/api/audit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            repoUrl: target,
            branch: branch.trim() || undefined,
            maxFiles,
            githubToken: githubToken.trim() || undefined,
            llmProvider,
            llmApiKey: llmApiKey.trim() || undefined,
          }),
          signal: controller.signal,
        });

        if (!res.ok) {
          const errJson = (await res.json().catch(() => ({}))) as { error?: string };
          throw new Error(errJson.error || `HTTP ${res.status}`);
        }
        if (!res.body) throw new Error("Empty response stream from server.");

        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const line of lines) {
            if (!line.trim()) continue;
            const ev = JSON.parse(line) as StreamEvent;
            if (ev.type === "trace") {
              setTrace((prev) => [...prev, ev.event]);
            } else if (ev.type === "meta") {
              setRepoMeta(ev.repo);
            } else if (ev.type === "finding") {
              setStreamFindings((prev) => [...prev, ev.finding]);
            } else if (ev.type === "report") {
              setReport(ev.report);
              setTrace(ev.report.trace);
              setRepoMeta(ev.report.repo);
              if (ev.report.findings.length > 0) {
                setSelectedId(ev.report.findings[0].id);
              }
            } else if (ev.type === "error") {
              setError(ev.message);
            }
          }
        }
      } catch (err) {
        if ((err as Error).name !== "AbortError") {
          setError(err instanceof Error ? err.message : "Audit failed.");
        }
      } finally {
        setRunning(false);
      }
    },
    [repoInput, branch, maxFiles, githubToken, llmProvider, llmApiKey]
  );

  // Run built-in fixture on initial mount so the workbench opens with real data
  useEffect(() => {
    void runAudit("demo/payments-api");
    return () => abortRef.current?.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const allFindings = report?.findings ?? streamFindings;

  const filteredFindings = useMemo(() => {
    const q = searchFilter.trim().toLowerCase();
    return allFindings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (q) {
        return (
          f.title.toLowerCase().includes(q) ||
          f.file.toLowerCase().includes(q) ||
          f.ruleId.toLowerCase().includes(q) ||
          f.category.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [allFindings, severityFilter, searchFilter]);

  const activeFinding =
    filteredFindings.find((f) => f.id === selectedId) ?? filteredFindings[0] ?? null;

  const counts = report?.counts ?? {
    critical: allFindings.filter((f) => f.severity === "critical").length,
    high: allFindings.filter((f) => f.severity === "high").length,
    medium: allFindings.filter((f) => f.severity === "medium").length,
    low: allFindings.filter((f) => f.severity === "low").length,
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#f9f8f6] text-[#171717]">
      {/* Minimal engineering header */}
      <header className="border-b border-[#e2e0da] bg-white">
        <div className="mx-auto flex max-w-[1260px] flex-wrap items-center justify-between gap-2.5 px-3.5 py-3 sm:gap-3 sm:px-6">
          <div className="flex min-w-0 flex-wrap items-baseline gap-x-3 gap-y-0.5">
            <h1 className="font-mono text-[14.5px] font-semibold tracking-tight text-[#171717]">
              <span className="font-normal text-[#78776f]">shlndra/</span>patchscope
            </h1>
            <span className="font-mono text-[10.5px] sm:text-[11px] text-[#78776f]">
              GitHub bug-finding &amp; patch-proposal agent · AST + cross-file + SARIF 2.1.0
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 sm:gap-2 font-mono text-[11px]">
            <div className="flex flex-wrap border border-[#d8d5ce]">
              {PRESET_REPOS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  disabled={running}
                  onClick={() => {
                    setRepoInput(p.value);
                    void runAudit(p.value);
                  }}
                  className={`px-2.5 py-1.5 sm:py-1 transition disabled:opacity-45 ${
                    repoInput === p.value
                      ? "bg-[#171717] text-white"
                      : "text-[#52524e] hover:bg-[#f3f2ee] hover:text-[#171717]"
                  }`}
                >
                  {p.label}
                </button>
              ))}
            </div>
            <a
              href="https://github.com/shlndra/patchscope"
              target="_blank"
              rel="noreferrer"
              className="px-1.5 py-1 text-[#52524e] underline decoration-[#cfcbc2] underline-offset-4 hover:text-[#171717]"
            >
              source
            </a>
          </div>
        </div>

        {/* Underline navigation */}
        <div className="mx-auto flex max-w-[1260px] flex-wrap items-center justify-between gap-x-4 gap-y-1 border-t border-[#efede8] px-3.5 sm:px-6">
          <nav className="flex max-w-full gap-4 overflow-x-auto whitespace-nowrap sm:gap-5" aria-label="Workspace sections">
            {[
              { id: "findings" as const, label: `Findings (${allFindings.length})` },
              { id: "trace" as const, label: `Agent Trace (${trace.length})` },
              { id: "export" as const, label: "Export & CLI" },
            ].map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`border-b-2 py-2.5 text-[13px] font-medium transition tabular-nums ${
                    active
                      ? "border-[#1e3a5f] text-[#171717]"
                      : "border-transparent text-[#78776f] hover:text-[#171717]"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </nav>

          <div className="py-1.5 sm:py-2 font-mono text-[10.5px] sm:text-[11px] leading-relaxed text-[#52524e] tabular-nums">
            {running
              ? `running step ${trace.length}...`
              : repoMeta
              ? `${repoMeta.owner}/${repoMeta.repo}@${repoMeta.branch} · ${repoMeta.filesScanned} files · ${repoMeta.linesScanned.toLocaleString()} LOC`
              : "ready"}
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-[1260px] flex-1 space-y-4 px-3.5 py-4 sm:px-6 sm:py-5">
        {/* Repository Input Bar */}
        <section className="border border-[#e2e0da] bg-white p-3.5 space-y-3">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void runAudit();
            }}
            className="flex flex-wrap gap-2"
          >
            <input
              type="text"
              value={repoInput}
              onChange={(e) => setRepoInput(e.target.value)}
              placeholder="https://github.com/owner/repo or owner/repo"
              className="min-w-0 w-full sm:w-auto sm:flex-1 border border-[#d8d5ce] bg-[#fdfcfb] px-3 py-2 font-mono text-[12.5px] text-[#171717] placeholder:text-[#9c9990] focus:border-[#171717] focus:outline-none"
            />
            <input
              type="text"
              value={branch}
              onChange={(e) => setBranch(e.target.value)}
              placeholder="branch (default)"
              className="w-full sm:w-[140px] border border-[#d8d5ce] bg-[#fdfcfb] px-2.5 py-2 font-mono text-[12px] text-[#171717] placeholder:text-[#9c9990] focus:border-[#171717] focus:outline-none"
            />
            <select
              value={maxFiles}
              onChange={(e) => setMaxFiles(Number(e.target.value))}
              aria-label="Maximum files to scan"
              className="border border-[#d8d5ce] bg-[#fdfcfb] px-2.5 py-2 font-mono text-[12px] text-[#171717] focus:outline-none"
            >
              <option value={15}>15 files</option>
              <option value={25}>25 files</option>
              <option value={40}>40 files</option>
            </select>
            <button
              type="button"
              onClick={() => setShowAuth((v) => !v)}
              className="border border-[#cfcbc2] bg-[#f9f8f6] px-3 py-2 font-mono text-[11.5px] text-[#52524e] hover:text-[#171717]"
            >
              {showAuth ? "hide keys" : "auth / llm"}
            </button>
            <button
              type="submit"
              disabled={running || !repoInput.trim()}
              className="border border-[#171717] bg-[#171717] px-5 py-2 text-[12.5px] font-medium text-white transition hover:bg-[#333333] disabled:opacity-45"
            >
              {running ? "Auditing..." : "Run Audit"}
            </button>
          </form>

          {showAuth && (
            <div className="grid gap-3 border-t border-[#efede8] pt-3 sm:grid-cols-3 font-mono text-[11px]">
              <label className="space-y-1">
                <span className="block text-[10px] uppercase text-[#78776f]">
                  GitHub PAT (optional, 5k req/hr)
                </span>
                <input
                  type="password"
                  value={githubToken}
                  onChange={(e) => setGithubToken(e.target.value)}
                  placeholder="ghp_... (not stored)"
                  className="w-full border border-[#d8d5ce] bg-[#fdfcfb] px-2.5 py-1.5 text-[#171717] focus:outline-none"
                />
              </label>
              <label className="space-y-1">
                <span className="block text-[10px] uppercase text-[#78776f]">
                  BYOK LLM Provider (optional)
                </span>
                <select
                  value={llmProvider}
                  onChange={(e) => setLlmProvider(e.target.value as "openai" | "gemini")}
                  className="w-full border border-[#d8d5ce] bg-[#fdfcfb] px-2.5 py-1.5 text-[#171717] focus:outline-none"
                >
                  <option value="openai">OpenAI (gpt-4o-mini)</option>
                  <option value="gemini">Gemini (2.0-flash)</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="block text-[10px] uppercase text-[#78776f]">
                  LLM API Key (optional, semantic pass)
                </span>
                <input
                  type="password"
                  value={llmApiKey}
                  onChange={(e) => setLlmApiKey(e.target.value)}
                  placeholder="sk-... / AIza... (not stored)"
                  className="w-full border border-[#d8d5ce] bg-[#fdfcfb] px-2.5 py-1.5 text-[#171717] focus:outline-none"
                />
              </label>
            </div>
          )}

          {error && (
            <div className="border border-[#e6c4cc] bg-[#fcf4f6] px-3 py-2 font-mono text-[11.5px] text-[#9f1239]">
              {error}
            </div>
          )}
        </section>

        {/* KPI Severity Ledger */}
        <section className="grid grid-cols-2 gap-px border border-[#e2e0da] bg-[#efede8] sm:grid-cols-4 lg:grid-cols-7">
          {[
            { label: "risk_score", value: report ? `${report.riskScore}/100` : "—", cls: report && report.riskScore >= 50 ? "text-[#9f1239]" : "text-[#171717]" },
            { label: "critical", value: String(counts.critical), cls: "text-[#9f1239]" },
            { label: "high", value: String(counts.high), cls: "text-[#b84a27]" },
            { label: "medium", value: String(counts.medium), cls: "text-[#9a5b13]" },
            { label: "low", value: String(counts.low), cls: "text-[#52524e]" },
            { label: "files", value: repoMeta ? `${repoMeta.filesScanned}/${repoMeta.totalFilesInTree}` : "—", cls: "text-[#171717]" },
            { label: "duration", value: report ? `${Math.round(report.durationMs)}ms` : "—", cls: "text-[#1e3a5f]" },
          ].map((k) => (
            <div
              key={k.label}
              className={`bg-white px-3 py-2.5 sm:px-3.5 ${
                k.label === "duration" ? "col-span-2 lg:col-span-1" : ""
              }`}
            >
              <div className="font-mono text-[10px] uppercase tracking-[0.05em] text-[#78776f]">
                {k.label}
              </div>
              <div className={`mt-0.5 font-mono text-[15px] font-semibold tabular-nums ${k.cls}`}>
                {k.value}
              </div>
            </div>
          ))}
        </section>

        {/* FINDINGS TAB */}
        {activeTab === "findings" && (
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.35fr)]">
            {/* Left Findings List */}
            <section className="min-w-0 flex flex-col border border-[#e2e0da] bg-white">
              <div className="space-y-2 border-b border-[#efede8] p-3">
                <input
                  type="text"
                  value={searchFilter}
                  onChange={(e) => setSearchFilter(e.target.value)}
                  placeholder="Filter by rule, file, or title..."
                  className="w-full border border-[#d8d5ce] bg-[#fdfcfb] px-2.5 py-1.5 font-mono text-[11.5px] text-[#171717] focus:border-[#171717] focus:outline-none"
                />
                <div className="flex flex-wrap gap-1 font-mono text-[10.5px]">
                  {(["all", "critical", "high", "medium", "low"] as const).map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverityFilter(sev)}
                      className={`border px-2 py-0.5 uppercase transition ${
                        severityFilter === sev
                          ? "border-[#171717] bg-[#171717] text-white"
                          : "border-[#e2e0da] bg-[#f9f8f6] text-[#52524e] hover:border-[#b5b1a6]"
                      }`}
                    >
                      {sev}
                    </button>
                  ))}
                </div>
              </div>

              <div className="max-h-[380px] lg:max-h-[620px] divide-y divide-[#efede8] overflow-y-auto">
                {filteredFindings.length === 0 ? (
                  <div className="p-8 text-center font-mono text-[11.5px] text-[#78776f]">
                    {running
                      ? "scanning repository files..."
                      : allFindings.length === 0
                      ? "no issues detected across scanned files"
                      : "no findings match current filter"}
                  </div>
                ) : (
                  filteredFindings.map((f) => {
                    const st = SEVERITY_STYLE[f.severity];
                    const selected = activeFinding?.id === f.id;
                    return (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => {
                          setSelectedId(f.id);
                          if (window.innerWidth < 1024) {
                            inspectorRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
                          }
                        }}
                        className={`block w-full p-3 text-left transition ${
                          selected ? "bg-[#f2f5f9] border-l-2 border-l-[#1e3a5f]" : "hover:bg-[#fafaf8]"
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-1.5 font-mono text-[10px]">
                          <span className={`border px-1.5 py-0.5 uppercase ${st.bg} ${st.border} ${st.text}`}>
                            {f.severity}
                          </span>
                          <span className="text-[#78776f]">
                            {f.ruleId} · {f.source}
                          </span>
                        </div>
                        <div className="mt-1.5 text-[13px] font-medium leading-snug text-[#171717] break-words">
                          {f.title}
                        </div>
                        <div className="mt-1 font-mono text-[10.5px] text-[#52524e] break-all sm:break-normal tabular-nums">
                          {f.file}:{f.line}
                          {f.cwe ? ` · ${f.cwe}` : ""} · conf {(f.confidence * 100).toFixed(0)}%
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </section>

            {/* Right Finding Inspector */}
            <section ref={inspectorRef} className="min-w-0 border border-[#e2e0da] bg-white p-3.5 sm:p-5">
              {!activeFinding ? (
                <div className="py-16 text-center font-mono text-[12px] text-[#78776f]">
                  {running ? "awaiting findings..." : "select a finding to inspect root cause and patch"}
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="border-b border-[#efede8] pb-3">
                    <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[10.5px]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`border px-1.5 py-0.5 uppercase ${SEVERITY_STYLE[activeFinding.severity].bg} ${SEVERITY_STYLE[activeFinding.severity].border} ${SEVERITY_STYLE[activeFinding.severity].text}`}
                        >
                          {activeFinding.severity}
                        </span>
                        <span className="text-[#1e3a5f] font-medium">{activeFinding.ruleId}</span>
                        {activeFinding.cwe && (
                          <span className="text-[#78776f]">{activeFinding.cwe}</span>
                        )}
                        <span className="text-[#78776f]">
                          source={activeFinding.source}
                        </span>
                      </div>

                      {repoMeta && (
                        <button
                          type="button"
                          onClick={() =>
                            void copyText("issue", buildIssueMarkdown(activeFinding, repoMeta))
                          }
                          className="border border-[#cfcbc2] bg-[#f9f8f6] px-2 py-0.5 text-[#171717] hover:bg-[#f3f2ee]"
                        >
                          {copiedKey === "issue" ? "copied issue md" : "copy issue markdown"}
                        </button>
                      )}
                    </div>

                    <h2 className="text-[16px] font-semibold leading-snug text-[#171717]">
                      {activeFinding.title}
                    </h2>
                    <div className="mt-1 font-mono text-[11px] text-[#52524e] break-all sm:break-normal">
                      {activeFinding.file}:{activeFinding.line} · category={activeFinding.category} · confidence={(activeFinding.confidence * 100).toFixed(0)}%
                    </div>
                  </div>

                  {/* Root cause */}
                  <div className="space-y-1.5">
                    <h3 className="font-mono text-[10.5px] uppercase tracking-[0.06em] text-[#78776f]">
                      Root Cause
                    </h3>
                    <p className="text-[13.5px] leading-relaxed text-[#3a3a37]">
                      {activeFinding.rootCause}
                    </p>
                  </div>

                  {/* Context snippet */}
                  {activeFinding.snippet.length > 0 && (
                    <div className="space-y-1.5">
                      <h3 className="font-mono text-[10.5px] uppercase tracking-[0.06em] text-[#78776f]">
                        Source Evidence
                      </h3>
                      <div className="overflow-x-auto border border-[#e2e0da] bg-[#fdfcfb] py-1 font-mono text-[11.5px] leading-[1.65] tabular-nums">
                        {activeFinding.snippet.map((row) => (
                          <div
                            key={row.line}
                            className={`flex whitespace-pre ${
                              row.highlight ? "bg-[#fbf2ee] text-[#171717]" : "text-[#52524e]"
                            }`}
                          >
                            <span className="w-11 shrink-0 select-none border-r border-[#efede8] pr-2.5 text-right text-[#78776f]">
                              {row.line}
                            </span>
                            <span className="px-3">{row.text || " "}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Proposed unified diff patch */}
                  {activeFinding.unifiedDiff && (
                    <div className="space-y-1.5">
                      <h3 className="font-mono text-[10.5px] uppercase tracking-[0.06em] text-[#78776f]">
                        Proposed Resolution Patch
                      </h3>
                      <DiffViewer
                        diff={activeFinding.unifiedDiff}
                        fileName={activeFinding.file}
                      />
                    </div>
                  )}

                  {/* Remediation steps */}
                  <div className="space-y-1.5">
                    <h3 className="font-mono text-[10.5px] uppercase tracking-[0.06em] text-[#78776f]">
                      Remediation Checklist
                    </h3>
                    <ol className="list-decimal space-y-1 pl-5 text-[13px] leading-relaxed text-[#3a3a37]">
                      {activeFinding.remediationSteps.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ol>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}

        {/* AGENT TRACE TAB */}
        {activeTab === "trace" && (
          <div className="space-y-4">
            <section className="border border-[#e2e0da] bg-white">
              <div className="border-b border-[#efede8] px-4 py-2.5 font-mono text-[11px] uppercase tracking-[0.06em] text-[#52524e]">
                Execution Trace ({trace.length} tool steps)
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-[11.5px] tabular-nums">
                  <thead className="border-b border-[#e2e0da] bg-[#f9f8f6] text-[10px] uppercase text-[#78776f]">
                    <tr>
                      <th className="px-3 py-2 font-normal">#</th>
                      <th className="px-3 py-2 font-normal">tool</th>
                      <th className="px-3 py-2 font-normal">status</th>
                      <th className="px-3 py-2 font-normal">detail</th>
                      <th className="px-3 py-2 text-right font-normal">duration</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#f2f0eb]">
                    {trace.map((ev) => (
                      <tr key={ev.id}>
                        <td className="px-3 py-2 text-[#78776f]">{ev.step}</td>
                        <td className="px-3 py-2 font-medium text-[#1e3a5f]">{ev.tool}</td>
                        <td className="px-3 py-2">
                          <span
                            className={
                              ev.status === "warn"
                                ? "text-[#b84a27]"
                                : ev.status === "skip"
                                ? "text-[#78776f]"
                                : "text-[#0f766e]"
                            }
                          >
                            {ev.status}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-[#3a3a37]">{ev.detail}</td>
                        <td className="px-3 py-2 text-right text-[#78776f]">
                          {ev.durationMs.toFixed(1)}ms
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            {report && report.fileRisks.length > 0 && (
              <section className="border border-[#e2e0da] bg-white">
                <div className="border-b border-[#efede8] px-4 py-2.5 font-mono text-[11px] uppercase tracking-[0.06em] text-[#52524e]">
                  Planner File Risk Ranking
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left font-mono text-[11.5px] tabular-nums">
                    <thead className="border-b border-[#e2e0da] bg-[#f9f8f6] text-[10px] uppercase text-[#78776f]">
                      <tr>
                        <th className="px-3 py-2 font-normal">file</th>
                        <th className="px-3 py-2 font-normal">lang</th>
                        <th className="px-3 py-2 text-right font-normal">risk</th>
                        <th className="px-3 py-2 font-normal">reasons</th>
                        <th className="px-3 py-2 text-center font-normal">scanned</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#f2f0eb]">
                      {report.fileRisks.slice(0, 40).map((r) => (
                        <tr key={r.path}>
                          <td className="px-3 py-2 text-[#171717]">{r.path}</td>
                          <td className="px-3 py-2 text-[#78776f]">{r.language}</td>
                          <td className="px-3 py-2 text-right font-semibold text-[#1e3a5f]">
                            {r.score}
                          </td>
                          <td className="px-3 py-2 text-[#52524e]">{r.reasons.join(", ")}</td>
                          <td className="px-3 py-2 text-center">
                            {r.selected ? (
                              <span className="text-[#0f766e]">yes</span>
                            ) : (
                              <span className="text-[#9c9990]">no</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </section>
            )}
          </div>
        )}

        {/* EXPORT & CLI TAB */}
        {activeTab === "export" && (
          <div className="grid gap-4 lg:grid-cols-2">
            <section className="min-w-0 border border-[#e2e0da] bg-white p-3.5 sm:p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#efede8] pb-2">
                <h2 className="font-mono text-[11px] uppercase tracking-[0.06em] text-[#52524e]">
                  Markdown Issue / PR Report
                </h2>
                <div className="flex gap-2 font-mono text-[10.5px]">
                  <button
                    type="button"
                    disabled={!report}
                    onClick={() => report && void copyText("md", report.markdownReport)}
                    className="border border-[#cfcbc2] bg-[#f9f8f6] px-2 py-0.5 text-[#171717] disabled:opacity-40"
                  >
                    {copiedKey === "md" ? "copied" : "copy"}
                  </button>
                  <button
                    type="button"
                    disabled={!report}
                    onClick={() =>
                      report &&
                      downloadFile(
                        `${report.repo.repo}-audit.md`,
                        report.markdownReport,
                        "text/markdown;charset=utf-8"
                      )
                    }
                    className="border border-[#cfcbc2] bg-[#f9f8f6] px-2 py-0.5 text-[#171717] disabled:opacity-40"
                  >
                    download .md
                  </button>
                </div>
              </div>
              <pre className="max-h-[420px] overflow-auto whitespace-pre-wrap break-words border border-[#efede8] bg-[#fdfcfb] p-3 font-mono text-[11px] leading-relaxed text-[#3a3a37]">
                {report ? report.markdownReport : "run an audit to generate report"}
              </pre>
            </section>

            <section className="min-w-0 space-y-4">
              <div className="border border-[#e2e0da] bg-white p-3.5 sm:p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#efede8] pb-2">
                  <h2 className="font-mono text-[11px] uppercase tracking-[0.06em] text-[#52524e]">
                    SARIF 2.1.0 (GitHub Code Scanning)
                  </h2>
                  <div className="flex gap-2 font-mono text-[10.5px]">
                    <button
                      type="button"
                      disabled={!report}
                      onClick={() =>
                        report && void copyText("sarif", JSON.stringify(report.sarif, null, 2))
                      }
                      className="border border-[#cfcbc2] bg-[#f9f8f6] px-2 py-0.5 text-[#171717] disabled:opacity-40"
                    >
                      {copiedKey === "sarif" ? "copied" : "copy"}
                    </button>
                    <button
                      type="button"
                      disabled={!report}
                      onClick={() =>
                        report &&
                        downloadFile(
                          `${report.repo.repo}.sarif.json`,
                          JSON.stringify(report.sarif, null, 2),
                          "application/json;charset=utf-8"
                        )
                      }
                      className="border border-[#cfcbc2] bg-[#f9f8f6] px-2 py-0.5 text-[#171717] disabled:opacity-40"
                    >
                      download .sarif
                    </button>
                  </div>
                </div>
                <pre className="max-h-[260px] overflow-auto border border-[#efede8] bg-[#fdfcfb] p-3 font-mono text-[10.5px] leading-relaxed text-[#3a3a37]">
                  {report ? JSON.stringify(report.sarif, null, 2) : "run an audit to generate SARIF"}
                </pre>
              </div>

              <div className="border border-[#e2e0da] bg-white p-4 space-y-2">
                <h2 className="border-b border-[#efede8] pb-2 font-mono text-[11px] uppercase tracking-[0.06em] text-[#52524e]">
                  Local CLI Execution
                </h2>
                <pre className="overflow-x-auto border border-[#efede8] bg-[#fdfcfb] p-3 font-mono text-[11px] text-[#171717]">
{`git clone https://github.com/shlndra/patchscope
cd patchscope && npm ci
npm run audit -- ${repoInput}
npm run audit -- ${repoInput} --json > results.sarif`}
                </pre>
              </div>
            </section>
          </div>
        )}
      </main>

      <footer className="border-t border-[#e2e0da] bg-white">
        <div className="mx-auto flex max-w-[1260px] flex-wrap items-center justify-between gap-2 px-4 py-3 font-mono text-[10.5px] text-[#78776f] sm:px-6">
          <span>
            TS compiler AST · Python checks · CI/Dockerfile audit · cross-file async · SARIF 2.1.0 · MIT License
          </span>
          <a
            href="https://github.com/shlndra/patchscope"
            target="_blank"
            rel="noreferrer"
            className="hover:text-[#171717]"
          >
            github.com/shlndra/patchscope
          </a>
        </div>
      </footer>
    </div>
  );
}
