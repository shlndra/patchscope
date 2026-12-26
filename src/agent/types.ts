export type Severity = "critical" | "high" | "medium" | "low";

export type Category =
  | "security"
  | "correctness"
  | "async"
  | "react"
  | "reliability"
  | "config"
  | "ci";

export type Language = "typescript" | "javascript" | "python" | "yaml" | "docker" | "json" | "config";

export interface SourceFile {
  path: string;
  language: Language;
  content: string;
  sizeBytes: number;
}

export interface FileRiskEntry {
  path: string;
  language: Language;
  sizeBytes: number;
  score: number;
  reasons: string[];
  selected: boolean;
}

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  category: Category;
  confidence: number; // 0..1
  file: string;
  line: number;
  endLine: number;
  language: Language;
  summary: string;
  rootCause: string;
  remediationSteps: string[];
  snippet: Array<{ line: number; text: string; highlight: boolean }>;
  unifiedDiff: string;
  source: "ast" | "static" | "config" | "cross-file" | "llm";
  cwe?: string;
}

export interface TraceEvent {
  id: string;
  step: number;
  tool:
    | "plan"
    | "parse_repo"
    | "list_repo_tree"
    | "rank_risk_files"
    | "read_file"
    | "ast_analyze"
    | "static_analyze"
    | "config_analyze"
    | "cross_ref_async"
    | "llm_review"
    | "verify_dedupe"
    | "build_report";
  status: "ok" | "warn" | "skip";
  target?: string;
  detail: string;
  durationMs: number;
}

export interface RepoSummary {
  owner: string;
  repo: string;
  branch: string;
  url: string;
  isDemo: boolean;
  description: string | null;
  stars: number | null;
  totalFilesInTree: number;
  filesScanned: number;
  linesScanned: number;
  languages: Record<string, number>;
}

export interface AuditReport {
  id: string;
  generatedAt: string;
  repo: RepoSummary;
  riskScore: number; // 0..100 (100 = worst)
  counts: Record<Severity, number>;
  findings: Finding[];
  fileRisks: FileRiskEntry[];
  trace: TraceEvent[];
  durationMs: number;
  llmEnhanced: boolean;
  llmNote: string | null;
  sarif: Record<string, unknown>;
  markdownReport: string;
}

export type StreamEvent =
  | { type: "trace"; event: TraceEvent }
  | { type: "meta"; repo: RepoSummary }
  | { type: "finding"; finding: Finding }
  | { type: "report"; report: AuditReport }
  | { type: "error"; message: string };

export interface AuditRequestOptions {
  repoUrl: string;
  branch?: string;
  maxFiles?: number;
  githubToken?: string;
  llmProvider?: "openai" | "gemini";
  llmApiKey?: string;
}

export interface ParsedGitHubRepo {
  owner: string;
  repo: string;
  branch?: string;
}
