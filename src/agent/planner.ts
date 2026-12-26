import type { FileRiskEntry, Language } from "./types";

const SKIP_PATTERNS = [
  /(^|\/)(node_modules|dist|build|out|\.next|\.git|vendor|coverage|__pycache__|\.venv|venv)\//i,
  /(^|\/)(package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|Cargo\.lock|poetry\.lock|uv\.lock)$/i,
  /\.(min\.js|min\.css|map|svg|png|jpe?g|gif|webp|ico|woff2?|ttf|eot|pdf|bin|pt|pth|onnx|safetensors|zip|gz|tar)$/i,
  /(^|\/)(test|tests|__tests__|spec|fixtures|mocks)\//i,
  /\.(test|spec)\.(ts|tsx|js|jsx|py)$/i,
];

export function detectLanguage(filePath: string): Language | null {
  const lower = filePath.toLowerCase();
  const base = lower.split("/").pop() ?? lower;

  if (base === "dockerfile" || base.startsWith("dockerfile.") || base.endsWith(".dockerfile")) {
    return "docker";
  }
  if (lower.startsWith(".github/workflows/") && (lower.endsWith(".yml") || lower.endsWith(".yaml"))) {
    return "yaml";
  }
  if (base === "package.json" || base === "tsconfig.json") {
    return "json";
  }
  if (base === ".env" || base.startsWith(".env.local") || base.startsWith(".env.prod")) {
    return "config";
  }
  if (lower.endsWith(".ts") || lower.endsWith(".tsx") || lower.endsWith(".mts") || lower.endsWith(".cts")) {
    return "typescript";
  }
  if (lower.endsWith(".js") || lower.endsWith(".jsx") || lower.endsWith(".mjs") || lower.endsWith(".cjs")) {
    return "javascript";
  }
  if (lower.endsWith(".py")) {
    return "python";
  }
  return null;
}

/**
 * Risk-based file planner used by the agent before spending network budget fetching source files.
 * Prioritizes security boundaries, API handlers, auth/db/exec modules, CI workflows, Dockerfiles, and manifests.
 */
export function rankFilesByRisk(
  treeItems: Array<{ path: string; size?: number }>,
  maxFiles: number
): FileRiskEntry[] {
  const entries: FileRiskEntry[] = [];

  for (const item of treeItems) {
    const p = item.path;
    const base = p.split("/").pop() ?? p;
    const lower = p.toLowerCase();

    // Always inspect committed .env files even if tiny
    const isCommittedEnv = base === ".env" || base === ".env.production" || base === ".env.local";
    if (!isCommittedEnv && SKIP_PATTERNS.some((re) => re.test(p))) continue;

    const language = detectLanguage(p);
    if (!language) continue;

    let score = 10;
    const reasons: string[] = [];

    if (isCommittedEnv) {
      score += 95;
      reasons.push("committed env file");
    }
    if (language === "yaml") {
      score += 65;
      reasons.push("CI workflow");
    }
    if (language === "docker") {
      score += 62;
      reasons.push("container build config");
    }
    if (base === "package.json" || base === "tsconfig.json") {
      score += 55;
      reasons.push("manifest / compiler config");
    }
    if (/(^|\/)(api|routes?|controllers?|handlers?|server|backend|middleware|webhooks?)\//i.test(lower) || /route\.(ts|js)$/.test(lower)) {
      score += 48;
      reasons.push("request boundary / API handler");
    }
    if (/(auth|login|session|token|jwt|oauth|secret|crypto|password|perm|admin|billing|pay|checkout|sql|db|query|exec|shell|upload|proxy|fetch)/i.test(lower)) {
      score += 42;
      reasons.push("high-risk domain keyword");
    }
    if (/(worker|queue|job|cron|agent|llm|parser|eval|model|pipeline)/i.test(lower)) {
      score += 28;
      reasons.push("runtime / processing logic");
    }
    if (lower.startsWith("src/") || lower.startsWith("app/") || lower.startsWith("lib/")) {
      score += 12;
      reasons.push("core source directory");
    }
    const size = item.size ?? 0;
    if (size > 800 && size < 40_000) {
      score += 8;
      reasons.push("substantial source");
    }
    // Prefer shallower core files slightly over deeply nested helpers
    const depth = p.split("/").length;
    score -= Math.min(8, Math.max(0, depth - 3) * 2);

    entries.push({
      path: p,
      language,
      sizeBytes: size,
      score,
      reasons: reasons.length > 0 ? reasons : ["source file"],
      selected: false,
    });
  }

  entries.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path));
  const limit = Math.max(1, Math.min(40, maxFiles));
  for (let i = 0; i < Math.min(limit, entries.length); i++) {
    entries[i].selected = true;
  }
  return entries;
}
