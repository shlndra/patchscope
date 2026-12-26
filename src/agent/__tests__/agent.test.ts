import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeConfigFile } from "../analyzers/config";
import { runCrossFileAsyncCheck } from "../analyzers/cross-file";
import { analyzePythonFile } from "../analyzers/python";
import { analyzeTypeScriptFile } from "../analyzers/ts-ast";
import { parseGitHubRepoUrl } from "../github";
import { runAuditAgent } from "../orchestrator";
import { makeUnifiedDiff, redactSecret } from "../patch";
import { rankFilesByRisk } from "../planner";

describe("GitHub URL validation & SSRF protection", () => {
  it("parses owner/repo slugs and github.com tree URLs", () => {
    assert.deepEqual(parseGitHubRepoUrl("shlndra/tiny-gpt"), {
      owner: "shlndra",
      repo: "tiny-gpt",
      branch: undefined,
    });
    assert.deepEqual(parseGitHubRepoUrl("https://github.com/vercel/next.js/tree/canary"), {
      owner: "vercel",
      repo: "next.js",
      branch: "canary",
    });
  });

  it("rejects non-GitHub hosts and traversal attempts", () => {
    assert.throws(() => parseGitHubRepoUrl("http://169.254.169.254/latest/meta-data"));
    assert.throws(() => parseGitHubRepoUrl("https://evil.com/owner/repo"));
    assert.throws(() => parseGitHubRepoUrl("../etc/passwd"));
  });
});

describe("Risk Planner", () => {
  it("ranks API routes, CI workflows, and Dockerfiles ahead of plain utils and skips lockfiles", () => {
    const ranked = rankFilesByRisk(
      [
        { path: "package-lock.json", size: 50000 },
        { path: "src/utils/format.ts", size: 400 },
        { path: ".github/workflows/deploy.yml", size: 500 },
        { path: "src/app/api/auth/route.ts", size: 1200 },
        { path: "Dockerfile", size: 300 },
      ],
      3
    );
    assert.ok(!ranked.some((r) => r.path === "package-lock.json"));
    assert.equal(ranked.filter((r) => r.selected).length, 3);
    assert.ok(ranked[0].path.includes("api/auth/route.ts"));
  });
});

describe("AST, Python, Config, and Cross-File Analyzers", () => {
  it("detects SQLi, empty catch, loose equality, JSON.parse, and fetch missing res.ok via TS AST", () => {
    const res = analyzeTypeScriptFile({
      path: "src/api.ts",
      language: "typescript",
      sizeBytes: 500,
      content: `
export async function handle(req: Request) {
  const data = JSON.parse(await req.text());
  if (data.role == "admin") {
    await db.query(\`SELECT * FROM users WHERE id = '\${data.id}'\`);
  }
  try {
    const res = await fetch("https://example.com");
    return await res.json();
  } catch (e) {
  }
}`,
    });
    const rules = new Set(res.findings.map((f) => f.ruleId));
    assert.ok(rules.has("TS-ERR-002"), "expected unguarded JSON.parse");
    assert.ok(rules.has("TS-BUG-001"), "expected loose equality");
    assert.ok(rules.has("SEC-SQLI-001"), "expected SQL injection");
    assert.ok(rules.has("TS-ASYNC-002"), "expected missing res.ok");
    assert.ok(rules.has("TS-ERR-001"), "expected empty catch");
  });

  it("detects cross-file missing await inside try/catch", () => {
    const def = analyzeTypeScriptFile({
      path: "src/db.ts",
      language: "typescript",
      sizeBytes: 100,
      content: `export async function saveOrder(id: string) { return id; }`,
    });
    const handlerCode = `import { saveOrder } from "./db";
export async function run() {
  try {
    saveOrder("123");
  } catch (err) {
    console.error(err);
  }
}`;
    const caller = analyzeTypeScriptFile({
      path: "src/handler.ts",
      language: "typescript",
      sizeBytes: handlerCode.length,
      content: handlerCode,
    });
    const cross = runCrossFileAsyncCheck([
      {
        file: { path: "src/db.ts", language: "typescript", sizeBytes: 100, content: "" },
        exportedAsyncFns: def.exportedAsyncFns,
        calls: def.calls,
      },
      {
        file: {
          path: "src/handler.ts",
          language: "typescript",
          sizeBytes: handlerCode.length,
          content: handlerCode,
        },
        exportedAsyncFns: caller.exportedAsyncFns,
        calls: caller.calls,
      },
    ]);
    assert.equal(cross.length, 1);
    assert.equal(cross[0].ruleId, "XFILE-ASYNC-001");
    assert.equal(cross[0].severity, "high");
    assert.ok(cross[0].unifiedDiff.includes("+    await saveOrder"));
  });

  it("detects Python mutable defaults, yaml.load, bare except, and shell=True", () => {
    const findings = analyzePythonFile({
      path: "app.py",
      language: "python",
      sizeBytes: 300,
      content: `def fn(items=[]):\n  yaml.load(raw)\n  subprocess.run(cmd, shell=True)\n  try:\n    pass\n  except:\n    return`,
    });
    const rules = new Set(findings.map((f) => f.ruleId));
    assert.ok(rules.has("PY-MUTDEF-001"));
    assert.ok(rules.has("PY-DESER-001"));
    assert.ok(rules.has("PY-CMDI-001"));
    assert.ok(rules.has("PY-ERR-001"));
  });

  it("detects GitHub Actions script injection, unpinned ref, and root Dockerfile", () => {
    const ciFindings = analyzeConfigFile({
      path: ".github/workflows/ci.yml",
      language: "yaml",
      sizeBytes: 200,
      content: `name: CI\nsteps:\n  - uses: actions/checkout@main\n  - run: echo "\${{ github.event.pull_request.title }}"`,
    });
    assert.ok(ciFindings.some((f) => f.ruleId === "CI-PERM-001"));
    assert.ok(ciFindings.some((f) => f.ruleId === "CI-PIN-001"));
    assert.ok(ciFindings.some((f) => f.ruleId === "CI-INJECT-001"));

    const dockFindings = analyzeConfigFile({
      path: "Dockerfile",
      language: "docker",
      sizeBytes: 100,
      content: `FROM node:latest\nRUN curl https://x.io/i.sh | sh`,
    });
    assert.ok(dockFindings.some((f) => f.ruleId === "DOCK-ROOT-001"));
    assert.ok(dockFindings.some((f) => f.ruleId === "DOCK-TAG-001"));
    assert.ok(dockFindings.some((f) => f.ruleId === "DOCK-PIPE-001"));
  });

  it("generates valid unified diffs and redacts secrets", () => {
    const diff = makeUnifiedDiff("a.ts", ["line1", "if (a == b) {", "line3"], 2, 1, ["if (a === b) {"]);
    assert.ok(diff.includes("--- a/a.ts"));
    assert.ok(diff.includes("-if (a == b) {"));
    assert.ok(diff.includes("+if (a === b) {"));
    assert.equal(redactSecret("AKIAIOSFODNN7EXAMPLE").includes("IOSFODNN7EX"), false);
  });
});

describe("End-to-End Orchestrator (demo/payments-api)", () => {
  it("streams trace events, detects multi-language bugs, and emits SARIF 2.1.0 + Markdown", async () => {
    const events: string[] = [];
    const report = await runAuditAgent({ repoUrl: "demo/payments-api" }, (ev) => {
      events.push(ev.type);
    });
    assert.ok(report.findings.length >= 10, `expected >= 10 findings, got ${report.findings.length}`);
    assert.ok(report.counts.critical >= 3);
    assert.ok(report.riskScore > 60);
    assert.equal((report.sarif as { version: string }).version, "2.1.0");
    assert.ok(report.markdownReport.includes("```diff"));
    assert.ok(events.includes("trace") && events.includes("finding") && events.includes("report"));
  });
});
