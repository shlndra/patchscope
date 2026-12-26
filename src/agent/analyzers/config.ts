import { extractSnippet, makeUnifiedDiff } from "../patch";
import type { Category, Finding, Severity, SourceFile } from "../types";

export function analyzeConfigFile(file: SourceFile): Finding[] {
  const findings: Finding[] = [];
  const lines = file.content.split(/\r?\n/);
  const base = file.path.toLowerCase().split("/").pop() ?? file.path.toLowerCase();
  let counter = 0;

  const push = (opts: {
    ruleId: string;
    title: string;
    severity: Severity;
    category: Category;
    confidence: number;
    line: number;
    summary: string;
    rootCause: string;
    remediationSteps: string[];
    replacementLines?: string[];
    cwe?: string;
  }) => {
    findings.push({
      id: `${file.path}:${opts.ruleId}:${opts.line}:${counter++}`,
      ruleId: opts.ruleId,
      title: opts.title,
      severity: opts.severity,
      category: opts.category,
      confidence: opts.confidence,
      file: file.path,
      line: opts.line,
      endLine: opts.line,
      language: file.language,
      summary: opts.summary,
      rootCause: opts.rootCause,
      remediationSteps: opts.remediationSteps,
      snippet: extractSnippet(lines, opts.line, opts.line),
      unifiedDiff: opts.replacementLines
        ? makeUnifiedDiff(file.path, lines, opts.line, 1, opts.replacementLines)
        : "",
      source: "config",
      cwe: opts.cwe,
    });
  };

  // Committed .env file
  if (base === ".env" || base === ".env.production" || base === ".env.local") {
    push({
      ruleId: "SEC-ENV-001",
      title: `Environment file "${file.path}" committed to repository`,
      severity: "critical",
      category: "security",
      confidence: 0.99,
      line: 1,
      summary: "Committed .env files commonly expose API keys, database URLs, and signing secrets.",
      rootCause: "Missing .gitignore rules allowed local runtime credentials into version control.",
      remediationSteps: [
        `Remove ${file.path} from git tracking (git rm --cached ${file.path}).`,
        "Rotate every credential listed in the file.",
        "Keep only placeholder values in .env.example and add .env* to .gitignore.",
      ],
      cwe: "CWE-538",
    });
    return findings;
  }

  // GitHub Actions YAML workflows
  if (file.language === "yaml" && file.path.includes(".github/workflows/")) {
    const hasPermissions = /^\s*permissions\s*:/m.test(file.content);
    if (!hasPermissions) {
      push({
        ruleId: "CI-PERM-001",
        title: "Workflow omits explicit least-privilege permissions block",
        severity: "medium",
        category: "ci",
        confidence: 0.88,
        line: 1,
        summary: "Default GITHUB_TOKEN scopes may grant broader write access than the job requires.",
        rootCause: "Without top-level `permissions: contents: read`, compromised actions inherit org/repo defaults.",
        remediationSteps: [
          "Add `permissions: { contents: read }` at workflow root.",
          "Grant elevated write scopes only on specific jobs that require them.",
        ],
        replacementLines: [lines[0] ?? "name: CI", "", "permissions:", "  contents: read"],
      });
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const ln = i + 1;

      if (/uses:\s*[^@\s]+@(?:main|master|HEAD)\b/.test(line)) {
        push({
          ruleId: "CI-PIN-001",
          title: "GitHub Action pinned to mutable branch ref",
          severity: "high",
          category: "ci",
          confidence: 0.94,
          line: ln,
          summary: "Mutable refs (@main/@master) pull unreviewed upstream commits into CI automatically.",
          rootCause: "Supply-chain compromise of an upstream branch immediately executes inside your pipeline.",
          remediationSteps: [
            "Pin the action to a full 40-character commit SHA with a version tag comment.",
            "Update SHAs regularly via Dependabot or Renovate.",
          ],
          cwe: "CWE-829",
        });
      }

      if (/\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|head_commit\.message)/.test(line)) {
        push({
          ruleId: "CI-INJECT-001",
          title: "Script injection via untrusted GitHub event expression",
          severity: "critical",
          category: "ci",
          confidence: 0.95,
          line: ln,
          summary: "Untrusted PR/issue text interpolated directly into a shell command block.",
          rootCause: "GitHub Actions expands ${{ ... }} before bash parses the script, enabling arbitrary command execution.",
          remediationSteps: [
            "Pass untrusted expressions via `env:` and reference them as quoted shell variables (\"$TITLE\").",
          ],
          cwe: "CWE-78",
        });
      }
    }
  }

  // Dockerfile
  if (file.language === "docker") {
    const hasUser = /^\s*USER\s+(?!root\b)\S+/im.test(file.content);
    if (!hasUser) {
      push({
        ruleId: "DOCK-ROOT-001",
        title: "Container runs as root (no non-root USER instruction)",
        severity: "high",
        category: "security",
        confidence: 0.92,
        line: lines.length,
        summary: "No non-root USER directive detected; processes execute as UID 0 inside the container.",
        rootCause: "Running as root expands the blast radius of any RCE or container escape vulnerability.",
        remediationSteps: [
          "Create an unprivileged user/group or use an image-provided user (e.g. `USER node`).",
          "Ensure file permissions allow read-only access for that user.",
        ],
        replacementLines: [lines[lines.length - 1] ?? "", "USER node"],
        cwe: "CWE-250",
      });
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const ln = i + 1;
      if (/^\s*FROM\s+[^\s:@]+(?::latest)?(?:\s|$)/i.test(line) && !/@sha256:/.test(line) && !/^FROM\s+scratch/i.test(line)) {
        if (/:latest\b/i.test(line) || /^\s*FROM\s+[^\s:]+(\s+AS\s+\w+)?$/i.test(line)) {
          push({
            ruleId: "DOCK-TAG-001",
            title: "Base image uses unpinned or :latest tag",
            severity: "medium",
            category: "config",
            confidence: 0.85,
            line: ln,
            summary: "Floating base image tags break reproducible builds and can introduce silent breaking changes.",
            rootCause: "Each build may pull a different digest with altered runtime or library behavior.",
            remediationSteps: ["Pin to a specific major/minor version tag or immutable @sha256 digest."],
          });
        }
      }
      if (/curl\s+[^|\n]+\|\s*(?:ba)?sh/i.test(line)) {
        push({
          ruleId: "DOCK-PIPE-001",
          title: "Unverified remote script piped directly to shell",
          severity: "high",
          category: "security",
          confidence: 0.93,
          line: ln,
          summary: "Downloading and executing remote scripts without checksum verification risks tampering.",
          rootCause: "MITM or compromised CDN payloads execute silently during docker build.",
          remediationSteps: ["Download the artifact, verify its SHA-256 digest, then install."],
          cwe: "CWE-494",
        });
      }
    }
  }

  // package.json / tsconfig.json
  if (file.language === "json") {
    try {
      const parsed = JSON.parse(file.content) as Record<string, unknown>;
      if (base === "package.json") {
        const deps = {
          ...(parsed.dependencies as Record<string, string> | undefined),
          ...(parsed.devDependencies as Record<string, string> | undefined),
        };
        for (const [pkg, ver] of Object.entries(deps)) {
          if (ver === "*" || ver === "latest") {
            const idx = lines.findIndex((l) => l.includes(`"${pkg}"`));
            push({
              ruleId: "PKG-PIN-001",
              title: `Unpinned dependency "${pkg}": "${ver}"`,
              severity: "medium",
              category: "config",
              confidence: 0.94,
              line: idx >= 0 ? idx + 1 : 1,
              summary: "Wildcard or 'latest' dependency versions produce non-reproducible installs.",
              rootCause: "Major breaking updates install silently whenever a lockfile is regenerated.",
              remediationSteps: ["Pin to a concrete semver range (e.g. ^1.2.3)."],
            });
          }
        }
      } else if (base === "tsconfig.json") {
        const opts = parsed.compilerOptions as Record<string, unknown> | undefined;
        if (opts && opts.strict === false) {
          const idx = lines.findIndex((l) => l.includes('"strict"'));
          push({
            ruleId: "TS-CFG-001",
            title: "TypeScript strict mode disabled",
            severity: "medium",
            category: "config",
            confidence: 0.9,
            line: idx >= 0 ? idx + 1 : 1,
            summary: "`strict: false` disables null checks and implicit-any safeguards.",
            rootCause: "Null dereferences and untyped values pass compilation and surface only at runtime.",
            remediationSteps: ['Enable "strict": true and fix reported nullability errors incrementally.'],
            replacementLines: [
              (lines[idx >= 0 ? idx : 0] ?? "").replace("false", "true"),
            ],
          });
        }
      }
    } catch {
      push({
        ruleId: "JSON-SYNTAX-001",
        title: `Invalid JSON in ${file.path}`,
        severity: "high",
        category: "config",
        confidence: 0.98,
        line: 1,
        summary: "Configuration file failed JSON parsing and will break tooling or builds.",
        rootCause: "Trailing commas, unquoted keys, or truncated content.",
        remediationSteps: ["Validate and repair JSON syntax before committing."],
      });
    }
  }

  return findings;
}
