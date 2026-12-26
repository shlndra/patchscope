import { extractSnippet, getIndent, makeUnifiedDiff, redactSecret } from "../patch";
import type { Category, Finding, Severity, SourceFile } from "../types";

const PY_SECRET_RE = /(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,})/;

export function analyzePythonFile(file: SourceFile): Finding[] {
  const findings: Finding[] = [];
  const lines = file.content.split(/\r?\n/);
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
      language: "python",
      summary: opts.summary,
      rootCause: opts.rootCause,
      remediationSteps: opts.remediationSteps,
      snippet: extractSnippet(lines, opts.line, opts.line),
      unifiedDiff: opts.replacementLines
        ? makeUnifiedDiff(file.path, lines, opts.line, 1, opts.replacementLines)
        : "",
      source: "static",
      cwe: opts.cwe,
    });
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const indent = getIndent(raw);
    const ln = i + 1;
    if (trimmed.startsWith("#")) continue;

    // 1. Secrets
    const sec = raw.match(PY_SECRET_RE);
    if (sec && !/example|dummy|placeholder/i.test(raw)) {
      push({
        ruleId: "PY-SECRET-001",
        title: `Hardcoded credential (${redactSecret(sec[0])})`,
        severity: "critical",
        category: "security",
        confidence: 0.96,
        line: ln,
        summary: "Secret token committed directly in Python source.",
        rootCause: "Committed credentials leak through git history and container layers.",
        remediationSteps: ["Rotate the key.", "Read from os.environ['SECRET_KEY'] instead."],
        replacementLines: [raw.replace(sec[0], "").replace(/['"]{2}/, 'os.environ["SECRET_KEY"]')],
        cwe: "CWE-798",
      });
    }

    // 2. Mutable default argument: def foo(items=[], cache={}):
    const mutMatch = raw.match(/^(\s*def\s+\w+\s*\([^)]*?)(\b\w+)\s*=\s*(\[\]|\{\})([^)]*\)\s*:)/);
    if (mutMatch) {
      const paramName = mutMatch[2];
      const literal = mutMatch[3];
      const fixedSig = raw.replace(`${paramName}=${literal}`, `${paramName}=None`).replace(`${paramName} = ${literal}`, `${paramName}=None`);
      push({
        ruleId: "PY-MUTDEF-001",
        title: `Mutable default argument "${paramName}=${literal}"`,
        severity: "high",
        category: "correctness",
        confidence: 0.95,
        line: ln,
        summary: "Default list/dict is allocated once at function definition and shared across all calls.",
        rootCause:
          "Mutations from one invocation leak into subsequent calls, causing subtle cross-request state corruption.",
        remediationSteps: [
          `Default ${paramName} to None in the signature.`,
          `Initialize ${paramName} = ${literal} if ${paramName} is None inside the function body.`,
        ],
        replacementLines: [
          fixedSig,
          `${indent}    if ${paramName} is None:`,
          `${indent}        ${paramName} = ${literal}`,
        ],
      });
    }

    // 3. Bare except:
    if (/^\s*except\s*:/.test(raw)) {
      push({
        ruleId: "PY-ERR-001",
        title: "Bare except: catches SystemExit and KeyboardInterrupt",
        severity: "medium",
        category: "reliability",
        confidence: 0.93,
        line: ln,
        summary: "Bare except swallows critical process-control signals alongside runtime errors.",
        rootCause: "Makes Ctrl-C shutdown fail and hides unexpected bugs such as NameError or MemoryError.",
        remediationSteps: [
          "Catch the narrowest expected exception (e.g. ValueError, OSError) or at minimum Exception.",
          "Log or re-raise unexpectedly caught exceptions.",
        ],
        replacementLines: [`${indent}except Exception as exc:`],
      });
    }

    // 4. shell=True in subprocess
    if (/subprocess\.(?:run|Popen|call|check_output|check_call)\(/.test(raw) && /shell\s*=\s*True/.test(raw)) {
      push({
        ruleId: "PY-CMDI-001",
        title: "subprocess invoked with shell=True",
        severity: "critical",
        category: "security",
        confidence: 0.92,
        line: ln,
        summary: "Executing commands through the shell exposes callers to command injection.",
        rootCause: "Shell metacharacters inside formatted arguments execute arbitrary OS commands.",
        remediationSteps: ["Pass an argument list ([\"cmd\", arg]) and set shell=False."],
        replacementLines: [raw.replace(/shell\s*=\s*True/, "shell=False")],
        cwe: "CWE-78",
      });
    }

    // 5. SQL f-string / .format / %
    if (/\.execute\(\s*(?:f["']|["'][^"']*%s)/.test(raw) && /\b(SELECT|INSERT|UPDATE|DELETE)\b/i.test(raw)) {
      push({
        ruleId: "PY-SQLI-001",
        title: "SQL injection risk via formatted query string",
        severity: "critical",
        category: "security",
        confidence: 0.92,
        line: ln,
        summary: "User values appear interpolated directly into a SQL execute() call.",
        rootCause: "Bypassing DB-API parameter binding allows attackers to alter SQL syntax.",
        remediationSteps: ["Use parameterized placeholders (?, %s) and pass values as a tuple parameter."],
        replacementLines: [`${indent}cursor.execute("SELECT ... WHERE id = %s", (user_id,))`],
        cwe: "CWE-89",
      });
    }

    // 6. pickle.loads / yaml.load without SafeLoader / eval()
    if (/\byaml\.load\s*\(/.test(raw) && !/SafeLoader|BaseLoader/.test(raw)) {
      push({
        ruleId: "PY-DESER-001",
        title: "Unsafe yaml.load() allows arbitrary code execution",
        severity: "critical",
        category: "security",
        confidence: 0.96,
        line: ln,
        summary: "yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
        rootCause: "Crafted YAML tags trigger module imports and code execution during parsing.",
        remediationSteps: ["Switch to yaml.safe_load()."],
        replacementLines: [raw.replace("yaml.load(", "yaml.safe_load(")],
        cwe: "CWE-502",
      });
    } else if (/\bpickle\.loads?\s*\(/.test(raw)) {
      push({
        ruleId: "PY-DESER-002",
        title: "Unsafe pickle deserialization",
        severity: "high",
        category: "security",
        confidence: 0.9,
        line: ln,
        summary: "Deserializing untrusted pickle bytes executes arbitrary __reduce__ payloads.",
        rootCause: "Python pickle is not a safe data-interchange format across trust boundaries.",
        remediationSteps: ["Use JSON, MessagePack, or a signed/validated schema format instead of pickle."],
        cwe: "CWE-502",
      });
    }

    // 7. == None / != None
    if (/[^=!]==\s*None\b/.test(raw) || /!=\s*None\b/.test(raw)) {
      const fixed = raw.replace(/==\s*None\b/, "is None").replace(/!=\s*None\b/, "is not None");
      push({
        ruleId: "PY-STYLE-001",
        title: "Use identity comparison (is None / is not None)",
        severity: "low",
        category: "correctness",
        confidence: 0.9,
        line: ln,
        summary: "Comparing against None with == invokes custom __eq__ hooks instead of pointer identity.",
        rootCause: "Classes overriding __eq__ (e.g. NumPy arrays, ORM fields) can crash or return non-boolean values.",
        remediationSteps: ["Replace == None with `is None` and != None with `is not None`."],
        replacementLines: [fixed],
      });
    }
  }

  return findings;
}
