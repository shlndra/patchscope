import ts from "typescript";
import { extractSnippet, getIndent, makeUnifiedDiff, redactSecret } from "../patch";
import type { Category, Finding, Severity, SourceFile } from "../types";

const SECRET_PATTERNS: Array<{ name: string; re: RegExp; cwe: string }> = [
  { name: "AWS Access Key ID", re: /AKIA[0-9A-Z]{16}/, cwe: "CWE-798" },
  { name: "GitHub Personal Access Token", re: /(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/, cwe: "CWE-798" },
  { name: "OpenAI API Key", re: /sk-[A-Za-z0-9]{20,}/, cwe: "CWE-798" },
  { name: "Stripe Live Secret Key", re: /sk_live_[A-Za-z0-9]{16,}/, cwe: "CWE-798" },
  { name: "Private Key Block", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, cwe: "CWE-321" },
];

export interface TSFileSummary {
  path: string;
  exportedAsyncFns: Map<string, number>;
  importedAsyncTargets: Array<{ localName: string; fromPath: string; exportedName: string }>;
}

function getLine(sf: ts.SourceFile, pos: number): number {
  return sf.getLineAndCharacterOfPosition(pos).line + 1;
}

function isInsideTryBlock(node: ts.Node): boolean {
  let curr: ts.Node | undefined = node.parent;
  while (curr) {
    if (ts.isFunctionLike(curr)) return false;
    if (ts.isTryStatement(curr) && curr.tryBlock.pos <= node.pos && node.end <= curr.tryBlock.end) {
      return true;
    }
    curr = curr.parent;
  }
  return false;
}

function hasAwaitAncestor(node: ts.Node): boolean {
  let curr: ts.Node | undefined = node.parent;
  while (curr) {
    if (ts.isAwaitExpression(curr) || ts.isReturnStatement(curr)) return true;
    if (ts.isFunctionLike(curr)) return false;
    curr = curr.parent;
  }
  return false;
}

function isInsideAsyncFunction(node: ts.Node): boolean {
  let curr: ts.Node | undefined = node.parent;
  while (curr) {
    if (ts.isFunctionLike(curr)) {
      const mods = ts.canHaveModifiers(curr) ? ts.getModifiers(curr) : undefined;
      return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword));
    }
    curr = curr.parent;
  }
  return false;
}

/** Parse a TS/JS file with the real TypeScript AST compiler API and detect bugs + emit patches. */
export function analyzeTypeScriptFile(file: SourceFile): {
  findings: Finding[];
  exportedAsyncFns: string[];
  calls: Array<{ name: string; line: number; awaited: boolean; inTry: boolean; inAsync: boolean }>;
} {
  const findings: Finding[] = [];
  const exportedAsyncFns: string[] = [];
  const calls: Array<{ name: string; line: number; awaited: boolean; inTry: boolean; inAsync: boolean }> = [];
  const lines = file.content.split(/\r?\n/);

  const scriptKind = file.path.endsWith(".tsx")
    ? ts.ScriptKind.TSX
    : file.path.endsWith(".jsx")
    ? ts.ScriptKind.JSX
    : file.language === "typescript"
    ? ts.ScriptKind.TS
    : ts.ScriptKind.JS;

  const sf = ts.createSourceFile(file.path, file.content, ts.ScriptTarget.Latest, true, scriptKind);
  let findingCounter = 0;

  const pushFinding = (opts: {
    ruleId: string;
    title: string;
    severity: Severity;
    category: Category;
    confidence: number;
    line: number;
    endLine?: number;
    summary: string;
    rootCause: string;
    remediationSteps: string[];
    replacementLines?: string[];
    oldLineCount?: number;
    cwe?: string;
  }) => {
    const endLine = opts.endLine ?? opts.line;
    const oldLines = opts.replacementLines
      ? opts.replacementLines
      : [lines[opts.line - 1] ?? ""];
    findings.push({
      id: `${file.path}:${opts.ruleId}:${opts.line}:${findingCounter++}`,
      ruleId: opts.ruleId,
      title: opts.title,
      severity: opts.severity,
      category: opts.category,
      confidence: opts.confidence,
      file: file.path,
      line: opts.line,
      endLine,
      language: file.language,
      summary: opts.summary,
      rootCause: opts.rootCause,
      remediationSteps: opts.remediationSteps,
      snippet: extractSnippet(lines, opts.line, endLine),
      unifiedDiff: opts.replacementLines
        ? makeUnifiedDiff(file.path, lines, opts.line, opts.oldLineCount ?? 1, oldLines)
        : "",
      source: "ast",
      cwe: opts.cwe,
    });
  };

  // Secret scan (always redact matched value)
  for (let i = 0; i < lines.length; i++) {
    const lineText = lines[i];
    if (/^\s*\/\//.test(lineText) || /example|placeholder|your[-_]?key|dummy/i.test(lineText)) continue;
    for (const pat of SECRET_PATTERNS) {
      const m = lineText.match(pat.re);
      if (m) {
        const masked = redactSecret(m[0]);
        const patchedLine = lineText.replace(m[0], `process.env.SECRET_KEY ?? ""`).replace(/["'`]process\.env\.SECRET_KEY \?\? ""["'`]/, `process.env.SECRET_KEY ?? ""`);
        pushFinding({
          ruleId: "SEC-SECRET-001",
          title: `Hardcoded ${pat.name} (${masked})`,
          severity: "critical",
          category: "security",
          confidence: 0.96,
          line: i + 1,
          summary: `Detected credential matching ${pat.name} committed in source.`,
          rootCause:
            "Hardcoded credentials in version control are permanently exposed in git history and build artifacts.",
          remediationSteps: [
            "Revoke and rotate the exposed credential immediately.",
            "Move the secret to an environment variable or secret manager.",
            "Scrub git history if the repository is or was public.",
          ],
          replacementLines: [patchedLine],
          cwe: pat.cwe,
        });
        break;
      }
    }
  }

  // Track fetch calls lacking res.ok checks
  const fetchVars = new Map<string, number>();

  const visit = (node: ts.Node) => {
    // Track exported async functions for cross-file analysis
    if (
      ts.isFunctionDeclaration(node) &&
      node.name &&
      node.modifiers?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) &&
      node.modifiers?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword)
    ) {
      exportedAsyncFns.push(node.name.text);
    }

    // Track `const res = await fetch(...)`
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      ts.isAwaitExpression(node.initializer) &&
      ts.isCallExpression(node.initializer.expression) &&
      ts.isIdentifier(node.initializer.expression.expression) &&
      node.initializer.expression.expression.text === "fetch"
    ) {
      fetchVars.set(node.name.text, getLine(sf, node.getStart(sf)));
    }

    // 1. Empty or comment-only catch block
    if (ts.isCatchClause(node) && node.block.statements.length === 0) {
      const ln = getLine(sf, node.getStart(sf));
      const endLn = getLine(sf, node.end);
      const rawLine = lines[ln - 1] ?? "";
      const indent = getIndent(rawLine);
      const errName = node.variableDeclaration && ts.isIdentifier(node.variableDeclaration.name)
        ? node.variableDeclaration.name.text
        : "err";
      const hasVar = Boolean(node.variableDeclaration);
      pushFinding({
        ruleId: "TS-ERR-001",
        title: "Empty catch block silently swallows errors",
        severity: "medium",
        category: "reliability",
        confidence: 0.92,
        line: ln,
        endLine: endLn,
        summary: "Exceptions thrown inside the try block are discarded without logging or rethrowing.",
        rootCause:
          "Silent catch blocks mask network outages, schema bugs, and permission failures, making production debugging blind.",
        remediationSteps: [
          "Log the error with contextual metadata (operation name, request ID).",
          "Either rethrow, return a typed error result, or return an intentional fallback documented in code.",
        ],
        oldLineCount: Math.max(1, endLn - ln + 1),
        replacementLines: [
          hasVar ? `${indent}} catch (${errName}) {` : `${indent}} catch (${errName}) {`,
          `${indent}  console.error("Unhandled error:", ${errName});`,
          `${indent}  throw ${errName};`,
          `${indent}}`,
        ],
      });
    }

    // 2. Loose equality `==` / `!=` (excluding `== null` / `!= null`)
    if (
      ts.isBinaryExpression(node) &&
      (node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ||
        node.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken)
    ) {
      const rightIsNull = node.right.kind === ts.SyntaxKind.NullKeyword;
      const leftIsNull = node.left.kind === ts.SyntaxKind.NullKeyword;
      if (!rightIsNull && !leftIsNull) {
        const ln = getLine(sf, node.operatorToken.getStart(sf));
        const rawLine = lines[ln - 1] ?? "";
        const strictOp = node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ? "===" : "!==";
        const looseOp = node.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ? "==" : "!=";
        const fixed = rawLine.replace(` ${looseOp} `, ` ${strictOp} `);
        pushFinding({
          ruleId: "TS-BUG-001",
          title: `Loose equality operator (${looseOp}) risks type coercion`,
          severity: "medium",
          category: "correctness",
          confidence: 0.85,
          line: ln,
          summary: `Using "${looseOp}" coerces operands across types (e.g. "0" == false, "" == 0).`,
          rootCause:
            "JavaScript abstract equality performs implicit type conversions that cause subtle auth and validation bugs.",
          remediationSteps: [
            `Replace "${looseOp}" with strict "${strictOp}".`,
            "If checking null or undefined intentionally, compare directly against null.",
          ],
          replacementLines: [fixed],
        });
      }
    }

    // 3. Off-by-one loop condition: `i <= arr.length`
    if (
      ts.isForStatement(node) &&
      node.condition &&
      ts.isBinaryExpression(node.condition) &&
      node.condition.operatorToken.kind === ts.SyntaxKind.LessThanEqualsToken &&
      ts.isPropertyAccessExpression(node.condition.right) &&
      node.condition.right.name.text === "length"
    ) {
      const ln = getLine(sf, node.condition.getStart(sf));
      const rawLine = lines[ln - 1] ?? "";
      pushFinding({
        ruleId: "TS-BUG-002",
        title: "Off-by-one loop bound (<= .length)",
        severity: "high",
        category: "correctness",
        confidence: 0.91,
        line: ln,
        summary: "Loop iterates one element past the end of the array/string, producing undefined.",
        rootCause:
          "Zero-indexed arrays occupy indices 0 through length - 1; using <= length accesses out-of-bounds index length.",
        remediationSteps: [
          "Change <= to < in the loop termination condition.",
          "Prefer for...of when the numeric index is not needed.",
        ],
        replacementLines: [rawLine.replace("<=", "<")],
      });
    }

    // 4. Prototype pollution guard: obj[dynamicKey] = val inside loop
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isElementAccessExpression(node.left) &&
      !ts.isNumericLiteral(node.left.argumentExpression) &&
      !ts.isStringLiteral(node.left.argumentExpression)
    ) {
      const keyExpr = node.left.argumentExpression.getText(sf);
      const isMergeContext = /key|prop|field|k\b/i.test(keyExpr);
      let inLoop = false;
      let p: ts.Node | undefined = node.parent;
      while (p && !ts.isFunctionLike(p)) {
        if (ts.isForStatement(p) || ts.isForInStatement(p) || ts.isForOfStatement(p)) {
          inLoop = true;
          break;
        }
        p = p.parent;
      }
      if (isMergeContext && inLoop) {
        const ln = getLine(sf, node.getStart(sf));
        const rawLine = lines[ln - 1] ?? "";
        const indent = getIndent(rawLine);
        const target = node.left.expression.getText(sf);
        const fileLower = file.path.toLowerCase();
        if (!/object\.hasown|__proto__|prototype/i.test(lines.slice(Math.max(0, ln - 5), ln).join(" ")) && !fileLower.endsWith(".d.ts")) {
          pushFinding({
            ruleId: "SEC-PROTO-001",
            title: `Unguarded dynamic property write ${target}[${keyExpr}]`,
            severity: "high",
            category: "security",
            confidence: 0.72,
            line: ln,
            summary: "Dynamic object assignment inside a loop can overwrite Object.prototype via __proto__ or constructor.",
            rootCause:
              "When merging untrusted JSON objects, assigning reserved keys mutates shared prototype chains globally.",
            remediationSteps: [
              `Skip "__proto__", "constructor", and "prototype" before writing to ${target}.`,
              "Prefer Map<string, unknown> or Object.create(null) for untrusted dictionaries.",
            ],
            replacementLines: [
              `${indent}if (${keyExpr} === "__proto__" || ${keyExpr} === "constructor" || ${keyExpr} === "prototype") continue;`,
              rawLine,
            ],
            cwe: "CWE-1321",
          });
        }
      }
    }

    // Call expression checks
    if (ts.isCallExpression(node)) {
      const exprText = node.expression.getText(sf);
      const ln = getLine(sf, node.getStart(sf));
      const rawLine = lines[ln - 1] ?? "";
      const indent = getIndent(rawLine);

      // Record call info for cross-file async caller check
      if (ts.isIdentifier(node.expression)) {
        calls.push({
          name: node.expression.text,
          line: ln,
          awaited: hasAwaitAncestor(node),
          inTry: isInsideTryBlock(node),
          inAsync: isInsideAsyncFunction(node),
        });
      }

      // 5. eval() or new Function()
      if (exprText === "eval") {
        pushFinding({
          ruleId: "SEC-EVAL-001",
          title: "Dynamic code execution via eval()",
          severity: "critical",
          category: "security",
          confidence: 0.98,
          line: ln,
          summary: "eval() executes arbitrary strings with full caller privileges.",
          rootCause: "Untrusted input reaching eval() enables remote code execution or XSS.",
          remediationSteps: [
            "Remove eval() completely.",
            "Use JSON.parse() for structured data or an explicit allowlisted lookup map / expression parser.",
          ],
          replacementLines: [`${indent}// Replaced eval() with safe JSON parsing:`, `${indent}JSON.parse(/* input */)`],
          cwe: "CWE-95",
        });
      }

      // 6. Command injection: exec(`...${}...`) / execSync(`...${}...`)
      if (
        (exprText === "exec" || exprText === "execSync" || exprText.endsWith(".exec") || exprText.endsWith(".execSync")) &&
        node.arguments.length >= 1
      ) {
        const arg0 = node.arguments[0];
        const isDynamic = ts.isTemplateExpression(arg0) || (ts.isBinaryExpression(arg0) && arg0.operatorToken.kind === ts.SyntaxKind.PlusToken);
        if (isDynamic && !/\.regex|regexp|match/i.test(exprText)) {
          pushFinding({
            ruleId: "SEC-CMDI-001",
            title: "Possible OS command injection in shell execution",
            severity: "critical",
            category: "security",
            confidence: 0.9,
            line: ln,
            summary: "Interpolated command string passed to shell execution API.",
            rootCause:
              "Shell metacharacters (;, &&, $(), backticks) inside interpolated arguments execute arbitrary commands.",
            remediationSteps: [
              "Switch from exec/execSync to execFile/execFileSync or spawn with an argument array.",
              "Validate dynamic arguments against a strict allowlist.",
            ],
            replacementLines: [
              `${indent}// Use execFileSync with an argument array instead of shell interpolation:`,
              `${indent}execFileSync(command, [arg], { shell: false });`,
            ],
            cwe: "CWE-78",
          });
        }
      }

      // 7. SQL Injection: .query(`SELECT ... ${user}`)
      if (
        ts.isPropertyAccessExpression(node.expression) &&
        /^(query|execute|raw)$/.test(node.expression.name.text) &&
        node.arguments.length >= 1
      ) {
        const arg0 = node.arguments[0];
        const text = arg0.getText(sf);
        const isSql = /\b(SELECT|INSERT|UPDATE|DELETE|DROP|WHERE)\b/i.test(text);
        const isInterpolated =
          ts.isTemplateExpression(arg0) ||
          (ts.isBinaryExpression(arg0) && arg0.operatorToken.kind === ts.SyntaxKind.PlusToken);
        if (isSql && isInterpolated) {
          pushFinding({
            ruleId: "SEC-SQLI-001",
            title: "SQL injection via interpolated query string",
            severity: "critical",
            category: "security",
            confidence: 0.95,
            line: ln,
            summary: "Dynamic values are concatenated directly into a SQL statement.",
            rootCause:
              "Attackers can break out of string quotes and alter query logic, exfiltrate tables, or mutate records.",
            remediationSteps: [
              "Replace string interpolation with parameterized placeholders ($1, $2 or ?).",
              "Pass user-controlled values strictly in the bound parameters array.",
            ],
            replacementLines: [
              `${indent}// Replace interpolated SQL with parameterized query:`,
              `${indent}${node.expression.getText(sf)}("SELECT ... WHERE id = $1", [id]);`,
            ],
            cwe: "CWE-89",
          });
        }
      }

      // 8. JSON.parse without try/catch
      if (exprText === "JSON.parse" && !isInsideTryBlock(node)) {
        pushFinding({
          ruleId: "TS-ERR-002",
          title: "Unguarded JSON.parse() throws on malformed input",
          severity: "medium",
          category: "reliability",
          confidence: 0.86,
          line: ln,
          summary: "JSON.parse() is invoked outside a try/catch block and will crash the handler on invalid JSON.",
          rootCause:
            "SyntaxError is thrown synchronously for truncated payloads, HTML error pages, or corrupted cache values.",
          remediationSteps: [
            "Wrap JSON.parse() in try/catch or extract a safeParseJson helper.",
            "Validate parsed shape (e.g. Zod / type guard) before reading fields.",
          ],
          replacementLines: [
            `${indent}try {`,
            `${indent}  ${rawLine.trim()}`,
            `${indent}} catch {`,
            `${indent}  throw new Error("Invalid JSON payload");`,
            `${indent}}`,
          ],
        });
      }

      // 9. res.json() without checking res.ok
      if (
        ts.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === "json" &&
        ts.isIdentifier(node.expression.expression)
      ) {
        const varName = node.expression.expression.text;
        if (fetchVars.has(varName)) {
          const fetchLine = fetchVars.get(varName)!;
          const between = lines.slice(Math.max(0, fetchLine - 1), ln).join("\n");
          if (!new RegExp(`\\b${varName}\\.ok\\b|\\b${varName}\\.status\\b`).test(between)) {
            pushFinding({
              ruleId: "TS-ASYNC-002",
              title: `fetch response "${varName}.json()" called without checking ${varName}.ok`,
              severity: "high",
              category: "async",
              confidence: 0.84,
              line: ln,
              summary: "HTTP 4xx/5xx responses still resolve fetch() and often return HTML/text error bodies.",
              rootCause:
                "fetch() only rejects on network failures. Parsing .json() on a 500 error body triggers opaque SyntaxErrors or processes error JSON as data.",
              remediationSteps: [
                `Check if (!${varName}.ok) before calling ${varName}.json().`,
                "Throw a descriptive error including HTTP status code.",
              ],
              replacementLines: [
                `${indent}if (!${varName}.ok) throw new Error(\`HTTP \${${varName}.status} from upstream\`);`,
                rawLine,
              ],
            });
          }
        }
      }

      // 10. .sort() without comparator on possibly numeric arrays
      if (
        ts.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === "sort" &&
        node.arguments.length === 0
      ) {
        const target = node.expression.expression.getText(sf);
        pushFinding({
          ruleId: "TS-BUG-003",
          title: `Unparameterized .sort() on "${target}" uses lexicographic UTF-16 order`,
          severity: "low",
          category: "correctness",
          confidence: 0.7,
          line: ln,
          summary: "Array.prototype.sort() mutates in place and converts elements to strings by default ([10, 2] stays [10, 2]).",
          rootCause:
            "Without a comparator function, numbers sort alphabetically rather than numerically and the source array is mutated.",
          remediationSteps: [
            "Pass an explicit comparator: (a, b) => a - b for numbers or localeCompare for strings.",
            "Copy first ([...arr].sort(...)) if immutability matters.",
          ],
          replacementLines: [rawLine.replace(".sort()", ".slice().sort((a, b) => a - b)")],
        });
      }

      // 11. useEffect adding event listener / interval without cleanup return
      if (exprText === "useEffect" && node.arguments.length >= 1 && ts.isArrowFunction(node.arguments[0])) {
        const bodyText = node.arguments[0].body.getText(sf);
        if (
          /\b(addEventListener|setInterval)\s*\(/.test(bodyText) &&
          !/\breturn\s*\(\s*\)\s*=>|\breturn\s+function/.test(bodyText)
        ) {
          pushFinding({
            ruleId: "REACT-LEAK-001",
            title: "useEffect registers listener/interval without cleanup",
            severity: "high",
            category: "react",
            confidence: 0.89,
            line: ln,
            summary: "Subscriptions registered inside useEffect persist after unmount and duplicate in React StrictMode.",
            rootCause:
              "Without a returned teardown function calling removeEventListener or clearInterval, stale handlers leak memory and fire multiple times.",
            remediationSteps: [
              "Store the interval ID or handler reference in a local variable.",
              "Return a cleanup function () => { clearInterval(id); } or removeEventListener(...).",
            ],
            replacementLines: [
              `${indent}// Return cleanup function inside useEffect:`,
              `${indent}return () => { /* clearInterval(id) / removeEventListener(...) */ };`,
            ],
          });
        }
      }
    }

    // 12. new Function(...)
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Function") {
      const ln = getLine(sf, node.getStart(sf));
      pushFinding({
        ruleId: "SEC-EVAL-002",
        title: "Dynamic code execution via new Function()",
        severity: "critical",
        category: "security",
        confidence: 0.96,
        line: ln,
        summary: "new Function() compiles arbitrary string input as executable JavaScript.",
        rootCause: "Equivalent to eval() in global scope; creates injection and CSP violation risks.",
        remediationSteps: [
          "Eliminate runtime code generation.",
          "Express configurable behavior with declarative data structures or safe evaluators.",
        ],
        cwe: "CWE-95",
      });
    }

    // 13. dangerouslySetInnerHTML JSX attribute
    if (ts.isJsxAttribute(node) && node.name.getText(sf) === "dangerouslySetInnerHTML") {
      const ln = getLine(sf, node.getStart(sf));
      const text = node.getText(sf);
      if (!/dompurify|sanitize/i.test(text)) {
        pushFinding({
          ruleId: "SEC-XSS-001",
          title: "dangerouslySetInnerHTML without visible sanitization",
          severity: "high",
          category: "security",
          confidence: 0.88,
          line: ln,
          summary: "Injecting raw HTML bypasses React escaping and exposes users to stored/reflected XSS.",
          rootCause:
            "Script tags or inline event handlers (onerror, onload) execute in the user's browser session.",
          remediationSteps: [
            "Render structured React JSX instead of raw HTML when possible.",
            "If HTML is strictly required, sanitize it with DOMPurify before passing to __html.",
          ],
          cwe: "CWE-79",
        });
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);

  return { findings, exportedAsyncFns, calls };
}
