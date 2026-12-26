# patchscope

Multi-step repository auditing agent that scans GitHub repositories, identifies security/correctness/async/CI defects, explains root causes, and generates unified diff patch proposals plus SARIF 2.1.0 output.

**Live workbench:** https://patchscope.vercel.app

## Execution Pipeline

```text
GitHub URL / owner/repo
        │
        ▼
parse_repo (SSRF-restricted to github.com)
        │
        ▼
list_repo_tree ─► rank_risk_files (API routes, auth/db/exec, CI, Docker, manifests)
        │
        ▼
read_file (bounded batches, ≤120 KB, binary filter)
        │
        ├──► ast_analyze      (TypeScript compiler API: SQLi, cmdi, eval, XSS, empty catch,
        │                      loose equality, off-by-one, unguarded JSON.parse, fetch ok, useEffect)
        ├──► static_analyze   (Python: mutable defaults, bare except, yaml.load, pickle, SQLi, shell=True)
        ├──► config_analyze   (Actions injection/unpinned refs/perms, Dockerfile root/pipe/latest, .env, tsconfig)
        └──► cross_ref_async  (exported async fns invoked across files without await)
        │
        ▼
llm_review (optional BYOK OpenAI / Gemini semantic pass — never persisted)
        │
        ▼
verify_dedupe ─► risk score + unified diffs + Markdown issue report + SARIF 2.1.0
```

Streams progress over NDJSON from `POST /api/audit` so the UI displays each tool call and finding as it completes.

## Running Locally & CLI

```bash
npm ci
npm run typecheck
npm test
npm run dev

# CLI mode (prints ranked findings or SARIF 2.1.0)
npm run audit -- demo/payments-api
npm run audit -- owner/repo --max-files=30
GITHUB_TOKEN=ghp_... npm run audit -- owner/repo --json > results.sarif
```

## Security & Trust Model

- **SSRF protection:** Server route accepts only validated `github.com/<owner>/<repo>` references and fetches exclusively from `api.github.com` and `raw.githubusercontent.com` with 8.5s timeouts.
- **Secret redaction:** Detected credentials are masked before rendering or export.
- **Ephemeral credentials:** Optional GitHub PATs and BYOK LLM keys are used strictly for the single in-flight request and never stored or logged.

## Design Tradeoffs & Limitations

- **Single-pass AST vs. full type-checker (`ts.createProgram`):** Parsing files independently with `ts.createSourceFile` keeps serverless execution fast (`<20ms` per file without installing target repo `node_modules`). Cross-file async tracking covers direct exported `async function` calls rather than full alias/interface resolution.
- **Bounded remote scan:** Public API requests cap at 40 highest-risk files per run (`60 req/hr` unauthenticated; pass a read-only PAT for `5,000 req/hr`).
- **Heuristic rules & false positives:** Deterministic AST checks have low latency and reproducible patches, though dynamic patterns (e.g., wrapper functions enforcing sanitization upstream) should always be reviewed before applying a `.patch`.
- **Optional LLM pass:** By default, no external LLM key is required; enabling BYOK `openai` or `gemini` sends compact snippets of up to 4 highest-risk source files for deeper logic/edge-case review.

## Repository Layout

```text
src/agent/
  types.ts               # Shared finding, trace, report, and stream schemas
  github.ts              # Strict GitHub URL parser and REST/raw fetcher
  planner.ts             # Risk-based file selector and skip filters
  patch.ts               # Context snippet extractor, unified diff builder, secret redactor
  orchestrator.ts        # Streaming multi-step agent loop
  reporter.ts            # Dedupe, risk scoring, SARIF 2.1.0, Markdown issue generator
  llm.ts                 # Optional BYOK OpenAI / Gemini semantic review
  demo-fixture.ts        # Local multi-language fixture (demo/payments-api)
  analyzers/
    ts-ast.ts            # TypeScript compiler API AST analyzer
    python.ts            # Python static bug & security analyzer
    config.ts            # Workflows, Dockerfile, package.json, tsconfig, .env
    cross-file.ts        # Cross-file unawaited async caller detector
  __tests__/agent.test.ts
scripts/audit.ts         # CLI runner
src/app/api/audit/route.ts
src/components/PatchscopeWorkbench.tsx
```

## License

MIT
