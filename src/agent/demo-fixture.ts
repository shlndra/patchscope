import type { SourceFile } from "./types";

/**
 * Self-contained realistic multi-file repository fixture (`demo/payments-api`)
 * containing genuine TypeScript AST bugs, cross-file async defects, Python security
 * and correctness issues, CI script injection, root Dockerfile, and config flaws.
 */
export const DEMO_REPO_META = {
  owner: "demo",
  repo: "payments-api",
  branch: "main",
  url: "https://github.com/demo/payments-api",
  description: "Sample multi-service checkout & webhook repository (local fixture for instant verification)",
  stars: 0,
};

export const DEMO_FILES: SourceFile[] = [
  {
    path: "src/lib/ledger.ts",
    language: "typescript",
    sizeBytes: 620,
    content: `import { db } from "./db";

export async function recordLedgerEntry(orderId: string, amountCents: number): Promise<void> {
  await db.query(\`INSERT INTO ledger_entries (order_id, amount) VALUES ('\${orderId}', \${amountCents})\`);
}

export function mergeMetadata(target: Record<string, unknown>, input: Record<string, unknown>) {
  for (const key in input) {
    target[key] = input[key];
  }
  return target;
}

export function sortAmounts(amounts: number[]): number[] {
  return amounts.sort();
}
`,
  },
  {
    path: "src/app/api/checkout/route.ts",
    language: "typescript",
    sizeBytes: 980,
    content: `import { NextResponse } from "next/server";
import { execSync } from "child_process";
import { recordLedgerEntry } from "@/lib/ledger";

export async function POST(req: Request) {
  const raw = await req.text();
  const payload = JSON.parse(raw);

  if (payload.role == "admin") {
    execSync(\`node scripts/reconcile.js \${payload.invoiceId}\`);
  }

  try {
    recordLedgerEntry(payload.orderId, payload.amountCents);
  } catch (err) {
  }

  const upstream = await fetch("https://billing.internal/v1/charge", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  const receipt = await upstream.json();

  return NextResponse.json({ ok: true, receipt });
}
`,
  },
  {
    path: "src/components/ReceiptTicker.tsx",
    language: "typescript",
    sizeBytes: 540,
    content: `import { useEffect, useState } from "react";

export function ReceiptTicker({ htmlBanner }: { htmlBanner: string }) {
  const [ticks, setTicks] = useState(0);

  useEffect(() => {
    setInterval(() => {
      setTicks((t) => t + 1);
    }, 5000);
  }, []);

  return (
    <div>
      <span>{ticks}</span>
      <div dangerouslySetInnerHTML={{ __html: htmlBanner }} />
    </div>
  );
}
`,
  },
  {
    path: "services/fraud/scorer.py",
    language: "python",
    sizeBytes: 760,
    content: `import subprocess
import yaml

def score_order(order_id, flags=[]):
    if order_id == None:
        return 0
    config = yaml.load(open("rules.yml"))
    subprocess.run(f"echo scoring {order_id}", shell=True, check=False)
    try:
        cursor.execute(f"SELECT score FROM orders WHERE id = '{order_id}'")
        row = cursor.fetchone()
        return row[0] if row else 0
    except:
        return 0
`,
  },
  {
    path: ".github/workflows/deploy.yml",
    language: "yaml",
    sizeBytes: 420,
    content: `name: Deploy
on:
  pull_request:
    types: [opened, synchronize]

jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
      - name: Print PR title
        run: echo "Previewing \${{ github.event.pull_request.title }}"
`,
  },
  {
    path: "Dockerfile",
    language: "docker",
    sizeBytes: 240,
    content: `FROM node:latest
WORKDIR /app
COPY . .
RUN curl -sSL https://example.com/install.sh | sh
RUN npm ci && npm run build
CMD ["npm", "start"]
`,
  },
  {
    path: "tsconfig.json",
    language: "json",
    sizeBytes: 210,
    content: `{
  "compilerOptions": {
    "target": "ES2022",
    "strict": false,
    "module": "esnext",
    "noEmit": true
  }
}
`,
  },
];
