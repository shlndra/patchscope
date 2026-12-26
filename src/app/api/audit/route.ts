import { runAuditAgent } from "@/agent/orchestrator";
import type { AuditRequestOptions, StreamEvent } from "@/agent/types";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
export const maxDuration = 60;

export async function POST(req: Request) {
  let body: Partial<AuditRequestOptions>;
  try {
    body = (await req.json()) as Partial<AuditRequestOptions>;
  } catch {
    return new Response(JSON.stringify({ error: "Invalid JSON request body." }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const repoUrl = typeof body.repoUrl === "string" ? body.repoUrl.trim() : "";
  if (!repoUrl) {
    return new Response(JSON.stringify({ error: "repoUrl is required." }), {
      status: 400,
      headers: { "Content-Type": "application/json" },
    });
  }

  const maxFilesRaw = Number(body.maxFiles);
  const options: AuditRequestOptions = {
    repoUrl,
    branch: typeof body.branch === "string" && body.branch.trim() ? body.branch.trim() : undefined,
    maxFiles: Number.isFinite(maxFilesRaw) ? Math.max(5, Math.min(40, maxFilesRaw)) : 25,
    githubToken: typeof body.githubToken === "string" ? body.githubToken.trim() || undefined : undefined,
    llmProvider: body.llmProvider === "gemini" ? "gemini" : "openai",
    llmApiKey: typeof body.llmApiKey === "string" ? body.llmApiKey.trim() || undefined : undefined,
  };

  const encoder = new TextEncoder();
  const stream = new ReadableStream({
    async start(controller) {
      const send = (ev: StreamEvent) => {
        controller.enqueue(encoder.encode(`${JSON.stringify(ev)}\n`));
      };

      try {
        await runAuditAgent(options, send);
      } catch (err) {
        send({
          type: "error",
          message: err instanceof Error ? err.message : "Audit failed unexpectedly.",
        });
      } finally {
        controller.close();
      }
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "application/x-ndjson; charset=utf-8",
      "Cache-Control": "no-store, no-transform",
    },
  });
}
