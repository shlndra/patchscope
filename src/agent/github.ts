import type { ParsedGitHubRepo } from "./types";

const SEGMENT_RE = /^[A-Za-z0-9_.-]+$/;
const BRANCH_RE = /^[A-Za-z0-9_./-]+$/;
const FETCH_TIMEOUT_MS = 8500;
const MAX_FILE_BYTES = 120_000;

/**
 * Strictly parse only GitHub repository references (`owner/repo` or `https://github.com/owner/repo[/tree/branch]`).
 * Rejects arbitrary URLs to prevent SSRF on the server route.
 */
export function parseGitHubRepoUrl(input: string, explicitBranch?: string): ParsedGitHubRepo {
  const raw = input.trim().replace(/\.git$/, "").replace(/\/+$/, "");
  if (!raw) throw new Error("Repository URL or owner/repo is required.");

  let owner = "";
  let repo = "";
  let branch: string | undefined;

  if (/^https?:\/\//i.test(raw)) {
    let url: URL;
    try {
      url = new URL(raw);
    } catch {
      throw new Error("Invalid URL format.");
    }
    if (url.hostname !== "github.com" && url.hostname !== "www.github.com") {
      throw new Error("Only github.com repositories are supported.");
    }
    const parts = url.pathname.split("/").filter(Boolean);
    if (parts.length < 2) {
      throw new Error("URL must include both owner and repository name (e.g. github.com/owner/repo).");
    }
    owner = parts[0];
    repo = parts[1];
    if (parts[2] === "tree" && parts.length >= 4) {
      branch = parts.slice(3).join("/");
    }
  } else {
    const parts = raw.split("/").filter(Boolean);
    if (parts.length !== 2) {
      throw new Error('Enter a GitHub URL or "owner/repo" slug.');
    }
    owner = parts[0];
    repo = parts[1];
  }

  if (!SEGMENT_RE.test(owner) || !SEGMENT_RE.test(repo) || owner === ".." || repo === "..") {
    throw new Error("Invalid GitHub owner or repository name.");
  }

  const finalBranch = explicitBranch?.trim() || branch;
  if (finalBranch && (!BRANCH_RE.test(finalBranch) || finalBranch.includes(".."))) {
    throw new Error("Invalid branch name.");
  }

  return { owner, repo, branch: finalBranch };
}

function buildHeaders(token?: string): HeadersInit {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "patchscope-audit-agent/1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  const activeToken = token?.trim() || process.env.GITHUB_TOKEN?.trim();
  if (activeToken) {
    headers.Authorization = `Bearer ${activeToken}`;
  }
  return headers;
}

export interface GitHubRepoMeta {
  defaultBranch: string;
  description: string | null;
  stars: number;
}

export interface GitHubTreeItem {
  path: string;
  type: string;
  size?: number;
}

export async function fetchGitHubRepoMeta(
  owner: string,
  repo: string,
  token?: string
): Promise<GitHubRepoMeta> {
  const res = await fetch(`https://api.github.com/repos/${owner}/${repo}`, {
    headers: buildHeaders(token),
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    cache: "no-store",
  });
  if (res.status === 404) {
    throw new Error(`Repository ${owner}/${repo} not found or is private.`);
  }
  if (res.status === 403 || res.status === 429) {
    throw new Error(
      "GitHub API rate limit reached (60 req/hr unauthenticated). Attach a read-only GitHub PAT in Auth settings or run demo/payments-api."
    );
  }
  if (!res.ok) {
    throw new Error(`GitHub API error (${res.status}) while fetching repository metadata.`);
  }
  const data = (await res.json()) as {
    default_branch?: string;
    description?: string | null;
    stargazers_count?: number;
  };
  return {
    defaultBranch: data.default_branch || "main",
    description: data.description ?? null,
    stars: data.stargazers_count ?? 0,
  };
}

export async function fetchGitHubTree(
  owner: string,
  repo: string,
  branch: string,
  token?: string
): Promise<GitHubTreeItem[]> {
  const encodedBranch = encodeURIComponent(branch);
  const res = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodedBranch}?recursive=1`,
    {
      headers: buildHeaders(token),
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      cache: "no-store",
    }
  );
  if (res.status === 403 || res.status === 429) {
    throw new Error(
      "GitHub API rate limit reached while listing files. Attach a read-only PAT or run the demo fixture."
    );
  }
  if (!res.ok) {
    throw new Error(`GitHub tree API error (${res.status}) on branch "${branch}".`);
  }
  const data = (await res.json()) as { tree?: GitHubTreeItem[] };
  return (data.tree ?? []).filter(
    (item) => item.type === "blob" && (item.size ?? 0) <= MAX_FILE_BYTES
  );
}

export async function fetchGitHubFileRaw(
  owner: string,
  repo: string,
  branch: string,
  filePath: string,
  token?: string
): Promise<string | null> {
  const safePath = filePath
    .split("/")
    .map((seg) => encodeURIComponent(seg))
    .join("/");
  const headers: Record<string, string> = {
    "User-Agent": "patchscope-audit-agent/1.0",
  };
  const activeToken = token?.trim() || process.env.GITHUB_TOKEN?.trim();
  if (activeToken) {
    headers.Authorization = `Bearer ${activeToken}`;
  }

  const res = await fetch(
    `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${safePath}`,
    {
      headers,
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      cache: "no-store",
    }
  );
  if (!res.ok) return null;
  const text = await res.text();
  if (text.length > MAX_FILE_BYTES) return null;
  // Skip binary files containing null bytes
  if (text.includes("\0")) return null;
  return text;
}
