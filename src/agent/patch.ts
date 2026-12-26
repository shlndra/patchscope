export function extractSnippet(
  lines: string[],
  startLine: number,
  endLine: number,
  context = 2
): Array<{ line: number; text: string; highlight: boolean }> {
  const from = Math.max(1, startLine - context);
  const to = Math.min(lines.length, Math.max(startLine, endLine) + context);
  const out: Array<{ line: number; text: string; highlight: boolean }> = [];
  for (let ln = from; ln <= to; ln++) {
    out.push({
      line: ln,
      text: lines[ln - 1] ?? "",
      highlight: ln >= startLine && ln <= endLine,
    });
  }
  return out;
}

/** Generate a clean, valid unified diff for a single-line or multi-line hunk replacement. */
export function makeUnifiedDiff(
  filePath: string,
  allLines: string[],
  startLine: number,
  oldLineCount: number,
  replacementLines: string[],
  context = 2
): string {
  const zeroStart = Math.max(0, startLine - 1);
  const safeOldCount = Math.max(1, Math.min(oldLineCount, allLines.length - zeroStart));
  const ctxBeforeStart = Math.max(0, zeroStart - context);
  const ctxAfterEnd = Math.min(allLines.length, zeroStart + safeOldCount + context);

  const before = allLines.slice(ctxBeforeStart, zeroStart);
  const removed = allLines.slice(zeroStart, zeroStart + safeOldCount);
  const after = allLines.slice(zeroStart + safeOldCount, ctxAfterEnd);

  const hunkOldStart = ctxBeforeStart + 1;
  const hunkOldLen = before.length + removed.length + after.length;
  const hunkNewLen = before.length + replacementLines.length + after.length;

  const lines: string[] = [
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
    `@@ -${hunkOldStart},${hunkOldLen} +${hunkOldStart},${hunkNewLen} @@`,
  ];

  for (const l of before) lines.push(` ${l}`);
  for (const l of removed) lines.push(`-${l}`);
  for (const l of replacementLines) lines.push(`+${l}`);
  for (const l of after) lines.push(` ${l}`);

  return lines.join("\n");
}

/** Mask high-entropy secret substrings so findings never leak raw credentials. */
export function redactSecret(raw: string): string {
  if (raw.length <= 10) return "***";
  return `${raw.slice(0, 4)}${"*".repeat(Math.min(16, raw.length - 7))}${raw.slice(-3)}`;
}

export function getIndent(line: string): string {
  const match = line.match(/^(\s*)/);
  return match ? match[1] : "";
}
