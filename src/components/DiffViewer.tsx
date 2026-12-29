"use client";

import React, { useState } from "react";

interface DiffViewerProps {
  diff: string;
  fileName: string;
}

export function DiffViewer({ diff, fileName }: DiffViewerProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(diff);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard may be unavailable
    }
  };

  const handleDownload = () => {
    const blob = new Blob([diff + "\n"], { type: "text/x-diff;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${fileName.replace(/[\\/]/g, "_")}.patch`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const lines = diff.split("\n");

  return (
    <div className="border border-[#e2e0da] bg-[#fdfcfb]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e2e0da] bg-[#f3f2ee] px-3 py-1.5 font-mono text-[10.5px]">
        <span className="text-[#52524e]">unified diff</span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void handleCopy()}
            className="border border-[#cfcbc2] bg-white px-2 py-0.5 text-[#171717] hover:bg-[#f9f8f6]"
          >
            {copied ? "copied" : "copy"}
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="border border-[#cfcbc2] bg-white px-2 py-0.5 text-[#171717] hover:bg-[#f9f8f6]"
          >
            .patch
          </button>
        </div>
      </div>
      <div className="overflow-x-auto py-1 font-mono text-[11.5px] leading-[1.65]">
        {lines.map((line, i) => {
          const isAdd = line.startsWith("+") && !line.startsWith("+++");
          const isDel = line.startsWith("-") && !line.startsWith("---");
          const isHdr = line.startsWith("@@") || line.startsWith("---") || line.startsWith("+++");
          return (
            <div
              key={i}
              className={`whitespace-pre px-3 ${
                isAdd
                  ? "bg-[#edf7f3] text-[#115e4b]"
                  : isDel
                  ? "bg-[#fceff2] text-[#9f1239]"
                  : isHdr
                  ? "bg-[#f3f2ee] text-[#52524e]"
                  : "text-[#3a3a37]"
              }`}
            >
              {line || " "}
            </div>
          );
        })}
      </div>
    </div>
  );
}
