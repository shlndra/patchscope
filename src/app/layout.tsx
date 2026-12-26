import type { Metadata } from "next";
import { IBM_Plex_Mono, IBM_Plex_Sans } from "next/font/google";
import "./globals.css";

const ibmPlexSans = IBM_Plex_Sans({
  subsets: ["latin"],
  variable: "--font-ibm-plex-sans",
  weight: ["400", "500", "600"],
});

const ibmPlexMono = IBM_Plex_Mono({
  subsets: ["latin"],
  variable: "--font-ibm-plex-mono",
  weight: ["400", "500", "600"],
});

export const metadata: Metadata = {
  title: "patchscope — GitHub Bug-Finding & Patch Agent",
  description:
    "Multi-step repository auditing agent combining TypeScript AST analysis, Python static checks, CI/Dockerfile inspection, cross-file async caller checks, unified diff patches, and SARIF 2.1.0 export.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${ibmPlexSans.variable} ${ibmPlexMono.variable}`}>
      <body className="min-h-screen antialiased selection:bg-[#1e3a5f]/15 selection:text-[#171717]">
        {children}
      </body>
    </html>
  );
}
