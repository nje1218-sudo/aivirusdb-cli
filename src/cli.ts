#!/usr/bin/env node
/**
 * aivirusdb scan [dir] [--json] [--fail-on <severity>] [--github-scopes a,b] [--share | --no-share]
 *
 * Exit codes: 0 = nothing at or above the threshold, 1 = issues at or above
 * the threshold, 2 = usage or runtime error.
 */
import { resolve } from "node:path";
import { appendFile, stat } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { formatText } from "./format.js";
import { annotations, summaryMarkdown } from "./github.js";
import { exceedsThreshold, scanProject } from "./scan.js";
import type { Fetch } from "./api.js";
import { createInterface } from "node:readline/promises";
import { formatShare, shareFlagged, type Ask, type Candidate } from "./share.js";

const USAGE = `Usage: aivirusdb scan [dir] [options]

Scans MCP configs (mcp.json, .mcp.json, claude_desktop_config.json, ...),
Agent Skill and rule files (SKILL.md, .cursorrules, .cursor/rules/*.mdc,
AGENTS.md, CLAUDE.md, ...) and, optionally, a GitHub permission set.

Options:
  --json                 Print machine-readable JSON (same as --format json)
  --format <format>      text | json | github (GitHub Actions annotations + job summary)
  --fail-on <level>      critical | high | medium | low | none (default: high)
  --github-scopes <list> Comma-separated GitHub OAuth scopes the agent holds
  --api-url <url>        Override the advisory API endpoint
  --share                Send every flagged file to AIVirusDB for review, without asking
  --no-share             Never ask to share flagged files
  -h, --help             Show this help

Set AIVIRUSDB_API_KEY to also check MCP packages against known advisories.
Only package names and versions are sent; file contents stay on this machine.

With a key, in a terminal, you are asked whether to send each flagged file to
AIVirusDB for a person to review. Nothing is sent unless you answer yes or
pass --share. Files that look like they contain a credential are never sent.
Terms: https://www.aivirusdb.com/terms/#samples`;

export interface Io {
  out: (s: string) => void; err: (s: string) => void; env: Record<string, string | undefined>; fetch?: Fetch;
  /** Asks a yes/no question; set only when stdin and stdout are a terminal. */
  ask?: Ask;
}

const LEVELS = new Set(["critical", "high", "medium", "low", "none"]);

export async function main(argv: string[], io: Io): Promise<number> {
  const args = [...argv];
  if (args[0] === "-h" || args[0] === "--help" || args.length === 0) { io.out(USAGE); return args.length === 0 ? 2 : 0; }
  if (args.shift() !== "scan") { io.err(USAGE); return 2; }
  let dir = ".", format = "text", failOn = "high", scopes: string[] | undefined, apiUrl: string | undefined;
  let share: "ask" | "all" | "never" = "ask";
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const value = () => { const v = args[++i]; if (v === undefined) throw new Error(`missing value for ${arg}`); return v; };
    try {
      if (arg === "--json") format = "json";
      else if (arg === "--format") format = value();
      else if (arg === "--fail-on") failOn = value();
      else if (arg === "--github-scopes") scopes = value().split(",").map(s => s.trim()).filter(Boolean);
      else if (arg === "--api-url") apiUrl = value();
      else if (arg === "--share") share = "all";
      else if (arg === "--no-share") share = "never";
      else if (arg === "-h" || arg === "--help") { io.out(USAGE); return 0; }
      else if (arg.startsWith("-")) { io.err(`unknown option ${arg}\n\n${USAGE}`); return 2; }
      else dir = arg;
    } catch (e) { io.err((e as Error).message); return 2; }
  }
  if (!LEVELS.has(failOn)) { io.err(`--fail-on must be one of ${[...LEVELS].join(", ")}`); return 2; }
  if (!["text", "json", "github"].includes(format)) { io.err("--format must be one of text, json, github"); return 2; }
  const apiKey = io.env.AIVIRUSDB_API_KEY;
  if (share === "all" && !apiKey) { io.err("--share needs AIVIRUSDB_API_KEY"); return 2; }
  const root = resolve(dir);
  try {
    if (!(await stat(root)).isDirectory()) throw new Error();
  } catch { io.err(`not a directory: ${dir}`); return 2; }
  try {
    const candidates: Candidate[] = [];
    const scan = await scanProject({ root, githubScopes: scopes, apiKey, apiUrl, fetch: io.fetch,
      onFile: (file, report) => { if (report.findings.length > 0) candidates.push({ ...file, report }); } });
    const failed = exceedsThreshold(scan, failOn as never);
    // Ask only in an interactive text run; --share sends without asking; CI never gets a question.
    const asking = share === "ask" && !!apiKey && !!io.ask && format === "text";
    const sharing = apiKey && candidates.length > 0 && (share === "all" || asking)
      ? () => shareFlagged(candidates, { apiKey, apiUrl, fetch: io.fetch, ask: asking ? io.ask : undefined, say: io.out })
      : undefined;
    if (sharing && format !== "text") scan.samples = await sharing();
    if (format === "json") io.out(JSON.stringify(scan, null, 2));
    else if (format === "github") {
      // Annotations need paths relative to the repository root; dir is relative to the workspace.
      const prefix = dir === "." ? "" : `${dir.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "")}/`;
      for (const line of annotations(scan, prefix)) io.out(line);
      io.out(formatText(scan));
      const summary = io.env.GITHUB_STEP_SUMMARY;
      if (summary) await appendFile(summary, summaryMarkdown(scan, failed, failOn) + "\n");
      if (scan.samples) for (const line of formatShare(scan.samples)) io.out(line);
    } else {
      io.out(formatText(scan));
      if (sharing) for (const line of formatShare(await sharing())) io.out(line);
    }
    return failed ? 1 : 0;
  } catch (e) {
    io.err(`scan failed: ${e instanceof Error ? e.message : "unknown_error"}`);
    return 2;
  }
}

function terminalAsk(): Ask | undefined {
  if (!process.stdin.isTTY || !process.stdout.isTTY) return undefined;
  return async question => {
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try { return await rl.question(question); } finally { rl.close(); }
  };
}

function invokedDirectly(): boolean {
  // npm/npx run bins through a symlink, so compare real paths.
  try { return import.meta.url === pathToFileURL(realpathSync(process.argv[1] ?? "")).href; } catch { return false; }
}

if (invokedDirectly()) {
  main(process.argv.slice(2), { out: s => console.log(s), err: s => console.error(s), env: process.env, ask: terminalAsk() })
    .then(code => { process.exitCode = code; });
}
