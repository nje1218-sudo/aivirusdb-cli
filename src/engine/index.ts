/**
 * @aivirusdb/scan-engine — pure, dependency-free static checks shared by the
 * AIVirusDB API (Cloudflare Worker) and the open-source CLI.
 *
 * The engine never reads files or makes network calls: callers pass contents.
 * It does not look packages up either; it returns them for the API to check
 * against the advisory database.
 */
import { readLaunch } from "./launch.js";
import { excerpt, hasCredentialLiteral, looksLikeSecretLiteral, namedSecret, redact } from "./redact.js";
import { PERMISSION_RULES } from "./rules/permissions.js";
import { TEXT_RULES } from "./rules/text.js";
import type { Finding, NotCompared, PackageRef, ScanReport, Severity, TargetKind, Verdict } from "./types.js";

export * from "./types.js";
export { hasCredentialLiteral, redact } from "./redact.js";
export { PERMISSION_RULES, GITHUB_SCOPES_DOC } from "./rules/permissions.js";
export { TEXT_RULES } from "./rules/text.js";

export const RULES_VERSION = "2026-12-28.1";
const MAX_INPUT_BYTES = 1_000_000;
/** More servers than any real config has. A file over the limit is refused, not cut. */
export const MAX_MCP_SERVERS = 200;
const MAX_FINDINGS = 50;

const SEVERITY_SCORE: Record<Severity, number> = { critical: 90, high: 70, medium: 40, low: 15 };

/**
 * Highest finding sets the score; each further finding adds 5, capped at 100.
 * Simple and explainable on purpose: the score must be reproducible from the findings.
 */
export function scoreFindings(findings: Finding[]): { risk_score: number; verdict: Verdict } {
  if (findings.length === 0) return { risk_score: 0, verdict: "no_known_issue" };
  const top = Math.max(...findings.map((f) => SEVERITY_SCORE[f.severity]));
  const risk_score = Math.min(100, top + 5 * (findings.length - 1));
  return { risk_score, verdict: risk_score >= 70 ? "high_risk" : "review" };
}

export async function fingerprint(text: string): Promise<string> {
  const normalized = text.replace(/\r\n?/g, "\n").replace(/^﻿/, "");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(normalized));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function guard(text: string): void {
  if (typeof text !== "string") throw new TypeError("input_must_be_text");
  if (new TextEncoder().encode(text).length > MAX_INPUT_BYTES) throw new RangeError("input_too_large");
}

async function report(kind: TargetKind, input: string, findings: Finding[], packages: PackageRef[] = [], notCompared: NotCompared[] = []): Promise<ScanReport> {
  return {
    schema_version: "aivdb-scan-v1",
    rules_version: RULES_VERSION,
    target_kind: kind,
    fingerprint_sha256: await fingerprint(input),
    ...scoreFindings(findings),
    findings: findings.length > MAX_FINDINGS
      ? [...findings].sort((a, b) => SEVERITY_SCORE[b.severity] - SEVERITY_SCORE[a.severity]).slice(0, MAX_FINDINGS) : findings,
    packages,
    ...(findings.length > MAX_FINDINGS ? { omitted_findings: findings.length - MAX_FINDINGS } : {}),
    ...(notCompared.length ? { not_compared: notCompared } : {}),
  };
}

/** Lines as a shell reads them: a trailing `\\` or `|` continues on the next line. */
function logicalLines(content: string): { line: number; text: string }[] {
  const out: { line: number; text: string }[] = [];
  let parts: string[] = [], start = 1;
  content.split(/\r\n?|\n/).forEach((raw, i, all) => {
    if (!parts.length) start = i + 1;
    const last = i === all.length - 1;
    if (!last && raw.endsWith("\\")) { parts.push(raw.slice(0, -1)); return; }
    if (!last && /[^|\s][ \t]{0,8}\|[ \t]{0,8}$/.test(raw.slice(-20)) && !raw.trimStart().startsWith("|")) { parts.push(raw); return; }
    out.push({ line: start, text: [...parts, raw].join("") });
    parts = [];
  });
  return out;
}

/** Scan an Agent Skill file, project rule file, prompt template or workflow script. */
export async function scanSkillFile(path: string, content: string): Promise<ScanReport> {
  guard(content);
  const findings: Finding[] = [];
  const lines = content.split(/\r\n?|\n/).map((text, i) => ({ line: i + 1, text })), joined = logicalLines(content);
  // Prose wraps: rules about wording read a paragraph as one text. A blank line still ends it.
  const prose = content.replace(/\r\n?/g, "\n").replace(/\n(?=[ \t]*\n)/g, "\n\u0000");
  for (const rule of TEXT_RULES) {
    const add = (line: number, text: string) => findings.push({
      rule_id: rule.id, severity: rule.severity, title: rule.title, detail: rule.detail,
      location: path, line, excerpt: excerpt(text), owasp_asi: rule.owasp_asi, references: [],
    });
    // One finding per rule per file keeps reports readable.
    const hit = (rule.joins ? joined : lines).find(({ text }) => text !== "" && rule.patterns.some((p) => p.test(text)));
    if (hit) { add(hit.line, hit.text); continue; }
    const wrapped = rule.wraps ? rule.patterns.map((p) => (p instanceof RegExp ? p.exec(prose) : null)).find(Boolean) : null;
    if (wrapped) add(prose.slice(0, wrapped.index).split("\n").length, wrapped[0].replace(/\s+/g, " "));
  }
  return report("skill_file", content, findings);
}

interface McpServerEntry {
  command?: unknown;
  args?: unknown;
  env?: unknown;
  environment?: unknown;
  url?: unknown;
  serverUrl?: unknown;
  httpUrl?: unknown;
  headers?: unknown;
  http_headers?: unknown;
  requestInit?: unknown;
  source?: unknown;
  settings?: unknown;
  enabled?: unknown;
  disabled?: unknown;
}

/** JSON with comments and trailing commas, which VS Code, Cursor and Zed accept. */
function parseConfig(content: string): unknown {
  const text = content.replace(/^\ufeff/, "");
  try { return JSON.parse(text); } catch { /* try again without comments */ }
  const out: string[] = [];
  let comma = -1; // where the last comma is, while only spaces and comments follow it
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === '"') {
      const from = i;
      for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === "\\") i++;
      out.push(text.slice(from, i + 1)); comma = -1;
    } else if (ch === "/" && text[i + 1] === "/") {
      while (i + 1 < text.length && text[i + 1] !== "\n") i++;
    } else if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end < 0) break;
      i = end + 1; out.push(" ");
    } else {
      if ((ch === "]" || ch === "}") && comma >= 0) out[comma] = "";
      if (!/\s/.test(ch)) comma = ch === "," ? out.length : -1;
      out.push(ch);
    }
  }
  try { return JSON.parse(out.join("")); } catch { throw new SyntaxError("mcp_config_not_json"); }
}

const isObject = (value: unknown): value is Record<string, unknown> => !!value && typeof value === "object" && !Array.isArray(value);
const looksLikeServer = (value: unknown) => isObject(value)
  && ["command", "url", "serverUrl", "httpUrl"].some((key) => typeof value[key] === "string" || (key === "command" && !!value[key]));

/**
 * Every server map in the file. Clients use different names and places, and one file can hold several:
 * `mcpServers` (Claude Desktop, Cursor), `servers` (VS Code), `mcp.servers` (VS Code settings), `context_servers`
 * (Zed), `mcp` (OpenCode), `projects.*.mcpServers` (~/.claude.json), or the servers at the top level (plugins).
 */
function serverMaps(root: unknown): { prefix: string; servers: Record<string, unknown> }[] {
  if (!isObject(root)) return [];
  const maps: { prefix: string; servers: Record<string, unknown> }[] = [];
  const add = (prefix: string, value: unknown) => {
    if (value === undefined || value === null) return;
    if (!isObject(value)) throw new SyntaxError("mcp_config_shape_invalid");
    maps.push({ prefix, servers: value });
  };
  for (const key of ["mcpServers", "servers", "mcp_servers", "context_servers", "mcp.servers", "amp.mcpServers"]) add("", root[key]);
  if (isObject(root.mcp)) {
    if (root.mcp.servers !== undefined || root.mcp.mcpServers !== undefined) { add("", root.mcp.servers); add("", root.mcp.mcpServers); }
    // OpenCode; an entry can also only switch a server from another file on or off.
    else if (Object.values(root.mcp).every((v) => looksLikeServer(v) || (isObject(v) && typeof v.enabled === "boolean")) || Object.values(root.mcp).some(looksLikeServer)) add("", root.mcp);
    else if (Object.keys(root.mcp).every((key) => key === "allowed" || key === "excluded")) add("", {}); // Gemini CLI: names of servers, not servers
  }
  if (isObject(root.projects)) {
    for (const [project, value] of Object.entries(root.projects)) if (isObject(value)) add(`${project}:`, value.mcpServers);
  }
  if (!maps.length && Object.values(root).some(looksLikeServer)) add("", Object.fromEntries(Object.entries(root).filter(([, value]) => looksLikeServer(value))));
  return maps;
}

/** A server's name in a report. It is repeated in every finding, so a very long one is cut. */
const shortName = (name: string) => (name.length > 120 ? `${name.slice(0, 119)}…` : name);
/** `Authorization: Bearer …` with the value written out. */
const secretHeader = (name: string, value: string) => hasCredentialLiteral(`${name}: ${value}`)
  || (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value.trim()) && looksLikeSecretLiteral(value.replace(/^\s*(?:Bearer|Basic|Token)\s+/i, "")));

const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((a): a is string => typeof a === "string") : []);

/** Program and arguments: `command` can be a string, the whole command as a list (OpenCode) or an object (Zed). */
function commandLine(server: McpServerEntry): string[] {
  const { command } = server;
  if (Array.isArray(command)) return [...strings(command), ...strings(server.args)];
  if (isObject(command)) return typeof command.path === "string" ? [command.path, ...strings(command.args)] : [];
  return typeof command === "string" && command.trim() ? [command.trim(), ...strings(server.args)] : [];
}

/** Scan an MCP client config. See `serverMaps` for the shapes it reads. */
export async function scanMcpConfig(path: string, content: string): Promise<ScanReport> {
  guard(content);
  const parsed = parseConfig(content), maps = serverMaps(parsed);
  if (maps.reduce((n, m) => n + Object.keys(m.servers).length, 0) > MAX_MCP_SERVERS) throw new RangeError("too_many_mcp_servers");

  const findings: Finding[] = [];
  const packages: PackageRef[] = [];
  const notCompared: NotCompared[] = [];
  const unread = (location: string, reason: "PACKAGE_UNIDENTIFIED" | "NO_SERVERS_FOUND", detail: string, shown?: string) => {
    notCompared.push({ location, reason });
    findings.push({
      rule_id: "MCP009", severity: "low", title: "Part of the MCP config could not be checked", detail,
      location, ...(shown ? { excerpt: excerpt(shown) } : {}), owasp_asi: ["ASI04"], references: [],
    });
  };
  if (!maps.length && !(isObject(parsed) && Object.keys(parsed).length === 0)) {
    unread(path, "NO_SERVERS_FOUND", "No MCP server list was found in this file, so nothing in it was checked. Send the part that holds the servers, for example `mcpServers`.");
  }
  for (const [name, entry] of maps.flatMap((m) => Object.entries(m.servers).map(([key, value]) => [m.prefix + key, value] as const))) {
    const where = `${path}#${shortName(name)}`;
    if (!isObject(entry)) { unread(where, "PACKAGE_UNIDENTIFIED", "This entry is not an MCP server definition we can read, so it was not checked."); continue; }
    const server = entry as McpServerEntry;
    const [program, ...args] = commandLine(server), shown = [program, ...args].join(" ");
    const env = Object.fromEntries([server.env, server.environment, isObject(server.command) ? server.command.env : undefined]
      .flatMap((e) => (isObject(e) ? Object.entries(e) : [])));
    const url = [server.url, server.serverUrl, server.httpUrl].find((u): u is string => typeof u === "string");

    if (program !== undefined) {
      const launch = readLaunch(program, args, env);
      for (const { pinned, ...pkg } of launch.packages) {
        packages.push({ ecosystem: pkg.ecosystem, name: pkg.name, version: pkg.version, source: where, ...(pkg.other_registry ? { other_registry: true } : {}) });
        if (!pinned && pkg.ecosystem !== "docker") {
          findings.push({
            rule_id: "MCP001", severity: "medium", title: "MCP server package is not pinned",
            detail: `\`${pkg.name}\` is started without an exact version, so every launch can pull a new release. ` +
              "An unpinned server can change behaviour after you approved it (rug pull).",
            location: where, excerpt: excerpt(shown),
            owasp_asi: ["ASI04"], references: [],
          });
        }
      }
      if (launch.unidentified) {
        unread(where, "PACKAGE_UNIDENTIFIED", "This server starts or installs a package whose name or version we could not read, for example from a URL, a git address, "
          + "a requirements file or a variable. That package was not compared with any advisory or malicious-package list.", shown);
      } else if (launch.local || !launch.packages.length) notCompared.push({ location: where, reason: "LOCAL_COMMAND" });
      if (launch.inline) {
        findings.push({
          rule_id: "MCP004", severity: "high", title: "MCP server is an inline command",
          detail: "The server runs code written in the config instead of a named package. Packages it starts are checked when we can read them, but the command itself must be reviewed.",
          location: where, excerpt: excerpt(shown), owasp_asi: ["ASI04", "ASI05"], references: [],
        });
      }
    } else if (url !== undefined) notCompared.push({ location: where, reason: "REMOTE_SERVER" });
    // A Zed extension or its settings, or a server that is switched off: this file does not say what would run.
    else if (server.source === "extension" || isObject(server.settings)) notCompared.push({ location: where, reason: "LOCAL_COMMAND" });
    else if (server.enabled === false || server.disabled === true) continue;
    else unread(where, "PACKAGE_UNIDENTIFIED", "This server has no command or URL we can read, so it was not checked.");

    if (url !== undefined && /^http:\/\//i.test(url) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::|\/|$)/i.test(url)) {
      findings.push({
        rule_id: "MCP003", severity: "high", title: "Remote MCP server over plain HTTP",
        detail: "Tool calls and results travel unencrypted, so anyone on the path can read or alter them.",
        location: where, excerpt: excerpt(url), owasp_asi: ["ASI07"], references: [],
      });
    }

    {
      const literal = Object.entries(env)
        .filter(([k, v]) => typeof v === "string" && (looksLikeSecretLiteral(v) || namedSecret(k, v)))
        .map(([k]) => k);
      for (const headers of [server.headers, server.http_headers, isObject(server.requestInit) ? server.requestInit.headers : undefined]) {
        if (isObject(headers)) for (const [k, v] of Object.entries(headers)) if (typeof v === "string" && secretHeader(k, v)) literal.push(k);
      }
      if (literal.length > 0) {
        findings.push({
          rule_id: "MCP002", severity: "high", title: "Credentials written inline in the MCP config",
          detail: `Literal secret values are set for ${literal.slice(0, 10).map((k) => redact(shortName(k))).join(", ")}${literal.length > 10 ? ` and ${literal.length - 10} more` : ""}. Every agent and tool that can read this file inherits them, ` +
            "and the file is easy to commit by mistake. Reference an environment variable or secret store instead.",
          location: where, owasp_asi: ["ASI03"], references: [],
        });
      }
    }
  }
  return report("mcp_config", content, findings, packages, notCompared);
}

/** Score a set of scopes granted to an agent for one provider. */
export async function scanPermissions(provider: string, scopes: string[], location = provider): Promise<ScanReport> {
  if (!Array.isArray(scopes) || scopes.some((s) => typeof s !== "string")) throw new TypeError("scopes_must_be_strings");
  const granted = new Set(scopes.flatMap((s) => s.toLowerCase().split(/[\s,]+/)).filter(Boolean));
  const matched = PERMISSION_RULES.filter((r) => r.provider === provider && r.requires_all.every((s) => granted.has(s)));
  // A broader rule (more required scopes) explains the narrower one it contains; keep only the most specific.
  const specific = matched.filter((rule) => !matched.some((other) =>
    other !== rule && other.requires_all.length > rule.requires_all.length
    && rule.requires_all.every((s) => other.requires_all.includes(s))));
  const findings: Finding[] = specific.map((r) => ({
    rule_id: r.id, severity: r.severity, title: r.title, detail: r.detail, location,
    excerpt: redact(r.requires_all.join(" + ")), owasp_asi: r.owasp_asi, references: r.references,
  }));
  return report("permission_set", `${provider}\n${[...granted].sort().join("\n")}`, findings);
}
