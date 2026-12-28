/**
 * Optional sample sharing: `--share`, or answering yes when asked in a terminal.
 *
 * Only files with findings are offered. The whole file is sent to the
 * AIVirusDB API for review (AIVirusDB's research process, which can decide
 * automatically); AIVirusDB keeps it up to 12 months
 * (longer only if it is confirmed malicious), never publishes it, and emails
 * the result once. Files that look like they hold a credential are never sent.
 * Sharing does not use the free monthly lookup quota.
 */
import { basename } from "node:path";
import { hasCredentialLiteral, type ScanReport } from "./engine/index.js";
import { ApiError, DEFAULT_API_URL, errorCode, KEY_PATTERN, readJson, type Fetch } from "./api.js";
import { oneLine } from "./text.js";

export const SAMPLE_TERMS_URL = "https://www.aivirusdb.com/terms/#samples";
export const MAX_SAMPLE_BYTES = 262_144;

export interface Candidate { path: string; kind: "mcp_config" | "skill_file"; content: string; report: ScanReport }
export interface ShareResult {
  path: string;
  status: "submitted" | "duplicate" | "declined" | "not_sent" | "failed";
  id?: string;
  reason?: string;
}
export type Ask = (question: string) => Promise<string>;

/** The samples endpoint next to the check endpoint, so --api-url moves both. */
export function samplesUrl(apiUrl?: string): string {
  return new URL("samples", apiUrl ?? DEFAULT_API_URL).href;
}

/** `https://user:password@host`; a variable or a placeholder is not a password. */
const URL_PASSWORD = /:\/\/[^\s/@:"'`<>]{0,200}:[^\s/@$<{"'`][^\s/@"'`<>]{3,500}@/;

/** `--api-key value` or `"--api-key", "value"` with a value written out. */
const OPTION_SECRET = /--?[a-z-]{0,30}(?:password|passwd|token|secret|credential|key|pat)s?["']?[=,\s]\s{0,20}["']?([^\s"',$<{%-][^\s"',]{7,})/gi;
/** `"DB_PASSWORD": "value"`: in JSON the key says what the value is, so any value written out counts. */
const JSON_SECRET = /"(?![a-z_-]{0,40}max_[a-z_]{0,40}tokens"\s{0,20}:\s{0,20}"\d{0,20}")[^"\\]{0,60}(?:password|passwd|secret|token|api[_-]?key|credential)[^"\\]{0,20}"\s{0,20}:\s{0,20}"(?!\$|<|%|\{)[^"]{6,}"/i;
/** `--password value`: the name is clear enough for a value of letters only. */
const OPTION_PASSWORD = /--[a-z-]{0,30}(?:password|passwd)["']?[=,\s]\s{0,20}["']?[^\s"',$<{%-][^\s"',]{5,}/i;
const hasOptionSecret = (text: string) => OPTION_PASSWORD.test(text) || [...text.matchAll(OPTION_SECRET)].some(m => /[0-9]/.test(m[1]!) && /[a-z]/i.test(m[1]!));

/** Why a file must not be sent, or null when it may be offered. */
export function blockReason(c: Candidate): string | null {
  if (new TextEncoder().encode(c.content).length > MAX_SAMPLE_BYTES) return "file_too_large";
  if (hasCredentialLiteral(c.content) || URL_PASSWORD.test(c.content) || JSON_SECRET.test(c.content) || hasOptionSecret(c.content) || c.report.findings.some(f => f.rule_id === "MCP002")) return "contains_credential";
  return null;
}

export async function submitSample(c: Candidate, options: { apiKey: string; apiUrl?: string; fetch?: Fetch; timeoutMs?: number }): Promise<{ id: string; duplicate: boolean }> {
  if (!KEY_PATTERN.test(options.apiKey)) throw new ApiError("api_key_format_invalid");
  const url = samplesUrl(options.apiUrl);
  if (!/^https:\/\//.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\//.test(url)) throw new ApiError("api_url_must_be_https");
  const doFetch = options.fetch ?? ((u, init) => fetch(u, init));
  let response: Response;
  try {
    response = await doFetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${options.apiKey}` },
      // consent: the user chose to send this file under the sample terms.
      body: JSON.stringify({ kind: c.kind, file_name: basename(c.path), content: c.content, consent: true }),
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs ?? 30_000),
    });
  } catch {
    throw new ApiError("api_unreachable");
  }
  let data = null as { id?: unknown; duplicate?: unknown } | null;
  try { data = await readJson(response) as typeof data; } catch { /* handled below */ }
  if (!response.ok) throw new ApiError(errorCode(data) ?? `api_http_${response.status}`);
  if (typeof data?.id !== "string") throw new ApiError("api_response_invalid");
  return { id: data.id, duplicate: data.duplicate === true };
}

/**
 * Offer each flagged file. With `ask`, only files the user agrees to are sent;
 * without it (--share), every eligible flagged file is sent.
 */
export async function shareFlagged(candidates: Candidate[], options: {
  apiKey: string; apiUrl?: string; fetch?: Fetch; ask?: Ask; say?: (line: string) => void;
}): Promise<ShareResult[]> {
  const flagged = candidates.filter(c => c.report.findings.length > 0);
  const results: ShareResult[] = [];
  const eligible: Candidate[] = [];
  for (const c of flagged) {
    const reason = blockReason(c);
    if (reason) results.push({ path: c.path, status: "not_sent", reason });
    else eligible.push(c);
  }
  if (options.ask && eligible.length > 0) {
    options.say?.("");
    options.say?.(`${eligible.length} file(s) with findings can be sent to AIVirusDB for review.`);
    options.say?.("The whole file is uploaded. It is kept up to 12 months, never published, and you get one email with the result.");
    options.say?.("AIVirusDB's research process reviews it and can decide the result automatically.");
    options.say?.(`Terms: ${SAMPLE_TERMS_URL}`);
  }
  for (const c of eligible) {
    if (options.ask && !/^\s*y(es)?\s*$/i.test(await options.ask(oneLine(`Send ${c.path}? [y/N] `)))) {
      results.push({ path: c.path, status: "declined" });
      continue;
    }
    try {
      const sent = await submitSample(c, options);
      results.push({ path: c.path, status: sent.duplicate ? "duplicate" : "submitted", id: sent.id });
    } catch (e) {
      results.push({ path: c.path, status: "failed", reason: e instanceof Error ? e.message : "api_failed" });
      // Stop on account-wide refusals instead of repeating them for every file.
      if (e instanceof ApiError && /^(api_key_|sample_daily_limit|sample_queue_full|api_unreachable)/.test(e.code)) break;
    }
  }
  return results.sort((a, b) => a.path.localeCompare(b.path));
}

export function formatShare(results: ShareResult[]): string[] {
  return results.map(r => {
    if (r.status === "submitted") return `↑ shared ${r.path} for review (${r.id})`;
    if (r.status === "duplicate") return `· already shared ${r.path} (${r.id})`;
    if (r.status === "declined") return `· not shared ${r.path}`;
    if (r.status === "not_sent" && r.reason === "contains_credential") return `! not shared ${r.path}: it looks like it contains a credential; remove it and try again`;
    return `! not shared ${r.path}: ${r.reason}`;
  }).map(oneLine);
}
