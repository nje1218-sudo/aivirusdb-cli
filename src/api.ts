/**
 * Optional advisory lookup through the AIVirusDB API.
 *
 * Only package names, ecosystems and versions are sent. File contents and
 * findings never leave the machine here; sharing a whole file is a separate,
 * explicit step (see share.ts).
 */
import { readHandling, type Handling } from "./actions.js";
import type { PackageRef } from "./engine/index.js";

export const DEFAULT_API_URL = "https://www.aivirusdb.com/v1/check";
export const KEY_PATTERN = /^aivdb_[A-Za-z0-9_-]{43}$/;

/** The API takes this many packages per request; each request is one call of the monthly quota. */
export const BATCH_SIZE = 100;
export const MAX_REQUESTS = 10;

export interface PackageResult extends Handling {
  package: { ecosystem: string; name: string; version?: string; source?: string };
  verdict: "affected" | "not_known_affected" | "unknown";
  reason?: string;
  risk_score: number;
  matches: { id: string; title?: string; advisory_ids: string[]; severity?: string; evidence_url: string | null }[];
  /** Added by the CLI: the scanned files that name this package. */
  locations?: { path: string; line?: number }[];
}

export interface LookupResult {
  packages: PackageResult[];
  usage?: { period: string; calls: number; quota: number };
  dataset?: { records: number; observed_at: string | null };
  /** Added by the CLI: why some packages got no answer. Absent when every package was answered. */
  incomplete?: string;
}

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

export class ApiError extends Error {
  constructor(public readonly code: string) { super(code); }
}

type LookupOptions = { apiKey: string; apiUrl?: string; fetch?: Fetch; timeoutMs?: number };

/** Same package, same key, whichever way a file spells it. npm names are exact; PyPI and others ignore case, `-`, `_` and `.`. */
export function packageKey(p: { ecosystem: string; name: string; version?: string }): string {
  const name = p.name.trim();
  return JSON.stringify([p.ecosystem, p.ecosystem === "npm" ? name : name.toLowerCase().replace(/[-_.]+/g, "-"), p.version?.trim() ?? ""]);
}

/**
 * Look packages up in batches, at most MAX_REQUESTS of them; the caller reports
 * anything beyond that. Throws when the first batch fails. When a later one
 * does, the earlier answers are kept and `incomplete` says why.
 */
export async function lookupPackages(packages: PackageRef[], options: LookupOptions): Promise<LookupResult> {
  if (!KEY_PATTERN.test(options.apiKey)) throw new ApiError("api_key_format_invalid");
  if (packages.length === 0) return { packages: [] };
  const url = options.apiUrl ?? DEFAULT_API_URL;
  if (!/^https:\/\//.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?\//.test(url)) throw new ApiError("api_url_must_be_https");
  const result: LookupResult = { packages: [] };
  const wanted = packages.slice(0, BATCH_SIZE * MAX_REQUESTS);
  for (let i = 0; i < wanted.length; i += BATCH_SIZE) {
    try {
      const { packages: answers, ...rest } = await requestBatch(url, wanted.slice(i, i + BATCH_SIZE), options);
      result.packages.push(...answers);
      Object.assign(result, rest);
    } catch (e) {
      if (i === 0) throw e;
      result.incomplete = e instanceof ApiError ? e.code : "api_failed";
      break;
    }
  }
  const answered = new Set(result.packages.map(p => packageKey(p.package)));
  if (!result.incomplete && wanted.some(p => !answered.has(packageKey(p)))) result.incomplete = "api_response_incomplete";
  return result;
}

/** Far more than a full batch of answers needs. */
const MAX_REPLY_BYTES = 10_000_000;

/** The reply as JSON; stops reading, and throws, when it is too large. */
async function readJson(response: Response): Promise<unknown> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body ?? []) {
    size += chunk.length;
    if (size > MAX_REPLY_BYTES) throw new Error("reply_too_large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

const VERDICTS = new Set(["affected", "not_known_affected", "unknown"]);

async function requestBatch(url: string, packages: PackageRef[], options: LookupOptions): Promise<LookupResult> {
  const doFetch = options.fetch ?? ((u, init) => fetch(u, init));
  const body = { packages: packages.map(p => ({ ecosystem: p.ecosystem, name: p.name, ...(p.version ? { version: p.version } : {}) })) };
  let response: Response;
  try {
    response = await doFetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${options.apiKey}` },
      body: JSON.stringify(body),
      redirect: "error",
      signal: AbortSignal.timeout(options.timeoutMs ?? 15_000),
    });
  } catch {
    throw new ApiError("api_unreachable");
  }
  if (!response.ok) {
    let code = `api_http_${response.status}`;
    try { const e = await readJson(response) as { error?: unknown }; if (typeof e.error === "string") code = e.error; } catch { /* keep status code */ }
    throw new ApiError(code);
  }
  let data: LookupResult;
  try { data = await readJson(response) as LookupResult; } catch { throw new ApiError("api_response_invalid"); }
  if (!data || !Array.isArray(data.packages)) throw new ApiError("api_response_invalid");
  // An answer that cannot be read counts as no answer, so its package is reported as not checked.
  data.packages = data.packages.filter(p => typeof p?.package?.name === "string" && VERDICTS.has(p.verdict) && (Array.isArray(p.matches) || p.verdict === "affected"))
    .slice(0, packages.length)
    .map(({ recommended_action, actions, ...p }) => ({ ...p, ...readHandling({ recommended_action, actions }) }));
  for (const p of data.packages) {
    p.matches = (Array.isArray(p.matches) ? p.matches : []).filter(m => Array.isArray(m?.advisory_ids));
    // Still a finding, so it must show up and count.
    if (p.verdict === "affected" && p.matches.length === 0) p.matches = [{ id: "no-details", title: "Reported as affected, without details", advisory_ids: [], evidence_url: null }];
  }
  return data;
}
