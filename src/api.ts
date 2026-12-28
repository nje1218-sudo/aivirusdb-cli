/**
 * Optional advisory lookup through the AIVirusDB API.
 *
 * Only package names, ecosystems and versions are sent. File contents and
 * findings never leave the machine here; sharing a whole file is a separate,
 * explicit step (see share.ts).
 */
import { readHandling, safeUrl, type Handling } from "./actions.js";
import type { PackageRef } from "./engine/index.js";

export const DEFAULT_API_URL = "https://www.aivirusdb.com/v1/check";
export const KEY_PATTERN = /^aivdb_[A-Za-z0-9_-]{43}$/;

/** The API takes this many packages per request; each request is one call of the monthly quota. */
export const BATCH_SIZE = 100;
export const MAX_REQUESTS = 10;

export interface Match {
  id: string; title?: string; advisory_ids: string[]; severity?: string; evidence_url: string | null;
  /** Versions the source names as fixed. */
  fixed_versions?: string[];
  /** Where a match that is not an AIVirusDB record comes from, for example `osv.dev`. */
  source?: string;
  /** Set to false when AIVirusDB passes a public advisory on without having reviewed it. */
  reviewed?: false;
}

export interface PackageResult extends Handling {
  package: { ecosystem: string; name: string; version?: string; source?: string };
  verdict: "affected" | "not_known_affected" | "unknown";
  reason?: string;
  risk_score: number;
  matches: Match[];
  /** Further advisories for this version that the API counted but did not list. */
  omitted_matches?: number;
  /** Malicious-package reports the API could not decide about, for a package that is affected by something else. */
  unconfirmed_reports?: { id: string; url: string }[];
  /** Added by the CLI: the API answered without the public malicious-package list for this registry. */
  malicious_list_not_compared?: true;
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

/** The error code in a reply, when it is one. */
export function errorCode(reply: unknown): string | undefined {
  return isObject(reply) && typeof reply.error === "string" && /^[\w.:-]{1,100}$/.test(reply.error) ? reply.error : undefined;
}

/** The reply as JSON; stops reading, and throws, when it is too large. */
export async function readJson(response: Response): Promise<unknown> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body ?? []) {
    size += chunk.length;
    if (size > MAX_REPLY_BYTES) throw new Error("reply_too_large");
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

/** At most one answer per package when there are more than asked for: an affected one before any other. */
function answersFor(asked: PackageRef[], answers: PackageResult[]): PackageResult[] {
  if (answers.length <= asked.length) return answers;
  const best = new Map(asked.map(p => [packageKey(p), undefined as PackageResult | undefined]));
  for (const answer of answers) {
    const key = packageKey(answer.package), known = best.get(key);
    if (best.has(key) && (!known || (known.verdict !== "affected" && answer.verdict === "affected"))) best.set(key, answer);
  }
  return [...best.values()].filter(p => p !== undefined);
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
    try { code = errorCode(await readJson(response)) ?? code; } catch { /* keep status code */ }
    throw new ApiError(code);
  }
  let data: unknown;
  try { data = await readJson(response); } catch { throw new ApiError("api_response_invalid"); }
  if (!isObject(data) || !Array.isArray(data.packages)) throw new ApiError("api_response_invalid");
  const { usage, dataset } = data;
  const answers = answersFor(packages, data.packages.map(readResult).filter(p => p !== undefined));
  const list = isObject(dataset) && isObject(dataset.malicious_packages) ? dataset.malicious_packages : undefined;
  for (const p of answers) {
    const { ecosystem } = p.package;
    if ((ecosystem === "npm" || ecosystem === "pypi") && (list?.status === "unavailable"
      || (list?.status === "checked" && Array.isArray(list.ecosystems) && !list.ecosystems.includes(ecosystem)))) p.malicious_list_not_compared = true;
  }
  return {
    packages: answers,
    ...(isObject(usage) && Number.isFinite(usage.calls) && Number.isFinite(usage.quota)
      ? { usage: { period: str(usage.period, 20) ?? "", calls: usage.calls as number, quota: usage.quota as number } } : {}),
    ...(isObject(dataset) && Number.isFinite(dataset.records) ? { dataset: { records: dataset.records as number, observed_at: str(dataset.observed_at, 40) ?? null } } : {}),
  };
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown, max: number): string | undefined => typeof v === "string" && v !== "" ? v.slice(0, max) : undefined;
const SEVERITIES = new Set(["low", "medium", "high", "critical"]);

function fixedVersions(raw: unknown): { fixed_versions?: string[] } {
  const versions = (Array.isArray(raw) ? raw : []).filter((v): v is string => typeof v === "string" && v.trim() !== "" && v.length <= 200).slice(0, 20);
  return versions.length ? { fixed_versions: versions } : {};
}

/** One answer with only the fields this version knows. Undefined when it cannot be read: its package then counts as not checked. */
function readResult(raw: unknown): PackageResult | undefined {
  if (!isObject(raw) || !isObject(raw.package) || typeof raw.package.name !== "string" || !VERDICTS.has(raw.verdict as string)) return undefined;
  if (!Array.isArray(raw.matches) && raw.verdict !== "affected") return undefined;
  const { ecosystem, name, version, source } = raw.package;
  const matches = (Array.isArray(raw.matches) ? raw.matches : []).filter(isObject).map((m): Match => ({
    id: str(m.id, 200) ?? "no-id", ...(str(m.title, 500) ? { title: str(m.title, 500) } : {}),
    advisory_ids: (Array.isArray(m.advisory_ids) ? m.advisory_ids : []).map(id => str(id, 200)).filter(id => id !== undefined).slice(0, 50),
    // Without a known severity a match counts as high.
    ...(SEVERITIES.has(m.severity as string) ? { severity: m.severity as string } : {}),
    evidence_url: safeUrl(m.evidence_url) ? m.evidence_url : null,
    ...(fixedVersions(m.fixed_versions)),
    ...(str(m.source, 100) ? { source: str(m.source, 100) } : {}),
    ...(m.reviewed === false ? { reviewed: false } : {}),
  }));
  const unconfirmed = (Array.isArray(raw.unconfirmed_reports) ? raw.unconfirmed_reports : []).filter(isObject)
    .map(r => ({ id: str(r.id, 200) ?? "no-id", url: safeUrl(r.url) ? r.url : "" })).slice(0, 20);
  // Still a finding, so it must show up and count.
  if (raw.verdict === "affected" && matches.length === 0) matches.push({ id: "no-details", title: "Reported as affected, without details", advisory_ids: [], evidence_url: null });
  return {
    package: { ecosystem: str(ecosystem, 40) ?? "", name, ...(typeof version === "string" ? { version } : {}), ...(typeof source === "string" ? { source } : {}) },
    verdict: raw.verdict as PackageResult["verdict"], ...(str(raw.reason, 200) ? { reason: str(raw.reason, 200) } : {}),
    risk_score: Number.isFinite(raw.risk_score) ? raw.risk_score as number : 0, matches,
    ...(Number.isSafeInteger(raw.omitted_matches) && raw.omitted_matches as number > 0 ? { omitted_matches: raw.omitted_matches as number } : {}),
    ...(unconfirmed.length ? { unconfirmed_reports: unconfirmed } : {}), ...readHandling(raw),
  };
}
