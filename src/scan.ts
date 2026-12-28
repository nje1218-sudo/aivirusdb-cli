/** Run every local check for a project and combine the results. */
import { BATCH_SIZE, lookupPackages, MAX_REQUESTS, packageKey, type Fetch, type LookupResult } from "./api.js";
import type { Match } from "./api.js";
import type { ShareResult } from "./share.js";
import { discover, type FoundFile } from "./discover.js";
import { scanMcpConfig, scanPermissions, scanSkillFile, RULES_VERSION, type PackageRef, type ScanReport, type Severity } from "./engine/index.js";
import { plainVersion } from "./lockfiles/common.js";
import { readLockfiles, type LockfileSummary } from "./lockfiles/index.js";
import { Settings } from "./lockfiles/registry.js";

export interface ScanOptions {
  root: string;
  githubScopes?: string[];
  apiKey?: string;
  apiUrl?: string;
  fetch?: Fetch;
  /** Also look up the public packages in lockfiles and requirements files. */
  lockfiles?: boolean;
  /** Called for every scanned file, e.g. to offer flagged files for sharing. Contents are not kept in the result. */
  onFile?: (file: FoundFile, report: ScanReport) => void;
}

export interface ProjectScan {
  schema_version: "aivdb-cli-scan-v1";
  rules_version: string;
  root: string;
  reports: ScanReport[];
  errors: { path: string; error: string }[];
  skipped: { path: string; reason: string }[];
  /** Advisory lookup result, or why it did not run. */
  advisories: { status: "checked"; result: LookupResult } | { status: "skipped"; reason: string };
  /** Distinct packages found for the lookup, and how many of them got no answer. */
  lookup: {
    packages: number; not_checked: number;
    /** Part of not_checked: beyond the per-run limit. */
    over_limit: number;
    /** Part of not_checked: a name or version the API does not accept. */
    not_sendable: number;
  };
  /** MCP configs that start packages from another registry. Those packages are counted here and not sent. */
  mcp_elsewhere: { path: string; packages: number }[];
  /** Present only with --lockfiles. */
  lockfiles?: LockfileSummary;
  /** Why the check is incomplete; empty when it is complete. --strict fails on any entry. */
  incomplete: { reason: "advisory_lookup" | "unknown_verdict" | "malicious_check" | "not_read" | "not_parsed" | "mcp_not_identified" | "no_lockfile"; detail: string }[];
  /** Present only when files were offered for sharing (--share). */
  samples?: ShareResult[];
}

export async function scanProject(options: ScanOptions): Promise<ProjectScan> {
  const { files, lockfiles, settings, skipped } = await discover(options.root, { lockfiles: options.lockfiles });
  const reports: ScanReport[] = [];
  const errors: { path: string; error: string }[] = [];
  const mcpElsewhere: ProjectScan["mcp_elsewhere"] = [];
  const found = new Packages();
  let npxPublic: ((name: string) => boolean) | undefined;
  if (files.some(f => f.kind === "mcp_config")) {
    npxPublic = await new Settings(options.root).npxPublic();
    if (!npxPublic) errors.push({ path: ".npmrc", error: "registry_settings_unreadable" });
  }
  for (const file of files) {
    try {
      const report = file.kind === "mcp_config" ? await scanMcpConfig(file.path, file.content) : await scanSkillFile(file.path, file.content);
      reports.push(report);
      let elsewhere = 0;
      for (const { other_registry, ...p } of report.packages) if (other_registry || (p.ecosystem === "npm" && !npxPublic?.(p.name))) elsewhere++; else found.add(p, 0, { path: file.path });
      if (elsewhere) mcpElsewhere.push({ path: file.path, packages: elsewhere });
      options.onFile?.(file, report);
    } catch (e) {
      errors.push({ path: file.path, error: e instanceof Error ? e.message : "scan_failed" });
    }
  }
  if (options.githubScopes && options.githubScopes.length > 0) {
    reports.push(await scanPermissions("github", options.githubScopes, "--github-scopes"));
  }
  let lockSummary: LockfileSummary | undefined;
  if (options.lockfiles) {
    const locks = await readLockfiles(options.root, lockfiles, settings);
    lockSummary = locks.summary;
    errors.push(...locks.errors);
    skipped.push(...locks.skipped);
    for (const { path, line, direct, ...p } of locks.packages) {
      found.add({ ...p, source: path }, direct === undefined ? 2 : direct ? 1 : 3, line ? { path, line } : { path });
    }
  }
  const all = found.ordered();
  const packages = all.filter(sendable);
  let advisories: ProjectScan["advisories"];
  if (all.length === 0) advisories = { status: "skipped", reason: "no_packages" };
  else if (!options.apiKey) advisories = { status: "skipped", reason: "no_api_key" };
  else if (packages.length === 0) advisories = { status: "skipped", reason: "no_valid_packages" };
  else {
    try {
      advisories = { status: "checked", result: await lookupPackages(packages, { apiKey: options.apiKey, apiUrl: options.apiUrl, fetch: options.fetch }) };
    } catch (e) {
      advisories = { status: "skipped", reason: e instanceof Error ? e.message : "api_failed" };
    }
  }
  const answered = new Set<string>();
  if (advisories.status === "checked") {
    for (const result of advisories.result.packages) {
      const key = packageKey(result.package), locations = found.locations(key);
      if (!locations) continue;
      answered.add(key);
      result.locations = locations;
    }
  }
  const lookup = {
    packages: all.length, not_checked: all.length - answered.size,
    over_limit: Math.max(0, packages.length - BATCH_SIZE * MAX_REQUESTS), not_sendable: all.length - packages.length,
  };
  const scan: ProjectScan = {
    schema_version: "aivdb-cli-scan-v1", rules_version: RULES_VERSION, root: options.root, reports, errors, skipped, advisories,
    lookup, mcp_elsewhere: mcpElsewhere, ...(lockSummary ? { lockfiles: lockSummary } : {}), incomplete: [],
  };
  scan.incomplete = incompleteReasons(scan);
  return scan;
}

type Location = { path: string; line?: number };
const MAX_LOCATIONS = 20;

/** Packages to look up: one entry per name and version, with every place that names it. */
class Packages {
  private readonly entries = new Map<string, { ref: PackageRef; rank: number; locations: Location[] }>();

  /** Lower ranks are looked up first: MCP servers, direct dependencies, undetermined, transitive. */
  add(written: PackageRef, rank: number, location: Location): void {
    const ref = written.version === undefined ? written : { ...written, version: plainVersion(written.ecosystem, written.version) };
    const key = packageKey(ref), known = this.entries.get(key);
    if (!known) { this.entries.set(key, { ref, rank, locations: [location] }); return; }
    known.rank = Math.min(known.rank, rank);
    if (known.locations.length < MAX_LOCATIONS && !known.locations.some(l => l.path === location.path)) known.locations.push(location);
  }

  ordered(): PackageRef[] { return [...this.entries.values()].sort((a, b) => a.rank - b.rank).map(e => e.ref); }
  locations(key: string): Location[] | undefined { return this.entries.get(key)?.locations; }
}

/** The API refuses a whole request over one entry outside these limits. */
const sendable = (p: PackageRef) => p.name.trim() !== "" && p.name.length <= 214 && (p.version?.length ?? 0) <= 128;

/**
 * Why the advisory lookup did not complete, or null when it did, or when there
 * was nothing to look up. A missing key is a choice, not a failure: `no_api_key`.
 */
export function lookupProblem(scan: ProjectScan): string | null {
  const { advisories, lookup } = scan;
  if (advisories.status === "skipped") return advisories.reason === "no_packages" ? null : advisories.reason;
  if (lookup.not_checked === 0) return null;
  const why = [advisories.result.incomplete,
    lookup.over_limit > 0 && `${lookup.over_limit} over the limit of ${BATCH_SIZE * MAX_REQUESTS} packages per run`,
    lookup.not_sendable > 0 && `${lookup.not_sendable} with a name or version that cannot be looked up`].filter(Boolean);
  return why.join("; ") || "api_response_incomplete";
}

export const includesNotRead = (n: number) =>
  `${n} file(s) included by a requirements file not checked (outside the project, missing or unreadable)`;
const NO_LOCKFILE = "no supported lockfile could be read, so no dependencies were checked";

/** Shown with --lockfiles when no lockfile was read, or when nothing in one or more of them could be checked; null otherwise. */
export function nothingChecked(scan: ProjectScan): string | null {
  const l = scan.lockfiles;
  if (!l) return null;
  if (l.files.length === 0) return NO_LOCKFILE;
  const files = l.files.filter(f => f.packages === 0 && f.left_out > 0);
  return files.length ? `no dependencies were checked in ${examples(files.map(f => f.path))}: every package there was left out because it may not come from the public npm registry or PyPI` : null;
}

/** Shown when some packages come from somewhere the scan does not look; null otherwise. */
export function elsewhereNote(scan: ProjectScan): string | null {
  const files = [...scan.mcp_elsewhere.map(f => ({ path: f.path, elsewhere: f.packages })),
    ...(scan.lockfiles?.files ?? []).filter(f => f.elsewhere > 0 && f.packages > 0)];
  return files.length ? `not checked, because they come from another registry, git or a URL: ${examples(files.map(f => `${f.elsewhere} package(s) in ${f.path}`))}` : null;
}

/** MCP servers that no package lookup says anything about, beyond the ones reported as MCP009; null when there are none. */
export function serversNote(scan: ProjectScan): string | null {
  const count = (reason: string) => scan.reports.reduce((n, r) => n + (r.not_compared ?? []).filter(x => x.reason === reason).length, 0);
  const local = count("LOCAL_COMMAND"), remote = count("REMOTE_SERVER");
  const parts = [local && `${local} that run a program on this machine`, remote && `${remote} reached by URL`].filter(Boolean);
  return parts.length ? `MCP servers not compared with known advisories: ${parts.join(", ")}` : null;
}

const examples = (items: string[]) => items.slice(0, 5).join(", ") + (items.length > 5 ? `, and ${items.length - 5} more` : "");

function incompleteReasons(scan: ProjectScan): ProjectScan["incomplete"] {
  const out: ProjectScan["incomplete"] = [];
  const problem = lookupProblem(scan);
  if (problem) {
    out.push({ reason: "advisory_lookup", detail: `advisory lookup ${problem === "no_api_key" ? "skipped (no API key)" : `did not complete (${problem})`}: `
      + `${scan.lookup.not_checked} of ${scan.lookup.packages} package(s) not checked` });
  }
  const unknown = scan.advisories.status === "checked" ? scan.advisories.result.packages.filter(p => p.verdict === "unknown") : [];
  if (unknown.length) {
    out.push({ reason: "unknown_verdict", detail: `${unknown.length} package(s) with an unknown result: `
      + examples(unknown.map(p => `${p.package.name}${p.package.version ? `@${p.package.version}` : ""}`)) });
  }
  const undecided = undecidedPackages(scan);
  if (undecided.length) {
    out.push({ reason: "malicious_check", detail: `${undecided.length} affected package(s) not fully compared with malicious-package reports: ${examples(undecided)}` });
  }
  if (scan.skipped.length) {
    out.push({ reason: "not_read", detail: `${scan.skipped.length} file(s) or folder(s) not read: ${examples(scan.skipped.map(s => `${s.path} (${s.reason})`))}` });
  }
  const includes = scan.lockfiles?.includes_not_read ?? 0;
  if (includes) {
    out.push({ reason: "not_read", detail: includesNotRead(includes) });
  }
  const unread = scan.reports.flatMap(r => r.not_compared ?? []).filter(x => x.reason === "PACKAGE_UNIDENTIFIED" || x.reason === "NO_SERVERS_FOUND");
  if (unread.length) {
    out.push({ reason: "mcp_not_identified", detail: `${unread.length} part(s) of MCP configs could not be checked: ${examples(unread.map(x => x.location))}` });
  }
  if (scan.lockfiles?.files.length === 0) out.push({ reason: "no_lockfile", detail: NO_LOCKFILE });
  if (scan.errors.length) {
    out.push({ reason: "not_parsed", detail: `${scan.errors.length} file(s) not fully parsed: ${examples(scan.errors.map(e => `${e.path} (${e.error})`))}` });
  }
  return out;
}

const RANK: Record<Severity, number> = { low: 1, medium: 2, high: 3, critical: 4 };

export type Level = Severity | "none";
/**
 * `failOn` is for the scan's own findings, AIVirusDB records and malicious-package reports. `external` is for public
 * advisories that AIVirusDB passes on without having reviewed them; they only count when the user asks for it.
 */
export interface Thresholds { failOn: Level; external: Level }

/** A public vulnerability advisory that AIVirusDB has not reviewed. The API marks these; a malicious-package report never is one. */
export const isExternal = (m: Match): boolean =>
  m.reviewed === false && m.source === "osv.dev" && ![m.id, ...m.advisory_ids].some(id => /^MAL-/i.test(id));

/** True when this match alone fails the run. Without a known severity it counts as high. */
export function matchFails(m: Match, { failOn, external }: Thresholds): boolean {
  const level = isExternal(m) ? external : failOn;
  return level !== "none" && (m.severity && Object.hasOwn(RANK, m.severity) ? RANK[m.severity as Severity] : RANK.high) >= RANK[level];
}

/** True when any finding (or affected package) is at or above its threshold. */
export function exceedsThreshold(scan: ProjectScan, thresholds: Thresholds): boolean {
  const { failOn } = thresholds;
  return (failOn !== "none" && scan.reports.some(r => r.findings.some(f => RANK[f.severity] >= RANK[failOn])))
    || affectedPackages(scan).some(p => p.matches.some(m => matchFails(m, thresholds)));
}

const affectedPackages = (scan: ProjectScan) =>
  scan.advisories.status === "checked" ? scan.advisories.result.packages.filter(p => p.verdict === "affected") : [];

/** Affected packages of which the API could not say whether they are reported as malicious. Without another match these would be `unknown`. */
function undecidedPackages(scan: ProjectScan): string[] {
  const unavailable = scan.advisories.status === "checked" && scan.advisories.result.malicious_list_unavailable;
  return affectedPackages(scan).filter(p => unavailable || p.unconfirmed_reports?.length)
    .map(p => `${p.package.name}${p.package.version ? `@${p.package.version}` : ""}${p.unconfirmed_reports ? ` (${p.unconfirmed_reports.map(r => r.id).join(" ")})` : ""}`);
}

/** Shown whenever a malicious-package check of an affected package was left open; null otherwise. */
export function undecidedNote(scan: ProjectScan): string | null {
  const names = undecidedPackages(scan);
  return names.length ? `could not decide whether these affected package(s) are reported as malicious: ${examples(names)}` : null;
}

/** Says that some external advisories did not count; null when there are none. */
export function externalNote(scan: ProjectScan, thresholds: Thresholds): string | null {
  const n = affectedPackages(scan).filter(p => p.matches.some(m => isExternal(m) && !matchFails(m, thresholds))).length;
  if (!n) return null;
  return `${n} package(s) have public advisories that AIVirusDB has not reviewed and that do not fail the run. `
    + (thresholds.external === "none" ? "Use --fail-on-external <level> to make them count" : `The level for them is ${thresholds.external}`);
}

/** What to add below a match: who stands behind it, and the versions its source names as fixed. */
export const matchNotes = (m: Match): string[] => [
  ...(isExternal(m) ? [`External advisory${m.source ? ` from ${m.source}` : ""}, ${m.severity ?? "unknown"} severity, not reviewed by AIVirusDB`] : []),
  ...(m.fixed_versions?.length ? [`Named as fixed: ${m.fixed_versions.join("; ")}`] : []),
];
export const omittedMatches = (p: { omitted_matches?: number }): string | null =>
  (p.omitted_matches ? `${p.omitted_matches} more advisories for this version are not listed.` : null);
