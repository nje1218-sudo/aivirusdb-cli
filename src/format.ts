/** Human-readable report. Machine output is the JSON from scanProject. */
import { actionLines } from "./actions.js";
import { elsewhereNote, externalNote, includesNotRead, isExternal, lookupProblem, matchNotes, nothingChecked, omittedMatches, serversNote, undecidedNote, type ProjectScan, type Thresholds } from "./scan.js";
import { oneLine } from "./text.js";

const ICON: Record<string, string> = { critical: "✖", high: "✖", medium: "!", low: "·" };

/** Shown when a lookup started but did not finish; null when it finished or no key is set. */
export function lookupWarning(scan: ProjectScan): string | null {
  const problem = lookupProblem(scan);
  if (!problem || problem === "no_api_key") return null;
  return `The advisory lookup did not complete (${problem}): ${scan.lookup.not_checked} of ${scan.lookup.packages} package(s) were not checked. `
    + "This result says nothing about those packages.";
}

/** Plain statement of why --strict fails the run. */
export function formatStrict(scan: ProjectScan): string[] {
  return ["Failed by --strict: the check is incomplete.", ...scan.incomplete.map(i => `  - ${i.detail}`)].map(oneLine);
}

/** e.g. "2 lockfile(s) read · 41 package(s) · 3 left out ..." */
export function lockfileLine(scan: ProjectScan): string | null {
  const l = scan.lockfiles;
  if (!l) return null;
  return `${l.files.length} lockfile(s) read · ${scan.lookup.packages} distinct package(s) to look up`
    + (l.left_out ? ` · ${l.left_out} left out and not sent (not from the public npm registry or PyPI)` : "")
    + (l.includes_not_read ? ` · ${includesNotRead(l.includes_not_read)}` : "");
}

export function formatText(scan: ProjectScan, thresholds: Thresholds): string {
  const lines: string[] = [];
  const files = scan.reports.filter(r => r.target_kind !== "permission_set");
  lines.push(`AIVirusDB scan · rules ${scan.rules_version} · ${files.length} file(s) checked`);
  const locks = lockfileLine(scan);
  if (locks) lines.push(locks);
  let total = 0;
  for (const report of scan.reports) {
    for (const f of report.findings) {
      total++;
      const where = f.line ? `${f.location}:${f.line}` : f.location;
      lines.push(`${ICON[f.severity] ?? "-"} ${f.severity.toUpperCase().padEnd(8)} ${f.rule_id.padEnd(11)} ${where}`);
      lines.push(`    ${f.title}`);
      if (f.excerpt) lines.push(`    > ${f.excerpt}`);
    }
  }
  const omitted = scan.reports.reduce((n, r) => n + (r.omitted_findings ?? 0), 0);
  if (omitted) { total += omitted; lines.push(`· ${omitted} more finding(s) of the same or lower severity are not listed`); }
  if (scan.advisories.status === "checked") {
    for (const p of scan.advisories.result.packages) {
      const name = `${p.package.name}${p.package.version ? `@${p.package.version}` : ""}`;
      const steps = actionLines(p).map(l => `    ${l}`);
      if (p.verdict === "affected") {
        total++;
        for (const m of p.matches) {
          lines.push(`${isExternal(m) ? "! EXTERNAL" : "✖ ADVISORY"} ${(m.advisory_ids[0] ?? m.id).padEnd(20)} ${name}`);
          for (const l of p.locations ?? []) lines.push(`    in ${l.path}${l.line ? `:${l.line}` : ""}`);
          if (m.title) lines.push(`    ${m.title}`);
          if (m.evidence_url) lines.push(`    ${m.evidence_url}`);
          for (const note of matchNotes(m)) lines.push(`    ${note}`);
        }
        const more = omittedMatches(p);
        if (more) lines.push(`    ${more}`);
        lines.push(...steps);
      } else if (p.verdict === "unknown") {
        lines.push(`? UNKNOWN  ${name} (${p.reason ?? "cannot_evaluate"})`, ...steps);
      } else if (steps.length) {
        // This version did not match, but for example other versions of the package are reported.
        lines.push(`· NOTE     ${name}`, ...steps);
      }
    }
    const usage = scan.advisories.result.usage;
    if (usage) lines.push(`Advisory lookups this month: ${usage.calls}/${usage.quota}`);
  } else if (scan.advisories.reason === "no_api_key") {
    lines.push(`Advisory lookup skipped: set AIVIRUSDB_API_KEY to check ${scan.lockfiles ? "" : "MCP "}packages against known advisories.`);
  }
  for (const e of scan.errors) lines.push(`! could not scan ${e.path}: ${e.error}`);
  for (const s of scan.skipped) lines.push(`· skipped ${s.path}: ${s.reason}`);
  const warning = lookupWarning(scan);
  if (warning) lines.push(`! WARNING: ${warning}`);
  const nothing = nothingChecked(scan);
  if (nothing) lines.push(`! WARNING: ${nothing}`);
  const undecided = undecidedNote(scan);
  if (undecided) lines.push(`! WARNING: ${undecided}`);
  const elsewhere = elsewhereNote(scan);
  if (elsewhere) lines.push(`! ${elsewhere}`);
  const servers = serversNote(scan);
  if (servers) lines.push(`· ${servers}`);
  const external = externalNote(scan, thresholds);
  if (external) lines.push(`· ${external}`);
  lines.push(total === 0
    ? "No known issues found. This means no rule or advisory matched; it is not a guarantee of safety."
    : `${total} issue(s) found.`);
  return lines.map(oneLine).join("\n");
}
