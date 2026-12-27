/**
 * GitHub Actions output: workflow-command annotations (shown inline on the PR
 * diff) and a Markdown job summary.
 */
import { isLockfile } from "./discover.js";
import { lockfileLine, lookupWarning } from "./format.js";
import { elsewhereNote, nothingChecked, type ProjectScan } from "./scan.js";
import type { Severity } from "./engine/index.js";

// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands
function escapeData(value: string): string {
  return value.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, " ").replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function escapeProperty(value: string): string {
  return escapeData(value).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

const LEVEL: Record<Severity, "error" | "warning" | "notice"> = {
  critical: "error", high: "error", medium: "warning", low: "notice",
};

/** One workflow command per finding. File paths are relative to the scanned root. */
export function annotations(scan: ProjectScan, pathPrefix = ""): string[] {
  const out: string[] = [];
  for (const report of scan.reports) {
    for (const f of report.findings) {
      const props: string[] = [`title=${escapeProperty(`${f.rule_id} ${f.title}`)}`];
      if (report.target_kind !== "permission_set") {
        const file = f.location.split("#")[0] ?? f.location;
        props.unshift(`file=${escapeProperty(pathPrefix + file)}`);
        if (f.line) props.splice(1, 0, `line=${f.line}`);
      }
      const message = f.excerpt ? `${f.detail}\n> ${f.excerpt}` : f.detail;
      out.push(`::${LEVEL[f.severity]} ${props.join(",")}::${escapeData(message)}`);
    }
  }
  if (scan.advisories.status === "checked") {
    for (const p of scan.advisories.result.packages) {
      if (p.verdict !== "affected") continue;
      const places = p.locations ?? [];
      for (const m of p.matches) {
        const title = `title=${escapeProperty(`${m.advisory_ids[0] ?? m.id} ${p.package.name}@${p.package.version ?? "?"}`)}`;
        const message = escapeData(`${m.title ?? "Known advisory"}${m.evidence_url ? `\n${m.evidence_url}` : ""}`);
        for (const place of places.length ? places : [undefined]) {
          const props = place ? [`file=${escapeProperty(pathPrefix + place.path)}`, ...(place.line ? [`line=${place.line}`] : []), title] : [title];
          out.push(`::error ${props.join(",")}::${message}`);
        }
      }
    }
  }
  const warning = lookupWarning(scan);
  if (warning) out.push(`::warning title=AIVirusDB advisory lookup incomplete::${escapeData(warning)}`);
  const nothing = nothingChecked(scan);
  if (nothing) out.push(`::warning title=AIVirusDB dependencies not checked::${escapeData(nothing)}`);
  for (const { path, why } of unreadLockfiles(scan)) {
    out.push(`::warning file=${escapeProperty(pathPrefix + path)},title=AIVirusDB lockfile not fully checked::${escapeData(`${why}. Packages that could not be read were not checked.`)}`);
  }
  return out;
}

/** One error per reason, for a run that fails because of --strict. */
export function strictAnnotations(scan: ProjectScan): string[] {
  return scan.incomplete.map(i => `::error title=AIVirusDB check incomplete (strict)::${escapeData(i.detail)}`);
}

const UNREAD_REASONS = new Set(["format_not_supported", "symlink_not_followed", "too_many_lockfiles", "folder_too_deep", "folder_unreadable"]);

function unreadLockfiles(scan: ProjectScan): { path: string; why: string }[] {
  if (!scan.lockfiles) return [];
  return [...scan.errors.map(e => ({ path: e.path, why: e.error })), ...scan.skipped.map(s => ({ path: s.path, why: s.reason }))]
    .filter(x => isLockfile(x.path) || UNREAD_REASONS.has(x.why));
}

function cell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/** Untrusted text as inline code: a backtick would end the code span. */
function code(value: string): string {
  return `\`${value.replace(/[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g, " ").replace(/`/g, "'")}\``;
}

export function summaryMarkdown(scan: ProjectScan, failed: boolean, failOn: string, strict = false): string {
  const rows: string[] = [];
  for (const report of scan.reports) {
    for (const f of report.findings) {
      const where = f.line ? `${f.location}:${f.line}` : f.location;
      rows.push(`| ${f.severity} | \`${f.rule_id}\` | ${cell(f.title)} | ${cell(code(where))} |`);
    }
  }
  if (scan.advisories.status === "checked") {
    for (const p of scan.advisories.result.packages.filter(x => x.verdict === "affected")) {
      const places = (p.locations ?? []).map(l => code(l.line ? `${l.path}:${l.line}` : l.path)).join(", ");
      const where = `${code(`${p.package.name}@${p.package.version ?? "?"}`)}${places ? ` in ${places}` : ""}`;
      for (const m of p.matches) {
        const link = m.evidence_url ? `[${cell(m.advisory_ids[0] ?? m.id)}](${m.evidence_url})` : cell(m.advisory_ids[0] ?? m.id);
        rows.push(`| ${m.severity ?? "high"} | ${link} | ${cell(m.title ?? "Known advisory")} | ${cell(where)} |`);
      }
    }
  }
  const files = scan.reports.filter(r => r.target_kind !== "permission_set").length;
  const warning = lookupWarning(scan), nothing = nothingChecked(scan), elsewhere = elsewhereNote(scan), unread = unreadLockfiles(scan);
  // With --lockfiles, a check mark means that the dependencies were looked up.
  const partial = !!scan.lockfiles && (!!nothing || !!elsewhere || unread.length > 0 || scan.lockfiles.includes_not_read > 0 || scan.lookup.not_checked > 0);
  const lines = [
    `## AIVirusDB scan ${failed ? "❌" : warning || partial ? "⚠️" : "✅"}`,
    "",
    `Rules \`${scan.rules_version}\` · ${files} file(s) checked · fail on \`${failOn}\``,
    "",
  ];
  const locks = lockfileLine(scan);
  if (locks) lines.push(locks, "");
  if (strict && scan.incomplete.length) {
    lines.push("**Failed by `strict`: the check is incomplete.**", "", ...scan.incomplete.map(i => `- ${code(i.detail)}`), "");
  }
  if (warning) lines.push(`> **Warning:** ${code(warning)}`, "");
  if (nothing) lines.push(`> **Warning:** ${code(nothing)}`, "");
  if (elsewhere) lines.push(`> **Note:** ${code(elsewhere)}`, "");
  for (const { path, why } of unread) lines.push(`> **Warning:** ${code(path)} was not fully checked: ${code(why)}`, "");
  if (rows.length) lines.push("| Severity | Rule | Finding | Where |", "|---|---|---|---|", ...rows, "");
  else lines.push("No known issues found. This means no rule or advisory matched; it is not a guarantee of safety.", "");
  if (scan.advisories.status === "skipped" && scan.advisories.reason === "no_api_key") {
    lines.push("Known-advisory lookup was skipped. Set an `api-key` to check packages against known advisories.", "");
  }
  return lines.join("\n");
}
