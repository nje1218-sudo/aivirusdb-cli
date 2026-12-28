/**
 * GitHub Actions output: workflow-command annotations (shown inline on the PR
 * diff) and a Markdown job summary.
 */
import { actionLines, actionsHeading, omittedNote, orderedActions, sources, versionList } from "./actions.js";
import { isLockfile } from "./discover.js";
import { isSettingsFile } from "./lockfiles/registry.js";
import { lockfileLine, lookupWarning } from "./format.js";
import { elsewhereNote, externalNote, isExternal, matchFails, matchNotes, nothingChecked, omittedMatches, serversNote, undecidedNote, type ProjectScan, type Thresholds } from "./scan.js";
import { oneLine, visible } from "./text.js";
import type { Severity } from "./engine/index.js";

// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands
function escapeData(value: string): string {
  return visible(value).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function escapeProperty(value: string): string {
  return escapeData(value).replace(/:/g, "%3A").replace(/,/g, "%2C");
}

const LEVEL: Record<Severity, "error" | "warning" | "notice"> = {
  critical: "error", high: "error", medium: "warning", low: "notice",
};

/** One workflow command per finding. File paths are relative to the scanned root. */
export function annotations(scan: ProjectScan, thresholds: Thresholds, pathPrefix = ""): string[] {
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
      for (const [i, m] of p.matches.entries()) {
        const title = `title=${escapeProperty(`${m.advisory_ids[0] ?? m.id} ${p.package.name}@${p.package.version ?? "?"}`)}`;
        // The steps are about the package, so they go with its first advisory only.
        const message = escapeData([m.title ?? "Known advisory", ...(m.evidence_url ? [m.evidence_url] : []), ...matchNotes(m),
          ...(i === 0 ? [omittedMatches(p) ?? [], actionLines(p)].flat() : [])].join("\n"));
        for (const place of places.length ? places : [undefined]) {
          const props = place ? [`file=${escapeProperty(pathPrefix + place.path)}`, ...(place.line ? [`line=${place.line}`] : []), title] : [title];
          out.push(`::${isExternal(m) && !matchFails(m, thresholds) ? "warning" : "error"} ${props.join(",")}::${message}`);
        }
      }
    }
  }
  const warning = lookupWarning(scan);
  if (warning) out.push(`::warning title=AIVirusDB advisory lookup incomplete::${escapeData(warning)}`);
  const nothing = nothingChecked(scan);
  if (nothing) out.push(`::warning title=AIVirusDB dependencies not checked::${escapeData(nothing)}`);
  const undecided = undecidedNote(scan);
  if (undecided) out.push(`::warning title=AIVirusDB malicious-package check incomplete::${escapeData(undecided)}`);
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
    .filter(x => isLockfile(x.path) || isSettingsFile(x.path.slice(x.path.lastIndexOf("/") + 1)) || UNREAD_REASONS.has(x.why));
}

function cell(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/** Untrusted text as plain Markdown text in a table cell. */
const plain = (value: string): string => oneLine(value).replace(/[\\`*_[\]<>|~#&!]/g, c => `&#${c.charCodeAt(0)};`).replace(/@/g, "&#64;").replace(/:\/\//g, "&#58;//");

/** Untrusted text as inline code: a backtick would end the code span. */
function code(value: string): string {
  return `\`${oneLine(value).replace(/`/g, "'")}\``;
}

const MAX_STEP_PACKAGES = 50;
const VERDICT_ORDER = { affected: 0, unknown: 1, not_known_affected: 2 };

/** The API's suggested steps per package, affected packages first. */
function stepsMarkdown(scan: ProjectScan): string[] {
  if (scan.advisories.status !== "checked") return [];
  const packages = scan.advisories.result.packages.filter(p => p.actions?.length || p.actions_omitted)
    .sort((a, b) => VERDICT_ORDER[a.verdict] - VERDICT_ORDER[b.verdict]);
  if (!packages.length) return [];
  const lines = ["### What to do", ""];
  for (const p of packages.slice(0, MAX_STEP_PACKAGES)) {
    const name = `${p.package.name}${p.package.version ? `@${p.package.version}` : ""}`;
    lines.push(`**${code(name)}** · ${p.verdict.replace(/_/g, " ")} · ${actionsHeading(p) ?? omittedNote(p)}`, "");
    orderedActions(p).forEach((a, i) => {
      const versions = versionList(a), { shown, more } = sources(a);
      const links = shown.map(b => `[${b.id.replace(/_/g, "\\_")}](${b.url})`).join(", ");
      lines.push(`${i + 1}. ${code(a.text)}${versions ? `<br>${code(versions)}` : ""}${links ? `<br>Source: ${links}${more ? ` and ${more} more` : ""}` : ""}`);
    });
    lines.push("");
    if (p.actions?.length && p.actions_omitted) lines.push(`${omittedNote(p)}`, "");
  }
  if (packages.length > MAX_STEP_PACKAGES) lines.push(`Steps for ${packages.length - MAX_STEP_PACKAGES} more package(s) are not shown here.`, "");
  return lines;
}

export function summaryMarkdown(scan: ProjectScan, failed: boolean, thresholds: Thresholds, strict = false): string {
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
        const id = plain(m.advisory_ids[0] ?? m.id), link = m.evidence_url ? `[${id}](${m.evidence_url})` : id;
        rows.push(`| ${m.severity ?? (isExternal(m) ? "unknown" : "high")} | ${link} | ${[m.title ?? "Known advisory", ...matchNotes(m)].map(plain).join("<br>")} | ${cell(where)} |`);
      }
      const more = omittedMatches(p);
      if (more) rows.push(`| | | ${plain(more)} | ${cell(where)} |`);
    }
  }
  const files = scan.reports.filter(r => r.target_kind !== "permission_set").length;
  const warning = lookupWarning(scan), nothing = nothingChecked(scan), elsewhere = elsewhereNote(scan), external = externalNote(scan, thresholds), undecided = undecidedNote(scan), unread = unreadLockfiles(scan);
  // With --lockfiles, a check mark means that the dependencies were looked up.
  const partial = scan.mcp_elsewhere.length > 0 || !!scan.lockfiles && (!!nothing || !!elsewhere || unread.length > 0 || scan.lockfiles.includes_not_read > 0 || scan.lookup.not_checked > 0);
  const lines = [
    `## AIVirusDB scan ${failed ? "❌" : warning || partial || external || undecided ? "⚠️" : "✅"}`,
    "",
    `Rules \`${scan.rules_version}\` · ${files} file(s) checked · fail on \`${thresholds.failOn}\` · external advisories \`${thresholds.external}\``,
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
  if (undecided) lines.push(`> **Warning:** ${code(undecided)}`, "");
  if (external) lines.push(`> **Note:** ${code(external)}`, "");
  const servers = serversNote(scan);
  if (servers) lines.push(`${servers}.`, "");
  for (const { path, why } of unread) lines.push(`> **Warning:** ${code(path)} was not fully checked: ${code(why)}`, "");
  if (rows.length) lines.push("| Severity | Rule | Finding | Where |", "|---|---|---|---|", ...rows, "");
  else lines.push("No known issues found. This means no rule or advisory matched; it is not a guarantee of safety.", "");
  lines.push(...stepsMarkdown(scan));
  if (scan.advisories.status === "skipped" && scan.advisories.reason === "no_api_key") {
    lines.push("Known-advisory lookup was skipped. Set an `api-key` to check packages against known advisories.", "");
  }
  return lines.join("\n");
}
