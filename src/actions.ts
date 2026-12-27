/**
 * What the API suggests doing about one package: remove, upgrade, restrict or
 * verify, as steps that each name their source. Older API versions do not send
 * it, so everything here is optional. It never changes a verdict or an exit code,
 * and no steps does not mean that a package is safe.
 */

const RECOMMENDED = ["remove", "upgrade", "restrict", "verify"] as const;
export type RecommendedAction = typeof RECOMMENDED[number];

export interface Action {
  /** REMOVE, ROTATE_CREDENTIALS, DO_NOT_INSTALL_OR_UPGRADE, UPGRADE, RESTRICT, VERIFY; the API may add more. */
  code: string;
  text: string;
  versions?: string[];
  basis: { id: string; url: string }[];
}

export interface Handling {
  recommended_action?: RecommendedAction | null;
  actions?: Action[];
  /** Added by the CLI: steps left out because they could not be read or were too many. */
  actions_omitted?: number;
}

const MAX_ACTIONS = 10, MAX_VERSIONS = 20, MAX_SOURCES = 5, MAX_TEXT = 1000, MAX_VERSION = 200, MAX_URL = 500;
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;
export const safeUrl = (v: unknown): v is string => typeof v === "string" && v.length <= MAX_URL && /^https:\/\/[^\s()<>|`"'\\[\]]+$/.test(v);

const shorten = (s: string) => (s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT)}…` : s);

/** Keeps only steps that can be read. A malformed step is dropped, never the package's verdict. */
export function readHandling(raw: { recommended_action?: unknown; actions?: unknown }): Handling {
  const out: Handling = {};
  if (raw.recommended_action === null || RECOMMENDED.includes(raw.recommended_action as RecommendedAction)) {
    out.recommended_action = raw.recommended_action as RecommendedAction | null;
  }
  if (Array.isArray(raw.actions)) {
    const main = headingCode(out);
    const usable = raw.actions.filter(isObject)
      .filter(a => typeof a.code === "string" && /^[A-Z][A-Z0-9_]{0,39}$/.test(a.code) && typeof a.text === "string" && a.text.trim() !== "");
    // The limit must not cut off the step that the heading names.
    const kept = new Set([...usable.filter(a => a.code === main), ...usable.filter(a => a.code !== main)].slice(0, MAX_ACTIONS));
    if (kept.size < raw.actions.length) out.actions_omitted = raw.actions.length - kept.size;
    out.actions = usable.filter(a => kept.has(a)).map(a => {
        const versions = Array.isArray(a.versions) ? a.versions.filter((v): v is string => typeof v === "string" && v.trim() !== "" && v.length <= MAX_VERSION) : [];
        const basis = Array.isArray(a.basis) ? a.basis.filter(isObject).filter(b => typeof b.id === "string" && /^[\w.:-]{1,100}$/.test(b.id) && safeUrl(b.url)) : [];
        return {
          code: a.code as string, text: shorten(a.text as string), ...(versions.length ? { versions } : {}),
          basis: basis.map(b => ({ id: b.id as string, url: b.url as string })),
        };
      });
  }
  return out;
}

/** The code of the step to show first. Verifying never goes before a warning not to install, so it has none. */
const headingCode = (p: Handling) => p.recommended_action === "verify" ? undefined : p.recommended_action?.toUpperCase();

/** The steps to show: the one the heading names comes first, the rest keep the API's order. */
export function orderedActions(p: Handling): Action[] {
  const main = headingCode(p), all = p.actions ?? [];
  return [...all.filter(a => a.code === main), ...all.filter(a => a.code !== main)];
}

export const omittedNote = (p: Handling): string | null =>
  p.actions_omitted ? `${p.actions_omitted} more step(s) from AIVirusDB cannot be shown here.` : null;

/** e.g. "What to do (upgrade):"; null when the API gave no steps. */
export function actionsHeading(p: Handling): string | null {
  return p.actions?.length ? `What to do${p.recommended_action ? ` (${p.recommended_action})` : ""}:` : null;
}

/** Joined with semicolons, because one entry can be a range with a comma: `>= 0.9.0, <= 1.0.2`. */
const capped = (items: string[], max: number) => items.slice(0, max).join("; ") + (items.length > max ? `; and ${items.length - max} more` : "");

export const versionList = (a: Action): string | null => (a.versions?.length ? `Versions: ${capped(a.versions, MAX_VERSIONS)}` : null);

/** Sources shown for one step, and how many are not shown. */
export const sources = (a: Action) => ({ shown: a.basis.slice(0, MAX_SOURCES), more: Math.max(0, a.basis.length - MAX_SOURCES) });

/** Numbered steps as plain lines; empty when the API gave none. */
export function actionLines(p: Handling): string[] {
  const heading = actionsHeading(p), omitted = omittedNote(p);
  if (!heading) return omitted ? [omitted] : [];
  return [heading, ...orderedActions(p).flatMap((a, i) => {
    const { shown, more } = sources(a), versions = versionList(a);
    return [`${i + 1}. ${a.text}`, ...(versions ? [`   ${versions}`] : []),
      ...(shown.length ? [`   Source: ${shown.map(b => b.url).join(" ")}${more ? ` and ${more} more` : ""}`] : [])];
  }), ...(omitted ? [omitted] : [])];
}
