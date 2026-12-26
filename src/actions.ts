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

export interface Handling { recommended_action?: RecommendedAction | null; actions?: Action[] }

const MAX_ACTIONS = 10, MAX_VERSIONS = 20, MAX_SOURCES = 5, MAX_TEXT = 1000, MAX_VERSION = 200, MAX_URL = 500;
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null;
const safeUrl = (v: unknown): v is string => typeof v === "string" && v.length <= MAX_URL && /^https:\/\/[^\s()<>|`"'\\[\]]+$/.test(v);

const shorten = (s: string) => (s.length > MAX_TEXT ? `${s.slice(0, MAX_TEXT)}…` : s);

/** Keeps only steps that can be read. A malformed step is dropped, never the package's verdict. */
export function readHandling(raw: { recommended_action?: unknown; actions?: unknown }): Handling {
  const out: Handling = {};
  if (raw.recommended_action === null || RECOMMENDED.includes(raw.recommended_action as RecommendedAction)) {
    out.recommended_action = raw.recommended_action as RecommendedAction | null;
  }
  if (Array.isArray(raw.actions)) {
    out.actions = raw.actions.filter(isObject)
      .filter(a => typeof a.code === "string" && /^[A-Z_]{1,40}$/.test(a.code) && typeof a.text === "string" && a.text.trim() !== "")
      .slice(0, MAX_ACTIONS).map(a => {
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

/** The steps to show: the one the heading names comes first, the rest keep the API's order. */
export function orderedActions(p: Handling): Action[] {
  const main = p.recommended_action?.toUpperCase(), all = p.actions ?? [];
  return [...all.filter(a => a.code === main), ...all.filter(a => a.code !== main)];
}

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
  const heading = actionsHeading(p);
  if (!heading) return [];
  return [heading, ...orderedActions(p).flatMap((a, i) => {
    const { shown, more } = sources(a), versions = versionList(a);
    return [`${i + 1}. ${a.text}`, ...(versions ? [`   ${versions}`] : []),
      ...(shown.length ? [`   Source: ${shown.map(b => b.url).join(" ")}${more ? ` and ${more} more` : ""}`] : [])];
  })];
}
