/** Shared pieces of the lockfile parsers. Lockfile contents are untrusted input. */

export type LockEcosystem = "npm" | "pypi";

/** Thrown when a file cannot be read as its format. The code never contains file contents. */
export class LockfileError extends Error {
  constructor(public readonly code: string, public readonly line?: number) {
    super(line ? `${code} (line ${line})` : code);
  }
}

export interface LockPackage {
  ecosystem: LockEcosystem;
  name: string;
  /** Exact version; undefined when the file does not pin one. */
  version?: string;
  /** true/false when the format says whether the project depends on it directly. */
  direct?: boolean;
  line?: number;
}

const NPM_NAME = /^(?:@[\w.~-]+\/)?[\w.~!'()*-]+$/;
const NPM_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+|[A-Za-z][0-9A-Za-z.-]*)?(?:\+[0-9A-Za-z.-]*)?$/;
const PYPI_NAME = /^[A-Za-z0-9][\w.-]*$/;
const PYPI_VERSION = /^[0-9A-Za-z][\w.!+-]*$/;

/**
 * The version an installer reads from this spelling: npm ignores `+build` and leading zeros (`1.0.01+x` is
 * 1.0.1), and PyPI ignores a `v`, leading zeros and zeros at the end (`v1.0.0.0.0` is 1.0.0). Other spellings are returned as they are.
 */
export function plainVersion(ecosystem: string, version: string): string {
  const v = version.trim();
  if (ecosystem === "npm") {
    const m = v.length <= 128 ? /^[v=]?0*(\d+)\.0*(\d+)\.0*(\d+)(?:-([0-9A-Za-z.-]+)|([A-Za-z][0-9A-Za-z.-]*))?(?:\+[0-9A-Za-z.-]*)?$/.exec(v) : null;
    const pre = m?.[4] ?? m?.[5];
    return m ? `${m[1]}.${m[2]}.${m[3]}${pre ? `-${pre}` : ""}` : v;
  }
  if (ecosystem === "pypi" && v.length <= 128) {
    const m = /^v?(\d+(?:\.\d+)*)(.*)$/i.exec(v);
    if (!m) return v;
    const parts = m[1]!.split(".").map(p => p.replace(/^0+(?=\d)/, ""));
    if (!m[2]) while (parts.length > 3 && parts[parts.length - 1] === "0") parts.pop();
    return parts.join(".") + m[2]!;
  }
  return v;
}

/** What one lockfile contained. Names of left-out packages stay in `leftOut`, which is only ever counted. */
export class Collected {
  readonly packages: LockPackage[] = [];
  readonly leftOut = new Set<string>();
  /** The part of `leftOut` that is in the project itself: workspaces, links and local paths. */
  readonly local = new Set<string>();
  /** Why the file does not say everything that gets installed. */
  note?: string;
  private problems = 0;
  private firstProblem?: number;

  add(pkg: LockPackage): void {
    const [name, version] = pkg.ecosystem === "npm" ? [NPM_NAME, NPM_VERSION] : [PYPI_NAME, PYPI_VERSION];
    if (pkg.name.length > 214 || !name.test(pkg.name)
      || (pkg.version !== undefined && (pkg.version.length > 128 || !version.test(pkg.version)))) this.problem(pkg.line);
    else this.packages.push(pkg);
  }

  /** Not from the public registry: count it, never send it. */
  leaveOut(ecosystem: LockEcosystem, name: string, version = "", local = false): void {
    const key = `${ecosystem}|${name}|${version}`;
    this.leftOut.add(key);
    if (local) this.local.add(key);
  }

  /** An entry that could not be understood. The rest of the file is still used. */
  problem(line?: number): void {
    if (this.problems++ === 0) this.firstProblem = line;
  }

  get error(): string | undefined {
    if (this.problems === 0) return undefined;
    return `${this.problems} unreadable entr${this.problems === 1 ? "y" : "ies"}${this.firstProblem ? ` (first at line ${this.firstProblem})` : ""}`;
  }
}

function hostOf(url: string): string | undefined {
  // Installers disagree about addresses with a user name, a backslash or an encoded host, so those are not public.
  if (!/^https?:\/\/[a-z0-9.-]+(?::\d+)?(?:[/?#]|$)/i.test(url) || /[\\\s]/.test(url)) return undefined;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.host.replace(/\.(?=$|:)/, "") : undefined;
  } catch { return undefined; }
}
const NPM_HOSTS = new Set(["registry.npmjs.org", "registry.yarnpkg.com"]);
const PYPI_HOSTS = new Set(["pypi.org", "files.pythonhosted.org"]);

export const isPublicNpm = (url: string): boolean => NPM_HOSTS.has(hostOf(url) ?? "");
export const isPublicPypi = (url: string): boolean => PYPI_HOSTS.has(hostOf(url) ?? "");
export const hasScheme = (s: string): boolean => /^[a-z][a-z0-9+.-]*:/i.test(s);

/** Whether the project's registry settings send this npm package to the public registry. */
export type NpmDefault = (name: string) => boolean;

/** Split `name@rest` / `@scope/name@rest`. */
export function splitAt(spec: string): { name: string; rest: string } {
  const at = spec.indexOf("@", 1);
  return at < 0 ? { name: spec, rest: "" } : { name: spec.slice(0, at), rest: spec.slice(at + 1) };
}

/** Name and version that a public registry tarball URL really points at. */
function tarballIdentity(url: string): { name: string; version: string } | undefined {
  try {
    const [path = "", file = ""] = decodeURIComponent(new URL(url).pathname).slice(1).split("/-/");
    const base = `${path.split("/").pop()}-`;
    return file.startsWith(base) && file.endsWith(".tgz") ? { name: path, version: file.slice(base.length, -4) } : undefined;
  } catch { return undefined; }
}

/**
 * Add an npm package that resolves to a public tarball. When the URL names a
 * different package or version than the entry claims, both are checked: the
 * URL is what gets installed. A URL that does not show which package it is
 * counts as a problem.
 */
export function addNpm(out: Collected, pkg: Omit<LockPackage, "ecosystem">, resolved?: string): void {
  out.add({ ecosystem: "npm", ...pkg });
  const real = resolved ? tarballIdentity(resolved) : undefined;
  if (resolved && !real) out.problem(pkg.line);
  if (real && (real.name !== pkg.name || real.version !== pkg.version)) out.add({ ecosystem: "npm", ...pkg, ...real });
}

export type Json = Record<string, unknown>;
export const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
export const text = (v: unknown): string | undefined => typeof v === "string" && v !== "" ? v : undefined;

export function parseJson(content: string): Json {
  let data: unknown;
  try { data = JSON.parse(content); } catch { throw new LockfileError("lockfile_not_json"); }
  if (!isObject(data)) throw new LockfileError("lockfile_shape_invalid");
  return data;
}

/** Line of each `"key": {` in a formatted JSON file; keys that occur more than once are left out. */
export function jsonKeyLines(content: string): Map<string, number> {
  const lines = new Map<string, number>(), repeated = new Set<string>();
  let no = 0;
  for (const raw of content.split("\n")) {
    no++;
    const line = raw.trim();
    if (!line.startsWith('"')) continue;
    const end = line.indexOf('": {');
    if (end < 0) continue;
    const key = line.slice(1, end);
    if (lines.has(key)) repeated.add(key); else lines.set(key, no);
  }
  for (const key of repeated) lines.delete(key);
  return lines;
}

/** Index of the quote that closes the string opened at `open`, or -1. With `oneLine`, a newline ends the search. */
export function closingQuote(s: string, open: number, escapes: boolean, oneLine = false): number {
  const quote = s[open];
  for (let i = open + 1; i < s.length; i++) {
    if (oneLine && s[i] === "\n") return -1;
    if (escapes && s[i] === "\\") i++;
    else if (s[i] === quote) return i;
  }
  return -1;
}
