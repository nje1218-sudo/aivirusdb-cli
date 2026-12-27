/** requirements*.txt, poetry.lock, uv.lock and Pipfile.lock. */
import { Collected, hasScheme, isObject, isPublicPypi, jsonKeyLines, LockfileError, parseJson, text } from "./common.js";
import { parseToml, type TomlTable } from "./toml.js";

export interface Requirements {
  collected: Collected;
  /** The file names an index or link source other than PyPI, or might, so no package in it can be tied to PyPI. */
  otherIndex: boolean;
  /** `-r` and `-c` targets as written. */
  includes: string[];
}

/** The exact version in a specifier such as `==1.2.3` or `(>=1,==1.2.3)`. */
function exactPin(specifier: string): string | undefined {
  for (const part of specifier.replace(/[()]/g, "").split(",")) {
    const m = /^={2,3}\s*([^\s=*]+)$/.exec(part.trim());
    if (m) return m[1];
  }
  return undefined;
}

/** Text before a ` #` comment. */
function withoutComment(line: string): string {
  for (let i = line.indexOf("#"); i >= 0; i = line.indexOf("#", i + 1)) {
    if (i === 0 || line[i - 1] === " " || line[i - 1] === "\t") return line.slice(0, i);
  }
  return line;
}

type OptionKind = "index" | "no_index" | "links" | "include" | "constraint" | "editable" | "value" | "flag";
/** Options pip accepts in a requirements file. `value` and `flag` do not change where packages come from. */
const OPTIONS: Record<string, OptionKind> = {
  "-i": "index", "--index-url": "index", "--pypi-url": "index", "--extra-index-url": "index", "--no-index": "no_index",
  "-f": "links", "--find-links": "links", "-r": "include", "--requirement": "include",
  "-c": "constraint", "--constraint": "constraint", "-e": "editable", "--editable": "editable",
  "--no-binary": "value", "--only-binary": "value", "--trusted-host": "value", "--use-feature": "value", "--hash": "value",
  "-C": "value", "--config-settings": "value", "--config-setting": "value", "--global-option": "value", "--install-option": "value",
  "--all-releases": "value", "--only-final": "value", "--uploaded-prior-to": "value",
  "--prefer-binary": "flag", "--require-hashes": "flag", "--pre": "flag",
};
function trimBackslashes(s: string): string {
  let start = 0, end = s.length;
  while (start < end && s[start] === "\\") start++;
  while (end > start && s[end - 1] === "\\") end--;
  return s.slice(start, end);
}

/** Name and version of a file on PyPI's own file host, which a requirement can name by URL. */
function pypiFile(requirement: string): { name: string; version: string } | undefined {
  const text = requirement.split(/\s;/)[0]!, url = (/^[^:/]*@/.test(text) ? text.slice(text.indexOf("@") + 1) : text).trim();
  if (!isPublicPypi(url)) return undefined;
  try {
    const file = decodeURIComponent(new URL(url).pathname).split("/").pop()!;
    const m = /^([^-]+)-([^-]+)(?:-[^-]+)?-[^-]+-[^-]+-[^-]+\.whl$/.exec(file) ?? /^(.+)-([^-]+)\.(?:tar\.gz|tar\.bz2|zip|tgz)$/.exec(file);
    return m ? { name: m[1]!, version: m[2]! } : undefined;
  } catch { return undefined; }
}

const LONG_OPTIONS = Object.keys(OPTIONS).filter(o => o.startsWith("--"));

/** Like pip, accept a long option cut short as long as it can only mean one thing. */
function optionKind(option: string): OptionKind | undefined {
  if (Object.hasOwn(OPTIONS, option)) return OPTIONS[option];
  if (!/^--[a-z]/.test(option)) return undefined;
  const kinds = new Set(LONG_OPTIONS.filter(o => o.startsWith(option)).map(o => OPTIONS[o]));
  return kinds.size === 1 ? [...kinds][0] : undefined;
}

/** Split like a shell. A backslash that does not escape a space, quote or backslash is kept, as in a Windows path. */
function words(s: string): string[] | undefined {
  const out: string[] = [];
  let word: string | undefined, quote = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "\\" && quote !== "'" && /[\s"'\\]/.test(s[i + 1] ?? "")) word = (word ?? "") + s[++i]!;
    else if (quote) { if (c === quote) quote = ""; else word += c; }
    else if (c === '"' || c === "'") { quote = c; word ??= ""; }
    else if (/\s/.test(c)) { if (word !== undefined) out.push(word); word = undefined; }
    else word = (word ?? "") + c;
  }
  if (quote) return undefined;
  if (word !== undefined) out.push(word);
  return out;
}

/** Every option on a line with its value, or undefined when any part of it is not understood. */
function parseOptions(s: string): { kind: OptionKind; value: string }[] | undefined {
  const out: { kind: OptionKind; value: string }[] = [];
  const list = words(s);
  for (let i = 0; list && i < list.length; i++) {
    const word = list[i]!, equals = word.indexOf("=");
    const long = word.startsWith("--"), cut = long ? (equals < 0 ? word.length : equals) : 2;
    const kind = optionKind(word.slice(0, cut));
    if (!kind) return undefined;
    const attached = cut < word.length ? word.slice(long ? cut + 1 : cut) : undefined;
    if (kind === "flag" || kind === "no_index") {
      if (attached !== undefined) return undefined;
      out.push({ kind, value: "" });
      continue;
    }
    const value = attached ?? list[++i];
    if (value === undefined) return undefined;
    out.push({ kind, value });
  }
  return list && out;
}

export function parseRequirements(content: string): Requirements {
  const collected = new Collected();
  const includes: Requirements["includes"] = [];
  let otherIndex = false;
  const lines = content.split(/\r\n|[\n\r\v\f\x1c-\x1e\x85\u2028\u2029]/); // where Python ends a line
  for (let i = 0; i < lines.length; i++) {
    const no = i + 1;
    const parts = [lines[i]!];
    const comment = (s: string) => s.trimStart().startsWith("#");
    while (parts[parts.length - 1]!.endsWith("\\") && !comment(parts[parts.length - 1]!) && i + 1 < lines.length) {
      const next = lines[++i]!;
      parts.push(comment(next) ? ` ${next}` : next);
    }
    // Like pip, drop every backslash at the ends of a continued line.
    const joined = parts.length === 1 && !parts[0]!.endsWith("\\") ? parts[0]! : parts.map(p => comment(p) ? p : trimBackslashes(p)).join("");
    const line = withoutComment(joined).trim();
    if (line === "") continue;

    // A requirement, options, or a requirement followed by options.
    const cut = line.startsWith("-") ? 0 : line.search(/\s-/);
    const requirement = cut < 0 ? line : line.slice(0, cut).trimEnd();
    const options = cut < 0 ? [] : parseOptions(line.slice(cut));
    if (!options) { // it might name another index, so nothing in this file can be tied to PyPI
      collected.problem(no);
      otherIndex = true;
    }
    for (const { kind, value } of options ?? []) {
      if (kind === "index") otherIndex ||= !isPublicPypi(value);
      else if (kind === "links" || kind === "no_index") otherIndex = true;
      else if (kind === "include" || kind === "constraint") includes.push(value);
      else if (kind === "editable") collected.leaveOut("pypi", value, "", !hasScheme(value));
    }
    if (requirement === "") continue;

    const m = /^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([\s\S]*)$/.exec(requirement);
    const after = m?.[2] ?? "";
    if (after.startsWith("@") || /^[^;\s]*[/\\]/.test(requirement) || hasScheme(requirement) || /^\S+\.(?:whl|zip|tar\.gz|tgz)(?:\s|$)/i.test(requirement)) {
      const file = pypiFile(requirement);
      if (file) collected.add({ ecosystem: "pypi", ...file, direct: true, line: no });
      else collected.leaveOut("pypi", requirement, "", !after.startsWith("@") && !hasScheme(requirement)); // a URL, a VCS address or a local path
      continue;
    }
    const specifier = after.split(";")[0]!.trim();
    if (!m || !/^(?:\(?\s*(?:[=<>!~]).*)?$/.test(specifier)) { collected.problem(no); continue; }
    collected.add({ ecosystem: "pypi", name: m[1]!, version: exactPin(specifier), direct: true, line: no });
  }
  return { collected, otherIndex, includes };
}

const plainName = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-");

/** Add a package that is installed from one address: when the file there has another name or version, both are checked. */
function addFile(out: Collected, pkg: { name: string; version?: string; direct?: boolean; line?: number }, url: string): void {
  if (!isPublicPypi(url)) { out.leaveOut("pypi", pkg.name, pkg.version); return; }
  out.add({ ecosystem: "pypi", ...pkg });
  const file = pypiFile(url);
  if (file) out.add({ ecosystem: "pypi", ...pkg, ...file }); else out.problem(pkg.line);
}

export function parsePoetryLock(content: string): Collected {
  const out = new Collected();
  const root = parseToml(content);
  if (!root.has("package") && !root.table("metadata")) throw new LockfileError("lockfile_shape_invalid");
  for (const pkg of root.tables("package")) {
    const name = pkg.str("name"), version = pkg.str("version");
    if (!name || !version) { out.problem(pkg.line); continue; }
    // Poetry writes a source only for packages that do not come from PyPI.
    const source = pkg.table("source"), type = source?.str("type"), url = source?.str("url") ?? "";
    if (type === "url") addFile(out, { name, version, line: pkg.line }, url);
    else if (!pkg.has("source") || ((type === "legacy" || type === undefined) && isPublicPypi(url))) out.add({ ecosystem: "pypi", name, version, line: pkg.line });
    else out.leaveOut("pypi", name, version, type === "directory" || type === "file");
  }
  return out;
}

export function parseUvLock(content: string): Collected {
  const out = new Collected();
  const root = parseToml(content);
  if (!root.str("version")) throw new LockfileError("lockfile_shape_invalid");
  const packages = root.tables("package");
  const isProject = (pkg: TomlTable) => { const s = pkg.table("source"); return !!s && (s.has("virtual") || s.has("editable")); };
  const direct = new Set<string>();
  for (const pkg of packages.filter(isProject)) {
    const groups = [pkg, pkg.table("optional-dependencies"), pkg.table("dev-dependencies")];
    for (const group of groups) {
      for (const [key] of group ?? []) {
        if (group === pkg && key !== "dependencies") continue;
        for (const dep of group!.tables(key)) direct.add(dep.str("name") ?? "");
      }
    }
  }
  for (const pkg of packages) {
    const name = pkg.str("name"), version = pkg.str("version"), source = pkg.table("source");
    if (!name || !source) { out.problem(pkg.line); continue; }
    const url = source.str("url"), found = { name, version, direct: direct.has(name), line: pkg.line };
    // The files are downloaded from the addresses listed here, whatever the registry is.
    const files = [...pkg.tables("wheels"), ...[pkg.table("sdist")].filter(t => t !== undefined)];
    if (url) addFile(out, found, url);
    else if (isPublicPypi(source.str("registry") ?? "") && files.every(f => isPublicPypi(f.str("url") ?? ""))) {
      out.add({ ecosystem: "pypi", ...found });
      // uv installs the listed file even when it belongs to another package.
      for (const f of files) {
        const file = pypiFile(f.str("url")!);
        if (!file) out.problem(pkg.line);
        else if (plainName(file.name) !== plainName(name)) out.add({ ecosystem: "pypi", ...found, ...file });
      }
    }
    else out.leaveOut("pypi", name, version, ["virtual", "editable", "directory", "path"].some(k => source.has(k)));
  }
  return out;
}

export function parsePipfileLock(content: string): Collected {
  const out = new Collected();
  const data = parseJson(content);
  if (!isObject(data._meta)) throw new LockfileError("lockfile_shape_invalid");
  const lines = jsonKeyLines(content);
  const sources = new Map<string, boolean>();
  for (const s of Array.isArray(data._meta.sources) ? data._meta.sources : []) {
    if (isObject(s)) sources.set(text(s.name) ?? "", isPublicPypi(text(s.url) ?? ""));
  }
  const allPublic = [...sources.values()].every(Boolean);
  for (const [group, deps] of Object.entries(data)) { // default, develop and custom categories
    if (group === "_meta") continue;
    if (!isObject(deps)) throw new LockfileError("lockfile_shape_invalid");
    for (const [name, entry] of Object.entries(deps)) {
      const line = lines.get(name);
      if (!isObject(entry)) { out.problem(line); continue; }
      const version = text(entry.version), index = text(entry.index);
      const elsewhere = ["git", "hg", "svn", "bzr", "path", "file", "ref", "editable"].some(k => Object.hasOwn(entry, k));
      // Without an index the package may come from any listed source.
      if (elsewhere || !(index ? sources.get(index) ?? allPublic : allPublic)) out.leaveOut("pypi", name, version);
      else out.add({ ecosystem: "pypi", name, version: version ? exactPin(version) : undefined, line });
    }
  }
  return out;
}
