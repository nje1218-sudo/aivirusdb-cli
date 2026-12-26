/** requirements*.txt, poetry.lock, uv.lock and Pipfile.lock. */
import { Collected, hasScheme, isObject, isPublicPypi, jsonKeyLines, LockfileError, parseJson, text } from "./common.js";
import { parseToml, type TomlTable } from "./toml.js";

export interface Requirements {
  collected: Collected;
  /** The file names an index or link source other than PyPI, so no package in it can be tied to PyPI. */
  otherIndex: boolean;
  /** `-r` and `-c` targets as written. */
  includes: { path: string; constraint: boolean }[];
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

const VALUE_OPTIONS: Record<string, "index" | "links" | "include" | "constraint" | "editable"> = {
  "-i": "index", "--index-url": "index", "--pypi-url": "index", "--extra-index-url": "index",
  "-f": "links", "--find-links": "links", "-r": "include", "--requirement": "include",
  "-c": "constraint", "--constraint": "constraint", "-e": "editable", "--editable": "editable",
};

export function parseRequirements(content: string): Requirements {
  const collected = new Collected();
  const includes: Requirements["includes"] = [];
  let otherIndex = false;
  const lines = content.split(/\r\n?|\n/);
  for (let i = 0; i < lines.length; i++) {
    const no = i + 1;
    const parts = [lines[i]!];
    while (parts[parts.length - 1]!.endsWith("\\") && !parts[parts.length - 1]!.trimStart().startsWith("#") && i + 1 < lines.length) {
      parts.push(parts.pop()!.slice(0, -1), lines[++i]!);
    }
    const line = withoutComment(parts.join("")).trim();
    if (line === "") continue;

    if (line.startsWith("-")) {
      const [, option = "", rest = ""] = /^(--[a-z-]+|-[a-zA-Z])(.*)$/.exec(line) ?? [];
      const value = rest.trim().replace(/^=/, "").trim().replace(/^["']|["']$/g, "");
      const kind = Object.hasOwn(VALUE_OPTIONS, option) ? VALUE_OPTIONS[option] : undefined;
      if (kind === "index") otherIndex ||= !isPublicPypi(value);
      else if (kind === "links" || option === "--no-index") otherIndex = true;
      else if (kind === "include" || kind === "constraint") includes.push({ path: value, constraint: kind === "constraint" });
      else if (kind === "editable") collected.leaveOut("pypi", value);
      else if (!option) collected.problem(no);
      continue; // other options (--pre, --trusted-host, ...) do not name packages
    }

    const m = /^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([\s\S]*)$/.exec(line);
    const after = m?.[2] ?? "";
    if (after.startsWith("@") || /^[^;\s]*[/\\]/.test(line) || hasScheme(line) || /^\S+\.(?:whl|zip|tar\.gz|tgz)(?:\s|$)/i.test(line)) {
      collected.leaveOut("pypi", line); // a URL, a VCS address or a local path
      continue;
    }
    const specifier = after.split(";")[0]!.split(" --")[0]!.trim();
    if (!m || !/^(?:\(?\s*(?:[=<>!~]).*)?$/.test(specifier)) { collected.problem(no); continue; }
    collected.add({ ecosystem: "pypi", name: m[1]!, version: exactPin(specifier), direct: true, line: no });
  }
  return { collected, otherIndex, includes };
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
    if (!pkg.has("source") || ((type === "legacy" || type === undefined) && isPublicPypi(url))) out.add({ ecosystem: "pypi", name, version, line: pkg.line });
    else out.leaveOut("pypi", name, version);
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
    if (isPublicPypi(source.str("registry") ?? "")) out.add({ ecosystem: "pypi", name, version, direct: direct.has(name), line: pkg.line });
    else out.leaveOut("pypi", name, version);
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
