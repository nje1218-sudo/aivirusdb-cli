/** yarn.lock: the classic (v1) format and the YAML format of Yarn 2 and later ("berry"). */
import { addNpm, closingQuote, Collected, hasScheme, isPublicNpm, LockfileError, splitAt, type NpmDefault } from "./common.js";
import { parseYaml, YamlMap } from "./yaml.js";

/** For a classic yarn.lock also what its entries are for, as written in package.json files, and what the entries depend on. */
interface Classic extends Collected { specs: Set<string>; dependencies: [string, string][] }
type YarnLock = Classic | Collected & { specs?: undefined };
const classic = (): Classic => Object.assign(new Collected(), { specs: new Set<string>(), dependencies: [] });

export function parseYarnLock(content: string, npmDefault: NpmDefault): YarnLock {
  if (content.trim() === "") return classic(); // an empty yarn.lock is how Yarn marks a project root
  return /^__metadata:/m.test(content) ? parseBerry(content, npmDefault) : parseClassic(content, npmDefault);
}

/** A quoted or bare token that must fill `raw` completely, read the way Yarn reads it. */
function token(raw: string, no: number): string {
  if (/^[^\s":,][^\s",]*$/.test(raw)) return raw;
  if (raw.startsWith('"')) {
    try {
      const value: unknown = JSON.parse(raw);
      if (typeof value === "string") return value;
    } catch { /* not one string */ }
  }
  throw new LockfileError("lockfile_yarn_invalid", no);
}

/** `"a@^1", "a@^2":` or `a@^1, a@^2:` */
function classicHeader(line: string, no: number): string[] {
  const out: string[] = [];
  let i = 0;
  for (;;) {
    let end = i;
    if (line[i] === '"') {
      end = closingQuote(line, i, true) + 1;
      if (end === 0) break;
    } else while (end < line.length && line[end] !== "," && line[end] !== ":") end++;
    out.push(token(line.slice(i, end), no));
    if (line.slice(end) === ":") return out;
    if (!line.startsWith(", ", end)) break;
    i = end + 2;
  }
  throw new LockfileError("lockfile_yarn_invalid", no);
}

/**
 * Accepts only the layout Yarn writes. Yarn itself also reads other spellings, such as quoted field names; those
 * are an error here, because a field that is overlooked can change what gets installed.
 */
function parseClassic(content: string, npmDefault: NpmDefault): YarnLock {
  const out = classic();
  let entry: { specs: string[]; line: number; fields: Map<string, string>; inList: boolean } | undefined;
  const finish = () => {
    if (!entry) return;
    const { specs, line, fields } = entry, version = fields.get("version"), resolved = fields.get("resolved");
    if (!version) throw new LockfileError("lockfile_yarn_invalid", line);
    const url = resolved && hasScheme(resolved) ? resolved : undefined;
    const seen = new Set<string>();
    for (const spec of specs) {
      out.specs.add(spec);
      let { name, rest } = splitAt(spec);
      if (rest.startsWith("npm:")) ({ name, rest } = splitAt(rest.slice(4)));
      // No URL (an offline mirror, for example): a range means the default registry, a path or URL does not.
      const ok = url ? isPublicNpm(url) : !rest.includes(":") && !rest.includes("/") && npmDefault(name);
      if (seen.has(`${name} ${ok}`)) continue;
      seen.add(`${name} ${ok}`);
      if (!ok) out.leaveOut("npm", name, version);
      else {
        addNpm(out, { name, version, line }, url);
        // A file name in an offline mirror: the file is what gets installed.
        if (resolved && !url && !resolved.split("#")[0]!.endsWith(`-${version}.tgz`)) out.problem(line);
      }
    }
  };
  let no = 0;
  for (const raw of content.split("\n")) {
    no++;
    let end = raw.length;
    while (end > 0 && (raw[end - 1] === " " || raw[end - 1] === "\r")) end--;
    const line = raw.slice(0, end);
    if (line === "" || line.trimStart().startsWith("#")) continue;
    if (!line.startsWith(" ")) {
      finish();
      entry = { specs: classicHeader(line, no), line: no, fields: new Map(), inList: false };
      continue;
    }
    if (entry?.inList && /^ {4}[^\s]/.test(line)) {
      const m = /^ {4}("(?:[^"\\]|\\.)*"|[^\s"]+) (\S.*)$/.exec(line);
      if (!m) throw new LockfileError("lockfile_yarn_invalid", no);
      out.dependencies.push([token(m[1]!, no), token(m[2]!, no)]);
      continue;
    }
    const m = /^ {2}([A-Za-z]+)(?:(:)| (\S.*))$/.exec(line);
    if (!entry || !m || entry.fields.has(m[1]!)) throw new LockfileError("lockfile_yarn_invalid", no);
    entry.inList = !!m[2];
    entry.fields.set(m[1]!, m[2] ? "" : token(m[3]!, no));
  }
  finish();
  return out;
}

function parseBerry(content: string, npmDefault: NpmDefault): Collected {
  const out = new Collected();
  const docs = parseYaml(content);
  const lock = docs[0];
  if (docs.length !== 1 || !lock?.map("__metadata")) throw new LockfileError("lockfile_yarn_invalid");
  const direct = new Set<string>();
  for (const entry of lock.values()) {
    if (!(entry instanceof YamlMap) || !splitAt(entry.str("resolution") ?? "").rest.startsWith("workspace:")) continue;
    for (const [name, range] of entry.map("dependencies") ?? []) direct.add(`${name}@${range}`).add(`${name}@npm:${range}`);
  }
  for (const [key, entry] of lock) {
    if (key === "__metadata") continue;
    const line = lock.lines.get(key);
    const version = entry instanceof YamlMap ? entry.str("version") : undefined;
    const resolution = entry instanceof YamlMap ? entry.str("resolution") : undefined;
    if (!version || !resolution) { out.problem(line); continue; }
    let { name, rest } = splitAt(resolution);
    const patched = rest.startsWith("patch:");
    if (patched) { // a locally patched copy of another package
      let inner = rest.slice(6).split("#")[0]!;
      try { inner = decodeURIComponent(inner); } catch { out.problem(line); continue; }
      ({ name, rest } = splitAt(inner));
    }
    // `npm:1.2.3::__archiveUrl=...` names the tarball when it is not at the registry's usual address.
    const [reference = "", params = ""] = rest.split("::");
    const archive = new URLSearchParams(params).get("__archiveUrl");
    if (reference.startsWith("npm:") && (archive ? isPublicNpm(archive) : npmDefault(name))) {
      const pkg = { name, version, direct: key.split(", ").some(d => direct.has(d)), line };
      addNpm(out, pkg, archive ?? undefined);
      // The resolution is what gets installed, so when it names another version, both are checked.
      const locked = reference.slice(4);
      if (/^\d/.test(locked)) { if (locked !== version) addNpm(out, { ...pkg, version: locked }); }
      else if (!patched) out.problem(line);
    } else out.leaveOut("npm", name, version, reference.startsWith("workspace:") || reference.startsWith("link:") || reference.startsWith("portal:"));
  }
  return out;
}
