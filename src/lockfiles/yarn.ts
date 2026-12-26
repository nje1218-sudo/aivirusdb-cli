/** yarn.lock: the classic (v1) format and the YAML format of Yarn 2 and later ("berry"). */
import { addNpm, closingQuote, Collected, hasScheme, isPublicNpm, LockfileError, splitAt, type NpmDefault } from "./common.js";
import { parseYaml, YamlMap } from "./yaml.js";

export function parseYarnLock(content: string, npmDefault: NpmDefault): Collected {
  if (content.trim() === "") return new Collected(); // an empty yarn.lock is how Yarn marks a project root
  return /^__metadata:/m.test(content) ? parseBerry(content, npmDefault) : parseClassic(content, npmDefault);
}

/** `"a@^1", "a@^2":` or `a@^1, a@^2:` */
function classicHeader(line: string, no: number): string[] {
  const out: string[] = [];
  let i = 0;
  for (;;) {
    let end: number;
    if (line[i] === '"') {
      end = closingQuote(line, i, true);
      if (end < 0) break;
      out.push(line.slice(i + 1, end));
      end++;
    } else {
      end = i;
      while (end < line.length && line[end] !== "," && line[end] !== ":") end++;
      out.push(line.slice(i, end));
    }
    if (line.slice(end) === ":") return out;
    if (!line.startsWith(", ", end)) break;
    i = end + 2;
  }
  throw new LockfileError("lockfile_yarn_invalid", no);
}

function parseClassic(content: string, npmDefault: NpmDefault): Collected {
  const out = new Collected();
  let entry: { specs: string[]; line: number; version?: string; resolved?: string } | undefined;
  const finish = () => {
    if (!entry) return;
    const { specs, line, version, resolved } = entry;
    if (!version) throw new LockfileError("lockfile_yarn_invalid", line);
    let { name, rest } = splitAt(specs[0]!);
    if (rest.startsWith("npm:")) ({ name, rest } = splitAt(rest.slice(4)));
    const url = resolved && hasScheme(resolved) ? resolved : undefined;
    // No URL (an offline mirror, for example): a range means the default registry, a path or URL does not.
    const ok = url ? isPublicNpm(url) : !rest.includes(":") && !rest.includes("/") && npmDefault(name);
    if (ok) {
      addNpm(out, { name, version, line }, url);
      // A file name in an offline mirror: the file is what gets installed.
      if (resolved && !url && !resolved.split("#")[0]!.endsWith(`-${version}.tgz`)) out.problem(line);
    }
    else out.leaveOut("npm", name, version);
  };
  let no = 0;
  for (const raw of content.split("\n")) {
    no++;
    const line = raw.trimEnd();
    if (line === "" || line.startsWith("#")) continue;
    if (!line.startsWith(" ")) {
      finish();
      entry = { specs: classicHeader(line, no), line: no };
      continue;
    }
    if (!entry) throw new LockfileError("lockfile_yarn_invalid", no);
    if (line[2] === " ") continue; // nested dependency lists
    const field = line.trim(), space = field.indexOf(" ");
    const key = space < 0 ? field : field.slice(0, space);
    let value = field.slice(space + 1);
    if (value.startsWith('"')) value = value.slice(1, closingQuote(value, 0, true));
    if (key === "version") entry.version = value;
    else if (key === "resolved") entry.resolved = value;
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
    } else out.leaveOut("npm", name, version);
  }
  return out;
}
