/** package-lock.json and npm-shrinkwrap.json, lockfileVersion 1, 2 and 3. */
import { addNpm, Collected, hasScheme, isObject, isPublicNpm, jsonKeyLines, LockfileError, parseJson, splitAt, text, type Json, type NpmDefault } from "./common.js";

const DEP_FIELDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
const FOLDER = "node_modules/";

/** `resolved` decides; without it the entry is a bundled copy (same origin as its parent) or uses the default registry. */
function isPublic(resolved: string | undefined, name: string, parent: boolean | undefined, npmDefault: NpmDefault): boolean {
  // npm replaces the public host in `resolved` by the registry that the project sets.
  if (resolved) return isPublicNpm(resolved) && npmDefault(name);
  return parent !== false && npmDefault(name);
}

export function parsePackageLock(content: string, npmDefault: NpmDefault): Collected {
  const data = parseJson(content);
  const lines = jsonKeyLines(content);
  const out = new Collected();
  if (isObject(data.packages)) {
    parseV2(data.packages, lines, npmDefault, out);
    // Version 1 files, and files whose list is empty, are read from `dependencies`.
    const empty = Object.keys(data.packages).every(path => path === "");
    if (isObject(data.dependencies)) {
      if (empty || data.lockfileVersion === 1) parseV1(data.dependencies, lines, npmDefault, out);
      else {
        // Version 2 has both lists, and npm 6 installs from this one: add what only it names.
        const old = new Collected(), known = new Set(out.packages.map(p => `${p.name}@${p.version}`));
        parseV1(data.dependencies, lines, npmDefault, old);
        for (const p of old.packages) if (!known.has(`${p.name}@${p.version}`)) out.packages.push(p);
      }
    }
    return out;
  }
  if (![undefined, 1, 2, 3].includes(data.lockfileVersion as number)) throw new LockfileError("lockfile_version_unsupported");
  if (data.dependencies !== undefined && !isObject(data.dependencies)) throw new LockfileError("lockfile_shape_invalid");
  if (data.lockfileVersion !== 1 && data.dependencies === undefined) throw new LockfileError("lockfile_shape_invalid");
  parseV1((data.dependencies ?? {}) as Json, lines, npmDefault, out);
  return out;
}

function parseV2(packages: Json, lines: Map<string, number>, npmDefault: NpmDefault, out: Collected): void {
  const direct = new Set<string>();
  for (const [path, entry] of Object.entries(packages)) {
    if (!isObject(entry) || path.includes(FOLDER)) continue; // only the project and its workspaces
    for (const field of DEP_FIELDS) {
      if (!isObject(entry[field])) continue;
      for (const name of Object.keys(entry[field])) {
        const own = `${path}/${FOLDER}${name}`;
        direct.add(path && Object.hasOwn(packages, own) ? own : FOLDER + name);
      }
    }
  }
  // Shortest path first, so a parent is decided before the copies bundled inside it.
  const origin = new Map<string, boolean>();
  const entries = Object.entries(packages).sort((a, b) => a[0].length - b[0].length);
  for (const [path, entry] of entries) {
    if (path === "") continue;
    const line = lines.get(path);
    if (!isObject(entry)) { out.problem(line); continue; }
    // A workspace has no address; a folder that is filled from a registry is a package like any other.
    if (!path.includes(FOLDER) && !isPublicNpm(text(entry.resolved) ?? "")) { out.leaveOut("npm", `workspace:${path}`, "", true); continue; }
    const resolved = text(entry.resolved);
    if (entry.link === true) { out.leaveOut("npm", `workspace:${resolved ?? path}`, "", true); continue; }
    const name = text(entry.name) ?? (path.includes(FOLDER) ? path.slice(path.lastIndexOf(FOLDER) + FOLDER.length) : path.slice(path.lastIndexOf("/") + 1));
    const version = text(entry.version);
    const nested = path.lastIndexOf(`/${FOLDER}`);
    const ok = isPublic(resolved, name, entry.inBundle === true && nested > 0 ? origin.get(path.slice(0, nested)) : undefined, npmDefault);
    origin.set(path, ok);
    if (ok) addNpm(out, { name, version, direct: direct.has(path), line }, resolved);
    else out.leaveOut("npm", name, version);
  }
}

function parseV1(root: Json, lines: Map<string, number>, npmDefault: NpmDefault, out: Collected): void {
  const stack: { deps: Json; parent?: boolean }[] = [{ deps: root }];
  for (let level = stack.pop(); level; level = stack.pop()) {
    for (const [key, entry] of Object.entries(level.deps)) {
      const line = lines.get(key);
      if (!isObject(entry)) { out.problem(line); continue; }
      const resolved = text(entry.resolved);
      let name = key, version = text(entry.version), ok: boolean;
      if (version?.startsWith("npm:")) ({ name, rest: version } = splitAt(version.slice(4)));
      // For git, file and URL dependencies the version field holds the location.
      if (version && (hasScheme(version) || version.includes("/"))) ok = false;
      else ok = isPublic(resolved, name, entry.bundled === true ? level.parent : undefined, npmDefault);
      if (ok) addNpm(out, { name, version, line }, resolved);
      else out.leaveOut("npm", name, version);
      if (isObject(entry.dependencies)) stack.push({ deps: entry.dependencies, parent: ok });
    }
  }
}
