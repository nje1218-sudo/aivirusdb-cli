/** Read every lockfile and return the public packages in them, without duplicates. */
import { readFile, realpath, stat } from "node:fs/promises";
import { join, posix, relative, sep } from "node:path";
import { MAX_LOCKFILE_BYTES } from "../discover.js";
import { Collected, LockfileError, type LockPackage } from "./common.js";
import { parsePackageLock } from "./npm.js";
import { parsePnpmLock } from "./pnpm.js";
import { parsePipfileLock, parsePoetryLock, parseRequirements, parseUvLock, type Requirements } from "./python.js";
import { Settings } from "./registry.js";
import { parseYarnLock } from "./yarn.js";

export interface LockfileSummary {
  /** `left_out`: packages not sent. `elsewhere`: the part of them that is not in the project itself, but comes from another registry, git or a URL. */
  files: { path: string; packages: number; left_out: number; elsewhere: number }[];
  /** Distinct packages not sent because they do not come from the public registry. Names are not reported. */
  left_out: number;
  /** Files that a requirements file includes but that were not checked: outside the project, missing or unreadable. */
  includes_not_read: number;
}

export interface LockfileScan {
  summary: LockfileSummary;
  packages: (LockPackage & { path: string })[];
  errors: { path: string; error: string }[];
  skipped: { path: string; reason: string }[];
}

function decode(bytes: Buffer): string {
  // `pip freeze > requirements.txt` in Windows PowerShell writes UTF-16.
  const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(encoding).decode(bytes); // also drops a byte-order mark
}

/** Requirements files can name their own encoding, and some encodings hide lines. */
function readRequirements(bytes: Buffer): Requirements {
  const content = decode(bytes);
  for (const line of content.split("\n", 2)) { // only at line feeds, like pip
    const name = /^#[\s\S]*?coding[:=]\s*([-\w.]+)/.exec(line)?.[1];
    if (name && !/^(?:utf[-_]?8(?:[-_]sig)?|(?:us[-_]?)?ascii)$/i.test(name)) throw new LockfileError("lockfile_encoding_unsupported", 1);
  }
  return parseRequirements(content);
}

async function parse(settings: Settings, path: string, content: string): Promise<Collected> {
  switch (posix.basename(path)) {
    case "package-lock.json": case "npm-shrinkwrap.json": return parsePackageLock(content, await settings.npmDefault(path));
    case "yarn.lock": {
      const out = parseYarnLock(content, await settings.npmDefault(path));
      const missing = out.specs ? [...new Set(await settings.yarnComplete(path, out.specs, out.dependencies))] : [];
      if (missing.length) out.note = `yarn_lock_incomplete: no entry for ${missing.slice(0, 3).map(m => m.slice(0, 100)).join(", ")}${missing.length > 3 ? ` and ${missing.length - 3} more` : ""}`;
      return out;
    }
    case "Pipfile.lock": return parsePipfileLock(content);
    case "poetry.lock": return parsePoetryLock(content);
    case "uv.lock": return parseUvLock(content);
    default: { // pnpm-lock.yaml, or pnpm-lock.<branch>.yaml
      const npmDefault = await settings.npmDefault(path), out = parsePnpmLock(content, npmDefault);
      await settings.pnpm(path);
      return out;
    }
  }
}

/** All files together; keeps memory use bounded. */
const MAX_TOTAL_BYTES = 60_000_000;
class Budget {
  private used = 0;
  /** False when the file is not a plain file or no longer fits. */
  async allows(path: string): Promise<boolean> {
    const info = await stat(path);
    if (!info.isFile() || info.size > MAX_LOCKFILE_BYTES || this.used + info.size > MAX_TOTAL_BYTES) return false;
    this.used += info.size;
    return true;
  }
}

/** Read a file that a requirements file includes; undefined when it cannot be read or is outside the project. */
async function readIncluded(root: string, path: string, budget: Budget): Promise<Requirements | undefined> {
  try {
    const real = relative(await realpath(root), await realpath(join(root, path)));
    if (real === ".." || real.startsWith(`..${sep}`) || !(await budget.allows(join(root, path)))) return undefined;
    return readRequirements(await readFile(join(root, path)));
  } catch { return undefined; }
}

const MAX_CHAIN = 500;
/** Different spellings of includes to look up; many can name the same file. */
const MAX_RESOLVED = 20_000;

interface Includes {
  /** Files with, or that might have, another index somewhere in their chain of includes. */
  tainted: Set<string>;
  /** Included files that were not checked. */
  unread: Set<string>;
  /** Files read because another file includes them. A constraints file can also choose what gets installed. */
  added: Map<string, Requirements>;
}

/**
 * Follow -r and -c. An index set anywhere in a chain of includes applies to every file in that chain. A file in
 * the chain that cannot be read might set one, so it counts the same.
 */
async function followIncludes(root: string, found: Map<string, Requirements>, budget: Budget): Promise<Includes> {
  const known = new Map<string, Requirements | undefined>(found);
  const out: Includes = { tainted: new Set(), unread: new Set(), added: new Map() };
  /** Per file: where its includes point, each once, with the ones outside the project left out. */
  const targets = new Map<string, { inside: Set<string>; outside: boolean }>();
  const realRoot = await realpath(root);
  let resolved = 0;
  const resolve = async (path: string, file: Requirements) => {
    let result = targets.get(path);
    if (result) return result;
    targets.set(path, result = { inside: new Set(), outside: false });
    for (const include of new Set(file.includes)) {
      if (out.unread.size > MAX_CHAIN || ++resolved > MAX_RESOLVED) { out.unread.add(include); result.outside = true; break; }
      // The system follows links before `..`, so the path cannot be shortened as text.
      let target = "";
      try { target = relative(realRoot, await realpath(`${realRoot}/${posix.dirname(path)}/${include}`)).split(sep).join("/"); } catch { /* missing */ }
      // A backslash is a separator, an escape or part of the name, depending on the installer and the system.
      if (/^[a-z][a-z0-9+.-]*:|^\/|\\/i.test(include) || target === "" || target === ".." || target.startsWith("../")) {
        out.unread.add(include);
        result.outside = true;
        continue;
      }
      result.inside.add(target);
      if (result.inside.size > MAX_CHAIN) break; // reported below
    }
    return result;
  };
  for (const start of found.keys()) {
    const chain = new Set([start]);
    let other = false;
    for (const path of chain) { // grows while it is walked
      if (!known.has(path)) known.set(path, await readIncluded(root, path, budget));
      const file = known.get(path);
      if (!file) { out.unread.add(path); other = true; continue; }
      const { inside, outside } = await resolve(path, file);
      other ||= file.otherIndex || outside;
      for (const target of inside) chain.add(target);
      if (chain.size > MAX_CHAIN) {
        // Too many to follow: any of them might set an index for any requirements file here.
        for (const target of chain) if (!known.get(target)) out.unread.add(target);
        out.tainted = new Set(known.keys());
        return out;
      }
    }
    if (other) for (const path of chain) out.tainted.add(path);
  }
  for (const [path, file] of known) if (file && !found.has(path)) out.added.set(path, file);
  return out;
}

export async function readLockfiles(root: string, paths: string[], settingsFiles: string[] = []): Promise<LockfileScan> {
  const out: LockfileScan = { summary: { files: [], left_out: 0, includes_not_read: 0 }, packages: [], errors: [], skipped: [] };
  const parsed: { path: string; collected: Collected }[] = [];
  const requirements = new Map<string, Requirements>();
  const budget = new Budget(), settings = new Settings(root);
  for (const path of paths) {
    let bytes: Buffer;
    try {
      if (!(await budget.allows(join(root, path)))) { out.skipped.push({ path, reason: "lockfiles_too_large_together" }); continue; }
      bytes = await readFile(join(root, path));
    } catch { out.skipped.push({ path, reason: "file_unreadable" }); continue; }
    try {
      if (path.toLowerCase().endsWith(".txt")) {
        const file = readRequirements(bytes);
        requirements.set(path, file);
        parsed.push({ path, collected: file.collected });
      } else parsed.push({ path, collected: await parse(settings, path, decode(bytes)) });
    } catch (e) {
      out.errors.push({ path, error: e instanceof LockfileError ? e.message : "lockfile_unreadable" });
    }
  }
  const { tainted, unread, added } = await followIncludes(root, requirements, budget);
  for (const [path, file] of added) parsed.push({ path, collected: file.collected });
  for (const path of [...requirements.keys(), ...added.keys()]) if (await settings.uvUsesOtherIndex(path)) tainted.add(path);
  if (requirements.size) await settings.uvOverrides(settingsFiles, tainted.size > 0);
  for (const path of settingsFiles) {
    const error = await settings.problem(path, requirements.size > 0);
    if (error) out.errors.push({ path, error });
  }
  for (const [path, collected] of settings.packages) parsed.push({ path, collected });
  const leftOut = new Set<string>();
  for (const { path, collected } of parsed) {
    for (const error of [collected.error, collected.note]) if (error) out.errors.push({ path, error });
    if (tainted.has(path)) for (const p of collected.packages.splice(0)) collected.leaveOut(p.ecosystem, p.name, p.version);
    for (const key of collected.leftOut) leftOut.add(key);
    for (const p of collected.packages) out.packages.push({ ...p, path });
    out.summary.files.push({ path, packages: collected.packages.length, left_out: collected.leftOut.size, elsewhere: collected.leftOut.size - collected.local.size });
  }
  out.summary.left_out = leftOut.size;
  out.summary.includes_not_read = unread.size;
  return out;
}
