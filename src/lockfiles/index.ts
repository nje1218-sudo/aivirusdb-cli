/** Read every lockfile and return the public packages in them, without duplicates. */
import { readFile, realpath, stat } from "node:fs/promises";
import { join, posix, relative, sep } from "node:path";
import { MAX_LOCKFILE_BYTES } from "../discover.js";
import { Collected, LockfileError, type LockPackage } from "./common.js";
import { parsePackageLock } from "./npm.js";
import { parsePnpmLock } from "./pnpm.js";
import { parsePipfileLock, parsePoetryLock, parseRequirements, parseUvLock, type Requirements } from "./python.js";
import { npmDefaults } from "./registry.js";
import { parseYarnLock } from "./yarn.js";

export interface LockfileSummary {
  files: { path: string; packages: number; left_out: number }[];
  /** Distinct packages not sent because they do not come from the public registry. Names are not reported. */
  left_out: number;
  /** Files that a requirements file includes but that were not checked: another name than requirements*.txt, outside the project, or unreadable. */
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

async function parse(root: string, path: string, content: string): Promise<Collected> {
  switch (posix.basename(path)) {
    case "package-lock.json": case "npm-shrinkwrap.json": return parsePackageLock(content, await npmDefaults(root, path));
    case "yarn.lock": return parseYarnLock(content, await npmDefaults(root, path));
    case "pnpm-lock.yaml": return parsePnpmLock(content, await npmDefaults(root, path));
    case "poetry.lock": return parsePoetryLock(content);
    case "uv.lock": return parseUvLock(content);
    default: return parsePipfileLock(content);
  }
}

/** Included files outside the known names are opened only to see whether they set another index. */
async function peek(root: string, path: string): Promise<Requirements | undefined> {
  try {
    const real = relative(await realpath(root), await realpath(join(root, path)));
    if (real === ".." || real.startsWith(`..${sep}`)) return undefined;
    const info = await stat(join(root, path));
    if (!info.isFile() || info.size > MAX_LOCKFILE_BYTES) return undefined;
    return parseRequirements(decode(await readFile(join(root, path))));
  } catch { return undefined; }
}

const MAX_CHAIN = 500;

/**
 * An index set anywhere in a chain of includes applies to every file in that chain. A file in the chain that
 * cannot be read might set one, so it counts the same. Returns the files it touches, and those not checked.
 */
async function otherIndexFiles(root: string, found: Map<string, Requirements>): Promise<{ tainted: Set<string>; unread: Set<string> }> {
  const known = new Map<string, Requirements | undefined>(found), tainted = new Set<string>(), unread = new Set<string>();
  for (const start of found.keys()) {
    const chain = new Set([start]);
    let other = false;
    for (const path of chain) { // grows while it is walked
      if (!known.has(path)) known.set(path, await peek(root, path));
      const file = known.get(path);
      if (!file) unread.add(path);
      other ||= !file || file.otherIndex;
      for (const include of file?.includes ?? []) {
        const target = posix.normalize(posix.join(posix.dirname(path), include.path.replaceAll("\\", "/")));
        if (/^[a-z][a-z0-9+.-]*:/i.test(include.path) || /^[/\\]/.test(include.path) || target === ".." || target.startsWith("../")) {
          unread.add(include.path);
          other = true;
          continue;
        }
        if (!include.constraint && !found.has(target)) unread.add(target);
        chain.add(target);
        // Too many to follow: any of them might set an index for any requirements file here.
        if (chain.size > MAX_CHAIN) return { tainted: new Set(found.keys()), unread };
      }
    }
    if (other) for (const path of chain) tainted.add(path);
  }
  return { tainted, unread };
}

export async function readLockfiles(root: string, paths: string[]): Promise<LockfileScan> {
  const out: LockfileScan = { summary: { files: [], left_out: 0, includes_not_read: 0 }, packages: [], errors: [], skipped: [] };
  const parsed: { path: string; collected: Collected }[] = [];
  const requirements = new Map<string, Requirements>();
  for (const path of paths) {
    let bytes: Buffer;
    try { bytes = await readFile(join(root, path)); } catch { out.skipped.push({ path, reason: "file_unreadable" }); continue; }
    try {
      const content = decode(bytes);
      let collected: Collected;
      if (path.endsWith(".txt")) {
        const file = parseRequirements(content);
        requirements.set(path, file);
        collected = file.collected;
      } else collected = await parse(root, path, content);
      parsed.push({ path, collected });
      if (collected.error) out.errors.push({ path, error: collected.error });
    } catch (e) {
      out.errors.push({ path, error: e instanceof LockfileError ? e.message : "lockfile_unreadable" });
    }
  }
  const { tainted, unread } = await otherIndexFiles(root, requirements);
  const leftOut = new Set<string>();
  for (const { path, collected } of parsed) {
    if (tainted.has(path)) for (const p of collected.packages.splice(0)) collected.leaveOut(p.ecosystem, p.name, p.version);
    for (const key of collected.leftOut) leftOut.add(key);
    for (const p of collected.packages) out.packages.push({ ...p, path });
    out.summary.files.push({ path, packages: collected.packages.length, left_out: collected.leftOut.size });
  }
  out.summary.left_out = leftOut.size;
  out.summary.includes_not_read = unread.size;
  return out;
}
