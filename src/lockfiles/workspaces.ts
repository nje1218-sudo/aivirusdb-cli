/**
 * What the package.json files of a Yarn 1 project ask for.
 *
 * `yarn install --frozen-lockfile` does not notice every entry that is missing in yarn.lock, and then installs the
 * package from the registry. So the scanner compares the two itself.
 */
import { lstat, readdir, readFile, realpath } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import { isObject, LockfileError, parseJson, type Json } from "./common.js";

const MAX_WORKSPACES = 2000, MAX_FOLDERS = 20_000, MAX_BYTES = 1_000_000;
const unsupported = () => new LockfileError("yarn_workspaces_unsupported");

/** The folders below `root` that a workspace pattern names. */
async function expand(root: string, pattern: string, count: { folders: number }): Promise<string[]> {
  const parts = pattern.split("/").filter(p => p !== "" && p !== ".");
  if (pattern.startsWith("/") || parts.includes("..") || /[\\?{}[\]()!]/.test(pattern)) throw unsupported();
  let folders = [""];
  for (const [i, part] of parts.entries()) {
    const next = new Set<string>();
    const wild = part.includes("*"), deep = part === "**";
    if (wild && !deep && part.includes("**")) throw unsupported();
    const name = new RegExp(`^${part.split("*").map(s => s.replace(/[.+^$|]/g, "\\$&")).join("[^/]*")}$`);
    const visit = async (folder: string): Promise<void> => {
      if (++count.folders > MAX_FOLDERS) throw unsupported();
      let entries;
      try { entries = await readdir(join(root, folder), { withFileTypes: true }); } catch (e) {
        if (["ENOENT", "ENOTDIR"].includes((e as NodeJS.ErrnoException).code ?? "")) return;
        throw unsupported();
      }
      for (const entry of entries) {
        if (!entry.isDirectory() && !entry.isSymbolicLink()) continue;
        if (entry.name.startsWith(".") || (deep && (entry.name === "node_modules" || entry.isSymbolicLink())) || !name.test(entry.name)) continue;
        const path = folder ? `${folder}/${entry.name}` : entry.name;
        next.add(path);
        if (deep) await visit(path);
      }
    };
    for (const folder of folders) {
      if (!wild) next.add(folder ? `${folder}/${part}` : part);
      else {
        if (deep && i < parts.length - 1) next.add(folder);
        await visit(folder);
      }
    }
    folders = [...next];
  }
  return folders;
}

async function readManifest(root: string, folder: string): Promise<Json | undefined> {
  const path = join(root, folder, "package.json");
  try {
    const real = relative(await realpath(root), await realpath(path)).split(sep);
    if (real[0] === ".." || !(await lstat(path)).isFile() || (await lstat(path)).size > MAX_BYTES) throw new LockfileError("package_json_unreadable");
  } catch (e) {
    if (["ENOENT", "ENOTDIR"].includes((e as NodeJS.ErrnoException).code ?? "")) return undefined;
    throw new LockfileError("package_json_unreadable");
  }
  try { return parseJson((await readFile(path, "utf8")).replace(/^\uFEFF/, "")); } catch { throw new LockfileError("package_json_unreadable"); }
}

/** The package.json files of the workspaces; none when the project has no workspaces. */
export async function workspaceManifests(root: string, manifest: Json): Promise<Json[]> {
  const field = isObject(manifest.workspaces) ? manifest.workspaces.packages : manifest.workspaces;
  if (field === undefined || field === null) return [];
  if (!Array.isArray(field) || field.some(p => typeof p !== "string")) throw unsupported();
  const folders = new Set<string>(), count = { folders: 0 };
  // Yarn 1 has no patterns that exclude; it takes `!x` as one that matches everything else.
  for (const pattern of field as string[]) for (const folder of await expand(root, pattern, count)) folders.add(folder);
  if (folders.size > MAX_FOLDERS) throw unsupported();
  const out: Json[] = [];
  for (const folder of folders) {
    const found = await readManifest(root, folder);
    if (found) out.push(found);
    if (out.length > MAX_WORKSPACES) throw unsupported();
  }
  return out;
}

const FIELDS = ["dependencies", "devDependencies", "optionalDependencies"];

/** Whether Yarn takes a version of a workspace for this range. Only plain ranges are read. */
function covers(range: string, version: string): boolean {
  const r = /^\s*([~^]|>=|=)?\s*v?(\d+)\.(\d+)\.(\d+)(-[\w.-]+)?\s*$/.exec(range), v = /^v?(\d+)\.(\d+)\.(\d+)(-[\w.-]+)?$/.exec(version);
  if (/^\s*\*?\s*$/.test(range)) return !!v && !v[4];
  const partial = /^\s*(\d+)(?:\.(\d+))?(?:\.[x*]){0,2}\s*$/.exec(range); // 1, 1.x, 1.2, 1.2.x
  if (partial && v && !v[4]) return partial[1] === v[1] && (partial[2] === undefined || partial[2] === v[2]);
  if (!r || !v) return false;
  const want = r.slice(2, 5).map(Number), have = v.slice(1, 4).map(Number);
  if (v[4]) return range.replace(/^[\s~^>=]*v?/, "").trim() === version.replace(/^v/, "");
  const at = want.findIndex((n, i) => n !== have[i]);
  if (at < 0) return !r[5] || !!r[1] && r[1] !== "="; // 1.0.0 comes after 1.0.0-beta
  if (have[at]! < want[at]!) return false;
  if (r[1] === ">=") return true;
  const first = want.findIndex(n => n !== 0);
  return r[1] === "^" ? at > (first < 0 ? 2 : first) : r[1] === "~" ? at === 2 : false;
}

/** The entries that yarn.lock needs for these package.json files, without the ones that `resolutions` or workspaces replace. */
export function missingEntries(manifest: Json, workspaces: Json[], specs: Set<string>, dependencies: [string, string][]): string[] {
  const missing: string[] = [], replaced = new Set<string>();
  const has = (name: string, range: string) => specs.has(`${name}@${range}`) || (range === "" && specs.has(name));
  for (const [path, range] of Object.entries(isObject(manifest.resolutions) ? manifest.resolutions : {})) {
    const name = /(?:@[^/]+\/)?[^/]+$/.exec(path)?.[0] ?? path;
    if (!has(name, String(range))) missing.push(`${name}@${String(range)}`);
    if (path === name || path === `**/${name}`) replaced.add(name);
  }
  const local = new Map<string, string[]>();
  for (const { name, version } of workspaces) {
    if (typeof name === "string" && typeof version === "string") local.set(name, [...local.get(name) ?? [], version]);
  }
  const need = (name: string, range: string) => {
    if (has(name, range) || replaced.has(name) || range.startsWith("link:") || local.get(name)?.some(v => covers(range, v))) return;
    missing.push(`${name}@${range}`);
  };
  for (const file of [manifest, ...workspaces]) {
    for (const field of FIELDS) for (const [name, range] of Object.entries(isObject(file[field]) ? file[field] : {})) need(name, String(range));
  }
  for (const [name, range] of dependencies) need(name, range);
  return missing;
}
