/**
 * Registry settings next to a lockfile (.npmrc, .yarnrc, .yarnrc.yml,
 * pnpm-workspace.yaml, uv.toml, pyproject.toml), in its folder or a parent
 * folder inside the project or its git checkout.
 * Only the registry addresses are used; tokens are never kept or printed.
 */
import { lstat, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { isPublicNpm, isPublicPypi, LockfileError, type NpmDefault } from "./common.js";
import { parseToml, TomlTable } from "./toml.js";
import { parseYaml, YamlMap } from "./yaml.js";

const MAX_BYTES = 1_000_000;

interface Registries { fallback?: string; scopes: Map<string, string> }

/** `registry=URL` and `@scope:registry=URL`; the classic .yarnrc has a space instead of `=`. */
function parseRc(content: string): Registries {
  const out: Registries = { scopes: new Map() };
  const unquote = (s: string) => s.trim().replace(/^["']/, "").replace(/["']$/, "");
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    const cut = line.search(/[=\s]/);
    if (cut < 0 || line.startsWith("#") || line.startsWith(";")) continue;
    const key = unquote(line.slice(0, cut)), value = unquote(line.slice(cut).trimStart().replace(/^=/, ""));
    if (key === "registry") out.fallback = value;
    else if (key.startsWith("@") && key.endsWith(":registry")) out.scopes.set(key.slice(0, -9), value);
  }
  return out;
}

function parseYarnYaml(content: string): Registries {
  const out: Registries = { scopes: new Map() };
  for (const doc of parseYaml(content)) {
    out.fallback = doc.str("npmRegistryServer") ?? out.fallback;
    for (const [scope, settings] of doc.map("npmScopes") ?? []) {
      const url = settings instanceof YamlMap ? settings.str("npmRegistryServer") : undefined;
      if (url) out.scopes.set(`@${scope.replace(/^@/, "")}`, url);
    }
  }
  return out;
}

function parsePnpmWorkspace(content: string): Registries {
  const out: Registries = { scopes: new Map() };
  for (const doc of parseYaml(content)) {
    out.fallback = doc.str("registry") ?? out.fallback;
    for (const [scope, url] of doc.map("registries") ?? []) {
      if (typeof url !== "string") continue;
      if (scope === "default") out.fallback = url; else out.scopes.set(scope, url);
    }
  }
  return out;
}

const FILES: [string, (content: string) => Registries][] = [
  [".npmrc", parseRc], [".yarnrc", parseRc], [".yarnrc.yml", parseYarnYaml], ["pnpm-workspace.yaml", parsePnpmWorkspace],
];

/**
 * The folder of a file and its parents, up to the top of the git checkout when the scanned folder is in one,
 * otherwise up to the scanned folder.
 */
async function foldersAbove(root: string, file: string): Promise<string[]> {
  const parts = file.split("/").slice(0, -1), out: string[] = [];
  for (let depth = parts.length; depth >= 0; depth--) out.push(join(root, ...parts.slice(0, depth)));
  const above: string[] = [];
  for (let dir = root; ; dir = dirname(dir)) {
    if (dir !== root) above.push(dir);
    try { await lstat(join(dir, ".git")); return [...out, ...above]; } catch { /* keep looking */ }
    if (dirname(dir) === dir) return out;
  }
}

/** A settings file, undefined when there is none; throws when it cannot be read. */
async function readSettings(path: string): Promise<string | undefined> {
  let info;
  try { info = await lstat(path); } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw e;
  }
  if (!info.isFile() || info.size > MAX_BYTES) throw new Error("settings_unreadable");
  return (await readFile(path, "utf8")).replace(/^\uFEFF/, "");
}

/** Whether uv settings near a requirements file name an index other than PyPI, or cannot be read. */
export async function uvUsesOtherIndex(root: string, file: string): Promise<boolean> {
  for (const folder of await foldersAbove(root, file)) {
    for (const name of ["uv.toml", "pyproject.toml"]) {
      let content: string | undefined;
      try {
        content = await readSettings(join(folder, name));
        if (content === undefined || (name === "pyproject.toml" && !/\buv\b|\\/.test(content))) continue;
        const top = parseToml(content), uv = name === "uv.toml" ? top : top.table("tool")?.table("uv");
        for (const table of [uv, uv?.table("pip")]) if (table && otherIndex(table)) return true;
      } catch { return true; }
    }
  }
  return false;
}

function otherIndex(uv: TomlTable): boolean {
  const extra = uv.get("extra-index-url"), index = uv.get("index");
  const urls = [uv.get("index-url"), ...(Array.isArray(extra) ? extra : [extra]),
    ...(Array.isArray(index) ? index : [index]).map(i => i instanceof TomlTable ? i.get("url") ?? "" : i)].filter(u => u !== undefined);
  return uv.has("find-links") || uv.get("no-index") === "true" || urls.some(u => typeof u !== "string" || !isPublicPypi(u));
}

/**
 * Decide, for packages whose lockfile entry names no registry, whether they come
 * from the public one. Any settings file that points elsewhere wins. A settings
 * file that cannot be read makes the question unanswerable, which is an error.
 */
export async function npmDefaults(root: string, lockfile: string): Promise<NpmDefault> {
  const settings: Registries[] = [];
  let unreadable = false;
  for (const folder of await foldersAbove(root, lockfile)) {
    for (const [name, parse] of FILES) {
      try {
        const content = await readSettings(join(folder, name));
        if (content !== undefined) settings.push(parse(content));
      } catch { unreadable = true; }
    }
  }
  return name => {
    if (unreadable) throw new LockfileError("registry_settings_unreadable");
    const scope = name.startsWith("@") ? name.split("/")[0]! : "";
    const urls = settings.map(s => s.scopes.get(scope) ?? s.fallback).filter(u => u !== undefined);
    // JSR packages are served from npm.jsr.io unless a setting says otherwise.
    if (scope === "@jsr" && urls.length === 0) return false;
    return urls.every(isPublicNpm);
  };
}
