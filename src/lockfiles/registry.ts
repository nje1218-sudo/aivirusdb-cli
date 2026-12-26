/**
 * Registry settings next to a lockfile (.npmrc, .yarnrc, .yarnrc.yml,
 * pnpm-workspace.yaml), in its folder or a parent folder inside the project.
 * Only the registry addresses are used; tokens are never kept or printed.
 */
import { lstat, readFile } from "node:fs/promises";
import { join } from "node:path";
import { isPublicNpm, LockfileError, type NpmDefault } from "./common.js";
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
 * Decide, for packages whose lockfile entry names no registry, whether they come
 * from the public one. Any settings file that points elsewhere wins. A settings
 * file that cannot be read makes the question unanswerable, which is an error.
 */
export async function npmDefaults(root: string, lockfile: string): Promise<NpmDefault> {
  const settings: Registries[] = [];
  let unreadable = false;
  const folders = lockfile.split("/").slice(0, -1);
  for (let depth = folders.length; depth >= 0; depth--) {
    for (const [name, parse] of FILES) {
      const path = join(root, ...folders.slice(0, depth), name);
      let info;
      try { info = await lstat(path); } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "ENOENT") unreadable = true;
        continue;
      }
      try {
        if (!info.isFile() || info.size > MAX_BYTES) throw new Error();
        settings.push(parse((await readFile(path, "utf8")).replace(/^\uFEFF/, "")));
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
