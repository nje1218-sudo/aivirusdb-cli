/**
 * Registry settings next to a lockfile (.npmrc, .yarnrc, .yarnrc.yml,
 * pnpm-workspace.yaml, uv.toml, pyproject.toml), in its folder or a parent
 * folder inside the project or its git checkout.
 * Only the registry addresses are used; tokens are never kept or printed.
 */
import { lstat, readFile } from "node:fs/promises";
import { dirname, join, posix, relative, sep } from "node:path";
import { Collected, isObject, isPublicNpm, isPublicPypi, LockfileError, parseJson, type Json, type NpmDefault } from "./common.js";
import { configDependencies } from "./pnpm.js";
import { parseRequirements } from "./python.js";
import { parseToml, TomlTable } from "./toml.js";
import { missingEntries, workspaceManifests } from "./workspaces.js";
import { parseYaml, YamlMap } from "./yaml.js";

const MAX_BYTES = 1_000_000, MAX_TOTAL = 30_000_000;

interface Registries {
  /** Yarn then accepts any yarn.lock with `--frozen-lockfile`. */
  unfrozen?: boolean;
  fallback?: string; scopes: Map<string, string>; configDependencies?: [string, unknown][];
}

/**
 * Settings that make the installer use another lockfile, folder or settings file, or rewrite package addresses.
 * The scanner does not follow them: it reports that the check is incomplete.
 */
function movesInstall(key: string, value: string): boolean {
  const name = key.replace(/\[\]$/, "").replace(/[A-Z]/g, c => `-${c.toLowerCase()}`);
  if (name === "replace-registry-host") return !["never", "npmjs"].includes(value);
  return ["lockfile-dir", "shared-workspace-lockfile-dir", "workspace-dir", "dir", "userconfig", "globalconfig"].includes(name);
}

const UNFROZEN = new Set(["force", "plugnplay-override"]);

const movesInstallError = () => new LockfileError("settings_change_what_is_installed");

function setRegistry(out: Registries, written: string, value: string): void {
  const key = written.replace(/\[\]$/, "");
  if (movesInstall(key, value)) throw movesInstallError();
  const scope = key.startsWith("@") && key.endsWith(":registry") ? key.slice(0, -9) : undefined;
  // Installers disagree about which of two lines counts, so one address that is not public is enough.
  const known = scope ? out.scopes.get(scope) : out.fallback;
  const url = known === undefined || isPublicNpm(known) ? value : known;
  if (key === "registry") out.fallback = url;
  else if (scope) out.scopes.set(scope, url);
  else if (UNFROZEN.has(key) && (value !== "false" || written !== key)) out.unfrozen = true; // a list counts as true
}

const CREDENTIAL_KEY = /:(?:_authToken|_auth|_password|username|email|always-auth|certfile|keyfile)$/;

/** `registry=URL` and `@scope:registry=URL`, read like the `ini` package that npm and pnpm use. */
function parseNpmrc(content: string): Registries {
  const out: Registries = { scopes: new Map() };
  const plain = (s: string) => {
    const text = s.trim(), quoted = /^(["'])(.*)\1$/.exec(text);
    return quoted ? quoted[2]! : text.split(/[;#]/, 1)[0]!.trim(); // a comment can follow a key, too
  };
  for (const raw of content.split(/[\r\n]+/)) {
    const line = raw.trim(), cut = (line + "=").indexOf("=");
    if (!line || /^[;#]/.test(line)) continue;
    if (line.startsWith("[")) throw movesInstallError(); // a section: the lines below it do not count for npm
    const key = plain(line.slice(0, cut));
    if (CREDENTIAL_KEY.test(key)) continue; // often has a variable in it
    if (!/^[\w@/.:-]+(?:\[\])?$/.test(key)) throw movesInstallError(); // escapes, variables, more quotes: it could be any key
    setRegistry(out, key, cut < line.length ? plain(line.slice(cut + 1)) : "true");
  }
  return out;
}

/** Options in the classic .yarnrc that do not change which packages `yarn install` takes. */
const YARN_OPTIONS = new Set(["add-integrity", "cache-folder", "check-files", "disable-pnp", "emoji", "exact", "frozen-lockfile", "global-folder", "ignore-engines",
  "ignore-optional", "ignore-platform", "ignore-scripts", "ignore-workspace-root-check", "link-duplicates", "link-folder", "mutex", "network-concurrency",
  "network-timeout", "no-bin-links", "no-emoji", "no-progress", "non-interactive", "offline", "prefer-offline", "prod", "production",
  "pure-lockfile", "scripts-prepend-node-path", "silent", "update-checksums", "verbose"]);

/** A string, number or boolean the way Yarn splits them: `1` and `true` end where the next word starts, so `true--x` is two. */
const YARN_KEY = String.raw`"[^"\\]*"|(?!true|false)[a-zA-Z/.-][^\s:,"\\]*`;
const YARN_VALUE = String.raw`"(?:[^"\\]|\\\\)*"|(?!true|false)[a-zA-Z/.-][^\s:,"\\]*|true|false|\d+`;
const YARN_LINE = new RegExp(`^(${YARN_KEY}):? +(${YARN_VALUE})(?: +#.*)?$`);

/** The classic .yarnrc: a key and a value per line. Yarn reads more forms than that; those are reported, not guessed at. */
function parseYarnrc(content: string): Registries {
  const out: Registries = { scopes: new Map() };
  for (const raw of content.split(/[\r\n]/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = YARN_LINE.exec(line);
    if (!m) throw movesInstallError();
    const [key, value] = [m[1]!, m[2]!].map(t => t.replace(/^"|"$/g, "")) as [string, string];
    if (UNFROZEN.has(key) && m[2] !== "false") out.unfrozen = true; // a quoted "false" counts as true
    const option = /^--(?:([^.]+)\.)?(.*)$/.exec(key);
    if (!option) setRegistry(out, key, value);
    else if (/^(?!install$)[a-z]+$/.test(option[1] ?? "install")) continue; // for another command
    else if (!YARN_OPTIONS.has(option[2]!) || value.startsWith("-")) throw movesInstallError();
  }
  return out;
}

function parseYarnYaml(content: string): Registries {
  const out: Registries = { scopes: new Map() };
  for (const doc of parseYaml(content)) {
    if (doc.has("lockfileFilename") && doc.str("lockfileFilename") !== "yarn.lock") throw movesInstallError();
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
    if (doc.has("lockfileDir")) throw movesInstallError();
    out.fallback = doc.str("registry") ?? out.fallback;
    for (const [scope, url] of doc.map("registries") ?? []) {
      if (typeof url !== "string") continue;
      if (scope === "default") out.fallback = url; else out.scopes.set(scope, url);
    }
    (out.configDependencies ??= []).push(...(doc.map("configDependencies") ?? []));
  }
  return out;
}

const UV_FILES = ["uv.toml", "pyproject.toml"];
const FILES: [string, (content: string) => Registries][] = [
  [".npmrc", parseNpmrc], [".yarnrc", parseYarnrc], [".yarnrc.yml", parseYarnYaml], ["pnpm-workspace.yaml", parsePnpmWorkspace],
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

/** What uv settings in one file say about `uv pip install -r`. */
interface UvSettings {
  otherIndex: boolean;
  /** What uv installs instead of the versions in a requirements file. */
  overrides: string[];
  /** Limits for packages that something else asks for. */
  constraints: string[];
}

function parseUvSettings(content: string, name: string): UvSettings {
  const out: UvSettings = { otherIndex: false, overrides: [], constraints: [] };
  if (name === "pyproject.toml" && !/\buv\b|\\/.test(content)) return out;
  const top = parseToml(content), uv = name === "uv.toml" ? top : top.table("tool")?.table("uv");
  out.otherIndex = [uv, uv?.table("pip")].some(table => table !== undefined && otherIndex(table));
  const strings = (key: string) => {
    const list = uv?.get(key);
    return (Array.isArray(list) ? list : []).filter(i => typeof i === "string").map(i => i.replace(/\s+/g, " "));
  };
  out.overrides = strings("override-dependencies");
  out.constraints = strings("constraint-dependencies");
  return out;
}

function otherIndex(uv: TomlTable): boolean {
  const extra = uv.get("extra-index-url"), index = uv.get("index");
  const urls = [uv.get("index-url"), ...(Array.isArray(extra) ? extra : [extra]),
    ...(Array.isArray(index) ? index : [index]).map(i => i instanceof TomlTable ? i.get("url") ?? "" : i)].filter(u => u !== undefined);
  return uv.has("find-links") || uv.get("no-index") === "true" || urls.some(u => typeof u !== "string" || !isPublicPypi(u));
}

/** What the overrides and constraints install. With `withhold`, they might come from another index and are only counted. */
function overridden(uv: UvSettings, withhold: boolean): Collected {
  const out = new Collected();
  for (const [list, ranges] of [[uv.overrides, true], [uv.constraints, false]] as const) {
    const { collected } = parseRequirements(list.join("\n"));
    for (const { line, ...p } of collected.packages) {
      if (!p.version && !ranges) continue; // a limit alone installs nothing
      if (withhold) out.leaveOut("pypi", p.name, p.version); else out.add(p);
    }
    for (const key of collected.leftOut) out.leftOut.add(key);
    if (collected.error) out.problem();
  }
  return out;
}

const registriesPublic = (settings: Registries[]): NpmDefault => name => {
  const scope = name.startsWith("@") ? name.split("/")[0]! : "";
  const urls = settings.map(s => s.scopes.get(scope) ?? s.fallback).filter(u => u !== undefined);
  // JSR packages are served from npm.jsr.io unless a setting says otherwise.
  if (scope === "@jsr" && urls.length === 0) return false;
  return urls.every(isPublicNpm);
};

/** The settings files of one project. Each is read and parsed once, however many lockfiles it applies to. */
export class Settings {
  private readonly parsed = new Map<string, Promise<unknown>>();
  /** Packages that settings files install besides the lockfiles, by the path of the settings file. */
  readonly packages = new Map<string, Collected>();
  private readonly installed = new Set<string>();
  private read = 0;

  constructor(private readonly root: string) {}

  /** The parsed file, undefined when there is none; throws when it cannot be read. */
  private load<T>(folder: string, name: string, parse: (content: string, name: string) => T): Promise<T | undefined> {
    const path = join(folder, name);
    let result = this.parsed.get(path) as Promise<T | undefined> | undefined;
    if (!result) {
      result = readSettings(path).then(content => {
        if (content === undefined) return undefined;
        this.read += content.length;
        if (this.read > MAX_TOTAL) throw new LockfileError("settings_too_large_together");
        return parse(content, name);
      });
      this.parsed.set(path, result);
    }
    return result;
  }

  /** Read what one settings file installs, once. */
  private async install(folder: string, name: string, read: (path: string) => Collected | Promise<Collected>): Promise<void> {
    const path = relative(this.root, join(folder, name)).split(sep).join("/");
    if (this.installed.has(path)) return;
    this.installed.add(path);
    const collected = await read(path);
    if (collected.packages.length || collected.leftOut.size || collected.error) this.packages.set(path, collected);
  }

  /**
   * Decide whether npm packages come from the public registry. Any settings file that points elsewhere wins.
   * A settings file that cannot be read makes the question unanswerable, which is an error.
   */
  async npmDefault(lockfile: string): Promise<NpmDefault> {
    const settings: Registries[] = [];
    let unreadable = false;
    for (const folder of await foldersAbove(this.root, lockfile)) {
      for (const [name, parse] of FILES) {
        try {
          const found = await this.load(folder, name, parse);
          if (found) settings.push(found);
        } catch { unreadable = true; }
      }
    }
    if (unreadable) throw new LockfileError("registry_settings_unreadable");
    if (posix.basename(lockfile) === "yarn.lock" && settings.some(s => s.unfrozen)) throw movesInstallError();
    return registriesPublic(settings);
  }

  /** The entries that the project needs and a classic yarn.lock lacks: Yarn would install those packages without a word. */
  async yarnComplete(lockfile: string, specs: Set<string>, dependencies: [string, string][]): Promise<string[]> {
    const folder = join(this.root, posix.dirname(lockfile));
    let manifest: Json | undefined;
    try { manifest = await this.load(folder, "package.json", parseJson); } catch { throw new LockfileError("package_json_unreadable"); }
    if (isObject(manifest?.installConfig) && manifest.installConfig.pnp) throw movesInstallError();
    return missingEntries(manifest ?? {}, await workspaceManifests(folder, manifest ?? {}), specs, dependencies);
  }

  /** Whether `npx` started in the project takes this package from the public registry. Undefined when the settings cannot be read. */
  async npxPublic(): Promise<NpmDefault | undefined> {
    try {
      const found: Registries[] = [];
      for (const folder of await foldersAbove(this.root, "")) found.push(await this.load(folder, ".npmrc", parseNpmrc) ?? { scopes: new Map() });
      return registriesPublic(found);
    } catch { return undefined; }
  }

  /** Add the `configDependencies` that pnpm installs before the packages of this lockfile. */
  async pnpm(lockfile: string): Promise<void> {
    // The settings around the file itself decide where its packages come from.
    const read = (entries: [string, unknown][]) => async (path: string) =>
      configDependencies(entries, await this.npmDefault(path.startsWith("../") ? "" : path));
    for (const folder of await foldersAbove(this.root, lockfile)) {
      const workspace = await this.load(folder, "pnpm-workspace.yaml", parsePnpmWorkspace);
      if (workspace?.configDependencies?.length) await this.install(folder, "pnpm-workspace.yaml", read(workspace.configDependencies));
      let manifest: Json | undefined;
      try { manifest = await this.load(folder, "package.json", parseJson); } catch { throw new LockfileError("pnpm_settings_unreadable"); }
      const pnpm = manifest?.pnpm;
      if (isObject(pnpm) && isObject(pnpm.configDependencies)) await this.install(folder, "package.json", read(Object.entries(pnpm.configDependencies)));
    }
  }

  /** Whether uv takes packages of this requirements file from an index other than PyPI, or might. */
  async uvUsesOtherIndex(file: string): Promise<boolean> {
    for (const folder of await foldersAbove(this.root, file)) {
      for (const name of UV_FILES) {
        try { if ((await this.load(folder, name, parseUvSettings))?.otherIndex) return true; } catch { return true; }
      }
    }
    return false;
  }

  /**
   * Add what uv settings override in requirements files. uv reads the settings of the folder it is started in,
   * so every settings file in the project counts, and the ones above it.
   */
  async uvOverrides(files: string[], withhold: boolean): Promise<void> {
    const places = [...files.filter(f => UV_FILES.includes(posix.basename(f))).map(f => [join(this.root, posix.dirname(f)), posix.basename(f)] as const),
      ...(await foldersAbove(this.root, "")).flatMap(folder => UV_FILES.map(name => [folder, name] as const))];
    for (const [folder, name] of places) {
      let uv: UvSettings | undefined;
      try { uv = await this.load(folder, name, parseUvSettings); } catch { continue; } // counted as another index
      if (uv && (uv.overrides.length || uv.constraints.length)) await this.install(folder, name, () => overridden(uv, withhold || uv.otherIndex));
    }
  }

  /** Why this settings file keeps the scan from knowing what gets installed; undefined when it does not. */
  async problem(file: string, requirements: boolean): Promise<string | undefined> {
    const name = posix.basename(file), folder = join(this.root, posix.dirname(file)), known = FILES.find(([n]) => n === name);
    if (!known && !requirements) return undefined; // uv.lock does not depend on uv settings
    try {
      if (known) await this.load(folder, name, known[1]); else await this.load(folder, name, parseUvSettings);
      return undefined;
    } catch (e) {
      return e instanceof LockfileError ? e.message : "registry_settings_unreadable";
    }
  }
}

/** Files that can change what gets installed, by name. */
export const isSettingsFile = (name: string): boolean => UV_FILES.includes(name) || FILES.some(([known]) => known === name);
