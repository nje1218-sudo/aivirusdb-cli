/**
 * Find the agent configuration files in a project directory.
 *
 * Only well-known file names are read. Nothing is followed outside the
 * project root (symlinks are skipped) and large files are ignored.
 */
import { lstat, readdir, readFile, realpath, stat } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import { isSettingsFile } from "./lockfiles/registry.js";

export type FileKind = "mcp_config" | "skill_file";

export interface FoundFile {
  /** Path relative to the scanned root, with forward slashes. */
  path: string;
  kind: FileKind;
  content: string;
}

const MAX_FILE_BYTES = 1_000_000;
const MAX_FILES = 500;
const MAX_DEPTH = 12;
export const MAX_LOCKFILE_BYTES = 20_000_000;
const MAX_LOCKFILES = 100;
const MAX_SETTINGS = 1000;
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".venv", "venv", "__pycache__", "vendor", "target"]);

/** Folders where lockfiles are copies that come with packages. Settings that point an installer there are reported. The other SKIP_DIRS are still searched for lockfiles. */
const NO_LOCKFILES = new Set(["node_modules", ".git"]);

const MCP_NAMES = new Set(["mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json"]);
/** Settings files that hold MCP servers next to other things: read only when they mention them. */
const SETTINGS = /(?:^|\/)(?:\.claude\.json|opencode\.jsonc?|\.(?:vscode|zed|gemini)\/settings\.json)$/;
/** A key that holds servers. JSON can write its letters as escapes, so any key with one counts too. */
const MENTIONS_MCP = /"(?:mcp|mcp\.servers|mcpServers|mcp_servers|context_servers|amp\.mcpServers|(?:[^"\\]|\\[^u])*\\u(?:[^"\\]|\\.)*)"\s*[:/]/;
const RULE_NAMES = new Set([
  "SKILL.md", ".cursorrules", ".windsurfrules", ".clinerules", "AGENTS.md", "CLAUDE.md", "GEMINI.md",
  "copilot-instructions.md",
]);

/** Classify a relative path, or return null when the file is not an agent config. */
export function classify(relPath: string): FileKind | null {
  const parts = relPath.split("/");
  const name = parts[parts.length - 1] ?? "";
  if (MCP_NAMES.has(name) || SETTINGS.test(relPath)) return "mcp_config";
  if (RULE_NAMES.has(name)) return "skill_file";
  const dir = parts.slice(0, -1).join("/");
  if (/(^|\/)\.cursor\/rules$/.test(dir) && /\.(mdc|md)$/.test(name)) return "skill_file";
  if (/(^|\/)\.claude\/(commands|agents)$/.test(dir) && name.endsWith(".md")) return "skill_file";
  if (/(^|\/)\.github\/prompts$/.test(dir) && name.endsWith(".prompt.md")) return "skill_file";
  return null;
}

const LOCK_NAMES = new Set([
  "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "Pipfile.lock",
]);

/** True for the lockfiles that --lockfiles reads, by file name. pnpm merges `pnpm-lock.<branch>.yaml` files when told to. */
export function isLockfile(relPath: string): boolean {
  const name = relPath.slice(relPath.lastIndexOf("/") + 1);
  return LOCK_NAMES.has(name) || /^pnpm-lock\..+\.yaml$/.test(name) || isRequirements(relPath);
}

/** `*requirements*.txt` in any case, or any `.txt` in a folder named `requirements`. */
export function isRequirements(relPath: string): boolean {
  return /(?:^|\/)(?:[^/]*requirements[^/]*|requirements\/[^/]+)\.txt$/i.test(relPath);
}

/** Lockfiles of installers this scanner cannot read. */
const UNSUPPORTED = /^(?:bun\.lockb?|pdm\.lock|pylock(?:\.[^.]+)?\.toml)$/;

/** A linked folder needs no search of its own when it points at one that is searched anyway. */
async function searchedAnyway(root: string, link: string): Promise<boolean> {
  try {
    if (!(await stat(link)).isDirectory()) return true; // a file: linked lockfiles are handled by name
    const real = relative(await realpath(root), await realpath(link)).split(sep);
    return real[0] !== ".." && !real.some(part => NO_LOCKFILES.has(part));
  } catch { return true; } // it leads nowhere
}

export interface DiscoverResult {
  files: FoundFile[];
  /** Relative paths of lockfiles; empty unless asked for. They are read one at a time, later. */
  lockfiles: string[];
  /** Relative paths of installer settings; empty unless lockfiles are asked for. */
  settings: string[];
  skipped: { path: string; reason: string }[];
}

export async function discover(root: string, options: { lockfiles?: boolean } = {}): Promise<DiscoverResult> {
  const files: FoundFile[] = [];
  const lockfiles: string[] = [];
  const settings: string[] = [];
  const skipped: { path: string; reason: string }[] = [];
  // Each limit is reported once, with the first path that went over it.
  const reached = new Set<string>();
  const limit = (reason: string, path: string) => { if (!reached.has(reason)) { reached.add(reason); skipped.push({ path, reason }); } };
  const done = () => reached.has("too_many_files") && (!options.lockfiles || (reached.has("too_many_lockfiles") && reached.has("too_many_settings_files")));

  async function walk(dir: string, depth: number, lockfilesOnly: boolean): Promise<void> {
    const here = relative(root, dir).split(sep).join("/") || ".";
    if (depth > MAX_DEPTH) return limit("folder_too_deep", here);
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      skipped.push({ path: here, reason: "folder_unreadable" });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (done()) return;
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join("/");
      const lockfile = options.lockfiles === true && isLockfile(rel);
      if (entry.isSymbolicLink()) {
        if (options.lockfiles && isSettingsFile(entry.name) && settings.length < MAX_SETTINGS) settings.push(rel); // reported when read
        else if (lockfile || (options.lockfiles && !(await searchedAnyway(root, full)))) skipped.push({ path: rel, reason: "symlink_not_followed" });
        continue;
      }
      if (entry.isDirectory()) {
        const only = lockfilesOnly || SKIP_DIRS.has(entry.name);
        if (!only || (options.lockfiles && !NO_LOCKFILES.has(entry.name))) await walk(full, depth + 1, only);
        continue;
      }
      if (!entry.isFile()) continue;
      if (lockfile) {
        if (lockfiles.length >= MAX_LOCKFILES) limit("too_many_lockfiles", rel);
        else if ((await lstat(full)).size > MAX_LOCKFILE_BYTES) skipped.push({ path: rel, reason: "file_too_large" });
        else lockfiles.push(rel);
        continue;
      }
      if (options.lockfiles && isSettingsFile(entry.name)) {
        if (settings.length >= MAX_SETTINGS) limit("too_many_settings_files", rel); else settings.push(rel);
        continue;
      }
      if (options.lockfiles && UNSUPPORTED.test(entry.name)) { skipped.push({ path: rel, reason: "format_not_supported" }); continue; }
      const kind = lockfilesOnly ? null : classify(rel);
      if (!kind) continue;
      if (files.length >= MAX_FILES) { limit("too_many_files", rel); continue; }
      const info = await lstat(full);
      if (info.size > MAX_FILE_BYTES) {
        skipped.push({ path: rel, reason: "file_too_large" });
        continue;
      }
      const content = await readFile(full, "utf8");
      if (SETTINGS.test(rel) && !MENTIONS_MCP.test(content)) continue;
      files.push({ path: rel, kind, content });
    }
  }

  await walk(root, 0, false);
  return { files, lockfiles, settings, skipped };
}
