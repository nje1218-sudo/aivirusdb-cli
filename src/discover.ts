/**
 * Find the agent configuration files in a project directory.
 *
 * Only well-known file names are read. Nothing is followed outside the
 * project root (symlinks are skipped) and large files are ignored.
 */
import { lstat, readdir, readFile } from "node:fs/promises";
import { join, relative, sep } from "node:path";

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
const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "build", ".next", ".venv", "venv", "__pycache__", "vendor", "target"]);

const MCP_NAMES = new Set(["mcp.json", ".mcp.json", "claude_desktop_config.json", "mcp_config.json"]);
const RULE_NAMES = new Set([
  "SKILL.md", ".cursorrules", ".windsurfrules", ".clinerules", "AGENTS.md", "CLAUDE.md", "GEMINI.md",
  "copilot-instructions.md",
]);

/** Classify a relative path, or return null when the file is not an agent config. */
export function classify(relPath: string): FileKind | null {
  const parts = relPath.split("/");
  const name = parts[parts.length - 1] ?? "";
  if (MCP_NAMES.has(name)) return "mcp_config";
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

/** True for the lockfiles that --lockfiles reads, by file name. */
export function isLockfile(relPath: string): boolean {
  const name = relPath.slice(relPath.lastIndexOf("/") + 1);
  return LOCK_NAMES.has(name) || (name.startsWith("requirements") && name.endsWith(".txt"));
}

export interface DiscoverResult {
  files: FoundFile[];
  /** Relative paths of lockfiles; empty unless asked for. They are read one at a time, later. */
  lockfiles: string[];
  skipped: { path: string; reason: string }[];
}

export async function discover(root: string, options: { lockfiles?: boolean } = {}): Promise<DiscoverResult> {
  const files: FoundFile[] = [];
  const lockfiles: string[] = [];
  const skipped: { path: string; reason: string }[] = [];
  // Each limit is reported once, with the first path that went over it.
  const reached = new Set<string>();
  const limit = (reason: string, path: string) => { if (!reached.has(reason)) { reached.add(reason); skipped.push({ path, reason }); } };
  const done = () => reached.has("too_many_files") && (!options.lockfiles || reached.has("too_many_lockfiles"));

  async function walk(dir: string, depth: number): Promise<void> {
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
        if (lockfile) skipped.push({ path: rel, reason: "symlink_not_followed" });
        continue;
      }
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(full, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      if (lockfile) {
        if (lockfiles.length >= MAX_LOCKFILES) limit("too_many_lockfiles", rel);
        else if ((await lstat(full)).size > MAX_LOCKFILE_BYTES) skipped.push({ path: rel, reason: "file_too_large" });
        else lockfiles.push(rel);
        continue;
      }
      const kind = classify(rel);
      if (!kind) continue;
      if (files.length >= MAX_FILES) { limit("too_many_files", rel); continue; }
      const info = await lstat(full);
      if (info.size > MAX_FILE_BYTES) {
        skipped.push({ path: rel, reason: "file_too_large" });
        continue;
      }
      files.push({ path: rel, kind, content: await readFile(full, "utf8") });
    }
  }

  await walk(root, 0);
  return { files, lockfiles, skipped };
}
