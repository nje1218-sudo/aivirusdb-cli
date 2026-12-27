/** Shared result types for every check (MCP config, skill/rule files, permissions). */

export type Severity = "critical" | "high" | "medium" | "low";

export type TargetKind = "mcp_config" | "skill_file" | "permission_set" | "compose_config";

export interface Finding {
  /** Stable rule id, e.g. "SKL001". Never reused for a different meaning. */
  rule_id: string;
  severity: Severity;
  title: string;
  /** What was found and why it matters, in plain language. */
  detail: string;
  /** Where it was found: file path, MCP server name or permission provider. */
  location: string;
  /** 1-based line number for text files, when known. */
  line?: number;
  /** Short, redacted excerpt. Secret-looking values are always masked. */
  excerpt?: string;
  /** OWASP Top 10 for Agentic Applications ids this maps to (a mapping, not a certification). */
  owasp_asi: string[];
  /** Documentation backing the rule (official docs for permission rules). */
  references: string[];
  /** Example configuration that removes the finding. Adapt it before use. */
  fix?: string;
}

/** A package the caller wants checked against the advisory database (API side). */
export interface PackageRef {
  ecosystem: "npm" | "pypi" | "docker" | "unknown";
  name: string;
  /** Exact version when pinned; undefined when the config does not pin one. */
  version?: string;
  /** Where the reference came from, e.g. "mcp.json#servers.filesystem". */
  source: string;
  /** The config takes it from somewhere other than the public registry, so its name alone proves nothing. */
  other_registry?: true;
}

/** Part of an input that no package lookup or rule can say anything about. */
export interface NotCompared {
  /** File path, or the MCP server in it. */
  location: string;
  /**
   * PACKAGE_UNIDENTIFIED: a package is started or installed, but its name could not be read (also reported as MCP009).
   * NO_SERVERS_FOUND: no MCP server was found in the file (also reported as MCP009).
   * LOCAL_COMMAND: a program or script on the machine runs, alone or next to packages that were read. REMOTE_SERVER: a server reached by URL.
   */
  reason: "PACKAGE_UNIDENTIFIED" | "NO_SERVERS_FOUND" | "LOCAL_COMMAND" | "REMOTE_SERVER";
}

export type Verdict = "high_risk" | "review" | "no_known_issue";

export interface ScanReport {
  schema_version: "aivdb-scan-v1";
  rules_version: string;
  target_kind: TargetKind;
  /** SHA-256 of the normalized input, for blacklist lookups. Hex, lowercase. */
  fingerprint_sha256: string;
  risk_score: number;
  /**
   * "no_known_issue" means no rule matched. It is NOT a statement that the
   * target is safe; callers must not present it that way.
   */
  verdict: Verdict;
  findings: Finding[];
  /** Packages extracted for an advisory lookup; the engine does not look them up itself. */
  packages: PackageRef[];
  /** Findings beyond the ones in `findings`, which holds the most severe. The score counts them all. Absent when none. */
  omitted_findings?: number;
  /** What this scan could not check. An empty `findings` says nothing about these. MCP configs only; absent when none. */
  not_compared?: NotCompared[];
}
