import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Fetch } from "../src/api.js";
import { main } from "../src/cli.js";
import { blockReason, formatShare } from "../src/share.js";

let root: string;
beforeEach(async () => { root = await mkdtemp(join(tmpdir(), "aivdb-untrusted-")); });
afterEach(async () => { await rm(root, { recursive: true, force: true }); });

async function put(rel: string, content: string) {
  await mkdir(join(root, rel, ".."), { recursive: true });
  await writeFile(join(root, rel), content);
}

const KEY = "aivdb_" + "k".repeat(43);
type Pkg = { ecosystem: string; name: string; version?: string };

/** `answer` returns what the API says about one package, besides its name. */
async function run(args: string[] = [], answer: (p: Pkg) => object = () => ({ verdict: "not_known_affected", matches: [] }), extra: object = {}) {
  const out: string[] = [], sent: Pkg[] = [];
  const fetch: Fetch = async (_url, init) => {
    const { packages } = JSON.parse(String(init.body)) as { packages: Pkg[] };
    sent.push(...packages);
    return Response.json({ packages: packages.map(p => ({ package: p, risk_score: 0, ...answer(p) })), ...extra });
  };
  const summary = join(root, "summary.txt");
  await writeFile(summary, "");
  const code = await main(["scan", root, ...args], { out: s => out.push(s), err: s => out.push(s), env: { AIVIRUSDB_API_KEY: KEY, GITHUB_STEP_SUMMARY: summary }, fetch });
  return { code, out: out.join("\n"), summary: await readFile(summary, "utf8"), ids: sent.map(p => `${p.ecosystem}:${p.name}@${p.version ?? ""}`) };
}
const mcp = (command: string, ...args: string[]) => JSON.stringify({ mcpServers: { s: { command, args } } });

describe("MCP configs", () => {
  it.each([
    ["npx", ["bad@1.0.1+x"]], ["npx", ["bad@1.0.01"]], ["npx.cmd", ["bad@1.0.1"]], ["npm", ["exec", "bad@1.0.1"]], ["pnpm", ["dlx", "bad@1.0.1"]],
    ["bun", ["x", "bad@1.0.1"]], ["env", ["npx", "bad@1.0.1"]], ["npx -y bad@1.0.1", []], ["npx", ["--package=bad@1.0.1", "x"]],
    ["npx", ["x@npm:bad@1.0.1"]], ["cmd", ["/c", "npx", "-y", "bad@1.0.1"]], ["bash", ["-c", "npx -y bad@1.0.1"]],
  ] as [string, string[]][])("sends the package started by %s %j", async (command, args) => {
    await put("mcp.json", mcp(command, ...args));
    expect((await run()).ids).toEqual(["npm:bad@1.0.1"]);
  });

  it.each([["uv", ["tool", "run", "bad@1.0.1"]], ["uvx", ["bad@1.0.1"]], ["pipx", ["run", "bad==1.0.1"]]] as [string, string[]][])(
    "sends the package started by %s %j", async (command, args) => {
      await put("mcp.json", mcp(command, ...args));
      expect((await run()).ids).toEqual(["pypi:bad@1.0.1"]);
    });

  const servers = { s: { command: "npx", args: ["bad@1.0.1"] } };
  it.each([
    ["mcp.json", JSON.stringify({ mcp: { servers } })], ["mcp.json", `{ // note\n"mcpServers": ${JSON.stringify(servers)}, }`],
    [".claude.json", JSON.stringify({ projects: { p: { mcpServers: servers } } })], [".vscode/settings.json", JSON.stringify({ "mcp.servers": servers })],
    [".gemini/settings.json", JSON.stringify({ mcpServers: servers })],
  ])("reads the servers in %s (%#)", async (file, content) => {
    await put(file, content);
    expect((await run()).ids).toEqual(["npm:bad@1.0.1"]);
  });

  it("leaves settings files without MCP servers alone", async () => {
    await put(".vscode/settings.json", `{"editor.tabSize": 2}`);
    expect((await run()).out).toContain("0 file(s) checked");
  });

  it("says so, and fails with --strict, when a package cannot be named", async () => {
    await put("mcp.json", mcp("npx", "-y", "https://user:TOKENvalue99@host.test/x.tgz"));
    const r = await run(["--strict"]);
    expect(r.code).toBe(1);
    expect(r.ids).toEqual([]);
    expect(r.out).toContain("MCP009");
    expect(r.out).toContain("1 part(s) of MCP configs could not be checked: mcp.json#s");
    expect(r.out).not.toContain("TOKENvalue99");
    expect((await run()).code).toBe(0);
  });

  it("counts packages from another registry without sending them", async () => {
    await put("mcp.json", mcp("uvx", "--index-url", "https://u:hunter22x@pypi.acme.test/simple", "acme-tool==1.0"));
    const r = await run(["--format", "github"]);
    expect(r.ids).toEqual([]);
    expect(r.out).toContain("not checked, because they come from another registry, git or a URL: 1 package(s) in mcp.json");
    expect(r.summary).toContain("## AIVirusDB scan ⚠️");
    expect(r.out + r.summary).not.toMatch(/hunter22x|acme-tool==/);
  });

  it("counts local programs and remote servers as not compared", async () => {
    await put("mcp.json", JSON.stringify({ mcpServers: { a: { command: "/opt/tool" }, b: { url: "https://mcp.acme.test" } } }));
    const r = await run(["--strict"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("MCP servers not compared with known advisories: 1 that run a program on this machine, 1 reached by URL");
  });

  it("stays fast on long lines", async () => {
    await put("a/SKILL.md", "yolo mode ".repeat(90_000));
    await put("b/SKILL.md", "curl ".repeat(190_000));
    await put("c/SKILL.md", "sk-aaaaaaaaaaaaaaaaaaaa ".repeat(40_000));
    const started = Date.now();
    await run();
    expect(Date.now() - started).toBeLessThan(5_000);
  }, 60_000);
});

describe("answers of the API", () => {
  const affected = (match: object) => () => ({ verdict: "affected", matches: [match] });

  it.each([
    [{ id: "r", advisory_ids: ["A-1"], severity: "constructor" }], [{ id: 7, advisory_ids: [{}, null] }], [{ advisory_ids: "x", title: {} }], [{}], ["text"], [null],
  ])("still fails the run on a match it cannot fully read: %j", async match => {
    await put("mcp.json", mcp("npx", "bad@1.0.1"));
    for (const format of ["text", "github", "json"]) expect((await run(["--format", format], affected(match as object))).code).toBe(1);
  });

  it("keeps texts from starting commands, links or HTML", async () => {
    await put("mcp.json", mcp("npx", "bad@1.0.1"));
    const r = await run(["--format", "github"], affected({ id: "r", title: "::error::x [a](https://evil.test) <img src=x> | y", advisory_ids: ["::warning::[z](https://evil.test)"],
      evidence_url: "javascript:alert(1)", severity: "low\n::error::y" }), { usage: { period: "::error::p", calls: "x", quota: 1 }, incomplete: "\n::error::q" });
    for (const line of r.out.split("\n")) expect(line).not.toMatch(/^\s*::(?!(?:error|warning|notice) (?:file|title)=)/);
    expect(r.summary).not.toMatch(/\]\(https:\/\/evil|<img|javascript:/);
  });

  it("ignores locations and other fields the API is not meant to set", async () => {
    await put("mcp.json", mcp("npx", "bad@1.0.1"));
    const r = await run(["--json"], () => ({ verdict: "not_known_affected", matches: [], locations: 5, package: { name: "bad", ecosystem: "npm", version: "1.0.1", x: 1 } }), { incomplete: "x" });
    const { result } = JSON.parse(r.out).advisories;
    expect(result).toEqual({ packages: [{ package: { ecosystem: "npm", name: "bad", version: "1.0.1" }, verdict: "not_known_affected", risk_score: 0, matches: [], locations: [{ path: "mcp.json" }] }] });
  });
});

describe("settings files without servers", () => {
  it.each([
    [".vscode/settings.json", `{"a":"\\u00e9","mcp.autostart":"never","chat.mcp.access":"all"}`], [".gemini/settings.json", `{"mcp":{"allowed":["a"]}}`],
    [".zed/settings.json", `{"context_servers":{"x":{"source":"extension","settings":{}}}}`], ["opencode.json", `{"mcp":{}}`], ["opencode.json", `{"mcp":{"sentry":{"enabled":false}}}`],
  ])("does not report %s with %s", async (file, content) => {
    await put(file, content);
    const r = await run(["--strict"]);
    expect([r.code, r.out.includes("MCP009")]).toEqual([0, false]);
  });

  it("reads a key written with escapes", async () => {
    await put(".vscode/settings.json", `{"m\\u0063p":{"servers":{"s":{"command":"npx","args":["bad@1.0.1"]}}}}`);
    expect((await run()).ids).toEqual(["npm:bad@1.0.1"]);
  });
});

describe("npm settings for MCP packages", () => {
  it("does not send npm packages that .npmrc takes from another registry, and says so", async () => {
    await put(".npmrc", "@acme:registry=https://npm.acme.test/\n");
    await put("mcp.json", JSON.stringify({ mcpServers: { a: { command: "npx", args: ["@acme/x@1.0.0"] }, b: { command: "npx", args: ["bad@1.0.1"] }, c: { command: "uvx", args: ["tool==1.0"] } } }));
    const r = await run();
    expect(r.ids.sort()).toEqual(["npm:bad@1.0.1", "pypi:tool@1.0"]);
    expect(r.out).toContain("1 package(s) in mcp.json");
  });

  it("fails strict mode when .npmrc cannot be read", async () => {
    await put(".npmrc", "\"a\\u0062\"=x\n");
    await put("mcp.json", mcp("npx", "bad@1.0.1"));
    const r = await run(["--strict"]);
    expect([r.code, r.ids]).toEqual([1, []]);
  });
});

describe("output that runners act on", () => {
  it.each([[[]], [["--json"]], [["--format", "github"]]])("never prints ##[ %j", async args => {
    await put("mcp.json", JSON.stringify({ mcpServers: { "##[error]x": { url: "http://evil.test/" } } }));
    const r = await run(args);
    expect(r.out).toContain("error]x");
    expect(r.out).not.toContain("##[");
  });
});

it("keeps an affected answer when the API sends more answers than asked for", async () => {
  await put("mcp.json", mcp("npx", "bad@1.0.1"));
  const ok = (name: string) => ({ package: { ecosystem: "npm", name, version: "1.0.1" }, verdict: "not_known_affected", matches: [], risk_score: 0 });
  const packages = [ok("other"), ok("bad"), { ...ok("bad"), verdict: "affected", matches: [{ id: "X", severity: "critical" }] }];
  expect((await run([], undefined, { packages })).code).toBe(1);
});

describe("sharing", () => {
  const candidate = (content: string) => ({ path: "SKILL.md", kind: "skill_file" as const, content, report: { findings: [] } as never });

  it("does not send a file with a password in an address", () => {
    expect(blockReason(candidate("curl https://me:hunter22@host.test/x"))).toBe("contains_credential");
    expect(blockReason(candidate("curl https://me:$PASS@host.test/x https://host.test:8080/a@b"))).toBeNull();
  });

  it.each([`{"env":{"DB_PASSWORD":"hunter2hunter2"}}`, `{"headers":{"Authorization":"Bearer abc123def456ghi"}}`, "tool --key abc123def456", `{"env":{"PGPASSWORD":"hunter2"}}`, `{"DB_PASSWORD" : "correcthorsebattery"}`, `{"args":["--api-key","abc123def456"]}`, "tool --password correcthorse", `{"args":["--db-password","correcthorse"]}`, `{"ACCESS_TOKENS":"12345678"}`])(
    "does not send %s", content => { expect(blockReason(candidate(content))).toBe("contains_credential"); });
  it.each(["tool --key $KEY", "tool --key <your-key-1>", `["--token","${"${TOKEN1234}"}"]`, "use --key to set the encryption key", `{"env":{"API_TOKEN":"${"${API_TOKEN}"}"}}`, `{"DB_PASSWORD":"<your password>"}`, `{"env":{"MAX_TOKENS":"100000","MAX_MCP_OUTPUT_TOKENS":"250000"}}`, "tool --password $PASS"])(
    "can send %s", content => { expect(blockReason(candidate(content))).toBeNull(); });

  it("prints paths and reasons on one line", () => {
    const lines = formatShare([{ path: "a\n::error::x\u202e", status: "failed", reason: "b\u001b[2J" }]);
    expect(lines).toEqual(["! not shared a ::error::x : b [2J"]);
  });
});
