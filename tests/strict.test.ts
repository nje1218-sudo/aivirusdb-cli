import { chmod, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Fetch } from "../src/api.js";
import { main } from "../src/cli.js";

let root: string;
beforeEach(async () => { root = await mkdtemp(join(tmpdir(), "aivdb-strict-")); });
afterEach(async () => { await rm(root, { recursive: true, force: true }); });

async function put(rel: string, content: string) {
  await mkdir(join(root, rel, ".."), { recursive: true });
  await writeFile(join(root, rel), content);
}

const KEY = "aivdb_" + "k".repeat(43);
type Pkg = { name: string; version?: string };

/** `reply` returns a verdict per package, or a Response for the whole request (1-based number). */
async function run(args: string[], reply: (p: Pkg, request: number) => string | Response = () => "not_known_affected", key: string | undefined = KEY) {
  const out: string[] = [], err: string[] = [], requests: Pkg[][] = [];
  const fetch: Fetch = async (_url, init) => {
    const packages: Pkg[] = JSON.parse(String(init.body)).packages;
    const no = requests.push(packages);
    const results = [];
    for (const p of packages) {
      const verdict = reply(p, no);
      if (verdict instanceof Response) return verdict;
      if (verdict === "missing") continue;
      results.push({ package: p, verdict, risk_score: 0, ...(verdict === "unknown" ? { reason: "VERSION_NOT_PINNED" } : {}),
        matches: verdict === "affected" ? [{ id: "r1", advisory_ids: ["CVE-0000-0001"], severity: "high", evidence_url: null }] : [] });
    }
    return Response.json({ packages: results, usage: { period: "2026-12", calls: no, quota: 1000 } });
  };
  const summaryFile = join(root, "..", `summary-${root.split("-").pop()}.md`);
  await writeFile(summaryFile, "");
  const code = await main(["scan", root, ...args], { out: s => out.push(s), err: s => err.push(s), env: { AIVIRUSDB_API_KEY: key, GITHUB_STEP_SUMMARY: summaryFile }, fetch });
  const summary = await readFile(summaryFile, "utf8");
  await rm(summaryFile, { force: true });
  return { code, out: out.join("\n"), err: err.join("\n"), requests, summary };
}

const quota = () => Response.json({ error: "monthly_quota_exceeded" }, { status: 429 });
const manyRequirements = (n: number) => Array.from({ length: n }, (_, i) => `pkg-${i}==1.0.0`).join("\n") + "\n";
const MCP = JSON.stringify({ mcpServers: { a: { command: "npx", args: ["a@1.0.0"] } } });

describe("batches", () => {
  it.each([[100, [100]], [101, [100, 1]], [1000, Array(10).fill(100)]])("sends %i packages in the right requests", async (n, sizes) => {
    await put("requirements.txt", manyRequirements(n as number));
    const r = await run(["--lockfiles", "--strict"]);
    expect(r.requests.map(q => q.length)).toEqual(sizes);
    expect(r.code).toBe(0);
    expect(r.out).not.toContain("WARNING");
  });

  it("stops at 10 requests, direct dependencies first, and reports the rest as not checked", async () => {
    const packages: Record<string, unknown> = { "": { dependencies: { zz: "1" } }, "node_modules/zz": { version: "1.0.0" } };
    for (let i = 0; i < 1005; i++) packages[`node_modules/dep-${i}`] = { version: "1.0.0" };
    await put("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages }));
    await put("mcp.json", MCP);
    const r = await run(["--lockfiles", "--json"]);
    expect(r.code).toBe(0);
    expect(r.requests).toHaveLength(10);
    expect(r.requests[0]!.slice(0, 2).map(p => p.name)).toEqual(["a", "zz"]);
    expect(JSON.parse(r.out).lookup).toEqual({ packages: 1007, not_checked: 7, over_limit: 7, not_sendable: 0 });
    const text = await run(["--lockfiles", "--strict"]);
    expect(text.code).toBe(1);
    expect(text.out).toContain("7 over the limit of 1000 packages per run");
    expect(text.out).toContain("Failed by --strict");
  });

  it("sends one entry for a package named in several files and annotates each file", async () => {
    await put("mcp.json", MCP);
    await put("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "node_modules/a": { version: "1.0.0" } } }, null, 2));
    await put("requirements.txt", "Foo_Bar==1.0\n");
    await put("requirements-dev.txt", "foo-bar==1.0\n");
    const r = await run(["--lockfiles", "--format", "github"], () => "affected");
    expect(r.requests).toHaveLength(1);
    expect(r.requests[0]).toHaveLength(2);
    expect(r.out.match(/^::error file=[^,]*mcp\.json,title=CVE/gm)).toHaveLength(1);
    expect(r.out.match(/^::error file=[^,]*package-lock\.json,line=4,title=CVE/gm)).toHaveLength(1);
    expect(r.out.match(/^::error file=[^,]*requirements(-dev)?\.txt,line=1,title=CVE/gm)).toHaveLength(2);
  });

  it("keeps earlier results when a later request fails", async () => {
    await put("requirements.txt", manyRequirements(150));
    const failLater = (p: Pkg, no: number) => no === 2 ? quota() : p.name === "pkg-3" ? "affected" : "not_known_affected";
    const hit = await run(["--lockfiles", "--format", "github"], failLater);
    expect(hit.code).toBe(1);
    expect(hit.out).toContain("CVE-0000-0001");
    expect(hit.out).toMatch(/^::warning title=AIVirusDB advisory lookup incomplete::.*monthly_quota_exceeded.*50 of 150/m);
    expect(hit.summary).toContain("50 of 150 package(s) were not checked");

    const noHit = (_p: Pkg, no: number) => no === 2 ? quota() : "not_known_affected";
    expect((await run(["--lockfiles"], noHit)).code).toBe(0);
    expect((await run(["--lockfiles", "--strict"], noHit)).code).toBe(1);
  });
});

describe("a lookup that does not complete", () => {
  it("warns but passes without --strict, in every format", async () => {
    await put("mcp.json", MCP);
    const text = await run([], quota);
    expect(text.code).toBe(0);
    expect(text.out).toMatch(/WARNING: The advisory lookup did not complete \(monthly_quota_exceeded\): 1 of 1/);
    const github = await run(["--format", "github"], quota);
    expect(github.code).toBe(0);
    expect(github.out).toMatch(/^::warning title=AIVirusDB advisory lookup incomplete::/m);
    expect(github.summary).toContain("## AIVirusDB scan ⚠️");
    expect(github.summary).toContain("did not complete (monthly_quota_exceeded)");
    const json = JSON.parse((await run(["--json"], quota)).out);
    expect(json.schema_version).toBe("aivdb-cli-scan-v1");
    expect(json.advisories).toEqual({ status: "skipped", reason: "monthly_quota_exceeded" });
    expect(json.incomplete).toHaveLength(1);
  });

  it("does not warn when no key is set", async () => {
    await put("mcp.json", MCP);
    const r = await run(["--format", "github"], undefined, "");
    expect(r.code).toBe(0);
    expect(r.out).not.toMatch(/warning title|WARNING/);
    expect(r.out).toContain("set AIVIRUSDB_API_KEY to check MCP packages");
  });
});

describe("--strict", () => {
  const cases: [string, () => Promise<void>, Parameters<typeof run>[1], string, RegExp][] = [
    ["no API key", () => put("mcp.json", MCP), undefined, "", /advisory lookup skipped \(no API key\): 1 of 1/],
    ["a badly formed API key", () => put("mcp.json", MCP), undefined, "bad", /api_key_format_invalid/],
    ["an exhausted quota", () => put("mcp.json", MCP), quota, KEY, /monthly_quota_exceeded/],
    ["an unreadable response", () => put("mcp.json", MCP), () => new Response("<html>"), KEY, /api_response_invalid/],
    ["a missing answer", () => put("mcp.json", MCP), () => "missing", KEY, /api_response_incomplete/],
    ["an unknown verdict", () => put("mcp.json", MCP), () => "unknown", KEY, /1 package\(s\) with an unknown result: a@1\.0\.0/],
    ["an oversized file", () => put("SKILL.md", "x".repeat(1_000_001)), undefined, KEY, /SKILL\.md \(file_too_large\)/],
    ["a file that does not parse", () => put("mcp.json", "{"), undefined, KEY, /mcp\.json \(mcp_config_not_json\)/],
    ["a lockfile that does not parse", () => put("uv.lock", "version ="), undefined, KEY, /uv\.lock \(lockfile_toml_invalid \(line 1\)\)/],
    ["a folder nested too deep", () => put(`${"d/".repeat(13)}SKILL.md`, "x"), undefined, KEY, /\(folder_too_deep\)/],
    ["a name the API would refuse", () => put("mcp.json", MCP.replace("a@1.0.0", "a".repeat(215))), undefined, KEY, /1 part\(s\) of MCP configs could not be checked: mcp\.json#a/],
  ];
  it.each(cases)("fails on %s and says so; the same run passes without it", async (_name, setup, reply, key, reason) => {
    await setup();
    const args = ["--lockfiles", "--fail-on", "none"];
    expect((await run(args, reply, key)).code).toBe(0);
    const strict = await run([...args, "--strict"], reply, key);
    expect(strict.code).toBe(1);
    expect(strict.out.split("Failed by --strict")[1]).toMatch(reason);
    const github = await run([...args, "--strict", "--format", "github"], reply, key);
    expect(github.out).toMatch(/^::error title=AIVirusDB check incomplete \(strict\)::/m);
    expect(github.summary).toMatch(reason);
    const json = await run([...args, "--strict", "--json"], reply, key);
    expect(json.err).toMatch(reason);
    expect(JSON.parse(json.out).incomplete.length).toBeGreaterThan(0);
  });

  it.skipIf(process.getuid?.() === 0)("fails on a lockfile or folder that cannot be opened", async () => {
    await put("requirements.txt", "flask==1.0\n");
    await put("sub/x", "");
    await chmod(join(root, "requirements.txt"), 0);
    await chmod(join(root, "sub"), 0);
    const r = await run(["--lockfiles", "--strict"]);
    await chmod(join(root, "sub"), 0o700);
    expect(r.code).toBe(1);
    expect(r.out).toContain("requirements.txt (file_unreadable)");
    expect(r.out).toContain("sub (folder_unreadable)");
  });

  it("passes a complete check, nothing to look up, and packages left out as private", async () => {
    expect((await run(["--strict"], undefined, "")).code).toBe(0);
    await put("requirements.txt", "--index-url https://pypi.acme.test/simple\nacme-internal==1.0\n");
    const left = await run(["--lockfiles", "--strict"]);
    expect(left.code).toBe(0);
    expect(left.out).toContain("1 left out and not sent");
    expect(left.out + left.summary).not.toContain("acme-internal");
    expect(left.requests).toHaveLength(0);
    await put("mcp.json", MCP);
    expect((await run(["--lockfiles", "--strict"])).code).toBe(0);
  });

  it("gives up on an endless reply", async () => {
    await put("requirements.txt", "a==1.0.0\n");
    let sent = 0;
    const endless = () => new Response(new ReadableStream({ pull(c) { sent += 1_000_000; c.enqueue(new Uint8Array(1_000_000)); } }));
    const r = await run(["--lockfiles", "--strict"], endless);
    expect(r.code).toBe(1);
    expect(r.out).toContain("api_response_invalid");
    expect(sent).toBeLessThan(20_000_000);
  });

  it("prints no characters that hide or reorder text", async () => {
    await put("a\u202eb\u200b\u00ad\ufe0f\u{e0041}c/requirements.txt", "%%%\n");
    for (const format of ["text", "github", "json"]) {
      const r = await run(["--lockfiles", "--format", format]);
      expect(r.out + r.summary).toMatch(/a.{1,6}b.{1,40}c\/requirements/);
      expect(r.out + r.summary).not.toMatch(/[\u200b\u202e\u00ad\u{e0041}]/u);
    }
  });

  it("fails when an included requirements file was not checked", async () => {
    await put("requirements.txt", "-r base/missing.txt\nflask==3.0.0\n");
    expect((await run(["--lockfiles"])).code).toBe(0);
    const r = await run(["--lockfiles", "--strict"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain("1 file(s) included by a requirements file not checked");
  });

  it.each([["no lockfile at all", {}], ["only a lockfile it does not support", { "bun.lock": "{}" }], ["only a broken one", { "package-lock.json": "{" }]])(
    "fails and warns when nothing was checked: %s", async (_name, files) => {
      for (const [path, content] of Object.entries(files)) await put(path, content);
      const plain = await run(["--lockfiles", "--format", "github"]);
      expect(plain.code).toBe(0);
      expect(plain.out).toContain("::warning title=AIVirusDB dependencies not checked::");
      expect(plain.out).toContain("! WARNING: no supported lockfile could be read");
      expect(plain.summary).toContain("## AIVirusDB scan ⚠️");
      expect((await run(["--lockfiles", "--strict"])).code).toBe(1);
      expect((await run(["--strict"])).code).toBe(0);
    });

  it("warns, without failing, when every package was left out", async () => {
    await put("requirements.txt", "--find-links ./wheels\nflask==3.0.0\n");
    const r = await run(["--lockfiles", "--strict", "--format", "github"]);
    expect(r.code).toBe(0);
    expect(r.requests).toEqual([]);
    expect(r.out).toContain("! WARNING: no dependencies were checked in requirements.txt:");
    expect(r.summary).toContain("## AIVirusDB scan ⚠️");
  });

  it("names the file whose packages were all left out, also when another file was checked", async () => {
    await put("requirements.txt", "--find-links ./wheels\nflask==3.0.0\n");
    await put("package-lock.json", JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/a": { version: "1.0.0" } } }));
    const r = await run(["--lockfiles", "--format", "github"]);
    expect(r.requests.flat().map(p => p.name)).toEqual(["a"]);
    expect(r.out).toContain("! WARNING: no dependencies were checked in requirements.txt:");
    expect(r.out).toContain("::warning title=AIVirusDB dependencies not checked::");
    expect(r.summary).toContain("## AIVirusDB scan ⚠️");
  });

  it("does not show a check mark when lockfile packages were not looked up for lack of a key", async () => {
    await put("requirements.txt", "flask==3.0.0\n");
    expect((await run(["--lockfiles", "--format", "github"], undefined, "")).summary).toContain("## AIVirusDB scan ⚠️");
  });

  it("keeps usage errors at exit code 2", async () => {
    expect((await run(["--strict", "--fail-on", "extreme"])).code).toBe(2);
  });
});

describe("untrusted paths in output", () => {
  it("counts an affected package without details as a finding", async () => {
    await put("requirements.txt", "flask==3.0.0\n");
    const reply = () => Response.json({ packages: [{ package: { ecosystem: "pypi", name: "flask", version: "3.0.0" }, verdict: "affected", risk_score: 90, matches: [] }] });
    const r = await run(["--lockfiles", "--format", "github"], reply);
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/^::error file=\S*requirements\.txt,line=1,/m);
    expect(r.out).toContain("ADVISORY");
  });

  it("prints no control characters and no old-style runner command", async () => {
    const dir = "a\x1b]0;x\x07##[error]\x9b31m";
    await put(`${dir}/requirements.txt`, "flask==3.0.0\n:::bad\n");
    for (const format of ["text", "github", "json"]) {
      const r = await run(["--lockfiles", "--format", format]);
      expect(r.out + r.summary).not.toMatch(/[\x00-\x09\x0b-\x1f\x7f-\x9f]/);
      if (format === "github") expect(r.out).not.toContain("##[");
      if (format === "json") expect(JSON.parse(r.out).errors[0].path).toBe(`${dir}/requirements.txt`);
    }
  });

  it("cannot start a workflow command or leave a code span", async () => {
    const dir = "x\n::error::injected`|<b>";
    await put(`${dir}/requirements.txt`, "langflow==1.0.0\n???\n");
    const r = await run(["--lockfiles", "--strict", "--format", "github"], () => "affected");
    expect(r.code).toBe(1);
    expect(r.out.split("\n").filter(l => /^\s*::error::injected/.test(l))).toEqual([]);
    expect(r.summary.split("\n").filter(l => l.startsWith("::"))).toEqual([]);
    for (const line of r.summary.split("\n").filter(l => l.includes("injected"))) {
      expect(line.split("`").filter((_, i) => i % 2 === 0).join("")).not.toContain("<b>"); // only inside code spans
    }
  });
});
