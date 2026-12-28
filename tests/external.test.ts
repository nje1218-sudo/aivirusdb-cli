import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Fetch } from "../src/api.js";
import { main } from "../src/cli.js";

/** Public advisories the API passes on without review: shown and marked, but a failure only when asked for. */
let root: string;
beforeEach(async () => { root = await mkdtemp(join(tmpdir(), "aivdb-external-")); });
afterEach(async () => { await rm(root, { recursive: true, force: true }); });

const KEY = "aivdb_" + "k".repeat(43);
const external = (severity: string, extra: object = {}) => ({
  id: "GHSA-aaaa-bbbb-cccc", title: "Known vulnerability GHSA-aaaa-bbbb-cccc in demo-mcp (npm)", advisory_ids: ["GHSA-aaaa-bbbb-cccc"], severity,
  fixed_versions: ["1.2.0", "2.1.0"], evidence_url: "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc", source: "osv.dev", reviewed: false, ...extra,
});
const ours = { id: "AIV-1", title: "Known flaw", advisory_ids: ["CVE-0000-0001"], severity: "high", evidence_url: "https://www.aivirusdb.com/threats/example/" };
const malicious = { id: "MAL-0000-1", title: "Malicious code in demo-mcp (npm)", advisory_ids: ["MAL-0000-1"], severity: "critical",
  evidence_url: "https://osv.dev/vulnerability/MAL-0000-1", source: "openssf-malicious-packages" };

async function run(matches: object[], args: string[] = [], extra: object = {}, dataset?: object) {
  await writeFile(join(root, ".mcp.json"), JSON.stringify({ mcpServers: { demo: { command: "npx", args: ["-y", "demo-mcp@1.0.0"] } } }));
  const out: string[] = [], err: string[] = [], summary = join(root, "summary.txt");
  await writeFile(summary, "");
  const fetch: Fetch = async (_url, init) => Response.json({
    packages: JSON.parse(String(init.body)).packages.map((p: object) => ({ package: p, verdict: "affected", risk_score: 0, matches, ...extra })), ...(dataset ? { dataset } : {}),
  });
  const code = await main(["scan", root, ...args], { out: s => out.push(s), err: s => err.push(s), env: { AIVIRUSDB_API_KEY: KEY, GITHUB_STEP_SUMMARY: summary }, fetch });
  return { code, out: out.join("\n"), err: err.join("\n"), summary: await readFile(summary, "utf8") };
}

describe("external advisories", () => {
  it.each(["critical", "high", "medium", "low", "unknown"])("a %s one does not fail the run by default", async severity => {
    expect((await run([external(severity)])).code).toBe(0);
    expect((await run([external(severity)], ["--fail-on", "low"])).code).toBe(0);
  });

  it("follow their own level, with an unknown severity as high", async () => {
    const at = async (severity: string, level: string) => (await run([external(severity)], ["--fail-on", "none", "--fail-on-external", level])).code;
    expect([await at("critical", "critical"), await at("high", "critical"), await at("high", "high"), await at("medium", "high")]).toEqual([1, 0, 1, 0]);
    expect([await at("unknown", "high"), await at("unknown", "critical"), await at("critical", "none")]).toEqual([1, 0, 0]);
  });

  it("never hide an AIVirusDB record or a malicious-package report", async () => {
    for (const match of [ours, malicious]) {
      expect((await run([external("low"), match])).code).toBe(1);
      expect((await run([match], ["--fail-on", "none", "--fail-on-external", "low"])).code).toBe(0);
    }
    // A mark on anything but a public vulnerability advisory changes nothing.
    for (const match of [{ ...malicious, reviewed: false }, { ...ours, reviewed: false }, external("low", { advisory_ids: ["MAL-1"], severity: "critical" }), { reviewed: false }]) {
      expect((await run([match])).code).toBe(1);
    }
    // Only the API's own mark makes a match external.
    for (const reviewed of [undefined, true, "false", null, 0]) expect((await run([external("high", { reviewed })])).code).toBe(1);
  });

  it("are marked as not reviewed, with their fixed versions, and the output says that they did not count", async () => {
    const { out } = await run([external("high"), ours], [], { omitted_matches: 3 });
    expect(out).toContain("! EXTERNAL GHSA-aaaa-bbbb-cccc  demo-mcp@1.0.0");
    expect(out).toContain("External advisory from osv.dev, high severity, not reviewed by AIVirusDB");
    expect(out).toContain("Named as fixed: 1.2.0; 2.1.0");
    expect(out).toContain("✖ ADVISORY CVE-0000-0001");
    expect(out).toContain("3 more advisories for this version are not listed.");
    expect(out).toContain("1 package(s) have public advisories that AIVirusDB has not reviewed and that do not fail the run");
    expect((await run([external("high")], ["--fail-on-external", "critical"])).out).toContain("The level for them is critical");
    expect((await run([external("high")], ["--fail-on-external", "high"])).out).not.toContain("do not fail the run");
    expect((await run([ours])).out).not.toContain("not reviewed");
  });

  it("are warnings on GitHub unless they fail the job, and the summary is not a check mark", async () => {
    const shown = await run([external("high")], ["--format", "github"]);
    expect(shown.out).toMatch(/^::warning file=.*GHSA-aaaa-bbbb-cccc/m);
    expect(shown.out).not.toContain("::error");
    expect(shown.summary).toContain("## AIVirusDB scan ⚠️");
    expect(shown.summary).toContain("not reviewed by AIVirusDB");
    expect(shown.summary).toContain("external advisories `none`");
    const failing = await run([external("high")], ["--format", "github", "--fail-on-external", "high"]);
    expect([failing.code, /^::error file=/m.test(failing.out), failing.summary.includes("❌")]).toEqual([1, true, true]);
  });

  it("keep their mark in JSON, and hostile fields cannot break the output", async () => {
    const { packages } = JSON.parse((await run([external("high")], ["--json"], { omitted_matches: 2 })).out).advisories.result;
    expect(packages[0]).toMatchObject({ omitted_matches: 2, matches: [{ source: "osv.dev", reviewed: false, fixed_versions: ["1.2.0", "2.1.0"] }] });
    const odd = await run([external("high", { source: "x\n::error::boo", fixed_versions: ["1\n::error::boo", 5, "", "<img src=x>"] })], ["--format", "github"], { omitted_matches: -1 });
    expect(odd.out).not.toMatch(/^::error::/m);
    expect(odd.summary).not.toContain("<img");
  });

  it("do not cover up a malicious-package check that was left open", async () => {
    const report = { unconfirmed_reports: [{ id: "MAL-2026-1", url: "https://osv.dev/vulnerability/MAL-2026-1" }] };
    const open = await run([external("low")], ["--format", "github"], report);
    expect([open.code, open.out.includes("MAL-2026-1"), open.summary.includes("MAL-2026-1"), open.summary.includes("⚠️")]).toEqual([0, true, true, true]);
    expect((await run([external("low")], ["--strict"], report)).code).toBe(1);
    const list = (malicious_packages: object) => run([external("low")], ["--strict"], {}, { records: 1, malicious_packages });
    expect((await list({ status: "unavailable", ecosystems: [] })).code).toBe(1);
    expect((await list({ status: "checked", ecosystems: ["pypi"] })).code).toBe(1);
    expect((await list({ status: "checked", ecosystems: ["npm", "pypi"] })).code).toBe(0);
  });

  it("refuses a level it does not know", async () => {
    const { code, err } = await run([], ["--fail-on-external", "severe"]);
    expect([code, err]).toEqual([2, "--fail-on-external must be one of critical, high, medium, low, none"]);
  });
});
