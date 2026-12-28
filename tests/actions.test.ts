import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { Fetch } from "../src/api.js";
import { main } from "../src/cli.js";

let root: string;
beforeEach(async () => { root = await mkdtemp(join(tmpdir(), "aivdb-actions-")); });
afterEach(async () => { await rm(root, { recursive: true, force: true }); });

const KEY = "aivdb_" + "k".repeat(43);
const SITE = "https://www.aivirusdb.com/threats/example/";
const OSV = "https://osv.dev/vulnerability/MAL-0000-1";
const match = { id: "r1", title: "Known flaw", advisory_ids: ["CVE-0000-0001"], severity: "high", evidence_url: SITE };

const UPGRADE = { recommended_action: "upgrade", actions: [{ code: "UPGRADE", text: "Upgrade langflow 1.8.0 to a listed version.", versions: ["1.9.0"], basis: [{ id: "r1", url: SITE }] }] };
const REMOVE = { recommended_action: "remove", actions: [
  { code: "REMOVE", text: "Remove langflow 1.8.0 from every project.", basis: [{ id: "MAL-0000-1", url: OSV }] },
  { code: "ROTATE_CREDENTIALS", text: "Replace the credentials.", basis: [{ id: "MAL-0000-1", url: OSV }] },
] };
const RESTRICT = { recommended_action: "restrict", actions: [{ code: "RESTRICT", text: "No fix is available. Disable or isolate it.", basis: [{ id: "r1", url: SITE }] }] };
const VERIFY = { recommended_action: "verify", actions: [{ code: "VERIFY", text: "Pin an exact version of langflow and check again.", basis: [] }] };

/** One package, answered with `verdict` and whatever `extra` adds to the result. */
async function run(args: string[], verdict: string, extra: object = {}, matches: object[] = verdict === "affected" ? [match] : [], count = 1) {
  const names = Array.from({ length: count }, (_, i) => (i ? `langflow-${i}` : "langflow"));
  await writeFile(join(root, "requirements.txt"), names.map(n => `${n}==1.8.0`).join("\n") + "\n");
  const out: string[] = [];
  const fetch: Fetch = async (_url, init) => Response.json({
    packages: JSON.parse(String(init.body)).packages.map((p: object) => ({ package: p, verdict, risk_score: 0, matches, ...extra })),
  });
  const summary = join(root, "summary.txt");
  await writeFile(summary, "");
  const code = await main(["scan", root, "--lockfiles", ...args], { out: s => out.push(s), err: () => {}, env: { AIVIRUSDB_API_KEY: KEY, GITHUB_STEP_SUMMARY: summary }, fetch });
  return { code, out: out.join("\n"), summary: await readFile(summary, "utf8") };
}

describe("steps in the text report", () => {
  it.each([["affected", UPGRADE], ["affected", REMOVE], ["affected", RESTRICT], ["unknown", VERIFY]])("shows %s steps", async (verdict, handling) => {
    const r = await run([], verdict as string, handling);
    expect(r.out).toContain(`What to do (${handling.recommended_action}):`);
    handling.actions.forEach((a, i) => expect(r.out).toContain(`${i + 1}. ${a.text}`));
    expect(r.code).toBe(verdict === "affected" ? 1 : 0);
  });

  it("names the versions and the source", async () => {
    const { out } = await run([], "affected", UPGRADE);
    expect(out).toContain("Versions: 1.9.0");
    expect(out).toContain(`Source: ${SITE}`);
  });

  it("keeps a range with a comma apart from the other versions", async () => {
    const { out } = await run([], "affected", { recommended_action: "remove", actions: [{ ...REMOVE.actions[0], versions: ["1.0.1", ">= 0.9.0, <= 1.0.2"] }] });
    expect(out).toContain("Versions: 1.0.1; >= 0.9.0, <= 1.0.2");
  });

  it("notes a package whose other versions are reported, without counting it as an issue", async () => {
    const r = await run([], "not_known_affected", { recommended_action: "verify", actions: [
      { code: "DO_NOT_INSTALL_OR_UPGRADE", text: "Do not install the listed versions.", versions: ["2.0.0"], basis: [{ id: "MAL-0000-1", url: OSV }] }] });
    expect(r.out).toContain("NOTE     langflow@1.8.0");
    expect(r.out).toContain("Versions: 2.0.0");
    expect(r.out).toContain("not a guarantee of safety");
    expect(r.code).toBe(0);
  });
});

describe("an API that does not send steps", () => {
  it.each(["affected", "unknown", "not_known_affected"])("reports %s as before", async verdict => {
    for (const args of [[], ["--format", "github"]]) {
      const plain = await run(args, verdict);
      const empty = await run(args, verdict, { recommended_action: null, actions: [] });
      expect(plain.out + plain.summary).not.toMatch(/What to do|NOTE/);
      expect(empty).toEqual(plain);
    }
    const json = JSON.parse((await run(["--json"], verdict)).out).advisories.result.packages[0];
    expect(json).not.toHaveProperty("actions");
    expect(json).not.toHaveProperty("recommended_action");
  });
});

describe("steps in other formats", () => {
  it("passes them through in JSON", async () => {
    const json = JSON.parse((await run(["--json"], "affected", UPGRADE)).out).advisories.result.packages[0];
    expect(json).toMatchObject(UPGRADE);
  });

  it("puts them on the first annotation of a package and in the summary", async () => {
    const r = await run(["--format", "github"], "affected", UPGRADE, [match, { ...match, id: "r2", advisory_ids: ["CVE-0000-0002"] }]);
    const errors = r.out.split("\n").filter(l => l.startsWith("::error"));
    expect(errors).toHaveLength(2);
    expect(errors[0]).toContain("%0AWhat to do (upgrade):%0A1. Upgrade langflow");
    expect(errors[1]).not.toContain("What to do");
    expect(r.summary).toContain("### What to do");
    expect(r.summary).toContain(`Source: [r1](${SITE})`);
  });

  it("lists at most 50 packages in the summary and says how many are left", async () => {
    const r = await run(["--format", "github"], "unknown", VERIFY, [], 53);
    expect(r.summary.match(/What to do \(verify\)/g)).toHaveLength(50);
    expect(r.summary).toContain("Steps for 3 more package(s) are not shown here.");
  });
});

describe("order of steps", () => {
  it("puts the step the heading names first, and leaves JSON as the API sent it", async () => {
    const handling = { recommended_action: "upgrade", actions: [{ code: "DO_NOT_INSTALL_OR_UPGRADE", text: "Do not install the listed versions.", basis: [] }, UPGRADE.actions[0]] };
    const text = await run([], "affected", handling);
    const gh = await run(["--format", "github"], "affected", handling);
    for (const out of [text.out, gh.out]) expect(out).toContain("1. Upgrade langflow");
    expect(gh.summary).toContain("1. `Upgrade langflow");
    expect(gh.summary).toContain("2. `Do not install");
    expect(JSON.parse((await run(["--json"], "affected", handling)).out).advisories.result.packages[0].actions[0].code).toBe("DO_NOT_INSTALL_OR_UPGRADE");
  });
});

describe("which steps are shown", () => {
  const step = (code: string) => ({ code, text: `Text of ${code}.`, basis: [] });

  it("does not put a verify step before a warning not to install", async () => {
    const { out } = await run([], "affected", { recommended_action: "verify", actions: [step("DO_NOT_INSTALL_OR_UPGRADE"), step("VERIFY")] });
    expect(out).toContain("1. Text of DO_NOT_INSTALL_OR_UPGRADE.");
    expect(out).toContain("2. Text of VERIFY.");
  });

  it("keeps the main step within the limit, accepts digits in codes, and says how many steps are missing", async () => {
    const actions = [step("ENABLE_2FA"), ...Array.from({ length: 12 }, (_, i) => step(`EXTRA_${i}`)), step("REMOVE"), { code: "BAD" }];
    const handling = { recommended_action: "remove", actions };
    const text = await run([], "affected", handling), gh = await run(["--format", "github"], "affected", handling);
    for (const out of [text.out, gh.out, gh.summary]) {
      expect(out).toMatch(/1\. `?Text of REMOVE\./);
      expect(out).toMatch(/2\. `?Text of ENABLE_2FA\./);
      expect(out).toContain("5 more step(s) from AIVirusDB cannot be shown here.");
    }
  });
});

describe("steps that cannot be trusted", () => {
  it("shortens very long text and drops very long versions and addresses", async () => {
    const actions = [{ code: "VERIFY", text: "x".repeat(50_000), versions: ["9".repeat(5000), "1.0.0"], basis: [{ id: "r1", url: `https://a.test/${"y".repeat(5000)}` }] }];
    const { out } = await run([], "affected", { recommended_action: "verify", actions });
    expect(out.length).toBeLessThan(2500);
    expect(out).toContain("x…");
    expect(out).toContain("Versions: 1.0.0");
  });

  it.each([["a string", "remove it"], ["wrong items", [null, 1, { code: "REMOVE" }, { code: "x\n", text: "t" }, { code: "REMOVE", text: " " }]]])(
    "drops %s but keeps the verdict", async (_name, actions) => {
      const r = await run([], "affected", { recommended_action: "install", actions });
      expect(r.out).toContain("CVE-0000-0001");
      expect(r.out).not.toContain("What to do");
      expect(r.code).toBe(1);
    });

  it("cannot start a workflow command, end a code span or add an unsafe link", async () => {
    const actions = [{ code: "VERIFY", text: "a`<b>\n::error::x", versions: ["1`\n::warning::y"], basis: [{ id: "r1", url: "javascript:alert(1)" }, { id: "r](x", url: SITE }] }];
    const text = await run([], "affected", { recommended_action: "verify", actions });
    const gh = await run(["--format", "github"], "affected", { recommended_action: "verify", actions });
    for (const line of (text.out + "\n" + gh.out + "\n" + gh.summary).split("\n")) expect(line).not.toMatch(/^::(error|warning)::/);
    expect(gh.summary).toContain("1. `a'<b> ::error::x`<br>`Versions: 1' ::warning::y`");
    expect(text.out + gh.out + gh.summary).not.toContain("javascript:");
    expect(gh.summary).not.toContain("r](x");
  });
});
