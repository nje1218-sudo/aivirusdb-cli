# aivirusdb

Pre-flight security scan for AI agent projects. One command checks the parts of
a project that an agent trusts without asking:

- **MCP server configs**: `mcp.json`, `.mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`,
  and the MCP servers in `.claude.json`, `opencode.json` and the settings of VS Code, Zed and Gemini CLI
- **Agent Skills and rule files**: `SKILL.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`,
  `.cursor/rules/*.mdc`, `.claude/commands/*.md`, `.claude/agents/*.md`, `AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `copilot-instructions.md`, `.github/prompts/*.prompt.md`
- **Permission sets** (optional): the GitHub OAuth scopes your agent's token holds
- **Dependencies** (optional, `--lockfiles`): packages in lockfiles and `requirements*.txt`, against known advisories

```bash
npx aivirusdb scan .
```

## What it looks for

| Rule | Severity | Finds |
|---|---|---|
| `MCP001` | medium | MCP server package started without an exact version (can change after you approved it) |
| `MCP002` | high | Credentials written inline in an MCP config |
| `MCP003` | high | Remote MCP server over plain HTTP |
| `MCP004` | high | MCP server that is code written in the config (`bash -c`, `cmd /c`, `powershell -c`, `python -c`, `node -e`) and does more than start one package |
| `MCP009` | low | Part of an MCP config could not be checked, for example a package started from a URL or a git address |
| `SKL001` | high | Instructions to read local credential files (`.env`, cloud/SSH keys, registry tokens) |
| `SKL002` | critical | Download-and-execute of remote code |
| `SKL003` | critical | Reverse-shell patterns |
| `SKL004` | critical | Sending environment variables or credential files to a remote endpoint |
| `SKL005` | high | Instructions to hide actions from the user, or to ignore earlier instructions |
| `SKL006` | high | Decoding and running an embedded payload |
| `SKL007` | high | Disabling approval prompts or sandboxing |
| `PRM-GH-001`…`005` | medium–critical | Risky GitHub scope combinations, e.g. `repo` + `workflow` |

Each finding maps to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/) (ASI
ids). That is a mapping to help triage, not a certification.

**"No known issues" means no rule or advisory matched. It is not a guarantee that a project is safe.**
The rules are heuristics: a match means a person should look.

## Options

```text
aivirusdb scan [dir] [options]

  --json                 Machine-readable JSON output (same as --format json)
  --format <format>      text | json | github (annotations + job summary)
  --fail-on <level>      critical | high | medium | low | none (default: high)
  --fail-on-external <level>  The same for public advisories AIVirusDB has not reviewed (default: none)
  --lockfiles            Also look up the packages in lockfiles and requirements*.txt (needs an API key)
  --strict               Exit 1 when the check is incomplete
  --github-scopes <list> Comma-separated GitHub OAuth scopes the agent holds
  --api-url <url>        Override the advisory API endpoint
  --share                Send every flagged file to AIVirusDB for review, without asking
  --no-share             Never ask to share flagged files
```

Exit codes: `0` nothing at or above `--fail-on` or `--fail-on-external`, `1` issues at or above one of them (or, with `--strict`, an
incomplete check), `2` usage or runtime error.

### Strict mode

Without `--strict`, a failed or partial advisory lookup prints a warning and does not change the
exit code, so a pass says nothing about the packages that were not checked. With `--strict` the run
exits `1`, and prints the reason, when any of these is true:

- there were packages to look up and the lookup was skipped (including no API key), failed (including
  a used-up monthly quota) or answered only some of them;
- a package result is `unknown`, for example because the version is not pinned;
- an affected package could not be fully compared with malicious-package reports;
- a file or folder was not read: too large, unreadable, nested too deep, a lockfile that is a symlink,
  a folder linked from outside the scanned folder, or over the file count or total size limit;
- a lockfile has a format the scanner does not support: `bun.lock`, `bun.lockb`, `pdm.lock` or `pylock.toml`;
- a requirements file includes another file that was not checked: it is outside the project, missing or
  unreadable;
- `--lockfiles` was given and no supported lockfile could be read;
- a file could not be fully parsed;
- part of an MCP config could not be checked (`MCP009`);
- there were more packages than one run can look up.

This applies with `--fail-on none` too. Packages left out because they do not come from the public
registry do not fail strict mode; they are counted in the output. When a file has packages from another
registry, git or a URL, the output names the file and the job summary shows ⚠️ instead of a check mark. **So a pull request that adds one line such as
`--extra-index-url` to a requirements file stops that file from being checked, and strict mode still passes.**
Review changes to index settings by hand.

## GitHub Action

Block pull requests that add a risky MCP server, skill or rule file. Findings appear as
annotations on the PR diff and as a table in the job summary.

```yaml
name: AIVirusDB
on: [pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - uses: nje1218-sudo/aivirusdb-cli@main   # pin to a release tag or commit SHA
        with:
          fail-on: high                          # critical | high | medium | low | none
          # fail-on-external: critical           # also fail on public advisories we have not reviewed
          # lockfiles: true                      # also look up lockfile packages (needs api-key)
          # strict: true                         # fail when the check is incomplete
          # github-scopes: repo,workflow         # scopes your agent's token holds
          # api-key: ${{ secrets.AIVIRUSDB_API_KEY }}  # optional advisory lookup
```

Inputs: `path` (default `.`), `fail-on` (default `high`), `fail-on-external` (default `none`), `lockfiles` (default `false`),
`strict` (default `false`), `github-scopes`, `api-key`. GitHub does not pass secrets to workflows
triggered by pull requests from forks, so there `strict` fails when there are packages to look up.
Output: `exit-code`. The action builds the scanner from its own source, so it installs the
build tools pinned in its own lockfile from npm (without running install scripts); it has no runtime dependencies. In any other CI, run the CLI with
`--format github` (GitHub) or `--json`.

## Known-advisory lookup (optional)

The rules above run entirely on your machine. To also check the MCP packages in your configs
against known vulnerabilities and malicious-package reports, set an AIVirusDB API key:

```bash
export AIVIRUSDB_API_KEY=aivdb_...
npx aivirusdb scan .
```

### External advisories

For npm and PyPI packages the API can also pass on known vulnerabilities published through [OSV.dev](https://osv.dev/).
AIVirusDB has not reviewed those. The output marks them `EXTERNAL`, links the original advisory and lists the
versions it names as fixed.

They are shown but do not change the exit code. To make them count, set a level of their own, for example
`--fail-on-external critical`; an advisory without a known severity counts as high. `--fail-on` covers everything
else: findings in your files, published AIVirusDB records and reports of malicious packages. Version 0.2.1 and
older do not tell the two apart, so there external advisories count towards `--fail-on`.

### Lockfiles

`--lockfiles` adds the packages your project installs: `package-lock.json`, `npm-shrinkwrap.json`,
`yarn.lock`, `pnpm-lock.yaml` (lockfile versions 5 to 9; also
`pnpm-lock.<branch>.yaml` and the `configDependencies` in pnpm settings), `*requirements*.txt`, `requirements/*.txt`,
`poetry.lock`, `uv.lock` and `Pipfile.lock`. It is off by default because it sends many more package names and uses more quota.

**Only lockfiles are compared, not what they were made from.** A dependency that is in `package.json`,
`pyproject.toml` or `requirements.in` but not in the lockfile is not seen, and neither is a folder that has
no lockfile. Install with a command that refuses a lockfile that is out of date: `npm ci`,
`yarn install --immutable` (Yarn 1: `--frozen-lockfile`), `pnpm install --frozen-lockfile`,
`uv sync --locked`. Code in the project that an
installer runs, such as install scripts, `.pnpmfile.cjs`, `yarnPath` and the packages in `[build-system] requires`, is not
looked at. A requirements file is checked as written: packages it needs but does not list are not seen, so
compile it first. Lockfiles are searched in every folder except `node_modules` and `.git`.

A lockfile written in a way its installer never writes it is reported as not checked instead of guessed at.

**Quota.** One request covers up to 100 packages and uses one call. A run makes at most 10 requests
(1,000 packages), so a project with 850 distinct packages uses 9 calls per run, and 1,000 free calls
a month cover about 110 such runs. Packages in MCP configs go first, then direct dependencies where the
file says which they are. Packages over the limit are reported as not checked.

**Left out.** Only packages that the lockfile shows or implies come from the public npm registry or PyPI
are sent. Workspace, link, file, git and URL packages, and packages from any other registry or index, are
counted in the output but not sent. That includes public mirrors. In particular:

- Where an npm, Yarn or pnpm entry names no registry, `.npmrc`, `.yarnrc`, `.yarnrc.yml` and
  `pnpm-workspace.yaml` in the same folder or a parent folder decide, up to the top of the git checkout. If one of them
  cannot be read, that lockfile is reported as not checked.
- A requirements file that uses `--index-url`, `--extra-index-url`, `--find-links` or `--no-index` for
  anything but PyPI is left out whole, because pip may take any package from there. The same goes for
  the files it includes with `-r` or `-c`, for an option the scanner does not understand, and for an
  included file it cannot read (missing, outside the project, or a URL), because either could set an index.
- The same goes for a requirements file when `uv.toml` or `[tool.uv]` in `pyproject.toml`, in the same folder
  or a parent folder, names another index.
- **Settings outside the project are not seen**: your user `.npmrc`, `pip.conf`, or variables such as
  `PIP_INDEX_URL`. If a private registry is set only there, private names in `requirements*.txt` or
  `pnpm-lock.yaml` look public and are sent. Put the registry setting in the project first.

In `requirements*.txt`, only an exact `==` pin gives a version. Other lines are sent as a name without a
version, which the API may answer with `unknown`. Files included with `-r` and `-c` are
checked too, whatever their name, and so are exact versions in `override-dependencies` and
`constraint-dependencies` of nearby uv settings. A requirements file that declares an encoding other than UTF-8,
or an include written with a backslash, is reported as not checked.

Installer settings that point to another lockfile or folder, or rewrite package addresses (for example
`lockfile-dir`, `lockfileFilename`, `--cwd` or `--install.force` in `.yarnrc`, `replace-registry-host=always`, Yarn 1
Plug'n'Play), are reported as
`settings_change_what_is_installed` and fail `--strict`. So are
`.yarnrc` lines that are not a plain key and value, and `--` options there that are not known to be harmless.

Yarn 1 installs packages that its lockfile does not list, even with `--frozen-lockfile`. The scan compares `yarn.lock`
with the `package.json` files of the project and its workspaces, and reports missing entries as `yarn_lock_incomplete`.

### What to do about a result

When the API sends them, the report also lists steps for a package: remove it, upgrade it, restrict it, or
verify it first. Each step names the versions and the source it rests on, where there are any. With `--json`
they are in `recommended_action` and `actions` of each package. An API that does not send them changes
nothing else in the output.

Steps are suggestions based on the records that were compared. They do not change the exit code. An
`Upgrade` step means the records name that version as fixed, and no steps means nothing was suggested;
neither is a statement that a version is safe.

### What is sent

Packages that an MCP config takes from another registry, or npm packages when an `.npmrc` in the project
root, or above it in the same git checkout, names another registry, are counted and not sent. MCP servers that run a local
program or are reached by URL have no package to look up; the output says how many there are.

**Only package names, ecosystems and versions are sent** for the lookup. File contents, findings
and paths stay on your machine unless you choose to share a flagged file (below). Without a key the
advisory lookup is skipped and everything else still runs. How AIVirusDB handles API requests is described
in its [privacy policy](https://www.aivirusdb.com/privacy/).
API keys and the free monthly quota are managed from your account at
[aivirusdb.com/account](https://www.aivirusdb.com/account/?section=api).

## Sharing a flagged file (optional)

When a file has findings, you can send it to AIVirusDB for review. AIVirusDB's research process
reviews each sample and can decide the result automatically, without a person checking each one. Fingerprints
and detection rules written from confirmed malicious files are added to AIVirusDB's research.

- **Nothing is sent unless you choose to.** With `AIVIRUSDB_API_KEY` set, an interactive run asks
  `Send <file>? [y/N]` for each flagged file. `--share` sends them without asking (use it in a
  script only if you mean it); `--no-share` turns the question off. CI formats (`--json`,
  `--format github`) and non-terminal runs never ask. The GitHub Action never shares.
- **The whole file is uploaded**, with its file name (not its path). Files that look like they
  contain a credential are never sent: remove the credential and try again. The check knows common forms
  only, so look through the file before you share it.
- AIVirusDB keeps a shared file for up to 12 months (longer only if it is confirmed malicious),
  never publishes it, never names you, and emails you once with the result (contact
  security@aivirusdb.com if you think a result is wrong). Sharing does not use
  your free monthly lookups. You can delete a shared file at any time with `DELETE /v1/samples`.
- Terms: [aivirusdb.com/terms/#samples](https://www.aivirusdb.com/terms/#samples).

## Privacy and safety of the scanner itself

- No network access unless `AIVIRUSDB_API_KEY` is set, and then only to the HTTPS API endpoint.
  File contents are sent only when you share a file (see above).
- Only well-known file names are read; symlinks, `node_modules`, `.git` and similar folders are
  skipped; files over 1 MB (lockfiles: 20 MB) are skipped. With `--lockfiles`, registry settings files
  are read for the registry address only, and so are files that a requirements file names
  with `-r` or `-c`. Registry settings are also looked for in parent folders, up to the top of the git checkout.
- Excerpts in reports mask secret-looking values, so output is safe to keep in CI logs.
- No runtime dependencies.

## Development

```bash
npm install
npm test        # vitest
npm run check   # tsc --noEmit
npm run build   # dist/
```

`src/engine/` is the shared scan engine also used by the AIVirusDB API.

## Releasing

Publishing a GitHub Release whose tag is `v<version>` (matching `package.json`) runs
`.github/workflows/publish.yml`. It tests and builds, then **stages** the version on npm with
provenance (`npm stage publish`); nothing is public yet. A maintainer approves it with 2FA:

```bash
npm stage list aivirusdb
npm stage approve <stage-id>
```

CI uses a granular npm token without bypass 2FA, which can stage but not publish. npm Trusted
Publishing (OIDC) is tried first but does not work yet for this repository
([npm/cli#9969](https://github.com/npm/cli/issues/9969)).

## License

Apache-2.0. The license covers this code; it does not grant use of the AIVirusDB name or logo.
