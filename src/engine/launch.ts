/**
 * Which packages a command line starts or installs: `npx -y pkg@1.0.0`, `cmd /c npx pkg`, `uv tool run pkg==1.0`,
 * `docker run image:tag`, a shell script that calls one of them, and so on.
 *
 * Only valid names and versions are returned. Anything else (a URL, a git address, a variable) can carry a
 * credential and cannot be compared, so it only sets `unidentified`: the caller must be able to say that part of
 * the command was not checked instead of reporting that nothing was found.
 */
import { hasToken } from "./redact.js";

export interface LaunchedPackage {
  ecosystem: "npm" | "pypi" | "docker";
  name: string;
  /** As written, without the operator of an exact pin. A range stays a range; `latest` is left out. */
  version?: string;
  /** False for a range, a tag or no version: another release can be started next time. */
  pinned: boolean;
  /** The command or its environment takes packages from somewhere other than the public registry. */
  other_registry?: true;
}
export interface Launch {
  packages: LaunchedPackage[];
  /** A package launcher or installer is used, but at least one package it takes could not be named. */
  unidentified: boolean;
  /** The command is code written inline (`bash -c`, `python -c`, `node -e`). A shell that only starts one launcher is not. */
  inline: boolean;
  /** Something that is not a package from a registry runs too: a program, script or file on the machine. */
  local: boolean;
}

type Family = "npm" | "pypi";
const MAX_NAME = 214, MAX_SPEC = 1000, MAX_VERSION = 128, MAX_DEPTH = 8, MAX_PACKAGES = 200;
const NPM_NAME = /^(?:@[a-z0-9~_][a-z0-9._~-]*\/)?[a-z0-9~_][a-z0-9._~-]*$/i;
const PYPI_NAME = /^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/i;
const IMAGE = /^(?:[a-z0-9.-]+(?::\d{1,5})?\/)?[a-z0-9][a-z0-9._/-]*$/i;
/** Exact releases, ranges and tags. Characters outside this set do not belong in a version. */
const VERSION_TEXT = /^[0-9A-Za-z.+_^~<>=!|*, -]+$/;
const NPM_EXACT = /^[=v\s]*\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/;
const PYPI_EXACT = /^v?(?:\d+!)?\d+(?:\.\d+)*(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview|post|rev|r|dev)[-_.]?\d*){0,3}(?:-\d+)?(?:\+[a-z0-9._-]+)?$/i;
const LOCAL = /^(?:\.{1,2}(?:[\\/]|$)|[\\/~]|file:|link:|[a-z]:[\\/])/i;

/** A package file next to the project: `server.tgz`, `tool-1.0-py3-none-any.whl`. */
const ARCHIVE = /^[^@:]{1,300}\.(?:whl|tgz|tar|tar\.gz|zip)$/i;

const words = (text: string) => new Set(text.split(/\s+/));
const SHELLS = words("sh bash zsh dash ksh fish ash");
const POWERSHELLS = words("powershell pwsh");
/** Programs that run code given as an argument, with the options that take it. */
const INTERPRETERS: Array<[RegExp, RegExp, Set<string>]> = [
  [/^python[\d.]*$|^py$|^pypy\d*$/, /^-[A-Za-z]*c/, words("-W -X")],
  [/^(?:node|nodejs|bun)$/, /^(?:-[pe]|-pe|--eval|--print)(?:=|$)/, words("-r --require --import --loader --experimental-loader --env-file -C --conditions")],
  [/^(?:perl|ruby)[\d.]*$/, /^-[A-Za-z]*[eE]/, words("-I")],
  [/^php[\d.]*$/, /^-r/, words("-d -c")],
];
/** Commands worth looking for behind a wrapper such as `sudo`, `dotenv --` or `wsl`. */
const NESTED = new Set([...SHELLS, ...POWERSHELLS, ...words("cmd env npx bunx pnpx uvx pipx npm pnpm yarn bun uv pip pip3 docker podman nerdctl corepack deno dnx")]);

/** Programs that only start another command. */
const WRAPPERS = words("sudo doas exec nohup nice ionice timeout time stdbuf command eval call start winpty cross-env dotenv wsl xvfb-run");
/** Shell words that start nothing. */
const BUILTINS = words("cd pushd popd echo printf true false : sleep mkdir export set setlocal declare umask ulimit title chcp exit wait trap test [ then do done fi else if");
/** Launchers whose whole command line this engine reads. */
const DIRECT = words("npx bunx pnpx uvx");

/** npm options that take no value (npm 10 `definitions`, plus the switches npx adds). npm reads any other option as `--name value`. */
const NPM_SWITCHES = words(`all allow-same-version audit bin-links browser color commit-hooks description dev diff-ignore-all-space
  diff-name-only diff-no-prefix diff-text dry-run engine-strict expect-results force foreground-scripts format-package-lock fund
  git-tag-version global global-style if-present ignore-scripts include-staged include-workspace-root install-links json legacy-bundling
  legacy-peer-deps link long offline omit-lockfile-registry-resolved optional package-lock package-lock-only parseable prefer-dedupe
  prefer-offline prefer-online production progress provenance read-only rebuild-bundle save save-bundle save-dev save-exact save-optional
  save-peer save-prod shrinkwrap sign-git-commit sign-git-tag strict-peer-deps strict-ssl timing unicode update-notifier usage version
  versions workspaces workspaces-update yes always-spawn ignore-existing shell-auto-fallback no-install quiet q help h v d dd ddd s silent
  verbose desc local n no porcelain readonly iwr a f g l S B D E O P y ws`);
/**
 * The options whose meaning is certain, as [without a value, with one], in the exact spelling listed. Every tool
 * also accepts shortened names, joined letters and values where none belong, and each reads them in its own way.
 * Any other option before a package makes the name uncertain (see `certain`): add one here only after trying it.
 */
const NPM_CERTAIN = [`-y --yes -q --quiet -s --silent -g --global -f --force -D --save-dev -E --save-exact --verbose --offline --prefer-offline
  --prefer-online --ignore-scripts --legacy-peer-deps --production --color --strict-ssl
  --no --no-audit --no-fund --no-save --no-progress --no-update-notifier --no-package-lock`,
  "--package --registry --prefix --userconfig --loglevel --fetch-timeout --omit --include"];
const UV_CERTAIN = [`-q --quiet -v --verbose --isolated --refresh --offline --no-cache -n --no-config --no-project --no-sync --no-dev --frozen --locked
  --no-progress --no-python-downloads --native-tls --system-certs --managed-python --reinstall -U --upgrade --system --preview --inexact -m --module -s --script
  --active --all-extras --all-groups --all-packages --only-dev --no-env-file --compile-bytecode --no-editable --no-default-groups`,
  `--from --with -w --with-editable --with-requirements --python -p --directory --project --index --default-index --index-url -i --extra-index-url
  --find-links -f --index-strategy --prerelease --python-preference --env-file --extra --group --package --cache-dir --config-file --exclude-newer --no-group --only-group
  --link-mode --color --resolution`];
export const CERTAIN = Object.fromEntries(Object.entries({
  npx: [`${NPM_CERTAIN[0]} --no-install`, `${NPM_CERTAIN[1]} -p -c --call`],
  npm: [NPM_CERTAIN[0]!, `${NPM_CERTAIN[1]} -c --call`],
  pnpm: ["-s --silent -g --global -D --save-dev -E --save-exact -P --save-prod -c --shell-mode --offline --prefer-offline --ignore-scripts", "--package --registry --allow-build --dir -C --prefix --filter -F --reporter --loglevel"],
  yarn: ["-q --quiet -s --silent -D --dev -E --exact --offline --ignore-scripts --non-interactive", "-p --package --cwd --registry"],
  bun: ["-y --bun --silent --verbose --no-install -g --global -E --exact --ignore-scripts", "-p --package --cwd --registry --minimum-release-age"],
  uv: UV_CERTAIN,
  pip: ["-q --quiet -v --verbose -U --upgrade --user --pre --no-deps --no-cache-dir --no-input --force-reinstall --break-system-packages --disable-pip-version-check --no-warn-script-location",
    "-r --requirement -c --constraint -e --editable -t --target -i --index-url --extra-index-url -f --find-links --root-user-action"],
  pipx: ["-q --quiet -v --verbose -f --force --no-cache --pypackages --system-site-packages --include-deps --fetch-missing-python", "--spec --python --index-url -i --pip-args --with --suffix --preinstall"],
}).map(([tool, [switches, values]]) => [tool, { switches: words(switches!), values: words(values!) }])) as Record<Tool, { switches: Set<string>; values: Set<string> }>;
type Tool = "npx" | "npm" | "pnpm" | "yarn" | "bun" | "uv" | "pip" | "pipx";

/** npm 10 options that take a value. npm reads an option it does not know as a switch, so the next word is the package. */
const NPM_VALUES = words(`_auth access also audit-level auth-type before ca cache cache-max cache-min cafile call cert cidr cpu depth diff
  diff-dst-prefix diff-src-prefix diff-unified editor enjoy-by expect-result-count fetch-retries fetch-retry-factor fetch-retry-maxtimeout
  fetch-retry-mintimeout fetch-timeout git globalconfig heading https-proxy include init-author-email init-author-name init-author-url
  init-license init-module init-version init.author.email init.author.name init.author.url init.license init.module init.version
  install-strategy key libc local-address location lockfile-version loglevel logs-dir logs-max maxsockets message node-arg node-options
  noproxy npm omit only os otp package pack-destination prefix preid provenance-file proxy reg registry replace-registry-host save-prefix
  sbom-format sbom-type scope script-shell searchexclude searchlimit searchopts searchstaleness shell tag tag-version-prefix umask
  user-agent userconfig viewer which workspace p c m C w L`);
/** npm subcommands that name no package to fetch. npm also accepts shortened names, so any other word is not ignored. */
const NPM_OTHER = words(`access adduser add-user login logout audit bugs issues cache ci clean-install ic install-clean isntall-clean cit
  install-ci-test clean-install-test sit completion config c set get dedupe ddp find-dupes deprecate diff dist-tag dist-tags docs home doctor edit
  explain why explore fund help hlep help-search hook org ogr outdated owner author pack ping pkg prefix profile prune publish query
  rebuild rb repo restart root run-script run rum urn start stop test tst t sbom search find s se show view info v shrinkwrap star
  stars unstar team token uninstall unlink remove rm r un unpublish verison version whoami ls list la ll bin`);
/** npm settings that change which program runs a package. */
const NPM_SHELL_SETTINGS = ["script-shell", "shell", "node-options"];
/** npm subcommands that fetch the packages they name, with the spellings npm accepts. */
const NPM_INSTALLS = words("install i add in ins inst insta instal isnt isnta isntal isntall install-test it link ln update up upgrade udpate");
/** The same for pnpm, Yarn and Bun, with the words that start or create a package. */
const PROJECT_FETCHES = words("add a install i link ln update up upgrade dlx x global create init c");
const BUN_VALUES = words(`-p --package --registry --cwd -c --config --backend --cache-dir --omit --filter --cafile --ca --minimum-release-age --network-concurrency --concurrent-scripts --linker --env-file --cpu --os --shell -r --preload
  --elide-lines -F --watch-kill-signal --require --import --cpu-prof-name --cpu-prof-dir --cpu-prof-interval --heap-prof-name --heap-prof-dir
  --heap-prof-interval --install --port --conditions --fetch-preconnect --max-http-header-size --dns-result-order --redirect-warnings
  --disable-warning --title --unhandled-rejections --console-depth --user-agent --cron-title --cron-period --main-fields --extension-order
  --tsconfig-override -d --define --drop --feature -l --loader --jsx-factory --jsx-fragment --jsx-import-source --jsx-runtime
  --minimum-release-age-excludes --libc`);
const PNPM_VALUES = words("--prefix --package --allow-build --dir -C --filter -F --reporter --registry --store-dir --loglevel --config --userconfig --globalconfig");
const YARN_VALUES = words("--prefix --mutex --modules-folder --preferred-cache-folder --network-timeout --network-concurrency --proxy --https-proxy -p --package --cwd --registry --cache-folder --use-yarnrc");
const UV_VALUES = words(`--from -w --with --with-editable --with-requirements -c --constraints --constraint -b --build-constraints --overrides
  --override --env-file --python-platform --torch-backend --index --default-index -i --index-url --extra-index-url -f --find-links
  --index-strategy --keyring-provider -P --upgrade-package --upgrade-group --resolution --prerelease --fork-strategy --exclude-newer
  --exclude-newer-package --no-sources-package --reinstall-package --link-mode -C --config-setting --config-settings-package
  --no-build-isolation-package --no-build-package --no-binary-package --cache-dir --refresh-package -p --python --color
  --allow-insecure-host --directory --project --config-file --python-preference --python-fetch --extra --group --no-editable-package --no-extra --no-group --only-group
  --package -r --requirement --requirements -e --editable -t --target --prefix --only-binary --no-binary --python-version --bounds --branch --excludes --marker --no-install-package --rev --tag`);
const PIP_VALUES = words(`--group -r --requirement -c --constraint -e --editable -t --target --platform --python-version --implementation --abi --root
  --prefix --src --upgrade-strategy -C --config-settings --global-option --no-binary --only-binary --progress-bar --root-user-action
  --report -i --index-url --extra-index-url -f --find-links --python --log --keyring-provider --proxy --retries --timeout
  --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature --use-deprecated`);
/** Options without a value in uv, pip, pipx, Bun, pnpm and Yarn. */
const SWITCHES = words(`--isolated --lfs --version --upgrade --reinstall --compile-bytecode --refresh --managed-python --quiet --verbose
  --system-certs --native-tls --offline --help --show-resolution --module --script --gui-script --frozen --locked --active --exact --all-extras
  --all-groups --all-packages --only-dev --dev --system --break-system-packages --strict --require-hashes --user --pre --force-reinstall
  --force --ignore-installed --ignore-requires-python --use-pep517 --compile --require-virtualenv --isolated --disable-pip-version-check
  --prefer-binary --dry-run --check-build-dependencies --debug --include-deps --global --pypackages --system-site-packages --editable
  --bun --silent --yes --production --frozen-lockfile --ignore-scripts --trust --smol --optional --peer --save --save-dev --save-exact
  --save-prod --save-optional --save-peer --shell-mode --workspace-root --recursive --prefer-offline --prefer-frozen-lockfile --lockfile-only
  --aggregate-output --stream --color --json --cached --tilde --caret --interactive --prefer-dev --exact --raw --hot --watch --workspace --preview --inexact
  --fetch-missing-python --if-present --non-interactive --inspect --inspect-wait --inspect-brk --revision --workspaces --parallel --sequential
  --check --cpu-prof --cpu-prof-md --heap-prof --heap-prof-md --prefer-latest --expose-gc --throw-deprecation --trace-warnings
  --trace-deprecation --pending-deprecation --zero-fill-buffers --use-system-ca --use-openssl-ca --use-bundled-ca --preserve-symlinks
  --preserve-symlinks-main --analyze --only-missing --yarn --save-text-lockfile --pure-lockfile --flat --har --prod`);
const PIPX_VALUES = words("--spec --python --pip-args --index-url -i --with --backend --suffix --preinstall");
/** Which options the parsing below gives the next word to. */
export const TAKES_VALUE: Record<Tool, Set<string>> = {
  npx: new Set([...NPM_VALUES].map((v) => (v.length > 1 ? `--${v}` : `-${v}`))), npm: new Set([...NPM_VALUES].map((v) => (v.length > 1 ? `--${v}` : `-${v}`))),
  pnpm: PNPM_VALUES, yarn: YARN_VALUES, bun: BUN_VALUES, uv: UV_VALUES, pip: PIP_VALUES, pipx: PIPX_VALUES,
};
/** `docker run` options that take no value; every other one does. */
const DOCKER_SWITCHES = words("--detach --help --init --interactive --no-healthcheck --oom-kill-disable --privileged --publish-all --quiet --read-only --rm --sig-proxy --tty --use-api-socket --no-hosts --replace --tls-verify --rmi --env-host");
const DOCKER_SHORT_SWITCHES = "ditPq";

const PUBLIC_REGISTRY = /^(?:https:\/\/registry\.npmjs\.org|https:\/\/registry\.yarnpkg\.com|https:\/\/pypi\.org\/simple|https:\/\/pypi\.python\.org\/simple)\/*$/i;
const REGISTRY_OPTION = /^-*(?:config\.)?(?:reg(?:i[a-z]{0,6})?|userc[a-z]{0,6}|globalc[a-z]{0,6}|index|default-index|index-url|extra-index-url|find-links|config-file)$/i;
/** The npm options among them. npm accepts a shortened name, such as `--regi`. */
const NPM_REGISTRY = /^-*(?:config\.)?(?:reg(?:i[a-z]{0,6})?|userc[a-z]{0,6}|globalc[a-z]{0,6})$/i;
const REGISTRY_ENV: Record<Family, RegExp> = {
  npm: /^(?:npm|pnpm|yarn|bun)_.*(?:registry|userconfig|globalconfig)/i,
  pypi: /^(?:uv|pip)_.*(?:index(?!_strategy)|find_links|config_file)/i,
};
const REGISTRY_FILE = /\.npmrc|\.yarnrc|bunfig\.toml|pip\.(?:conf|ini)|uv\.toml|(?:config|npm)\s+set\s+\S*registry(?!["']?[=\s]["']?https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\/?(?:["'\s;&|]|$))/i;
/** Any word about registries. For scripts only, where a setting can be made in too many ways to read each one. */
const REGISTRY_WORD = /registry|npmrc|yarnrc|(?:user|global)config|index[-_]?url|(?:extra|default)[-_]index|--index\b|find[-_]links|UV_[A-Z_]{0,30}INDEX|PIP_/i;
/** Text that calls a launcher, wherever it is. If no package was found in it, the command was not fully read. */
const LAUNCHER_TEXT = /\b(?:npx|bunx|pnpx|uvx|dnx|dlx|pipx\s+(?:run|install)|npm\s+(?:exec|x|i|install)|bun\s+x|uv\s+tool\s+run|pip3?\s+install|docker\s+run)\b/i;

/** The program name: `C:\Program Files\nodejs\NPX.CMD` is `npx`. */
export function programName(command: string): string {
  return (command.trim().split(/[\\/]/).pop() ?? "").toLowerCase().replace(/\.(?:cmd|exe|bat|ps1)$/, "");
}

/** Commands of a script, each as its words. Good enough to find launchers; it does not run or expand anything. */
export function splitCommands(script: string, backslashEscapes = true): string[][] {
  const commands: string[][] = [[]];
  let word = "", started = false, quote = "";
  const endWord = () => { if (started) commands[commands.length - 1]!.push(word); word = ""; started = false; };
  const endCommand = () => { endWord(); if (commands[commands.length - 1]!.length) commands.push([]); };
  for (let i = 0; i < script.length; i++) {
    const ch = script[i]!;
    if (quote) {
      if (ch === quote) quote = "";
      else if (backslashEscapes && quote === '"' && ch === "\\" && /["\\$`]/.test(script[i + 1] ?? "")) word += script[++i];
      else if (quote === '"' && ((ch === "$" && script[i + 1] === "(") || ch === "`")) {
        // A command inside double quotes: `bash -c "$(npx pkg)"`.
        quote = ""; endCommand();
      } else word += ch;
    } else if (ch === '"' || ch === "'") { quote = ch; started = true; }
    else if (backslashEscapes && ch === "\\") { const next = script[++i]; if (next !== undefined && next !== "\n") { word += next; started = true; } }
    else if (ch === ">" || (ch === "<" && script[i + 1] !== "(")) {
      // A redirection and its target are not arguments: `2>/dev/null`.
      if (/^\d+$/.test(word)) { word = ""; started = false; } else endWord();
      while (/[<>&\s]/.test(script[i + 1] ?? "")) i++;
      while (/[^\s;&|()`<>]/.test(script[i + 1] ?? "")) i++;
    } else if (/[;&|\n\r()`]/.test(ch)) endCommand();
    else if (/\s/.test(ch)) endWord();
    else { word += ch; started = true; }
  }
  endCommand();
  return commands.filter((c) => c.length > 0);
}

interface Context {
  launch: Launch;
  /** The settings, by name, that send packages to another registry; npm can set one for a single scope. */
  registries: Record<Family | "scopes", Set<string>>;
  /** npm settings from the environment that name or change what `npx` runs. */
  npm: Map<string, string>;
  /** The command names a file or a setting that can point to another registry. */
  registryFile: boolean;
  /** The command a package runner starts: a program that can start another package itself (`npx pnpm dlx pkg`). */
  started?: string[];
  /** A package is started from files on the machine, so finding none to look up is expected. */
  local: boolean;
}

/** Take in one environment setting. */
function setEnv(ctx: Context, key: string, raw: string): void {
  if (key.length > 200) return;
  const value = raw.trim(), { npm, pypi, scopes } = ctx.registries;
  const scope = /(@[^:/]+):registry$/i.exec(key);
  const [found, name] = scope ? [scopes, scope[1]!.toLowerCase()] : REGISTRY_ENV.npm.test(key) ? [npm, key] : [pypi, key];
  if (scope || found === npm || REGISTRY_ENV.pypi.test(key)) {
    if (value && !PUBLIC_REGISTRY.test(value)) found.add(name); else found.delete(name);
  }
  const setting = /^npm_config_(.+)$/i.exec(key)?.[1]!.replace(/(?!^)_/g, "-").toLowerCase();
  if (setting === "package" || setting === "call" || (setting && NPM_SHELL_SETTINGS.includes(setting))) ctx.npm.set(setting, value);
}

/** Whether the settings of this command take the package from another registry. */
const elsewhere = (ctx: Context, family: Family, name: string): boolean => ctx.registryFile || ctx.registries[family].size > 0
  || (family === "npm" && ctx.registries.scopes.has(name.split("/")[0]!.toLowerCase()));

function add(ctx: Context, found: LaunchedPackage): void {
  if (ctx.launch.packages.length >= MAX_PACKAGES) ctx.launch.unidentified = true;
  else if (!ctx.launch.packages.some((p) => p.ecosystem === found.ecosystem && p.name === found.name && p.version === found.version)) ctx.launch.packages.push(found);
}

/** A package from a spec; `other` when an option of the same command names another registry. */
function addSpec(ctx: Context, family: Family, raw: string, other: boolean): void {
  const spec = raw.trim();
  if (LOCAL.test(spec) || ARCHIVE.test(spec)) { ctx.local = ctx.launch.local = true; return; } // files on the machine, not a package to look up
  if (hasToken(spec) || spec.length > MAX_SPEC || ctx.launch.packages.length >= MAX_PACKAGES) { ctx.launch.unidentified = true; return; }
  const parsed = family === "npm" ? npmSpec(spec) : pypiSpec(spec);
  if (!parsed) { ctx.launch.unidentified = true; return; }
  const { name, version, pinned, unreadable } = parsed;
  if (unreadable) ctx.launch.unidentified = true;
  add(ctx, { ecosystem: family, name, ...(version ? { version } : {}), pinned, ...(other || elsewhere(ctx, family, name) ? { other_registry: true as const } : {}) });
}

interface Spec { name: string; version?: string; pinned: boolean; unreadable?: boolean }
function withVersion(name: string, version: string, exact: RegExp): Spec {
  if (version.length > MAX_VERSION || !VERSION_TEXT.test(version)) return { name, pinned: false, unreadable: true };
  const pinned = exact.test(version);
  // npm reads `=1.0.0` and `v1.0.0` as 1.0.0.
  return { name, version: pinned ? version.replace(/^[=v\s]+/, "") : version, pinned };
}

function npmSpec(input: string): Spec | null {
  let spec = input;
  const tarball = /^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\/((?:@[^/@\s]+\/)?[^/@\s]+)\/-\/([^/\s?#]+)\.tgz$/i.exec(spec);
  if (tarball) {
    const file = `${tarball[1]!.split("/").pop()}-`;
    if (!NPM_NAME.test(tarball[1]!) || !tarball[2]!.startsWith(file)) return null;
    return withVersion(tarball[1]!, tarball[2]!.slice(file.length), NPM_EXACT);
  }
  // `alias@npm:real@1.0.0` installs `real`.
  const alias = /^(?:@?[^@]*@)?npm:(.+)$/i.exec(spec);
  if (alias) spec = alias[1]!;
  const at = spec.indexOf("@", 1);
  const name = at > 0 ? spec.slice(0, at) : spec, version = at > 0 ? spec.slice(at + 1).trim() : "";
  if (name.length > MAX_NAME || !NPM_NAME.test(name)) return null;
  if (!version || version === "latest") return { name, pinned: false };
  // `pkg@https://…` or `pkg@github:…` takes the code from elsewhere, whatever the name says.
  if (/[:/]/.test(version)) return null;
  return withVersion(name, version, NPM_EXACT);
}

function pypiSpec(input: string): Spec | null {
  const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[A-Za-z0-9._,\s-]*\])?\s*([^\s].*)?$/.exec(input.split(";")[0]!.trim());
  if (!match || match[1]!.length > MAX_NAME || !PYPI_NAME.test(match[1]!)) return null;
  const name = match[1]!, rest = (match[2] ?? "").trim();
  if (!rest) return { name, pinned: false };
  if (rest.startsWith("@")) {
    const version = rest.slice(1).trim();
    if (/[:/]/.test(version)) return null;
    return !version || version === "latest" ? { name, pinned: false } : withVersion(name, version, PYPI_EXACT);
  }
  if (!/^[=<>!~]/.test(rest)) return null;
  const exact = /^={2,3}\s*([^\s,*]+)$/.exec(rest);
  return withVersion(name, exact ? exact[1]! : rest, exact ? PYPI_EXACT : /^(?!)/);
}

function image(ctx: Context, raw: string): void {
  if (hasToken(raw)) { ctx.launch.unidentified = true; return; }
  const [ref = "", digest] = raw.split("@"), colon = ref.lastIndexOf(":"), tagged = colon > ref.lastIndexOf("/");
  const name = tagged ? ref.slice(0, colon) : ref, tag = tagged ? ref.slice(colon + 1) : undefined;
  if (name.length > MAX_NAME || !IMAGE.test(name) || (tag !== undefined && !/^\w[\w.-]{0,127}$/.test(tag))
    || (digest !== undefined && !/^sha256:[0-9a-f]{1,64}$/i.test(digest))) { ctx.launch.unidentified = true; return; }
  add(ctx, { ecosystem: "docker", name, ...(digest ?? tag ? { version: digest ?? tag } : {}), pinned: !!digest });
}

/**
 * Walk options up to the first plain argument and return its position. `takesValue` decides whether an option
 * without `=` consumes the next argument. `see` gets each option with its value.
 */
function walk(args: string[], from: number, takesValue: (flag: string, next: string | undefined) => boolean, see: (flag: string, value: string | undefined) => void): number {
  let i = from;
  for (; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--") return i + 1;
    if (!arg.startsWith("-") || arg === "-") return i;
    const eq = arg.indexOf("=");
    if (eq > 0) { see(arg.slice(0, eq), arg.slice(eq + 1)); continue; }
    if (/^-[A-Za-z]./.test(arg) && takesValue(arg.slice(0, 2), undefined) && !takesValue(arg, undefined)) { see(arg.slice(0, 2), arg.slice(2)); continue; }
    if (takesValue(arg, args[i + 1])) see(arg, args[++i]); else see(arg, undefined);
  }
  return i;
}
/** With `ctx`, an option in neither list that may or may not take the next word leaves the package uncertain. */
const inSet = (values: Set<string>, ctx?: Context) => (flag: string, next?: string) => {
  if (values.has(flag)) return true;
  if (ctx && next !== undefined && !next.startsWith("-") && flag.startsWith("--") && !SWITCHES.has(flag) && !flag.startsWith("--no-")) ctx.launch.unidentified = true;
  return false;
};
/** `-p` is `--package` for npx only; for npm itself it is `--parseable`. */
const isNpmSwitch = (key: string, npx: boolean) => NPM_SWITCHES.has(key) || /^no-/.test(key) || (key === "p" && !npx);
/** `--yes=pkg`: npm takes a value a switch cannot have as the first plain argument. */
const misplaced = (flag: string, value: string | undefined, npx = false) =>
  value !== undefined && flag.length <= 200 && flag !== "--browser" && isNpmSwitch(flag.replace(/^-+/, ""), npx) && !/^(?:true|false|null|always|)$/.test(value);
/**
 * `--name=value` that npm may read in another way than it looks: it accepts shortened names (`--ye=pkg`) and grouped
 * letters (`-yq=pkg`), and gives a value that does not fit an option back as a plain argument. Before the package,
 * where that decides which package runs, only an exactly known name with a value it can have is certain.
 */
const unclear = (flag: string, value: string | undefined, beforePackage: boolean): boolean => {
  if (value === undefined) return false;
  const key = flag.replace(/^-+/, "");
  if (NPM_VALUES.has(key) || NPM_REGISTRY.test(flag) || /^@[^:/]+:registry$|^\/\//.test(key)) return false;
  if (isNpmSwitch(key, false)) return misplaced(flag, value);
  return beforePackage || !/^--[a-z-]{2,40}$/.test(flag) || [NPM_SWITCHES, NPM_VALUES].some((names) => [...names].some((name) => name.startsWith(key)));
};
const npmTakesValue = (ctx: Context, npx = false) => (flag: string, next: string | undefined) => {
  const key = flag.replace(/^-+/, "");
  if (next === undefined) return false; // also: npm has no attached short values (`-ppkg`)
  if (npx && key === "n") return true; // an option of the old npx, dropped with its value
  if (isNpmSwitch(key, npx)) return false;
  if (NPM_VALUES.has(key)) {
    if (["p", "package", "c", "call"].includes(key) || !next.startsWith("-")) return true;
    if (next.includes("=")) ctx.launch.unidentified = true; // `--cache --yes=pkg`: which option gets the value depends on the option
    return false;
  }
  // `-yq` is `-y -q`. Anything else can be a shortened name (`--packag`) or a switch followed by the package.
  if (!/^-[A-Za-z]{2,}$/.test(flag) || ![...key].every((c) => NPM_SWITCHES.has(c))) {
    ctx.launch.unidentified = true;
    if (/^--cal|^-[A-Za-z]*c/.test(flag)) ctx.launch.inline = true; // `--cal`, `-yc`: a command written in the config
  }
  return false;
};
/** True when an option points to another registry, or to a file that can. */
const otherRegistry = (flag: string, value: string | undefined) =>
  !!value && flag.length <= 200 && (REGISTRY_OPTION.test(flag) || flag === "-i" || flag === "-f") && !PUBLIC_REGISTRY.test(value.trim());

/** `--@scope:registry=…` counts for that scope only. */
const scopedRegistry = (ctx: Context, flag: string, value: string | undefined) => {
  const scope = flag.length <= 200 ? /^-*(?:config\.)?(@[^:/]+:registry)$/i.exec(flag) : null;
  if (scope && value) setEnv(ctx, scope[1]!, value);
  return !!scope;
};

/** `npx`-style: the packages are the `--package` values, or else the first plain argument. Returns where the started command's own arguments begin. */
function runner(ctx: Context, args: string[], from: number, takesValue: (flag: string, next: string | undefined) => boolean, depth: number, tool: "npx" | "npm" | "pnpm" | "bun" | "yarn"): number {
  const specs: string[] = [], hoisted: string[] = [], npm = tool === "npx" || tool === "npm";
  let other = false, beforePackage = true, script: string | undefined;
  const see = (flag: string, value: string | undefined) => {
    if (npm && unclear(flag, value, beforePackage)) ctx.launch.unidentified = true;
    if (npm && misplaced(flag, value, tool === "npx")) hoisted.push(value!);
    else if (tool === "pnpm" && (flag === "--shell-mode" || flag === "-c")) ctx.launch.inline = true;
    else if ((flag === "-p" && tool !== "npm") || (flag === "--p" && tool === "npx") || flag === "--package") { if (value) specs.push(value); else ctx.launch.unidentified = true; }
    else if ((flag === "-c" || flag === "--call" || (npm && flag === "--c")) && value !== undefined) script = value;
    else if (!scopedRegistry(ctx, flag, value) && NPM_REGISTRY.test(flag) && otherRegistry(flag, value)) other = true;
  };
  certain(ctx, tool, args, from);
  const at = walk(args, from, takesValue, see), first = hoisted[0] ?? args[at];
  beforePackage = false;
  if (tool === "npm" && args[at] !== undefined && args[at - 1] !== "--") {
    // npm still reads options after the package name, up to `--`.
    const end = args.indexOf("--", at), more = args.slice(at + 1, end < 0 ? undefined : end);
    for (let i = 0; i < more.length; i++) i = walk(more, i, takesValue, see);
  }
  if (tool !== "bun") {
    // npm takes these from the environment when the command line does not set them.
    if (!specs.length) for (const spec of (ctx.npm.get("package") ?? "").split("\n")) if (spec.trim()) specs.push(spec);
    script ??= ctx.npm.get("call") || undefined;
    if (NPM_SHELL_SETTINGS.some((key) => ctx.npm.get(key))) ctx.launch.unidentified = true;
  }
  if (specs.length) for (const spec of specs) addSpec(ctx, "npm", spec, other);
  else if (first !== undefined) addSpec(ctx, "npm", first, other);
  else if (script === undefined && from < args.length) ctx.launch.unidentified = true;
  if (script !== undefined) { ctx.launch.inline = true; scriptCommands(ctx, script, depth + 1); }
  ctx.started = first === args[at] ? args.slice(at) : [first!, ...args.slice(at)];
  return at + 1;
}

/** `npm install a b`: every plain argument is a package. */
function installs(ctx: Context, family: Family, tool: Tool, args: string[], from: number, takesValue: (flag: string, next: string | undefined) => boolean): void {
  const specs: string[] = [];
  let other = false;
  const see = (flag: string, value: string | undefined) => {
    if (family === "npm" && scopedRegistry(ctx, flag, value)) return;
    if (family === "npm" && unclear(flag, value, false)) ctx.launch.unidentified = true;
    if (family === "npm" && misplaced(flag, value)) { specs.push(value!); return; }
    if (family === "pypi" && ["-r", "--requirement", "--requirements"].includes(flag)) ctx.launch.unidentified = true;
    else if (family === "pypi" && ["-e", "--editable"].includes(flag)) { if (value) specs.push(value); }
    else if (family === "pypi" ? otherRegistry(flag, value) : flag !== "-f" && flag !== "-i" && otherRegistry(flag, value)) other = true;
  };
  certain(ctx, tool, args, from, true);
  for (let i = from; i < args.length;) {
    i = walk(args, i, takesValue, see);
    // After `--` every word is a package, whatever it looks like.
    if (args[i - 1] === "--") { for (; i < args.length; i++) specs.push(args[i]!); break; }
    if (i < args.length) specs.push(args[i++]!);
  }
  for (const spec of specs) addSpec(ctx, family, spec, other);
}

/**
 * Mark the command uncertain unless every option up to the package is one of `CERTAIN`, written in full. With `all`,
 * the options between and after the packages count too, as for an install. This only adds a notice: the package that
 * the rest of this file reads is still reported.
 */
function certain(ctx: Context, tool: Tool, args: string[], from: number, all = false): void {
  const { switches, values } = CERTAIN[tool];
  for (let i = from; i < args.length; i++) {
    const arg = args[i]!, next = args[i + 1];
    if (arg === "--") return;
    if (!arg.startsWith("-")) { if (all) continue; return; }
    const eq = arg.indexOf("="), name = eq < 0 ? arg : arg.slice(0, eq), value = eq < 0 ? next : arg.slice(eq + 1);
    if (switches.has(name)) {
      // npx passes over the word after `--no-…`, so an option after that word is npm's own: `npx --no x -p pkg`.
      const passedOver = tool === "npx" && eq < 0 && /^--no(?!-install$)/.test(name) && !next?.startsWith("-") && args[i + 2]?.startsWith("-");
      // npm and pnpm take these words, and only these, as the value of a switch. Whether they do depends on the switch.
      // `-q`, `--quiet` and the like stand for another option with a value, so `=true` after them is a word of its own.
      if (!passedOver && (eq < 0 ? !/^(?:true|false|null|always)$/.test(next ?? "") : /^(?:true|false)$/.test(value!) && /^--(?!quiet|silent|verbose)/.test(name))) continue;
    } else if (values.has(name) || (name.length <= 200 && eq > 0 && /^--(?:@[^:/]+:|config\.)registry$/.test(name))) {
      if (eq > 0) { if (name.startsWith("--") || (tool === "npx" && name === "-p")) continue; }
      else if (next !== undefined && !next.startsWith("-")) { i++; continue; }
    } else if (tool === "uv" && /^-p\d[\d.]{0,10}$/.test(arg)) continue; // `-p3.12`
    ctx.launch.unidentified = true;
    return;
  }
}

/** `a[x,y],b` is two packages. */
function splitList(list: string): string[] {
  const out = [""];
  let inside = false;
  for (const ch of list) {
    if (ch === "[") inside = true; else if (ch === "]") inside = false;
    if (ch === "," && !inside) out.push(""); else out[out.length - 1] += ch;
  }
  return out.filter((s) => s.trim());
}

function uvRunner(ctx: Context, args: string[], from: number, packageFirst: boolean): number {
  const specs: string[] = [], extra: string[] = [];
  let other = false;
  certain(ctx, "uv", args, from);
  const at = walk(args, from, inSet(UV_VALUES, ctx), (flag, value) => {
    if (flag === "--from") { if (value) specs.push(value); }
    else if (flag === "-w" || flag === "--with") for (const s of splitList(value ?? "")) extra.push(s);
    else if (flag === "--with-editable") { if (value) extra.push(value); }
    else if (flag === "--with-requirements") ctx.launch.unidentified = true;
    else if (otherRegistry(flag, value)) other = true;
  });
  const first = args[at];
  if (packageFirst && !specs.length) {
    if (first !== undefined) specs.push(first); else if (from < args.length) ctx.launch.unidentified = true;
  }
  for (const spec of [...specs, ...extra]) addSpec(ctx, "pypi", spec, other);
  ctx.started = args.slice(at);
  return first === undefined ? at : packageFirst ? at + 1 : at;
}

function uv(ctx: Context, args: string[]): number {
  let other = false;
  certain(ctx, "uv", args, 0);
  const at = walk(args, 0, inSet(UV_VALUES, ctx), (flag, value) => { other ||= otherRegistry(flag, value); });
  const sub = args[at], next = args[at + 1];
  // Options before the subcommand count for it too.
  if (other) setEnv(ctx, "UV_INDEX", "option");
  if (sub === "tool" && (next === "run" || next === "install")) return uvRunner(ctx, args, at + 2, true);
  if (sub === "run") {
    const program = uvRunner(ctx, args, at + 1, false);
    if (!NESTED.has(programName(args[program] ?? ""))) ctx.launch.local = true;
    return program;
  }
  if (sub === "add") { installs(ctx, "pypi", "uv", args, at + 1, inSet(UV_VALUES, ctx)); return args.length; }
  if (sub === "pip" && next === "install") { installs(ctx, "pypi", "uv", args, at + 2, inSet(UV_VALUES, ctx)); return args.length; }
  return at + 1;
}

function pipx(ctx: Context, args: string[]): number {
  const start = walk(args, 0, inSet(PIPX_VALUES, ctx), () => {});
  const sub = args[start];
  if (sub !== "run" && sub !== "install" && sub !== "inject") return start + 1;
  const specs: string[] = [];
  let other = false;
  certain(ctx, "pipx", args, start + 1, sub !== "run");
  const at = walk(args, start + 1, inSet(PIPX_VALUES, ctx), (flag, value) => {
    if (flag === "--spec" || flag === "--with" || flag === "--preinstall") { if (value) specs.push(value); }
    else if (flag === "--pip-args") other ||= /index|find-links|(?:^|\s)-[if]/.test(value ?? "");
    else other ||= otherRegistry(flag, value);
  });
  const first = args[at], named = args.slice(start + 1, at).some((a) => a === "--spec" || a.startsWith("--spec="));
  if (first !== undefined && !named) {
    specs.push(first);
    if (sub !== "run") for (const a of args.slice(at + 1)) if (!a.startsWith("-")) specs.push(a);
  }
  if (!specs.length && start + 1 < args.length) ctx.launch.unidentified = true;
  for (const spec of specs) addSpec(ctx, "pypi", spec, other);
  if (sub === "run") ctx.started = args.slice(at);
  return at + 1;
}

function docker(ctx: Context, args: string[]): number {
  const global = words("-H --host -c --context --config -l --log-level --tlscacert --tlscert --tlskey --url --connection --root --namespace -n --address -a");
  let at = walk(args, 0, inSet(global), () => {});
  if (args[at] === "container") at++;
  if (args[at] !== "run" && args[at] !== "create") return at + 1;
  const takes = (flag: string) => (flag.startsWith("--") ? !DOCKER_SWITCHES.has(flag)
    // `-it` groups switches; `-ie NAME` ends with one that takes a value.
    : !DOCKER_SHORT_SWITCHES.includes(flag.at(-1)!) && [...flag.slice(1, -1)].every((c) => DOCKER_SHORT_SWITCHES.includes(c)));
  at = walk(args, at + 1, takes, () => {});
  if (args[at] === undefined) { ctx.launch.unidentified = true; return at; }
  image(ctx, args[at]!);
  return at + 1;
}

function scriptCommands(ctx: Context, script: string, depth: number, backslashEscapes = true): void {
  if (REGISTRY_WORD.test(script.replace(/(?:[\w@:.-]{1,60}[=\s]["']?)?https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\/?(?=["'\s;&|]|$)/gi, ""))) ctx.registryFile = true;
  for (const tokens of splitCommands(script, backslashEscapes)) command(ctx, tokens, depth);
}

/** Read one command (program and arguments) and whatever command it wraps. */
function command(ctx: Context, tokens: string[], depth: number): void {
  let i = 0;
  while (i < tokens.length && ASSIGNS.test(tokens[i]!)) { const eq = tokens[i]!.indexOf("="); setEnv(ctx, tokens[i]!.slice(0, eq), tokens[i]!.slice(eq + 1)); i++; }
  if (i >= tokens.length) return;
  if (depth > MAX_DEPTH) { ctx.launch.unidentified = true; return; }
  let base = programName(tokens[i]!), args = tokens.slice(i + 1);
  // `node /usr/lib/node_modules/npm/bin/npx-cli.js …` is npx.
  const cli = /^(?:node|nodejs)$/.test(base) ? /^(npx|npm)-cli\.js$/.exec(programName(args[0] ?? "")) : null;
  if (cli) { base = cli[1]!; args = args.slice(1); }
  if (/^python[\d.]*$|^py$/.test(base)) {
    const module = args.indexOf("-m");
    if (module >= 0 && args.slice(0, module).every((a) => a.startsWith("-")) && /^(?:pip|uv|pipx)$/.test(args[module + 1] ?? "")) { base = args[module + 1]!; args = args.slice(module + 2); }
  }
  // `export A=1`, `set A=1 && …` in cmd: a setting for the commands after it.
  if (/^(?:export|set|declare)$/.test(base)) for (const arg of args) { const eq = arg.indexOf("="); if (eq > 0) setEnv(ctx, arg.slice(0, eq), arg.slice(eq + 1)); }
  let rest = 0;

  if (SHELLS.has(base)) {
    const values = words("-o -O +O +o --rcfile --init-file");
    let j = 0, inline = false;
    for (; j < args.length && /^[-+]./.test(args[j]!); j++) {
      if (/^-[A-Za-z]*c[A-Za-z]*$/.test(args[j]!) || args[j] === "--command") inline = true;
      if (values.has(args[j]!)) j++;
    }
    if (inline) {
      const script = args[j] ?? "";
      if (/[`$&|;<>()\n]/.test(script) || !onlyLauncher(splitCommands(script))) ctx.launch.inline = true;
      scriptCommands(ctx, script, depth + 1);
      return;
    }
    rest = j;
    ctx.launch.local = true;
  } else if (base === "cmd") {
    const at = args.findIndex((a) => /^\/{1,2}[ckr]/i.test(a)); // Git Bash writes `//c`
    if (at >= 0) {
      const line = [args[at]!.replace(/^\/+./, ""), ...args.slice(at + 1)].filter(Boolean);
      // One argument is a command line; several are already its words, some of which may hold spaces.
      const one = line.length === 1;
      const parts = one ? splitCommands(line[0]!, false)
        : splitWords(line.flatMap((w) => (/\s/.test(w) ? [w] : w.split(/(&&?|\|\|?)/).filter(Boolean))), /^(?:&&?|\|\|?)$/);
      if (!onlyLauncher(parts)) ctx.launch.inline = true;
      if (one) scriptCommands(ctx, line[0]!, depth + 1, false); else for (const part of parts) command(ctx, part, depth + 1);
      return;
    }
  } else if (POWERSHELLS.has(base)) {
    const at = args.findIndex((a) => /^[-/](?:c|co|com.*|cwa|e|ec|en.*)$/i.test(a)), file = args.findIndex((a) => /^[-/]f(?:i|il|ile)?$/i.test(a));
    if (at >= 0 && (file < 0 || at < file)) {
      ctx.launch.inline = true;
      if (/^[-/]e/i.test(args[at]!)) ctx.launch.unidentified = true; // Base64: nothing in it was read
      else scriptCommands(ctx, args.slice(at + 1).join(" "), depth + 1, false);
      return;
    }
  } else if (base === "env") {
    let j = 0;
    for (; j < args.length; j++) {
      const split = /^(?:-S|--split-string=?)(.*)$/s.exec(args[j]!);
      if (split) { for (const part of splitCommands([split[1], ...args.slice(j + 1)].filter(Boolean).join(" "))) command(ctx, part, depth + 1); return; }
      if (["-u", "--unset", "-C", "--chdir"].includes(args[j]!)) j++;
      else if (!args[j]!.startsWith("-")) break;
    }
    command(ctx, args.slice(j), depth + 1);
    return;
  } else if (base === "npx" || base === "pnpx") rest = runner(ctx, args, 0, base === "npx" ? npmTakesValue(ctx, true) : inSet(PNPM_VALUES, ctx), depth, base === "npx" ? "npx" : "pnpm");
  else if (base === "bunx") rest = runner(ctx, args, 0, inSet(BUN_VALUES, ctx), depth, "bun");
  else if (base === "npm") {
    if (args.some((a) => a === "exec" || a === "x" || NPM_INSTALLS.has(a))) certain(ctx, "npm", args, 0);
    const at = walk(args, 0, npmTakesValue(ctx), (flag, value) => { if (unclear(flag, value, true)) ctx.launch.unidentified = true; if (!scopedRegistry(ctx, flag, value) && NPM_REGISTRY.test(flag) && otherRegistry(flag, value)) setEnv(ctx, "npm_config_registry", "option"); });
    const sub = args[at] ?? "";
    if (["exec", "x"].includes(sub)) rest = runner(ctx, [...args.slice(0, at), ...args.slice(at + 1)], 0, npmTakesValue(ctx), depth, "npm") + 1;
    else if (NPM_INSTALLS.has(sub)) { installs(ctx, "npm", "npm", args, at + 1, npmTakesValue(ctx)); return; }
    else if (["init", "create", "innit"].includes(sub) && args[at + 1] !== undefined) ctx.launch.unidentified = true;
    else { rest = at + 1; if (NPM_OTHER.has(sub)) ctx.launch.local = true; else if (sub) ctx.launch.unidentified = true; }
  } else if (base === "pnpm" || base === "yarn" || base === "bun") {
    const values = base === "pnpm" ? PNPM_VALUES : base === "yarn" ? YARN_VALUES : BUN_VALUES;
    const at = walk(args, 0, inSet(values, ctx), (flag, value) => { if (otherRegistry(flag, value) && flag !== "-i" && flag !== "-f" && !scopedRegistry(ctx, flag, value)) setEnv(ctx, "npm_config_registry", "option"); });
    // `pnpm --offline true add pkg`: a misread option hides the subcommand. It only matters when a word can fetch a package.
    if (args.some((a) => PROJECT_FETCHES.has(a))) certain(ctx, base, args, 0);
    const sub = args[at] ?? "", without = [...args.slice(0, at), ...args.slice(at + 1)];
    if (sub === "dlx" || (sub === "x" && base === "bun")) rest = runner(ctx, without, 0, inSet(values, ctx), depth, base) + 1;
    else if (["add", "a", "install", "i", "link", "ln", "update", "up", "upgrade"].includes(sub)) { installs(ctx, "npm", base, args, at + 1, inSet(values, ctx)); return; }
    else if (sub === "global" && args[at + 1] === "add") { installs(ctx, "npm", base, args, at + 2, inSet(values, ctx)); return; }
    else if (["create", "init", "c"].includes(sub) && args[at + 1] !== undefined) ctx.launch.unidentified = true;
    else { rest = at + 1; if (sub) ctx.launch.local = true; } // a script of the project, or a file
  } else if (base === "uvx") rest = uvRunner(ctx, args, 0, true);
  else if (base === "uv") rest = uv(ctx, args);
  else if (base === "pipx") rest = pipx(ctx, args);
  else if (/^pip[\d.]*$/.test(base)) {
    const at = walk(args, 0, inSet(PIP_VALUES, ctx), (flag, value) => { if (otherRegistry(flag, value)) setEnv(ctx, "PIP_INDEX_URL", "option"); });
    if (args[at] === "install") { installs(ctx, "pypi", "pip", args, at + 1, inSet(PIP_VALUES, ctx)); return; }
  } else if (["docker", "podman", "nerdctl"].includes(base)) rest = docker(ctx, args);
  else if (base === "deno") {
    const spec = args.find((a) => /^(?:npm:|jsr:|https?:)/i.test(a));
    if (spec && /^npm:/i.test(spec)) addSpec(ctx, "npm", /^(?:@[^/]*\/)?[^/]*/.exec(spec.replace(/^npm:\/?/i, ""))![0], false);
    else if (spec) ctx.launch.unidentified = true;
  } else if (base === "dnx" || (base === "go" && args.some((a) => /^[^-].*@/.test(a))) || (["cargo", "gem"].includes(base) && ["install", "exec"].includes(args[0] ?? ""))) {
    ctx.launch.unidentified = true; // registries this engine does not read commands for
  }
  if (base === "corepack") ctx.started = args; // `corepack pnpm@9 dlx pkg`
  if (ctx.started) {
    const [first = "", ...more] = ctx.started, name = programName(first.slice(0, 300).replace(/(?!^)[@=<>~![].*$/s, ""));
    ctx.started = undefined;
    if (NESTED.has(name) || INTERPRETERS.some(([program]) => program.test(name))) { command(ctx, [name, ...more], depth + 1); return; }
  }
  for (const [name, option, values] of INTERPRETERS) {
    if (!name.test(base) || cli) continue;
    for (let j = 0; j < args.length && args[j]!.startsWith("-") && args[j] !== "-m"; j++) {
      if (values.has(args[j]!)) j++;
      else if (option.test(args[j]!)) {
        ctx.launch.inline = ctx.launch.local = true;
        if (LAUNCHER_TEXT.test(args.join(" "))) ctx.launch.unidentified = true;
        return;
      }
    }
  }

  if (!NESTED.has(base) && !WRAPPERS.has(base) && !BUILTINS.has(base) && !/^pip[\d.]*$/.test(base)) ctx.launch.local = true;
  // Whatever is started may itself start a package: `sudo npx …`, `dotenv -- npx …`, `docker run node npx …`.
  for (let j = Math.max(0, rest); j < args.length; j++) {
    if (/\s/.test(args[j]!.trim())) argumentCommand(ctx, args[j]!, depth);
    else if (j < args.length - 1 && NESTED.has(programName(args[j]!))) { command(ctx, args.slice(j), depth + 1); return; }
  }
}

const ASSIGNS = /^[A-Za-z_][\w@:/.-]*=/;
/** A command given as one argument: `supergateway --stdio "npx -y pkg"`. Text that only mentions a launcher is not one. */
function argumentCommand(ctx: Context, arg: string, depth: number): void {
  for (let line of [arg, arg.replace(/^-{0,2}[\w.-]{1,60}=/, "")]) {
    let commands = splitCommands(line);
    if (commands.length === 1 && commands[0]!.length === 1 && commands[0]![0] !== line) { line = commands[0]![0]!; commands = splitCommands(line); } // quoted twice
    const starts = commands.some((tokens) => {
      const base = programName(tokens.find((t) => !ASSIGNS.test(t)) ?? "");
      return NESTED.has(base) || WRAPPERS.has(base);
    });
    if (starts) { scriptCommands(ctx, line, depth + 1); return; }
  }
  if (LAUNCHER_TEXT.test(arg)) ctx.launch.local = true;
}

/** Only `npx pkg …`, with nothing a shell would add to it. */
const onlyLauncher = (commands: string[][]) => commands.length === 1 && DIRECT.has(programName(commands[0]![0] ?? ""))
  && !commands[0]!.some((t) => /[`$&|;<>()\n]/.test(t));

function splitWords(list: string[], separator: RegExp): string[][] {
  const out: string[][] = [[]];
  for (const word of list) if (separator.test(word)) out.push([]); else out[out.length - 1]!.push(word);
  return out.filter((part) => part.length > 0);
}

/** Read the command line of one MCP server. */
export function readLaunch(program: string, args: string[], env: Record<string, unknown> = {}): Launch {
  const launch: Launch = { packages: [], unidentified: false, inline: false, local: false };
  const text = [program, ...args].join(" "), trimmed = program.trim();
  const ctx: Context = { launch, local: false, registryFile: REGISTRY_FILE.test(text), npm: new Map(),
    registries: { npm: new Set(), pypi: new Set(), scopes: new Set() } };
  for (const [key, value] of Object.entries(env)) if (typeof value === "string") setEnv(ctx, key, value);
  // Some configs put the whole command line into `command`. A path with spaces is not one.
  const whole = /\s/.test(trimmed) && (NESTED.has(programName(trimmed.split(/\s/, 1)[0]!))
    || (!NESTED.has(programName(trimmed)) && !/^(?:[a-z]:)?[\\/][^"']*\.(?:exe|cmd|bat|sh|js|py)$/i.test(trimmed)));
  if (whole) {
    const parts = splitCommands(trimmed, !/^"?[a-z]:\\/i.test(trimmed));
    parts.forEach((tokens, i) => command(ctx, i === parts.length - 1 ? [...tokens, ...args] : tokens, 0));
  } else command(ctx, [trimmed, ...args], 0);
  if (!launch.packages.length && !ctx.local && LAUNCHER_TEXT.test(text)) launch.unidentified = true;
  return launch;
}
