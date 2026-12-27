/**
 * Which packages a command line starts or installs: `npx -y pkg@1.0.0`, `cmd /c npx pkg`, `uv tool run pkg==1.0`,
 * `docker run image:tag`, a shell script that calls one of them, and so on.
 *
 * Only valid names and versions are returned. Anything else (a URL, a git address, a variable) can carry a
 * credential and cannot be compared, so it only sets `unidentified`: the caller must be able to say that part of
 * the command was not checked instead of reporting that nothing was found.
 */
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
  /** The command is code written inline (`bash -c`, `python -c`, `node -e`). */
  inline: boolean;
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

/** npm options that take no value (npm 10 `definitions`, plus the switches npx adds). npm reads any other option as `--name value`. */
const NPM_SWITCHES = words(`all allow-same-version audit bin-links browser color commit-hooks description dev diff-ignore-all-space
  diff-name-only diff-no-prefix diff-text dry-run engine-strict expect-results force foreground-scripts format-package-lock fund
  git-tag-version global global-style if-present ignore-scripts include-staged include-workspace-root install-links json legacy-bundling
  legacy-peer-deps link long offline omit-lockfile-registry-resolved optional package-lock package-lock-only parseable prefer-dedupe
  prefer-offline prefer-online production progress provenance read-only rebuild-bundle save save-bundle save-dev save-exact save-optional
  save-peer save-prod shrinkwrap sign-git-commit sign-git-tag strict-peer-deps strict-ssl timing unicode update-notifier usage version
  versions workspaces workspaces-update yes always-spawn ignore-existing shell-auto-fallback no-install quiet q help h v d dd ddd s silent
  verbose desc local n no porcelain readonly iwr a f g l S B D E O P y ws`);
const BUN_VALUES = words("-p --package --registry --cwd -c --config --backend --cache-dir --omit --filter");
const PNPM_VALUES = words("--package --allow-build --dir -C --filter -F --reporter --registry --store-dir --loglevel --config --userconfig --globalconfig");
const YARN_VALUES = words("-p --package --cwd --registry --cache-folder --use-yarnrc");
const UV_VALUES = words(`--from -w --with --with-editable --with-requirements -c --constraints --constraint -b --build-constraints --overrides
  --override --env-file --python-platform --torch-backend --index --default-index -i --index-url --extra-index-url -f --find-links
  --index-strategy --keyring-provider -P --upgrade-package --upgrade-group --resolution --prerelease --fork-strategy --exclude-newer
  --exclude-newer-package --no-sources-package --reinstall-package --link-mode -C --config-setting --config-settings-package
  --no-build-isolation-package --no-build-package --no-binary-package --cache-dir --refresh-package -p --python --color
  --allow-insecure-host --directory --project --config-file --extra --group --no-editable-package --no-extra --no-group --only-group
  --package -r --requirement --requirements -e --editable -t --target --prefix --only-binary --no-binary --python-version`);
const PIP_VALUES = words(`-r --requirement -c --constraint -e --editable -t --target --platform --python-version --implementation --abi --root
  --prefix --src --upgrade-strategy -C --config-settings --global-option --no-binary --only-binary --progress-bar --root-user-action
  --report -i --index-url --extra-index-url -f --find-links --python --log --keyring-provider --proxy --retries --timeout
  --exists-action --trusted-host --cert --client-cert --cache-dir --use-feature --use-deprecated`);
const PIPX_VALUES = words("--spec --python --pip-args --index-url -i --with --backend --suffix --preinstall");
/** `docker run` options that take no value; every other one does. */
const DOCKER_SWITCHES = words("--detach --help --init --interactive --no-healthcheck --oom-kill-disable --privileged --publish-all --quiet --read-only --rm --sig-proxy --tty --use-api-socket --no-hosts --replace --tls-verify --rmi --env-host");
const DOCKER_SHORT_SWITCHES = "ditPq";

const PUBLIC_REGISTRY = /^(?:https:\/\/registry\.npmjs\.org|https:\/\/registry\.yarnpkg\.com|https:\/\/pypi\.org\/simple|https:\/\/pypi\.python\.org\/simple)\/*$/i;
const REGISTRY_OPTION = /^-*(?:.*:)?(?:registry|reg|userconfig|globalconfig|index|default-index|index-url|extra-index-url|find-links|config-file)$/i;
const REGISTRY_ENV: Record<Family, RegExp> = {
  npm: /^(?:npm|pnpm|yarn|bun)_.*(?:registry|userconfig|globalconfig)/i,
  pypi: /^(?:uv|pip)_.*(?:index(?!_strategy)|find_links|config_file)/i,
};
const REGISTRY_FILE = /\.npmrc|\.yarnrc|bunfig\.toml|pip\.(?:conf|ini)|uv\.toml|config\s+set\s+\S*registry/i;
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
  launch: Launch; env: Map<string, string>;
  /** The command names a file or a setting that can point to another registry. */
  registryFile: boolean;
  /** A package is started from files on the machine. */
  local: boolean;
}

function add(ctx: Context, found: LaunchedPackage): void {
  if (ctx.launch.packages.length >= MAX_PACKAGES) ctx.launch.unidentified = true;
  else if (!ctx.launch.packages.some((p) => p.ecosystem === found.ecosystem && p.name === found.name && p.version === found.version)) ctx.launch.packages.push(found);
}

/** A package from a spec; `other` when an option of the same command names another registry. */
function addSpec(ctx: Context, family: Family, raw: string, other: boolean): void {
  const spec = raw.trim();
  if (LOCAL.test(spec)) { ctx.local = true; return; } // files on the machine, not a package to look up
  if (spec.length > MAX_SPEC || ctx.launch.packages.length >= MAX_PACKAGES) { ctx.launch.unidentified = true; return; }
  const parsed = family === "npm" ? npmSpec(spec) : pypiSpec(spec);
  if (!parsed) { ctx.launch.unidentified = true; return; }
  const { name, version, pinned, unreadable } = parsed;
  if (unreadable) ctx.launch.unidentified = true;
  const elsewhere = other || ctx.registryFile
    || [...ctx.env].some(([key, value]) => REGISTRY_ENV[family].test(key) && value.trim() !== "" && !PUBLIC_REGISTRY.test(value.trim()));
  add(ctx, { ecosystem: family, name, ...(version ? { version } : {}), pinned, ...(elsewhere ? { other_registry: true as const } : {}) });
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
const inSet = (values: Set<string>) => (flag: string) => values.has(flag);
const npmTakesValue = (flag: string, next: string | undefined) => {
  const key = flag.replace(/^-+/, "");
  if (next === undefined) return false; // also: npm has no attached short values (`-ppkg`)
  return !NPM_SWITCHES.has(key) && !/^no-/.test(key) && (["p", "package", "c", "call"].includes(key) || !next.startsWith("-"));
};
/** True when an option points to another registry, or to a file that can. */
const otherRegistry = (flag: string, value: string | undefined) =>
  !!value && flag.length <= 200 && (REGISTRY_OPTION.test(flag) || flag === "-i" || flag === "-f") && !PUBLIC_REGISTRY.test(value.trim());

/** `npx`-style: the packages are the `--package` values, or else the first plain argument. Returns where the started command's own arguments begin. */
function runner(ctx: Context, args: string[], from: number, takesValue: (flag: string, next: string | undefined) => boolean, depth: number, npmExec = false): number {
  const specs: string[] = [];
  let other = false, script: string | undefined;
  const see = (flag: string, value: string | undefined) => {
    if (flag === "-p" || flag === "--package") { if (value) specs.push(value); else ctx.launch.unidentified = true; }
    else if ((flag === "-c" || flag === "--call") && value !== undefined) script = value;
    else if (/registry$|config$|^--reg$/i.test(flag) && otherRegistry(flag, value)) other = true;
  };
  const at = walk(args, from, takesValue, see), first = args[at];
  if (npmExec && first !== undefined && args[at - 1] !== "--") {
    // npm still reads options after the package name, up to `--`.
    const end = args.indexOf("--", at), more = args.slice(at + 1, end < 0 ? undefined : end);
    for (let i = 0; i < more.length; i++) i = walk(more, i, takesValue, see);
  }
  if (specs.length) for (const spec of specs) addSpec(ctx, "npm", spec, other);
  else if (first !== undefined) addSpec(ctx, "npm", first, other);
  else if (script === undefined && from < args.length) ctx.launch.unidentified = true;
  if (script !== undefined) scriptCommands(ctx, script, depth + 1);
  return at + 1;
}

/** `npm install a b`: every plain argument is a package. */
function installs(ctx: Context, family: Family, args: string[], from: number, takesValue: (flag: string, next: string | undefined) => boolean): void {
  const specs: string[] = [];
  let other = false;
  const see = (flag: string, value: string | undefined) => {
    if (family === "pypi" && ["-r", "--requirement", "--requirements"].includes(flag)) ctx.launch.unidentified = true;
    else if (family === "pypi" && ["-e", "--editable"].includes(flag)) { if (value) specs.push(value); }
    else if (family === "pypi" ? otherRegistry(flag, value) : flag !== "-f" && flag !== "-i" && otherRegistry(flag, value)) other = true;
  };
  for (let i = from; i < args.length;) {
    i = walk(args, i, takesValue, see);
    if (i < args.length) specs.push(args[i++]!);
  }
  for (const spec of specs) addSpec(ctx, family, spec, other);
}

function uvRunner(ctx: Context, args: string[], from: number, packageFirst: boolean): number {
  const specs: string[] = [], extra: string[] = [];
  let other = false;
  const at = walk(args, from, inSet(UV_VALUES), (flag, value) => {
    if (flag === "--from") { if (value) specs.push(value); }
    else if (flag === "-w" || flag === "--with") extra.push(...(value ?? "").split(/,(?![^[]*\])/).filter((s) => s.trim()));
    else if (flag === "--with-editable") { if (value) extra.push(value); }
    else if (flag === "--with-requirements") ctx.launch.unidentified = true;
    else if (otherRegistry(flag, value)) other = true;
  });
  const first = args[at];
  if (packageFirst && !specs.length) {
    if (first !== undefined) specs.push(first); else if (from < args.length) ctx.launch.unidentified = true;
  }
  for (const spec of [...specs, ...extra]) addSpec(ctx, "pypi", spec, other);
  return first === undefined ? at : packageFirst ? at + 1 : at;
}

function uv(ctx: Context, args: string[]): number {
  let other = false;
  const at = walk(args, 0, inSet(UV_VALUES), (flag, value) => { other ||= otherRegistry(flag, value); });
  const sub = args[at], next = args[at + 1];
  // Options before the subcommand count for it too.
  if (other) ctx.env.set("UV_INDEX", "option");
  if (sub === "tool" && (next === "run" || next === "install")) return uvRunner(ctx, args, at + 2, true);
  if (sub === "run") return uvRunner(ctx, args, at + 1, false);
  if (sub === "add") { installs(ctx, "pypi", args, at + 1, inSet(UV_VALUES)); return args.length; }
  if (sub === "pip" && next === "install") { installs(ctx, "pypi", args, at + 2, inSet(UV_VALUES)); return args.length; }
  return at + 1;
}

function pipx(ctx: Context, args: string[]): number {
  const start = walk(args, 0, inSet(PIPX_VALUES), () => {});
  const sub = args[start];
  if (sub !== "run" && sub !== "install" && sub !== "inject") return start + 1;
  const specs: string[] = [];
  let other = false;
  const at = walk(args, start + 1, inSet(PIPX_VALUES), (flag, value) => {
    if (flag === "--spec" || flag === "--with" || flag === "--preinstall") { if (value) specs.push(value); }
    else if (flag === "--pip-args") other ||= /index|find-links|(?:^|\s)-[if]/.test(value ?? "");
    else other ||= otherRegistry(flag, value);
  });
  const first = args[at], named = args.slice(start + 1, at).some((a) => a === "--spec" || a.startsWith("--spec="));
  if (first !== undefined && !named) specs.push(first, ...(sub === "run" ? [] : args.slice(at + 1).filter((a) => !a.startsWith("-"))));
  if (!specs.length && start + 1 < args.length) ctx.launch.unidentified = true;
  for (const spec of specs) addSpec(ctx, "pypi", spec, other);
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
  for (const tokens of splitCommands(script, backslashEscapes)) command(ctx, tokens, depth);
}

/** Read one command (program and arguments) and whatever command it wraps. */
function command(ctx: Context, tokens: string[], depth: number): void {
  let i = 0;
  while (i < tokens.length && /^[A-Za-z_][\w@:/.-]*=/.test(tokens[i]!)) { const eq = tokens[i]!.indexOf("="); ctx.env.set(tokens[i]!.slice(0, eq), tokens[i]!.slice(eq + 1)); i++; }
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
  let rest = 0;

  if (SHELLS.has(base)) {
    const values = words("-o -O +O +o --rcfile --init-file");
    let j = 0, inline = false;
    for (; j < args.length && /^[-+]./.test(args[j]!); j++) {
      if (/^-[A-Za-z]*c[A-Za-z]*$/.test(args[j]!) || args[j] === "--command") inline = true;
      if (values.has(args[j]!)) j++;
    }
    if (inline) { ctx.launch.inline = true; scriptCommands(ctx, args[j] ?? "", depth + 1); return; }
    rest = j;
  } else if (base === "cmd") {
    const at = args.findIndex((a) => /^\/{1,2}[ckr]/i.test(a)); // Git Bash writes `//c`
    if (at >= 0) {
      ctx.launch.inline = true;
      const line = [args[at]!.replace(/^\/+./, ""), ...args.slice(at + 1)].filter(Boolean);
      // One argument is a command line; several are already its words, some of which may hold spaces.
      if (line.length === 1) scriptCommands(ctx, line[0]!, depth + 1, false);
      else for (const part of splitWords(line, /^(?:&&?|\|\|?)$/)) command(ctx, part, depth + 1);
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
  } else if (base === "npx" || base === "pnpx") rest = runner(ctx, args, 0, base === "npx" ? npmTakesValue : inSet(PNPM_VALUES), depth);
  else if (base === "bunx") rest = runner(ctx, args, 0, inSet(BUN_VALUES), depth);
  else if (base === "npm") {
    const at = walk(args, 0, npmTakesValue, (flag, value) => { if (/registry$|config$|^--reg$/i.test(flag) && otherRegistry(flag, value)) ctx.env.set("npm_config_registry", "option"); });
    const sub = args[at] ?? "";
    if (["exec", "x"].includes(sub)) rest = runner(ctx, [...args.slice(0, at), ...args.slice(at + 1)], 0, npmTakesValue, depth, true) + 1;
    else if (["install", "i", "add", "in", "ins", "inst", "isntall"].includes(sub)) { installs(ctx, "npm", args, at + 1, npmTakesValue); return; }
    else if (["init", "create", "innit"].includes(sub) && args[at + 1] !== undefined) ctx.launch.unidentified = true;
    else rest = at + 1;
  } else if (base === "pnpm" || base === "yarn" || base === "bun") {
    const values = base === "pnpm" ? PNPM_VALUES : base === "yarn" ? YARN_VALUES : BUN_VALUES;
    const at = walk(args, 0, inSet(values), (flag, value) => { if (otherRegistry(flag, value) && flag !== "-i" && flag !== "-f") ctx.env.set("npm_config_registry", "option"); });
    const sub = args[at] ?? "", without = [...args.slice(0, at), ...args.slice(at + 1)];
    if (sub === "dlx" || (sub === "x" && base === "bun")) rest = runner(ctx, without, 0, inSet(values), depth) + 1;
    else if (["add", "install", "i"].includes(sub)) { installs(ctx, "npm", args, at + 1, inSet(values)); return; }
    else if (sub === "global" && args[at + 1] === "add") { installs(ctx, "npm", args, at + 2, inSet(values)); return; }
    else if (["create", "init", "c"].includes(sub) && args[at + 1] !== undefined) ctx.launch.unidentified = true;
    else rest = at + 1;
  } else if (base === "uvx") rest = uvRunner(ctx, args, 0, true);
  else if (base === "uv") rest = uv(ctx, args);
  else if (base === "pipx") rest = pipx(ctx, args);
  else if (/^pip[\d.]*$/.test(base)) {
    const at = walk(args, 0, inSet(PIP_VALUES), (flag, value) => { if (otherRegistry(flag, value)) ctx.env.set("PIP_INDEX_URL", "option"); });
    if (args[at] === "install") { installs(ctx, "pypi", args, at + 1, inSet(PIP_VALUES)); return; }
  } else if (["docker", "podman", "nerdctl"].includes(base)) rest = docker(ctx, args);
  else if (base === "deno") {
    const spec = args.find((a) => /^(?:npm:|jsr:|https?:)/i.test(a));
    if (spec && /^npm:/i.test(spec)) addSpec(ctx, "npm", spec.replace(/^npm:\/?/i, "").replace(/^((?:@[^/]+\/)?[^/]+)\/.*$/, "$1"), false);
    else if (spec) ctx.launch.unidentified = true;
  } else if (base === "dnx" || (base === "go" && args.some((a) => /^[^-].*@/.test(a))) || (["cargo", "gem"].includes(base) && ["install", "exec"].includes(args[0] ?? ""))) {
    ctx.launch.unidentified = true; // registries this engine does not read commands for
  }
  for (const [name, option, values] of INTERPRETERS) {
    if (!name.test(base) || cli) continue;
    for (let j = 0; j < args.length && args[j]!.startsWith("-") && args[j] !== "-m"; j++) {
      if (values.has(args[j]!)) j++;
      else if (option.test(args[j]!)) { ctx.launch.inline = true; return; }
    }
  }

  // Whatever is started may itself start a package: `sudo npx …`, `dotenv -- npx …`, `docker run node npx …`.
  for (let j = Math.max(0, rest); j < args.length - 1; j++) {
    if (NESTED.has(programName(args[j]!))) { command(ctx, args.slice(j), depth + 1); return; }
  }
}

function splitWords(list: string[], separator: RegExp): string[][] {
  const out: string[][] = [[]];
  for (const word of list) if (separator.test(word)) out.push([]); else out[out.length - 1]!.push(word);
  return out.filter((part) => part.length > 0);
}

/** Read the command line of one MCP server. */
export function readLaunch(program: string, args: string[], env: Record<string, unknown> = {}): Launch {
  const launch: Launch = { packages: [], unidentified: false, inline: false };
  const text = [program, ...args].join(" "), trimmed = program.trim();
  const ctx: Context = { launch, local: false, registryFile: REGISTRY_FILE.test(text),
    env: new Map(Object.entries(env).filter((e): e is [string, string] => typeof e[1] === "string")) };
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
