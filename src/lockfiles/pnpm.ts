/** pnpm-lock.yaml, lockfileVersion 5 to 9. */
import { addNpm, Collected, hasScheme, isObject, isPublicNpm, LockfileError, splitAt, text, type NpmDefault } from "./common.js";
import { parseYaml, YamlMap } from "./yaml.js";

const DEP_FIELDS = ["dependencies", "devDependencies", "optionalDependencies"];

/** `/a/1.0.0_peers` (v5), `/a@1.0.0(peers)` (v6) or `a@1.0.0(peers)` (v9), without the peer part. */
function parseKey(key: string, slashes: boolean): { name: string; version: string } | undefined {
  const spec = (key.startsWith("/") ? key.slice(1) : key).split("(")[0]!;
  const at = slashes ? spec.lastIndexOf("/") : spec.indexOf("@", 1);
  if (at <= 0) return undefined;
  const version = spec.slice(at + 1).split("_")[0]!;
  return /^\d+\.\d+\.\d+/.test(version) ? { name: spec.slice(0, at), version } : undefined;
}

export function parsePnpmLock(content: string, npmDefault: NpmDefault): Collected {
  const out = new Collected();
  // Version 13 is one JSON-like object, which this reader does not support.
  if (/^\{/m.test(content)) throw new LockfileError("lockfile_version_unsupported");
  const docs = parseYaml(content);
  if (docs.length === 0) throw new LockfileError("lockfile_shape_invalid");
  for (const doc of docs) parseDocument(doc, out, npmDefault);
  return out;
}

function parseDocument(doc: YamlMap, out: Collected, npmDefault: NpmDefault): void {
  const major = parseInt(doc.str("lockfileVersion") ?? "", 10);
  if (Number.isNaN(major)) throw new LockfileError("lockfile_shape_invalid");
  if (major < 5 || major > 9) throw new LockfileError("lockfile_version_unsupported");
  const slashes = major === 5;

  const direct = new Set<string>();
  const importers = [doc, ...(doc.map("importers")?.values() ?? [])].filter(i => i instanceof YamlMap);
  for (const importer of importers) {
    for (const field of DEP_FIELDS) {
      for (const [name, dep] of importer.map(field) ?? []) {
        const version = dep instanceof YamlMap ? dep.str("version") : typeof dep === "string" ? dep : undefined;
        if (!version) continue;
        if (version.startsWith("link:")) { out.leaveOut("npm", name, version, true); continue; }
        // An aliased dependency points at the full key of the real package.
        const target = parseKey(version, slashes) ?? parseKey(`${name}${slashes ? "/" : "@"}${version}`, slashes);
        if (target) direct.add(`${target.name}@${target.version}`);
      }
    }
  }

  const packages = doc.get("packages");
  if (packages !== undefined && packages !== "" && !(packages instanceof YamlMap)) throw new LockfileError("lockfile_shape_invalid");
  if (!(packages instanceof YamlMap)) {
    if (direct.size > 0) throw new LockfileError("lockfile_shape_invalid");
    return;
  }
  for (const [key, entry] of packages) {
    const line = packages.lines.get(key);
    if (!(entry instanceof YamlMap)) { out.problem(line); continue; }
    let spec = key, known: boolean | undefined;
    if (major < 9 && !key.startsWith("/")) { // `host/name/1.0.0`: a package from a named registry
      const slash = key.indexOf("/");
      known = slash > 0 && isPublicNpm(`https://${key.slice(0, slash)}/`);
      spec = key.slice(slash);
    }
    const id = parseKey(spec, slashes);
    const resolution = entry.map("resolution");
    // pnpm resolves a relative tarball against the registry, and installs what it finds there.
    const written = resolution?.str("tarball");
    const relative = !!written && !hasScheme(written);
    let tarball = written;
    if (relative) { try { tarball = new URL(written, "https://registry.npmjs.org/").href; } catch { out.problem(line); continue; } }
    if (tarball && (!relative || !isPublicNpm(tarball))) known = /^https?:\/\//i.test(tarball) && isPublicNpm(tarball);
    if (!id || known === false || resolution?.has("type") || resolution?.has("directory") || resolution?.has("repo")) {
      out.leaveOut("npm", id?.name ?? splitAt(spec).name, id?.version ?? spec);
    } else if (known || npmDefault(id.name)) {
      const pkg = { ...id, direct: direct.has(`${id.name}@${id.version}`), line };
      addNpm(out, pkg, tarball);
      // pnpm installs the version of this field when it is there.
      const version = entry.str("version");
      if (version && version !== id.version) out.add({ ecosystem: "npm", ...pkg, version });
    } else out.leaveOut("npm", id.name, id.version);
  }
}

/** `configDependencies`, which pnpm installs before anything else, from its settings: `name: version+integrity` or an object. */
export function configDependencies(entries: [string, unknown][], npmDefault: NpmDefault): Collected {
  const out = new Collected();
  for (const [name, value] of entries) {
    const fields = value instanceof YamlMap ? { integrity: value.str("integrity"), tarball: value.str("tarball") }
      : isObject(value) ? { integrity: text(value.integrity), tarball: text(value.tarball) } : { integrity: text(value), tarball: undefined };
    const version = fields.integrity?.split("+")[0];
    if (!version) { out.problem(); continue; }
    if (fields.tarball ? isPublicNpm(fields.tarball) : npmDefault(name)) {
      addNpm(out, { name, version: /^\d+\.\d+\.\d+/.test(version) ? version : undefined, direct: true }, fields.tarball);
    } else out.leaveOut("npm", name, version);
  }
  return out;
}
