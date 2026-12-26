/** Small TOML reader for poetry.lock and uv.lock. Scalars that are not strings are kept as their source text. */
import { closingQuote, LockfileError } from "./common.js";

export type Toml = string | Toml[] | TomlTable;
export class TomlTable extends Map<string, Toml> {
  constructor(readonly line: number) { super(); }
  str(key: string): string | undefined { const v = this.get(key); return typeof v === "string" && v !== "" ? v : undefined; }
  table(key: string): TomlTable | undefined { const v = this.get(key); return v instanceof TomlTable ? v : undefined; }
  /** The tables in an array, e.g. every [[package]]. */
  tables(key: string): TomlTable[] { const v = this.get(key); return Array.isArray(v) ? v.filter(t => t instanceof TomlTable) : []; }
}

const MAX_DEPTH = 64;
const ESCAPES: Record<string, string> = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", e: "\x1b", '"': '"', "\\": "\\" };

class Reader {
  private pos = 0;
  private line = 1;
  constructor(private readonly s: string) {}

  private fail(code = "lockfile_toml_invalid"): never { throw new LockfileError(code, this.line); }

  /** Skip spaces and, when `lines` is set, newlines and comments too. */
  private skip(lines: boolean): void {
    for (; this.pos < this.s.length; this.pos++) {
      const c = this.s[this.pos];
      if (c === " " || c === "\t" || c === "\r") continue;
      if (c === "#") {
        const end = this.s.indexOf("\n", this.pos);
        this.pos = end < 0 ? this.s.length - 1 : end - 1;
        continue;
      }
      if (c !== "\n" || !lines) return;
      this.line++;
    }
  }

  private take(token: string): boolean {
    if (!this.s.startsWith(token, this.pos)) return false;
    this.pos += token.length;
    return true;
  }

  private string(): string {
    const quote = this.s[this.pos]!;
    const literal = quote === "'";
    let raw: string;
    if (this.take(quote.repeat(3))) {
      let end = this.pos;
      while (end < this.s.length && !this.s.startsWith(quote.repeat(3), end)) end += !literal && this.s[end] === "\\" ? 2 : 1;
      if (end >= this.s.length) this.fail();
      while (this.s[end + 3] === quote) end++; // up to two quotes may touch the closing ones
      raw = this.s.slice(this.pos, end).replace(/^\r?\n/, "");
      for (let i = this.pos; i < end; i++) if (this.s[i] === "\n") this.line++;
      this.pos = end + 3;
    } else {
      const end = closingQuote(this.s, this.pos, !literal, true);
      if (end < 0) this.fail();
      raw = this.s.slice(this.pos + 1, end);
      this.pos = end + 1;
    }
    if (literal) return raw;
    return raw.replace(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|(\s+)|([\s\S]))/g,
      (_m, x?: string, u?: string, U?: string, space?: string, c?: string) => {
        const hex = x ?? u ?? U;
        if (hex) { const code = parseInt(hex, 16); return code <= 0x10ffff ? String.fromCodePoint(code) : this.fail(); }
        return space ? "" : ESCAPES[c!] ?? this.fail();
      });
  }

  private bare(pattern: RegExp): string {
    const start = this.pos;
    while (this.pos < this.s.length && pattern.test(this.s[this.pos]!)) this.pos++;
    if (this.pos === start) this.fail();
    return this.s.slice(start, this.pos);
  }

  private keys(): string[] {
    const out: string[] = [];
    do {
      this.skip(false);
      const c = this.s[this.pos];
      out.push(c === '"' || c === "'" ? this.string() : this.bare(/[A-Za-z0-9_-]/));
      this.skip(false);
      if (out.length > MAX_DEPTH) this.fail("lockfile_too_deep");
    } while (this.take("."));
    return out;
  }

  /** Walk to the table that holds the last key, creating tables on the way. */
  private descend(from: TomlTable, path: string[]): TomlTable {
    let table = from;
    for (const key of path) {
      let next = table.get(key);
      if (Array.isArray(next)) next = next[next.length - 1];
      if (next === undefined) table.set(key, next = new TomlTable(this.line));
      if (!(next instanceof TomlTable)) this.fail();
      table = next;
    }
    return table;
  }

  private assign(table: TomlTable, depth: number): void {
    const path = this.keys();
    if (!this.take("=")) this.fail();
    this.skip(false);
    const value = this.value(depth);
    const target = this.descend(table, path.slice(0, -1)), key = path[path.length - 1]!;
    if (target.has(key)) this.fail("lockfile_duplicate_key");
    target.set(key, value);
  }

  private value(depth: number): Toml {
    if (depth > MAX_DEPTH) this.fail("lockfile_too_deep");
    const c = this.s[this.pos];
    if (c === '"' || c === "'") return this.string();
    if (this.take("[")) {
      const out: Toml[] = [];
      for (this.skip(true); !this.take("]"); this.skip(true)) {
        out.push(this.value(depth + 1));
        this.skip(true);
        if (!this.take(",") && this.s[this.pos] !== "]") this.fail();
      }
      return out;
    }
    if (this.take("{")) {
      const out = new TomlTable(this.line);
      for (this.skip(true); !this.take("}"); this.skip(true)) {
        this.assign(out, depth + 1);
        this.skip(true);
        if (!this.take(",") && this.s[this.pos] !== "}") this.fail();
      }
      return out;
    }
    return this.bare(/[A-Za-z0-9_.:+-]/);
  }

  parse(): TomlTable {
    const root = new TomlTable(1);
    let table = root;
    const defined = new Set<TomlTable>();
    for (this.skip(true); this.pos < this.s.length; this.skip(true)) {
      if (this.take("[[")) {
        const path = this.keys();
        if (!this.take("]]")) this.fail();
        const parent = this.descend(root, path.slice(0, -1)), key = path[path.length - 1]!;
        const list = parent.get(key) ?? [];
        if (!Array.isArray(list)) this.fail();
        parent.set(key, list);
        list.push(table = new TomlTable(this.line));
      } else if (this.take("[")) {
        const path = this.keys();
        if (!this.take("]")) this.fail();
        table = this.descend(root, path);
        if (defined.has(table)) this.fail("lockfile_duplicate_key");
        defined.add(table);
      } else this.assign(table, 0);
      this.skip(false);
      if (this.pos < this.s.length && this.s[this.pos] !== "\n") this.fail();
    }
    return root;
  }
}

export function parseToml(content: string): TomlTable {
  return new Reader(content).parse();
}
