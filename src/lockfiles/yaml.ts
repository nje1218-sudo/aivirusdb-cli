/**
 * The part of YAML that pnpm-lock.yaml, Yarn's lockfile and .yarnrc.yml use:
 * block maps and lists, one-line or wrapped flow collections, quoted, plain and
 * block scalars. Scalars stay strings. Anything else (anchors, tags, tabs) is
 * an error rather than a guess.
 */
import { closingQuote, LockfileError } from "./common.js";

export type Yaml = string | Yaml[] | YamlMap;
export class YamlMap extends Map<string, Yaml> {
  /** 1-based line of each key. */
  readonly lines = new Map<string, number>();
  str(key: string): string | undefined { const v = this.get(key); return typeof v === "string" && v !== "" ? v : undefined; }
  map(key: string): YamlMap | undefined { const v = this.get(key); return v instanceof YamlMap ? v : undefined; }
}

const MAX_DEPTH = 64;
const ESCAPES: Record<string, string> = { n: "\n", t: "\t", r: "\r", "0": "\0", " ": " ", '"': '"', "/": "/", "\\": "\\" };

function unquote(raw: string): string {
  if (raw[0] === "'") return raw.slice(1, -1).replaceAll("''", "'");
  return raw.slice(1, -1).replace(/\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([\s\S]))/g, (_m, x?: string, u?: string, c?: string) =>
    x ?? u ? String.fromCharCode(parseInt((x ?? u)!, 16)) : ESCAPES[c!] ?? c!);
}

/** End index of a quoted string starting at `open`, or -1. `''` is an escaped quote in single-quoted YAML. */
function quoteEnd(s: string, open: number): number {
  if (s[open] === '"') return closingQuote(s, open, true);
  let end = closingQuote(s, open, false);
  while (end >= 0 && s[end + 1] === "'") end = closingQuote(s, end + 1, false);
  return end;
}

const isItem = (text: string) => text === "-" || text.startsWith("- ");
const isMark = (line: string) => line.trimEnd() === "---" || line.trimEnd() === "...";

class Reader {
  private i = 0;
  private readonly lines: string[];
  constructor(content: string) { this.lines = content.split(/\r?\n/); }

  fail(code = "lockfile_yaml_invalid"): never { throw new LockfileError(code, Math.min(this.i + 1, this.lines.length)); }

  /** The next line with content, without consuming it. */
  private peek(): { indent: number; text: string } | undefined {
    for (; this.i < this.lines.length; this.i++) {
      const line = this.lines[this.i]!;
      const text = line.trim();
      if (text === "" || text.startsWith("#")) continue;
      if (isMark(line)) return undefined;
      const indent = line.length - line.trimStart().length;
      if (line.slice(0, indent).includes("\t")) this.fail();
      return { indent, text };
    }
    return undefined;
  }

  documents(): YamlMap[] {
    const docs: YamlMap[] = [];
    while (this.i < this.lines.length) {
      const first = this.peek();
      if (first) {
        const doc = this.block(first.indent, 0);
        if (!(doc instanceof YamlMap)) this.fail();
        docs.push(doc);
        if (this.peek()) this.fail();
      } else this.i++; // a document marker, or the end
    }
    return docs;
  }

  private block(indent: number, depth: number): Yaml {
    if (depth > MAX_DEPTH) this.fail("lockfile_too_deep");
    return isItem(this.peek()!.text) ? this.list(indent, depth) : this.map(indent, depth);
  }

  private list(indent: number, depth: number): Yaml[] {
    const out: Yaml[] = [];
    for (let l = this.peek(); l && l.indent >= indent && isItem(l.text); l = this.peek()) {
      if (l.indent > indent) this.fail();
      const rest = l.text.slice(1).trim();
      if (rest !== "" && (isItem(rest) || this.keyEnd(rest) >= 0)) out.push(this.compact(indent, l.text, depth));
      else out.push(this.value(rest, indent, depth));
    }
    return out;
  }

  /** `- key: value` or `: key: value`: read the rest of the line as a block of its own. */
  private compact(indent: number, text: string, depth: number): Yaml {
    const rest = text.slice(1).trimStart();
    const inner = indent + text.length - rest.length;
    this.lines[this.i] = " ".repeat(inner) + rest;
    return this.block(inner, depth + 1);
  }

  /** Index of the `:` that ends a map key, or -1 when the text is not a map entry. */
  private keyEnd(text: string): number {
    if (text[0] === '"' || text[0] === "'") {
      const end = quoteEnd(text, 0);
      return end >= 0 && text[end + 1] === ":" && (end + 2 === text.length || text[end + 2] === " ") ? end + 1 : -1;
    }
    if (text[0] === "{" || text[0] === "[") return -1;
    const colon = text.indexOf(": ");
    return colon >= 0 ? colon : text.endsWith(":") ? text.length - 1 : -1;
  }

  private key(raw: string): string {
    const text = raw.trim();
    if (text[0] === '"' || text[0] === "'") {
      if (quoteEnd(text, 0) !== text.length - 1) this.fail();
      return unquote(text);
    }
    if (text === "" || /^[&*!%@`|>{}[\],]/.test(text)) this.fail();
    return text;
  }

  private map(indent: number, depth: number): YamlMap {
    const out = new YamlMap();
    for (let l = this.peek(); l && l.indent >= indent; l = this.peek()) {
      if (l.indent > indent || isItem(l.text)) this.fail();
      const line = this.i + 1;
      let key: string, value: Yaml;
      if (l.text.startsWith("? ")) { // explicit key, written for very long keys
        key = this.key(l.text.slice(2));
        this.i++;
        const next = this.peek();
        if (!next || next.indent !== indent || !(next.text === ":" || next.text.startsWith(": "))) this.fail();
        const rest = next.text.slice(1).trim();
        value = rest !== "" && this.keyEnd(rest) >= 0 ? this.compact(indent, next.text, depth) : this.value(rest, indent, depth);
      } else {
        const end = this.keyEnd(l.text);
        if (end < 0) this.fail();
        key = this.key(l.text.slice(0, end));
        value = this.value(l.text.slice(end + 1).trim(), indent, depth);
      }
      if (out.has(key)) { this.i = line - 1; this.fail("lockfile_duplicate_key"); }
      out.set(key, value);
      out.lines.set(key, line);
    }
    return out;
  }

  /** A value whose first line is `rest`; consumes the current line and any continuation. */
  private value(rest: string, indent: number, depth: number): Yaml {
    if (rest === "" || rest.startsWith("#")) {
      this.i++;
      const next = this.peek();
      if (next && (next.indent > indent || (next.indent === indent && isItem(next.text) && !isItem(this.lines[this.i - 1]!.trim())))) {
        return this.block(next.indent, depth + 1);
      }
      return "";
    }
    if (rest[0] === "|" || rest[0] === ">") {
      const parts: string[] = [];
      for (this.i++; this.i < this.lines.length; this.i++) {
        const line = this.lines[this.i]!;
        if (line.trim() !== "" && line.length - line.trimStart().length <= indent) break;
        parts.push(line.trim());
      }
      return parts.join("\n");
    }
    if (rest[0] === '"' || rest[0] === "'" || rest[0] === "{" || rest[0] === "[") return this.flowValue(rest, depth);
    if (/^[&*!%@`\],}]/.test(rest)) this.fail("lockfile_yaml_unsupported");
    const plain = (s: string) => { const c = s.indexOf(" #"); return (c < 0 ? s : s.slice(0, c)).trimEnd(); };
    const parts = [plain(rest)];
    this.i++;
    for (let l = this.peek(); l && l.indent > indent; l = this.peek()) {
      if (this.keyEnd(l.text) >= 0) this.fail();
      parts.push(plain(l.text));
      this.i++;
    }
    return parts.join(" ");
  }

  private flowText = "";
  private pos = 0;

  private flowValue(first: string, depth: number): Yaml {
    this.flowText = first;
    this.pos = 0;
    const value = this.flow(depth);
    const tail = this.flowText.slice(this.pos).trim();
    if (tail !== "" && !tail.startsWith("#")) this.fail();
    this.i++;
    return value;
  }

  private more(): void {
    if (++this.i >= this.lines.length) this.fail();
    this.flowText = this.lines[this.i]!.trim();
    this.pos = 0;
  }

  /** Next non-space character in the flow text, reading further lines when needed. */
  private next(): string {
    for (;;) {
      while (this.flowText[this.pos] === " ") this.pos++;
      if (this.pos < this.flowText.length) return this.flowText[this.pos]!;
      this.more();
    }
  }

  private flowScalar(stop: RegExp): string {
    const c = this.next();
    if (c === '"' || c === "'") {
      let end = quoteEnd(this.flowText, this.pos);
      for (let wrapped = 0; end < 0; wrapped++) { // a quoted string wrapped over a few lines
        if (++this.i >= this.lines.length || wrapped >= 50) this.fail();
        this.flowText += ` ${this.lines[this.i]!.trim()}`;
        end = quoteEnd(this.flowText, this.pos);
      }
      const raw = this.flowText.slice(this.pos, end + 1);
      this.pos = end + 1;
      return unquote(raw);
    }
    if (/[&*!%@`|>]/.test(c)) this.fail("lockfile_yaml_unsupported");
    const start = this.pos;
    while (this.pos < this.flowText.length && !stop.test(this.flowText.slice(this.pos, this.pos + 2))) this.pos++;
    return this.flowText.slice(start, this.pos).trim();
  }

  private flow(depth: number): Yaml {
    if (depth > MAX_DEPTH) this.fail("lockfile_too_deep");
    const open = this.next();
    if (open === "[") {
      this.pos++;
      const out: Yaml[] = [];
      while (this.next() !== "]") {
        out.push(this.flow(depth + 1));
        if (this.next() === ",") this.pos++;
        else if (this.next() !== "]") this.fail();
      }
      this.pos++;
      return out;
    }
    if (open === "{") {
      this.pos++;
      const out = new YamlMap();
      while (this.next() !== "}") {
        const key = this.flowScalar(/^(?::(?: |$)|[,{}[\]])/);
        if (this.next() !== ":" || out.has(key)) this.fail();
        this.pos++;
        const c = this.next();
        out.set(key, c === "," || c === "}" ? "" : this.flow(depth + 1));
        if (this.next() === ",") this.pos++;
        else if (this.next() !== "}") this.fail();
      }
      this.pos++;
      return out;
    }
    const at = this.i, pos = this.pos;
    const scalar = this.flowScalar(/^[,{}[\]]/);
    if (this.i === at && this.pos === pos) this.fail(); // nothing consumed
    return scalar;
  }
}

/** Every document in the file; pnpm can write more than one. */
export function parseYaml(content: string): YamlMap[] {
  return new Reader(content).documents();
}
