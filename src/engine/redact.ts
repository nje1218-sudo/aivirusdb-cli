/**
 * Mask secret-looking values before anything is placed in a report. Reports may
 * be printed in CI logs or sent to the API, so they must never carry a live key.
 */

const SECRET_PATTERNS: RegExp[] = [
  /\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, // OpenAI/Stripe-style keys
  /\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b/g, // Stripe
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, // GitHub tokens
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, // Slack tokens
  /\bAKIA[0-9A-Z]{16}\b/g, // AWS access key id
  /\bAIza[0-9A-Za-z_-]{30,}\b/g, // Google API key
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, // JWT
  /\bglpat-[A-Za-z0-9_-]{20,}/g, // GitLab
  /\bnpm_[A-Za-z0-9]{36,}\b/g,
  /\bhf_[A-Za-z0-9]{30,}\b/g, // Hugging Face
  /\bpypi-[A-Za-z0-9_-]{50,}/g,
  /\bdckr_pat_[A-Za-z0-9_-]{20,}/g, // Docker Hub
  /-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|$)/g,
];

/** Credentials written the way commands take them. Masked in reports only: too broad to call a file a leak. */
const COMMAND_SECRETS: [RegExp, string][] = [
  [/([a-z][a-z0-9+.-]{0,20}:\/\/)[^\s/@"'`<>]{1,500}@/gi, "$1[REDACTED]@"], // https://user:token@host
  // Ordinary words follow these two as well: "use Basic authentication".
  [/\b((?:[Bb]earer|BEARER|[Bb]asic|BASIC)\s{1,8})(?=[^\s"',;$<{]{0,200}[A-Z0-9=]|[^\s"',;$<{]{16})[^\s"',;$<{]{6,}/g, "$1[REDACTED]"],
  [/(--?[a-z-]{0,30}(?:password|passwd|token|secret|api-?key|credential|key|pat)s?[= ]\s{0,8}["']?)[^\s"'$<{-][^\s"']*/gi, "$1[REDACTED]"],
  [/((?:^|\s)(?:-u|--user|--proxy-user)[= ]\s{0,8}["']?[^\s:"'$]{1,100}:)[^\s"'$]+/g, "$1[REDACTED]"],
];

const AUTHORIZATION = /\b(?:Bearer|Basic)\s{1,8}()([^\s"',;]{12,512})/gi;
const ASSIGNMENT = /((?:api[_-]?key|token|secret|password|passwd|credential|auth)[A-Za-z0-9_]{0,64}["']?\s{0,16}[:=]\s{0,16}["']?)([^\s"']{6,})/gi;

export function redact(text: string): string {
  let out = text;
  for (const pattern of SECRET_PATTERNS) out = out.replace(pattern, "[REDACTED]");
  for (const [pattern, mask] of COMMAND_SECRETS) out = out.replace(pattern, mask);
  // `Authorization: Bearer …` is masked above; do not stop at the word Bearer.
  out = out.replace(ASSIGNMENT, (whole: string, prefix: string, value: string) => (/^(?:Bearer|Basic|\[REDACTED\].*)$/i.test(value) ? whole : `${prefix}[REDACTED]`));
  return out;
}

/** `PGPASSWORD`, `DB_PASSWORD`, `client_secret`: the value is a secret whatever it looks like. */
const SECRET_NAME = /(?:password|passwd|passphrase|_pwd|secret)$/i;
/** `$VAR`, `<your-password>`, `{env:X}`, `changeme`, `true`: something that stands for a value. */
const PLACEHOLDER = /^(?:[$<{%*]|your|change|replace|example|placeholder|insert|enter|todo|x{3}|(?:true|false|null|none|required|optional)$)/i;
/** True when a setting with this name holds a password written out. */
export const namedSecret = (name: string, value: string): boolean => SECRET_NAME.test(name.slice(-100)) && value.trim().length >= 6 && !/\s/.test(value.trim()) && !PLACEHOLDER.test(value.trim());

/** True when text holds a known token format. */
export const hasToken = (text: string): boolean => SECRET_PATTERNS.some((p) => new RegExp(p.source, p.flags.replace("g", "")).test(text));

/**
 * True when text carries what looks like a real credential: a known token
 * format, or a key/token/password assignment whose value is a literal with
 * letters and digits (at least 12 characters). References such as $TOKEN,
 * ${VAR}, $(cat .env) or <placeholder> do not count, so a malicious skill that
 * only names a variable is not mistaken for one that leaks a key.
 */
export function hasCredentialLiteral(text: string): boolean {
  if (hasToken(text)) return true;
  // `"PGPASSWORD": "hunter2"`: an upper-case name with a quoted value is a setting, not a sentence.
  for (const m of text.matchAll(/(PASSWORD|PASSWD|PASSPHRASE)["']?\s{0,16}[:=]\s{0,16}["']([^"'\s]{6,512})["']/g)) if (namedSecret(m[1]!, m[2]!)) return true;
  for (const pattern of [ASSIGNMENT, AUTHORIZATION]) for (const m of text.matchAll(pattern)) {
    let value = m[2] ?? "", end = value.length;
    while (end > 0 && "),;.".includes(value[end - 1]!)) end--;
    value = value.slice(0, end);
    if (/^[$<{%]/.test(value) || value.includes("(")) continue;
    if (value.length >= 12 && /[A-Za-z]/.test(value) && /[0-9]/.test(value)) return true;
  }
  return false;
}

/** True when a value looks like a literal credential rather than a reference such as ${VAR}. */
export function looksLikeSecretLiteral(value: string): boolean {
  if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(value.trim())) return false;
  if (hasToken(value) || new RegExp(ASSIGNMENT.source, "i").test(value)) return true;
  return /^[A-Za-z0-9+/_-]{32,}={0,2}$/.test(value.trim());
}

export function excerpt(line: string, max = 160): string {
  // Cut first: masking a megabyte to show 160 characters is slow. A secret crossing the cut is far past what is shown.
  const clean = redact(line.trimStart().slice(0, max + 2000).trimEnd());
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}
