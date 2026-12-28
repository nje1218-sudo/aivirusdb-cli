/**
 * Paths, package names and API texts are untrusted. These characters are invisible, reorder the text around
 * them or act on a terminal. Tab, line feed and carriage return are matched only by LINE_BREAKING.
 */
const HIDDEN = "\\p{Cc}\\p{Cf}\\p{Cs}\\p{Co}\\u034f\\u115f\\u1160\\u17b4\\u17b5\\u2028\\u2029\\u3164\\uffa0\\ufe00-\\ufe0f\\u{e0100}-\\u{e01ef}";
const LINE_BREAKING = new RegExp(`[${HIDDEN}]`, "gu");
const KEEPS_LINES = new RegExp(`(?![\\t\\n\\r])[${HIDDEN}]`, "gu");

/** The text on one line, without hidden characters. */
export const oneLine = (s: string): string => s.replace(LINE_BREAKING, " ");
/** The text without hidden characters; line breaks stay. */
export const visible = (s: string): string => s.replace(KEEPS_LINES, " ");
/** JSON text with hidden characters written as escapes. */
export const escapeHidden = (json: string): string =>
  json.replace(KEEPS_LINES, s => Array.from({ length: s.length }, (_, i) => `\\u${s.charCodeAt(i).toString(16).padStart(4, "0")}`).join(""));
