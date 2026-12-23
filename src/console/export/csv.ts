// CSV and JSON downloads of the Vulnerabilities long tail. A JSON string is escaped by JSON, which a spreadsheet does
// not evaluate, and the response is `application/json`, never HTML.

export type Cell = string | number | boolean | null;

const FORMULA_START = /^\s*[=+\-@|\t\r\n]/;
const FORMULA_AFTER_SEMICOLON = /;(?=[\s"']*[=+\-@|\t\r\n])/g;
// Control characters other than tab, carriage return and line feed (those are neutralised by the
// prefix and kept), and the Unicode format characters (zero width, bidi overrides and isolates).
// biome-ignore lint/suspicious/noControlCharactersInRegex: this is the point of the check
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f​-‏‪-‮⁠-⁩﻿]/g;

/** One cell as text: neutralised, then quoted when it needs it. */
export function csvCell(v: Cell): string {
  if (v === null) return "";
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : "";
  if (typeof v === "boolean") return v ? "true" : "false";
  // Some spreadsheets treat semicolons as field separators, even in a comma-delimited export.
  let s = v.replace(CONTROL, " ").replace(FORMULA_AFTER_SEMICOLON, ";'");
  if (FORMULA_START.test(s)) s = `'${s}`;
  return /[",\r\n\t]|^'/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** A CSV file: the header line and one line per row, each row as long as the header. */
export function toCsv(header: readonly string[], rows: readonly (readonly Cell[])[]): string {
  const line = (cells: readonly Cell[]): string => cells.map(csvCell).join(",");
  const width = header.length;
  return `${[line(header), ...rows.map((r) => line(r.slice(0, width).concat(Array(Math.max(0, width - r.length)).fill(null))))].join("\r\n")}\r\n`;
}

/** The same rows as JSON: an array of objects keyed by the header, numbers and booleans kept as they are. */
export function toJson(header: readonly string[], rows: readonly (readonly Cell[])[]): string {
  const out = rows.map((r) => Object.fromEntries(header.map((h, i) => [h, r[i] ?? null])));
  return JSON.stringify(out);
}
