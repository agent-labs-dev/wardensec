import { escHtml } from "../../render/html-escape.js";

/**
 * The explanation a page keeps behind one word: closed by default, so the main column says the state and the numbers
 * and a reader who wants the reasons opens them. `html` is already escaped; `whyText` escapes plain words.
 */
export function whyHtml(html: string, label = "Why?"): string {
  return html === "" ? "" : `<details class="fold why"><summary>${escHtml(label)}</summary>${html}</details>`;
}

export function whyText(...paragraphs: readonly string[]): string {
  const parts = paragraphs.filter((p) => p !== "");
  return whyHtml(parts.map((p) => `<p>${escHtml(p)}</p>`).join(""));
}

/** The first sentence of a text, and whatever follows it. */
export function splitSentence(text: string): { readonly first: string; readonly rest: string } {
  const m = /^(.*?[.!?])\s+(?=[A-Z0-9])/s.exec(text);
  return m === null ? { first: text, rest: "" } : { first: m[1] ?? text, rest: text.slice(m[0].length) };
}

/** One visible sentence; a second sentence, and any after it, behind Why?. */
export function ledeHtml(text: string, cls = "", label = "Why?"): string {
  const { first, rest } = splitSentence(text);
  return `<p${cls === "" ? "" : ` class="${cls}"`}>${escHtml(first)}</p>${rest === "" ? "" : whyHtml(`<p>${escHtml(rest)}</p>`, label)}`;
}
