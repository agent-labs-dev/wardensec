import { escHtml } from "../render/html-escape.js";

export type MailBlock =
  | { readonly kind: "p"; readonly text: string }
  | { readonly kind: "list"; readonly intro?: string; readonly items: readonly string[] };

/**
 * Shared HTML email body renderer: produces clean paragraphs and bullet lists so mail clients rendering HTML
 * never collapse newline-separated plain text into a single unreadable paragraph.
 */
export function renderMailHtml(blocks: readonly MailBlock[]): string {
  const parts: string[] = [];
  for (const block of blocks) {
    if (block.kind === "p") {
      parts.push(`<p>${escHtml(block.text)}</p>`);
    } else {
      if (block.intro !== undefined) parts.push(`<p>${escHtml(block.intro)}</p>`);
      const items = block.items.map((item) => `<li>${escHtml(item)}</li>`).join("");
      parts.push(`<ul>${items}</ul>`);
    }
  }
  return parts.join("\n");
}
