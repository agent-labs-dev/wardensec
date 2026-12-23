// A page's markup with each name chip folded back to its quarantined text (model/cases.ts nameChipHtml), so a test can
// say where a ‹name› sits without spelling the chip's markup each time.
export function unchip(html: string): string {
  return html
    .replace(/<span class="nm"><span class="nm-q">‹<\/span>/g, "‹")
    .replace(/<span class="nm-q">›<\/span><\/span>/g, "›");
}
