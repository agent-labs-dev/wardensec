// The one HTML escape function.
export function escHtml(s: string): string {
  return s
    .replace(/[^\P{Cc}\n\t]|\p{Cf}/gu, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}
