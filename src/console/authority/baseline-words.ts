import type { FoldState } from "../../authority/kernel/fold.js";

// the first-week baseline, named while its window is open. The window and the lock are the fold's
// (`FoldState.baseline`, from the run facts); nothing here decides whether a record passes.

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

function when(ms: number): string {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()] ?? "?"} ${d.getUTCFullYear()}, ${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC`;
}

function duration(s: number): string {
  if (s % 3600 === 0) return s === 3600 ? "1 hour" : `${s / 3600} hours`;
  return `${Math.ceil(s / 60)} minutes`;
}

/** The sentence that names the open first-week window, or null when it is closed or unproven. */
export function baselineLine(b: FoldState["baseline"] | undefined): string | null {
  if (b === undefined || !b.open) return null;
  return `First week, until ${when(b.until_ms)}: a quiet signed by one approver that only quiets findings an earlier run already reported, none at CRITICAL, waits ${duration(b.lock_s)} instead of its full lock.`;
}
