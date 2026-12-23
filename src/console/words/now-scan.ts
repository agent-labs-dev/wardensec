// Now, when a full scan has finished but no live record of cases was written for it: what is true, and what to do.

const n = (k: number, one: string, many: string): string => `${k.toLocaleString("en-US")} ${k === 1 ? one : many}`;

/** The advisory list, said on Now while Warden has none it accepted. */
export const NOW_FEED_WORDS = Object.freeze({
  failing:
    "Known flaws are not checked yet: the advisory list Warden downloads was not accepted, so your software has not been matched against published flaws. See Advisory knowledge.",
});

export const NOW_SCAN_WORDS = Object.freeze({
  /** The band's word: what happened, never a status word the rail uses for something else. */
  word: "Full scan finished",
  word_first: "First full scan finished",
  head_first: (open: number, critical: number): string =>
    open === 0
      ? "The first full scan finished and found nothing open."
      : `The first full scan found ${n(open, "finding", "findings")} to look at, ${critical.toLocaleString("en-US")} of them critical.`,
  head: (open: number, critical: number): string =>
    open === 0
      ? "The last full scan found nothing open."
      : `${n(open, "finding is", "findings are")} open, ${critical.toLocaleString("en-US")} of them critical.`,
  finished: (span: string): string => `Full scan ${span}.`,
  findings: "Open Findings",
});
