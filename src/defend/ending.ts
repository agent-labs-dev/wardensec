// The lead before a box ends: the ENDING mail's and the /defend page's.
export const ENDING_MIN_MS = 15 * 60_000;
export const endingLeadMs = (boxMs: number): number => Math.max(ENDING_MIN_MS, Math.floor(boxMs / 4));
