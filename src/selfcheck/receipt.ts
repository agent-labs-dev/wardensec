import type { SelfCode } from "../rules/selfcodes.js";

// What a self-check says about its own reach, separately from what it found.
export type SelfCheckStatus = "complete" | "partial" | "unobserved";

export interface SelfCheckReceipt {
  code: SelfCode;
  status: SelfCheckStatus;
  // Why the check is not complete, as one plain sentence; null when it is.
  sentence: string | null;
}
