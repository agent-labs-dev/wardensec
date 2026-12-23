export const MAX_REVIEW_INTENTS = 256;
export const MEMBER_REVIEW_PHASES = ["apply", "expiry"] as const;
// The largest signed form is a timed scope change with one complete review in each phase.
export const MAX_APPROVAL_INTENTS = MEMBER_REVIEW_PHASES.length * MAX_REVIEW_INTENTS;
export const capacityWords = (count: number) =>
  `The signed reviews contain ${count} distinct deployment intents. This approval can cover at most ${MAX_APPROVAL_INTENTS}.`;
