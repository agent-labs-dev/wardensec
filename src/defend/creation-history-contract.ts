export const CREATION_HISTORY_REGION = "us-east-1";

export type GenerationRef = {
  readonly number: number;
  readonly attempt: string;
  readonly sha256: string;
};

export const HISTORY_HOLDS = [
  "no_generation",
  "unreadable",
  "stale",
  "scope",
  "disagrees",
  "seen",
  "caller_unknown",
] as const;
export type HistoryHold = (typeof HISTORY_HOLDS)[number];

export type HistoryTrigger = {
  readonly trigger_sha256: string;
  readonly trigger_at: number;
  readonly creator: string | null;
};

export type HistoryEvidence = HistoryTrigger & {
  readonly account: string;
  readonly generation: GenerationRef | null;
  readonly reason: HistoryHold | null;
};
