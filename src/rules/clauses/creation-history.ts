export const CREATION_EVENTS = ["CreateUser", "CreateRole", "CreateAccessKey", "CreateLoginProfile"] as const;
export interface HistoryQuery {
  readonly account: string;
  readonly name: (typeof CREATION_EVENTS)[number];
  readonly start: number;
  readonly end: number;
}

export type HistoryPage =
  | {
      readonly ok: true;
      readonly events: readonly { id: string; principal: string; at: number }[];
      readonly next: string | null;
      readonly gaps?: number;
    }
  | { readonly ok: false; readonly reason: "throttled" | "denied" | "cursor expired" | "unreadable page" };

export const DAY_MS = 86_400_000;
export const HOUR_MS = 3_600_000;
export const BASELINE_DAYS = 30;
export const HISTORY_MAX_BYTES = 600_000;
export const HISTORY_PREFIX = "defend/history/";
export const dayStart = (ms: number): number => Math.floor(ms / DAY_MS) * DAY_MS;
export const dayName = (ms: number): string => new Date(ms).toISOString().slice(0, 10);
export const windowOf = (started: number) => ({
  start: dayStart(started) - 31 * DAY_MS,
  end: Math.floor(started / 1_000) * 1_000 - HOUR_MS,
});
export const sliceCount = (start: number, end: number) => Math.ceil((end - start) / DAY_MS) * CREATION_EVENTS.length;
export const pointerKey = (account: string) => `${HISTORY_PREFIX}pointers/${account}.json`;
export const generationKey = (account: string, number: number, attempt: string) =>
  `${HISTORY_PREFIX}generations/${account}/${number}/${attempt}.json`;
export const sliceKey = (account: string, sha256: string) => `${HISTORY_PREFIX}slices/${account}/${sha256}.json`;
export const sliceDay = (start: number, index: number) => start + Math.floor(index / CREATION_EVENTS.length) * DAY_MS;
export const sliceIndex = (start: number, day: number, name: number) =>
  ((day - start) / DAY_MS) * CREATION_EVENTS.length + name;
