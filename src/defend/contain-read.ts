import type { AccountId } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import { containPipelineSlow, type PipelineSample } from "./contain-slow.js";

// The contain timeline records as they are stored: the verifier writes one per plan under the state bucket's Defend
// tree (the instance's `defend/timeline/`, one object per plan, named by its plan12), once the plan ends.

/** At most this many records are read; more is unread, never cut. */
export const TIMELINE_READ_MAX = 5_000;
const KEY = /\/defend\/timeline\/[0-9a-f]{12}\.json$/;
const CONCURRENCY = 8;

export interface TimelineStore {
  listKeys(
    dir: string,
    opts?: { maxPages?: number; keepPartial?: true },
  ): Promise<{ keys: string[]; complete: boolean; failure?: { page: number; reason: string }; failedPage?: number }>;
  getBytes(key: string): Promise<Uint8Array | null>;
}

export const timelineDir = (instance: string): string => `wardensec/${instance}/defend/timeline/`;

/** Every stored record's text, or null when the listing or any read did not complete. */
export async function readTimelineTexts(
  store: TimelineStore,
  instance: string,
  onGap?: (note: string) => void,
): Promise<string[] | null> {
  const listed = await store.listKeys(timelineDir(instance), {
    maxPages: Math.ceil(TIMELINE_READ_MAX / 1000),
    keepPartial: true,
  });
  const keys = listed.keys.filter((k) => KEY.test(k));
  if (!listed.complete || keys.length > TIMELINE_READ_MAX) {
    if (!onGap) return null;
    const failedPage = listed.failure?.page ?? listed.failedPage;
    onGap(
      failedPage
        ? `Contain timeline page ${failedPage} could not be read${listed.failure ? ` (${listed.failure.reason})` : ""}. Figures cover only the records shown.`
        : "The timeline listing reached its limit. Figures cover only the records shown.",
    );
    if (!keys.length) return null;
    keys.splice(TIMELINE_READ_MAX);
  }
  const out: (string | null)[] = new Array(keys.length).fill(null);
  let next = 0;
  let failed = false;
  const worker = async (): Promise<void> => {
    while (next < keys.length && !failed) {
      const i = next++;
      const bytes = await store.getBytes(keys[i] as string);
      if (bytes === null) failed = true;
      else out[i] = Buffer.from(bytes).toString("utf8");
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, keys.length) }, worker));
  return failed ? null : (out as string[]);
}

/** The sweep's CONTAIN_PIPELINE_SLOW over the stored records' samples: null when the records were not read. */
export function pipelineCheck(
  samples: readonly PipelineSample[] | null,
  now_ms: number,
  hub: AccountId,
): { readonly read: boolean; readonly signal: SelfSignal | null } {
  if (samples === null) return { read: false, signal: null };
  return { read: true, signal: containPipelineSlow(samples, now_ms, hub) };
}
