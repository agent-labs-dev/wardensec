import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
import type { AlertTestRoute } from "../authority/kernel/kinds/witness-test.js";

// A Notice test goes out from the next scheduled run of either profile, and the log run is hourly
// (run/schedule.ts LOG_CADENCE), so the window covers one log cadence and its start. A Pager test goes out from the
// reconcile the record rings. An older request is never sent late.
export const SEND_WINDOW_MS = 2 * 60 * 60_000;
const MAX_RECENT_TESTS = 8;

export function alertTests(state: FoldState, route: AlertTestRoute): readonly DecisionView[] {
  if (state.status !== "folded" || state.degraded !== null) return [];
  return state.decisions
    .filter((d) => d.kind === "witness.test" && d.alert_test === route && d.source === "hub")
    .slice(-MAX_RECENT_TESTS)
    .reverse();
}

export interface AlertTestPublisher {
  readonly acceptedAt: (hash: string) => Promise<number | null>;
  readonly confirmedRoute: () => Promise<boolean>;
  readonly claim: (hash: string) => Promise<boolean>;
  readonly publish: () => Promise<void>;
  readonly accept: (hash: string, at: number) => Promise<void>;
  readonly now: () => number;
}

/** Use a permanent claim before a single publish. An uncertain provider answer does not authorize a retry. */
export async function publishAlertTest(test: DecisionView, publisher: AlertTestPublisher): Promise<number | null> {
  const hash = test.body_sha256;
  const prior = await publisher.acceptedAt(hash);
  if (prior !== null) return prior;
  const now = publisher.now();
  const inForce = test.effective_at ?? test.lm;
  if (test.status !== "applied" || test.notice_held || now < inForce || now - inForce >= SEND_WINDOW_MS) return null;
  if (!(await publisher.confirmedRoute()) || !(await publisher.claim(hash))) return null;
  await publisher.publish();
  const at = publisher.now();
  await publisher.accept(hash, at);
  return at;
}

export function alertTestTime(bytes: Uint8Array | null): number | null {
  if (bytes === null || bytes.byteLength > 48) return null;
  const text = new TextDecoder().decode(bytes);
  if (!/^\d{1,15}$/.test(text)) return null;
  const ms = Number(text);
  return Number.isSafeInteger(ms) && ms > 0 ? ms : null;
}
