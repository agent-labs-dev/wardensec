import type { LedgerCounts, PushDestination, PushRecord } from "../model/ledger.js";
import type { RunState } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import {
  type DeliveryOutcome,
  isRunNotification,
  LABEL_MAX_CHARS,
  MAX_LINKS,
  type NotificationKind,
  type NotificationLink,
  Notification as NotificationSchema,
  type RunNotification,
  SUMMARY_MAX_CHARS,
} from "./destination.js";

// What a run hands the notification boundary, and what it records afterwards.

// A destination configured but not reachable is neither a delivery nor a transport failure.
export const NOTIFY_REFUSED = "NOTIFY_REFUSED";

function plural(n: number, word: string): string {
  return `${n} ${word}`;
}

// One line, integers and fixed words. Never a finding id, a resource name, a rule title or an account: those are what
// the board and the bundle are for, and the notification is the doorbell.
export function runSummaryLine(counts: LedgerCounts): string {
  const delta = [plural(counts.new, "new"), plural(counts.changed, "changed"), plural(counts.resolved, "resolved")];
  if (counts.reopened > 0) delta.push(plural(counts.reopened, "reopened"));
  const open = `${plural(counts.open_critical, "open critical")} and ${plural(counts.open_high, "open high")}`;
  return `${delta.join(", ")}; ${open}.`.slice(0, SUMMARY_MAX_CHARS);
}

export interface NotificationInput {
  run_id: RunId;
  state: RunState;
  counts: LedgerCounts;
  // Where the record actually is. Built from config by the caller and held to `allowed_links` by the gate, so a link an
  // estate could name never becomes one of these.
  links: readonly NotificationLink[];
  // Overrides the counts line; used for the kinds that are not a digest.
  summary?: string;
  kind?: NotificationKind;
  // Fixed-word lines from a closed builder (the license line, src/notify/license.ts). None is no key at all.
  lines?: readonly string[];
}

// Parsed on the way out as well as on the way in (deliver.ts re-parses): a notification that cannot be built is a
// programming error, and it must not become a half-built payload handed to a transport.
export function runNotification(input: NotificationInput): RunNotification {
  const n = NotificationSchema.parse({
    kind: input.kind ?? "digest",
    run_id: input.run_id,
    state: input.state,
    summary: (input.summary ?? runSummaryLine(input.counts)).slice(0, SUMMARY_MAX_CHARS),
    counts: input.counts,
    links: input.links.slice(0, MAX_LINKS),
    ...(input.lines === undefined || input.lines.length === 0 ? {} : { lines: [...input.lines] }),
  });
  // NotificationInput requires all three; the guard says so to the type as well.
  if (!isRunNotification(n)) throw new Error("a run notification names its run, state and counts");
  return n;
}

// A link the notification may carry, from a URL the caller already computed from config. A label longer than the cap is
// cut rather than refused: the label is ours, and refusing the whole notification over a long word would be a wall
// pointed at the wrong thing.
export function notificationLink(label: string, url: string | undefined): NotificationLink[] {
  return url === undefined || url === "" ? [] : [{ label: label.slice(0, LABEL_MAX_CHARS), url }];
}

// What the ledger and the post record keep about the round: which destinations the install has, and what each of them
// did. `configured: []` is the console-only install — nowhere to push, which is never a failed push.
export function pushRecordOf(configured: readonly PushDestination[], outcomes: readonly DeliveryOutcome[]): PushRecord {
  const count = (status: DeliveryOutcome["status"]): number => outcomes.filter((o) => o.status === status).length;
  return {
    configured: [...configured],
    delivered: count("delivered"),
    refused: count("refused"),
    failed: count("failed"),
    skipped: count("skipped"),
  };
}

// Whether this run had anywhere to push at all.
export function pushedNowhere(record: PushRecord): boolean {
  return record.configured.length === 0;
}
