import { type CollectorReceipt, preCallSkip, receiptExpected } from "../model/receipt.js";
import { logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { untrusted } from "../obs/untrusted.js";

// Why a scan is not complete, in the run's own log: each account and Region that a read failed in, with AWS's own error
// code and the calls it answered. One line per (account, Region or cluster, status, reason, code), the failed scopes
// first, so one missing permission in one account is one line and not one per collector.
//
// The account, the Region, the action and AWS's code are written; each passes its closed pattern. A cluster's name and
// anything that passes no pattern is hashed. No message, no ARN and no resource is on a receipt or on these lines.

export const UNREAD_LINES_MAX = 20;
const NAMES_PER_LINE = 12;

interface Unread {
  readonly receipt: CollectorReceipt;
  readonly code: string | null;
  readonly collectors: Set<CollectorReceipt["collector"]>;
  readonly apis: Set<string>;
  count: number;
}

const RANK: Readonly<Record<CollectorReceipt["status"], number>> = {
  FAILED: 0,
  SUSPECT_ZERO: 1,
  PARTIAL: 2,
  SKIPPED: 3,
  OK: 4,
};

function unreadOf(receipts: readonly CollectorReceipt[]): Unread[] {
  const groups = new Map<string, Unread>();
  for (const r of receipts) {
    // A scope the plan never asked is on the board, not here: no call failed.
    if (r.status === "OK" || receiptExpected(r) || preCallSkip(r)) continue;
    for (const e of r.errors.length === 0 ? [null] : r.errors) {
      // A listed resource's gap carries that resource's keyed hash: one line for the gap, not one per resource.
      const code = e?.code.replace(/\.[0-9a-f]{32}$/, "") ?? null;
      const key = [r.account, r.region ?? "", r.cluster ?? "", r.status, r.reason ?? "", code ?? ""].join("|");
      const g: Unread = groups.get(key) ?? { receipt: r, code, collectors: new Set(), apis: new Set(), count: 0 };
      groups.set(key, g);
      g.collectors.add(r.collector);
      if (e !== null) g.apis.add(e.api);
      g.count += e?.count ?? 1;
    }
  }
  return [...groups.values()].sort((a, b) => RANK[a.receipt.status] - RANK[b.receipt.status] || b.count - a.count);
}

export function logUnread(log: ObsLog, receipts: readonly CollectorReceipt[]): void {
  const all = unreadOf(receipts);
  for (const u of all.slice(0, UNREAD_LINES_MAX)) {
    const r = u.receipt;
    log.warn("collect.api.failed", {
      account: logId("account_id", r.account),
      region: r.region === undefined ? null : r.region === "global" ? "global" : logId("region", r.region),
      cluster: r.cluster === undefined ? null : untrusted(r.cluster),
      status: r.status,
      reason: r.reason ?? null,
      code: u.code === null ? null : (logId("aws_error_code", u.code) ?? untrusted(u.code)),
      collectors: [...u.collectors].slice(0, NAMES_PER_LINE),
      apis: [...u.apis].slice(0, NAMES_PER_LINE).map((api) => logId("aws_api", api) ?? untrusted(api)),
      count: u.count,
    });
  }
  if (all.length > UNREAD_LINES_MAX) log.warn("collect.api.failed", { unlisted: all.length - UNREAD_LINES_MAX });
}
