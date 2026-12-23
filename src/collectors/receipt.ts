import type { ControlResult } from "../model/control.js";
import {
  type AccountId,
  type ApiName,
  type ClusterName,
  type IamAction,
  type IsoDateTime,
  type KeyedHash,
  type RegionOrGlobal,
  sha256Hex,
} from "../model/primitives.js";
import {
  type CollectorId,
  CollectorReceipt,
  DeclaredGap,
  type DenialCause,
  EXPECTED_SKIP,
  NOT_APPLICABLE_HERE,
  type ReceiptError,
  type ReceiptReason,
  type ReceiptStatus,
} from "../model/receipt.js";

// Completeness receipts (stage 2). A receipt is built while a collector runs and finalised once; caps, throttles and
// denials become reasons, never silence.

export type ReceiptScope =
  | { account: AccountId; region: RegionOrGlobal; cluster?: undefined }
  | {
      account: AccountId;
      cluster: ClusterName;
      cluster_region?: CollectorReceipt["cluster_region"];
      region?: undefined;
    };

// When several partial causes apply, the receipt names the most actionable one; the rest stay in errors[].
export const PARTIAL_REASON_PRECEDENCE: readonly ReceiptReason[] = [
  "AccessDenied",
  "ResourcePolicy",
  "Throttled",
  "Timeout",
  "BudgetExhausted",
  "ByteBudget",
  "FootprintUnverified",
  "ReadFailed",
  "PaginationIncomplete",
  "FieldPolicy",
  "SchemaRejected",
  "DeliveryLag",
  "WriteStreamQuiet",
  "AuditLogAbsent",
  "HighVolumeSkipped",
];

export const SUSPECT_ZERO_REASONS: readonly ReceiptReason[] = ["ControlFailed", "MassGone", "StreamSilent"];
// A scope excluded before any call. HighVolumeSkipped is the expected bulk-stream cap of a scope that did run: it
// renders as `PARTIAL(HighVolumeSkipped)` / `COMPLETE (log-volume capped)`, never as a skip.
export const SKIP_REASONS: readonly ReceiptReason[] = [...EXPECTED_SKIP, "NoInClusterReader", "ClustersNotEnumerated"];

export interface ReceiptCounts {
  pages: number;
  items: number;
  bytes: number;
  api_calls: number;
}

export interface ReceiptClock {
  now(): number;
}

export class ReceiptBuilder {
  private readonly started: number;
  private pages = 0;
  private items = 0;
  private bytes = 0;
  private apiCalls = 0;
  private drained = true;
  private readonly errors = new Map<string, ReceiptError>();
  private readonly controls: ControlResult[] = [];
  private readonly denied = new Set<IamAction>();
  private readonly partials = new Set<ReceiptReason>();
  private suspect: ReceiptReason | undefined;
  private failure: ReceiptReason | undefined;
  private skipped: ReceiptReason | undefined;
  private skippedPages = 0;
  private reached: IsoDateTime | undefined;
  private readonly declaredGaps: DeclaredGap[] = [];

  constructor(
    readonly collector: CollectorId,
    readonly scope: ReceiptScope,
    private readonly clock: ReceiptClock = { now: () => Date.now() },
  ) {
    this.started = clock.now();
  }

  get counts(): ReceiptCounts {
    return { pages: this.pages, items: this.items, bytes: this.bytes, api_calls: this.apiCalls };
  }

  call(n = 1): void {
    this.apiCalls += n;
  }

  page(bytes: number, items: number): void {
    this.pages += 1;
    this.bytes += bytes;
    this.items += items;
  }

  // The cause stays on the entry only while every denial counted under it named that same layer: one key's policy
  // refusing beside a role that lacks the action is two fixes, and the entry then prescribes neither.
  error(api: ApiName, code: string, cause?: DenialCause): void {
    const key = `${api}\0${code}`;
    const existing = this.errors.get(key);
    if (existing === undefined) {
      this.errors.set(key, { api, code, count: 1, ...(cause !== undefined ? { cause } : {}) });
      return;
    }
    existing.count += 1;
    if (existing.cause !== cause) delete existing.cause;
  }

  rejectedRow(api: ApiName, code = "RowRejected"): void {
    this.error(api, code);
    this.undrained();
    this.partial("SchemaRejected");
  }

  listedReadGap(api: ApiName, type: "vanished" | "unread", resource?: KeyedHash): void {
    const code = type === "vanished" ? "ListedResourceVanished" : "ListedResourceUnread";
    this.error(api, resource === undefined ? code : `${code}.${resource}`);
    this.undrained();
    this.partial("ReadFailed");
  }

  // An action the allow set should have granted was denied: EXPECTED_PERMISSION_MISSING input (stage 2).
  deniedAction(action: IamAction): void {
    this.denied.add(action);
  }

  // A FAIL is SUSPECT_ZERO unless the caller names the softer receipt effect assigns (C1b).
  control(result: ControlResult, onFail: ReceiptReason = "ControlFailed"): void {
    this.controls.push(result);
    if (result.status !== "FAIL") return;
    if (SUSPECT_ZERO_REASONS.includes(onFail)) this.suspectZero(onFail);
    else this.partial(onFail);
  }

  partial(reason: ReceiptReason): void {
    this.partials.add(reason);
  }

  // A read deliberately not made, with a counted denominator: the receipt stays OK and names the gap, and the collector
  // emits no evidence for the unread subject, so the rules that needed it go UNOBSERVED rather than clean.
  declared(gap: DeclaredGap): void {
    if (gap.counted > gap.total) throw new RangeError("a declared gap counts no more than its denominator");
    if (gap.members !== undefined && gap.members.length !== gap.counted)
      throw new RangeError("a declared gap's members are exactly the counted set");
    // A gap that leaves part of its subject unread says which part, or the differ could only hold everything (the
    // freeze members exist to end) or nothing (a false GONE); only a wholly unread subject may go unnamed.
    if (gap.members === undefined && gap.counted < gap.total)
      throw new RangeError("a declared gap that counts less than its denominator names its members");
    this.declaredGaps.push(DeclaredGap.parse(gap));
  }

  // A whole subject that cannot be read where the install runs (model/receipt.ts NOT_APPLICABLE_HERE): declared once per
  // subject, so the receipt stays OK and still names what went unread and why.
  notApplicable(code: string, subject: string): void {
    if (!NOT_APPLICABLE_HERE.has(code)) throw new RangeError(`${code} is not a not-applicable-here code`);
    if (this.declaredGaps.some((d) => d.subject === subject)) return;
    const where = this.scope.region ?? this.scope.cluster;
    this.declared({
      code,
      subject,
      counted: 1,
      total: 1,
      members_hash: sha256Hex(`${this.scope.account}/${where}/${subject}`),
    });
  }

  // Some pagination was not drained; counts are lower bounds from here on.
  undrained(): void {
    this.drained = false;
  }

  suspectZero(reason: ReceiptReason = "ControlFailed"): void {
    if (this.suspect === undefined || reason === "MassGone") this.suspect = reason;
  }

  fail(reason: ReceiptReason): void {
    this.failure = reason;
  }

  skip(reason: ReceiptReason): void {
    if (!SKIP_REASONS.includes(reason)) throw new RangeError(`${reason} is not a SKIPPED reason; use partial()`);
    this.skipped = reason;
  }

  // Pages a cap or throttle left unread, when known (renders "n pages skipped").
  pagesSkipped(n: number): void {
    this.skippedPages += Math.max(0, Math.floor(n));
  }

  // The scope is complete only from the newest cap point onward, so later timestamps win (#7).
  reachedFrom(at: IsoDateTime): void {
    if (this.reached === undefined || at > this.reached) this.reached = at;
  }

  get isDrained(): boolean {
    return this.drained;
  }

  get isFailed(): boolean {
    return this.failure !== undefined;
  }

  private resolve(): { status: ReceiptStatus; reason?: ReceiptReason } {
    if (this.skipped !== undefined) return { status: "SKIPPED", reason: this.skipped };
    if (this.failure !== undefined) return { status: "FAILED", reason: this.failure };
    if (this.suspect !== undefined) return { status: "SUSPECT_ZERO", reason: this.suspect };
    if (!this.drained && this.partials.size === 0) this.partials.add("PaginationIncomplete");
    for (const reason of PARTIAL_REASON_PRECEDENCE) {
      if (this.partials.has(reason)) return { status: "PARTIAL", reason };
    }
    if (this.partials.size > 0) {
      const [first] = this.partials;
      return { status: "PARTIAL", reason: first };
    }
    return { status: "OK" };
  }

  finish(): CollectorReceipt {
    const { status, reason } = this.resolve();
    const errors = [...this.errors.values()].sort((a, b) => a.api.localeCompare(b.api) || a.code.localeCompare(b.code));
    const receipt: CollectorReceipt = {
      collector: this.collector,
      account: this.scope.account,
      ...(this.scope.region !== undefined
        ? { region: this.scope.region }
        : {
            cluster: this.scope.cluster,
            ...(this.scope.cluster_region ? { cluster_region: this.scope.cluster_region } : {}),
          }),
      status,
      ...(reason !== undefined ? { reason } : {}),
      pages: this.pages,
      next_token_exhausted: this.drained && status !== "FAILED" && status !== "SKIPPED",
      items: this.items,
      bytes: this.bytes,
      api_calls: this.apiCalls,
      duration_ms: Math.max(0, Math.round(this.clock.now() - this.started)),
      ...(this.reached !== undefined ? { reached_from: this.reached } : {}),
      ...(this.skippedPages > 0 ? { pages_skipped: this.skippedPages } : {}),
      errors,
      ...(this.declaredGaps.length > 0
        ? { declared: [...this.declaredGaps].sort((a, b) => a.subject.localeCompare(b.subject)) }
        : {}),
      controls: [...this.controls],
      expected_actions_denied: [...this.denied].sort(),
    };
    return CollectorReceipt.parse(receipt);
  }
}

// A receipt that never ran: the scope was excluded before any call (NotResident, ByPolicy, NoOrganization).
export function skippedReceipt(
  collector: CollectorId,
  scope: ReceiptScope,
  reason: ReceiptReason,
  clock?: ReceiptClock,
): CollectorReceipt {
  const b = new ReceiptBuilder(collector, scope, clock);
  b.skip(reason);
  return b.finish();
}
