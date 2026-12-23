import type { TrailRecord } from "../join.js";
import type { FindingRec } from "../types.js";
import { GLOBAL_REGION } from "./names.js";
import type { TrailLookup, TrailQuery } from "./ports.js";
import type { MoveKind } from "./script.js";

// The records a drill is measured from: its own call log and read-backs, then what AWS and Warden recorded. A read
// that could not be made is carried as unread, never as empty, so no count can come from a read that did not happen.

export type Read<T> =
  | { readonly read_at: string; readonly items: readonly T[] }
  | { readonly read_at: null; readonly unread: string };

export const isRead = <T>(r: Read<T>): r is { readonly read_at: string; readonly items: readonly T[] } =>
  r.read_at !== null;

/** One line of the drill's call log. No key secret is ever in it. */
export interface DrillCall {
  readonly move: string;
  readonly kind: MoveKind;
  readonly session: string;
  readonly op: string;
  readonly at: string;
  readonly status: "ok" | "denied" | "error" | "skipped";
  readonly error_code: string | null;
  readonly error_message: string | null;
  readonly request_id: string | null;
  /** What the move made: the user's or role's ARN, or the new key's id; null for a read or a failure. */
  readonly made: string | null;
  /** For a key, the decoy user it was minted on. */
  readonly user: string | null;
}

export interface TrailEvent extends TrailRecord {
  readonly readOnly?: boolean;
  readonly errorMessage?: string;
  readonly userIdentity?: {
    readonly type?: string;
    readonly arn?: string;
    readonly invokedBy?: string;
    readonly sessionContext?: { readonly sourceIdentity?: string };
  };
  readonly requestParameters?: Readonly<Record<string, unknown>> | null;
  readonly responseElements?: Readonly<Record<string, unknown>> | null;
}

/** One Defend ledger entry, reduced to what the drill reads. */
export interface DefendEntry {
  readonly seq: number;
  readonly at: string;
  readonly kind: string;
  readonly drill: boolean;
  readonly act_hash: string | null;
  readonly event_id: string | null;
  readonly hold: string | null;
  readonly expires_at: string | null;
  readonly call: {
    readonly op: string;
    readonly resource_arn: string;
    readonly aws_request_id: string | null;
    readonly outcome: string | null;
  } | null;
  /** The resources a person's plan or act names, or a standing order's firing acts on. */
  readonly targets: readonly string[];
}

/** A notice Warden sent (sent, not delivered: no pager is the drill's to read), with the findings it carried. */
export interface NoticeRec {
  readonly sent_at: string;
  readonly finding_ids: readonly string[];
}

export type ReadbackState = "active" | "inactive" | "deny_all" | "open" | "gone";

/** The drill's own read of an object's state, with the person's session. */
export interface Readback {
  /** The user's or role's ARN, or the key's id. */
  readonly object: string;
  readonly at: string;
  readonly state: ReadbackState;
}

/** One call made with a decoy key once its metadata read Inactive: what AWS answered. */
export interface Probe {
  readonly key: string;
  readonly at: string;
  readonly error_code: string | null;
}

export interface RunRecord {
  readonly run: string;
  readonly mode: "contain" | "detection_only";
  readonly stack_id: string;
  readonly calls: readonly DrillCall[];
  readonly readbacks: readonly Readback[];
  readonly probes: readonly Probe[];
  readonly started_at: string;
  readonly stopped_at: string;
}

export interface DrillRecords {
  readonly run: RunRecord;
  readonly trail: Read<TrailEvent>;
  readonly findings: Read<FindingRec>;
  /** Null when Defend is off: there is no ledger to read. */
  readonly defend: Read<DefendEntry> | null;
  readonly notices: Read<NoticeRec>;
}

/**
 * CloudTrail over [from, to] as the drill reads it: IAM's and STS's events from the partition's global Region, the only
 * event history that holds them, and every write of any service from each Region in scope (Warden's acts outside IAM),
 * merged by event id. Unread when any lookup fails, never empty.
 */
export async function readTrail(
  l: TrailLookup,
  partition: string,
  regions: readonly string[],
  fromMs: number,
  toMs: number,
): Promise<Read<TrailEvent>> {
  const global = GLOBAL_REGION[partition];
  if (global === undefined) return { read_at: null, unread: `no global Region for partition ${partition}` };
  const reads: [string, TrailQuery][] = [
    [global, { key: "EventSource", value: "iam.amazonaws.com" }],
    [global, { key: "EventSource", value: "sts.amazonaws.com" }],
    ...[...new Set(regions)].map((r): [string, TrailQuery] => [r, { key: "ReadOnly", value: "false" }]),
  ];
  const out = new Map<string, TrailEvent>();
  try {
    for (const [region, q] of reads) for (const e of await l.lookup(region, q, fromMs, toMs)) out.set(e.eventID, e);
  } catch (e) {
    return { read_at: null, unread: e instanceof Error ? e.message : "LookupEvents failed" };
  }
  return { read_at: isoS(Date.now()), items: [...out.values()] };
}

export const iso = (ms: number): string => new Date(ms).toISOString();
export const isoS = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
