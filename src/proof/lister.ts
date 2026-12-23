import type { JsonValue } from "../model/primitives.js";
import { podExecRolePrefix } from "./cluster/names.js";
import { flagPrefix, PROOF_PATH, RUN_TAG } from "./names.js";
import { isProofPrincipal, principalMatch } from "./principal-match.js";
import { type ProofRow, createdArns as rowArns } from "./runner/meter.js";

// The lister: the proof that a run left nothing behind (brief 6.4). The inventory is a union, so nothing the run made
// is missed: every resource tagged with the run, and every resource a proof principal's successful create named in
// the run's own CloudTrail rows. A tag can be forgotten; a create row cannot. An event data store AWS is still
// deleting (its fixed 7-day hold) is printed as such and neither counted as left behind nor hidden.

export const HOLD_LINE = "deleting (AWS 7-day hold)";

/** The verbs whose successful call by a proof principal puts a resource in the inventory. */
const CREATE_VERB = /^(Create|Run|Put|Allocate|Register|Copy)/;
/**
 * Creates that make no standalone resource: each goes with the resource it names (a tag, a user's key, a policy's
 * version), so a row of one that resolves to no ARN is not a left-behind line. A `Put` changes or adds to a resource
 * it names, so it is in the same case.
 */
const GOES_WITH_PARENT = /^(Put|CreateTags$|CreateAccessKey$|CreatePolicyVersion$|CreateLoginProfile$)/;

export interface EventDataStore {
  readonly arn: string;
  readonly name: string;
  /** CloudTrail's status: CREATED, ENABLED, PENDING_DELETION, STARTING_INGESTION, STOPPED_INGESTION, ... */
  readonly status: string;
}

export interface ListerInput {
  readonly run: string;
  readonly partition?: string;
  /** Every resource still tagged `wardensec-proof=<run>`, every account and Region in scope. */
  readonly tagged: readonly string[];
  /** Every IAM principal under the proof path, by ARN; the run's own are picked out here. */
  readonly principals: readonly string[];
  /** The run's CloudTrail rows (the Lake store's saved results, or the trail in the fallback). */
  readonly rows: readonly unknown[];
  /** Of the ARNs createdArns named, those that still exist. */
  readonly survivors: ReadonlySet<string>;
  readonly stores: readonly EventDataStore[];
  /** Kubernetes objects still labelled with the run, as `cluster kind namespace/name`. */
  readonly k8s: readonly string[];
}

export interface ListerLine {
  readonly what: string;
  readonly why:
    | "tagged"
    | "untagged, from its create row"
    | "unresolved create row"
    | "principal"
    | "event data store"
    | "cluster object";
}

export interface ListerVerdict {
  readonly left: readonly ListerLine[];
  readonly holds: readonly string[];
  /** The line the record carries: "left behind: nothing" only when `left` is empty. */
  readonly record: string;
}

type Obj = Readonly<Record<string, unknown>>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});

const str = (v: unknown, or = ""): string => (typeof v === "string" ? v : or);

/** A raw CloudTrail row in the meter's shape, so the lister and the meter read creates with one function. */
export function asRow(r: Obj): ProofRow {
  return {
    eventID: str(r.eventID),
    eventTime: str(r.eventTime),
    eventSource: str(r.eventSource),
    eventName: str(r.eventName),
    awsRegion: str(r.awsRegion),
    recipientAccountId: str(r.recipientAccountId),
    errorCode: typeof r.errorCode === "string" ? r.errorCode : null,
    requestParameters: (r.requestParameters ?? null) as JsonValue,
    responseElements: (r.responseElements ?? null) as JsonValue,
    resources: Array.isArray(r.resources) ? (r.resources as ProofRow["resources"]) : [],
  };
}

/** A proof principal's successful create rows: each with the ARNs it names (meter.ts createdArns). */
function createRows(run: string, rows: readonly unknown[], partition: string): { row: ProofRow; arns: string[] }[] {
  const m = principalMatch(run, partition);
  const out: { row: ProofRow; arns: string[] }[] = [];
  for (const raw of rows) {
    const r = obj(raw);
    if (typeof r.eventName !== "string" || !CREATE_VERB.test(r.eventName)) continue;
    if (r.errorCode !== undefined && r.errorCode !== null) continue;
    if (!isProofPrincipal(raw, m)) continue;
    const row = asRow(r);
    out.push({ row, arns: rowArns(row) });
  }
  return out;
}

/** The ARNs a proof principal's successful create named, in the order the rows give them. */
export function createdArns(run: string, rows: readonly unknown[], partition = "aws"): string[] {
  return [...new Set(createRows(run, rows, partition).flatMap((c) => c.arns))];
}

/** The verbs that bring a new resource into being, as opposed to adding to or changing one the call names. */
const BIRTH_VERB = /^(Create|Run|Allocate|Register|Copy)/;

/**
 * The ARNs a proof principal's successful create brought into being, read from the call's answer and request only.
 * A row's `resources` block also names what the call read or acted on (a snapshot's source volume, a tagged instance),
 * and a `Put`, a tag or a key changes a resource it names rather than making one, so none of those is a birth. Teardown
 * deletes from this set, never from the wider one the lister reports.
 */
export function bornArns(run: string, rows: readonly unknown[], partition = "aws"): string[] {
  const out = new Set<string>();
  for (const c of createRows(run, rows, partition)) {
    if (!BIRTH_VERB.test(c.row.eventName) || GOES_WITH_PARENT.test(c.row.eventName)) continue;
    for (const arn of rowArns({ ...c.row, resources: [] })) out.add(arn);
  }
  return [...out];
}

/** A proof principal's successful create rows that name no resource the lister can resolve. */
export function unresolvedCreates(run: string, rows: readonly unknown[], partition = "aws"): string[] {
  return createRows(run, rows, partition)
    .filter((c) => c.arns.length === 0 && !GOES_WITH_PARENT.test(c.row.eventName))
    .map(
      (c) =>
        `${c.row.eventSource} ${c.row.eventName} (event ${c.row.eventID || "?"}) in ${c.row.recipientAccountId || "?"} ${c.row.awsRegion || "?"}: names no resource the lister can resolve`,
    );
}

/** Whether an IAM principal's ARN is one of this run's (install-level proof roles such as the executor are not). */
export function isRunPrincipal(run: string, arn: string): boolean {
  const at = arn.indexOf(PROOF_PATH);
  if (at < 0) return false;
  const name = arn.slice(at + PROOF_PATH.length);
  return (
    name.startsWith(`foothold-${run}-`) || name.startsWith(flagPrefix(run)) || name.startsWith(podExecRolePrefix(run))
  );
}

export function lister(i: ListerInput): ListerVerdict {
  const holds = i.stores.filter((s) => s.status === "PENDING_DELETION");
  const held = new Set(holds.map((s) => s.arn));
  const left: ListerLine[] = [];
  const seen = new Set<string>();
  const add = (what: string, why: ListerLine["why"]): void => {
    if (held.has(what) || seen.has(what)) return;
    seen.add(what);
    left.push({ what, why });
  };
  for (const s of i.stores) if (!held.has(s.arn)) add(s.arn, "event data store");
  for (const arn of i.tagged) add(arn, "tagged");
  for (const arn of createdArns(i.run, i.rows, i.partition))
    if (i.survivors.has(arn)) add(arn, "untagged, from its create row");
  for (const line of unresolvedCreates(i.run, i.rows, i.partition)) add(line, "unresolved create row");
  for (const arn of i.principals) if (isRunPrincipal(i.run, arn)) add(arn, "principal");
  for (const o of i.k8s) add(o, "cluster object");
  const holdLines = holds.map((s) => `${s.arn}: ${HOLD_LINE}`);
  const record =
    left.length === 0
      ? ["left behind: nothing", ...holdLines].join("\n")
      : [`left behind: ${left.length} (${RUN_TAG}=${i.run})`, ...holdLines].join("\n");
  return { left, holds: holdLines, record };
}
