import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { AcceptDimension } from "../../authority/kernel/kinds/baseline-accept.js";
import type { CaseDecision } from "../../authority/kernel/kinds/case-close.js";
import {
  CASE_CLOSE_REASONS,
  CASE_DOWNGRADE_REASONS,
  type CaseCloseReason,
  type CaseDowngradeReason,
} from "../../authority/kernel/kinds/case-close.js";
import { type CaseIndex, type CaseIndexEntry, hourlyCasesWin } from "../../model/case-index.js";
import type { Finding } from "../../model/index.js";
import { S3VersionId } from "../../model/manifest.js";
import { RunId } from "../../model/primitives.js";
import { projectFactValue } from "../../rules/evidence-view.js";
import { formValue } from "../http.js";
import { readLive, snapOf } from "../live-read.js";
import { evidenceKey } from "../model/case-review.js";
import {
  type Case,
  caseIn,
  type Evidence,
  LIVE_SNAPSHOT_READ_MAX_BYTES,
  type LiveSnapshot,
  readSnapshot,
} from "../model/cases.js";
import type { RequestContext } from "../types.js";

/** The field every case decision form carries, so the draft route knows the form is one. */
export const CASE_FORM_FIELD = "case_form";
/** The field every Teach this value form carries. */
export const TEACH_FORM_FIELD = "teach_form";

export type CaseKind = "case.close" | "case.downgrade";
export type CaseStatus = CaseIndexEntry["status"];

/** The closed reasons each case decision takes, as the kernel reads them. */
export const CASE_REASONS: Readonly<Record<CaseKind, readonly (CaseCloseReason | CaseDowngradeReason)[]>> = {
  "case.close": CASE_CLOSE_REASONS,
  "case.downgrade": CASE_DOWNGRADE_REASONS,
};

/**
 * The decisions a keeper may sign on a case in this status. A closed case takes none; any open case may be closed as
 * of what the keeper saw; only an attack in progress is lowered, since a downgrade makes the case suspected.
 */
export function caseKindsFor(status: CaseStatus): readonly CaseKind[] {
  if (status === "closed") return [];
  return status === "active_attack" ? ["case.close", "case.downgrade"] : ["case.close"];
}

type CaseConflict = "case_stale" | "case_not_open";
type CurrentCaseRefusal = "case_evidence_unread" | "cases_unread" | "case_gone" | "case_closed" | "case_refreshing";
type ReadyCase = {
  readonly ok: true;
  readonly view: Case;
  readonly sha: string;
  readonly through: string;
  readonly digest: string;
  readonly publication: string;
  readonly previous: string;
};
type CurrentCase =
  | ReadyCase
  | { readonly ok: false; readonly refusal: CurrentCaseRefusal; readonly view?: Case; readonly survivor?: string };

export type CaseFormRefusal = "bad_form" | CurrentCaseRefusal | CaseConflict;
export type CaseFormSource = Pick<ReadyCase, "sha" | "publication" | "previous">;

const CASE_ID = /^[0-9a-f]{64}$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
const DIGEST = /^[A-Za-z0-9_-]{43}$/;
const HANDOFF = /^[A-Za-z0-9_-]{40,800}$/;
const previousId = (id: string, version: string, evidence: string) => `case-review:${id}:${version}:${evidence}`;

async function previousOf(ctx: RequestContext, snap: LiveSnapshot, shown: Case): Promise<string> {
  try {
    const stored = await ctx.deps.live?.versionedSnapshot?.();
    if (stored?.versionId === undefined) return "";
    const check = readSnapshot(stored.snapshot);
    if (!check.ok || check.value.version !== snap.version) return "";
    const row = caseIn(check.value, shown.case_id);
    const digest = shown.evidence_review?.digest;
    if (digest === undefined || row?.evidence_review?.digest !== digest) return "";
    const token = ctx.deps.intents.issue(
      ctx.identity.key,
      previousId(shown.case_id, stored.versionId, digest),
      ctx.now.getTime(),
    );
    return `${token}:${stored.versionId}`;
  } catch {
    return "";
  }
}

async function previousEvidence(ctx: RequestContext, form: URLSearchParams, id: string, digest: string) {
  const ref = formValue(form, "case_previous", 1120) ?? "";
  const [token, candidate] = ref.split(":");
  const { data: version } = S3VersionId.safeParse(candidate);
  if (
    version === undefined ||
    !ctx.deps.intents.verify(token, ctx.identity.key, previousId(id, version, digest), ctx.now.getTime())
  )
    return null;
  const store = ctx.deps.store.state;
  try {
    const old = await store.getBytesVersion(store.liveSnapshotKey(), version, LIVE_SNAPSHOT_READ_MAX_BYTES);
    if (old === null) return null;
    const snap = readSnapshot(JSON.parse(Buffer.from(old.bytes).toString("utf8")));
    if (!snap.ok) return null;
    const row = caseIn(snap.value, id);
    return row?.evidence_review?.digest !== digest ? null : row.evidence;
  } catch {
    return null;
  }
}

// A pointer may lead its page. Read the page first so that gap holds the form.
export async function currentCase(ctx: RequestContext, id: string, snap?: LiveSnapshot): Promise<CurrentCase> {
  const view = snap ?? snapOf(await readLive(ctx));
  const store = ctx.deps.store.state;
  let full: CaseIndex | null;
  let hourly: CaseIndex | null;
  try {
    [full, hourly] = await Promise.all([store.getPriorCaseIndex(), store.withProfile("log").getPriorCaseIndex()]);
  } catch {
    return { ok: false, refusal: "cases_unread" };
  }
  if (view === null) return { ok: false, refusal: "case_refreshing" };
  const matches = (i: CaseIndex | null) => i?.cases.find((c) => c.case_id === id || c.merged_from.includes(id));
  const fullEntry = matches(full);
  const hourlyEntry = matches(hourly);
  const selectHourly =
    hourlyEntry !== undefined &&
    (fullEntry === undefined || (full !== null && hourly !== null && hourlyCasesWin(full.at, hourly.at)));
  const index = selectHourly ? hourly : full;
  const entry = selectHourly ? hourlyEntry : fullEntry;
  const shownRow = caseIn(view, id);
  if (index === null || entry === undefined) {
    return shownRow === null
      ? { ok: false, refusal: "case_gone" }
      : { ok: false, refusal: "case_refreshing", view: shownRow };
  }
  const fromPublisher = index.run_id === view.version.split(".")[0];
  // The hourly stamp can also cover rows carried forward from a newer full snapshot.
  const fullReadAt = view.now.last_full_read_at;
  const retained = selectHourly && (fullReadAt === null ? full !== null : !hourlyCasesWin(fullReadAt, view.at));
  const shown = entry.case_id === id ? shownRow : caseIn(view, entry.case_id);
  if (
    !fromPublisher ||
    retained ||
    shown === null ||
    shown.updated_at !== entry.updated_at ||
    shown.status !== entry.status ||
    (entry.case_id !== id && !shown.merged_from.includes(id))
  ) {
    return { ok: false, refusal: "case_refreshing", ...(shownRow === null ? {} : { view: shownRow }) };
  }
  if (entry.case_id !== id) return { ok: false, refusal: "case_gone", survivor: entry.case_id };
  if (entry.status === "closed") return { ok: false, refusal: "case_closed", view: shown };
  if (!shown.evidence_review) return { ok: false, refusal: "case_evidence_unread", view: shown };
  return {
    ok: true,
    digest: shown.evidence_review.digest,
    view: shown,
    sha: entry.case_sha256,
    through: throughOf(entry.updated_at),
    // Either profile can publish an intervening verdict, even when its latest entry loses the merge.
    publication: [index.run_id, full?.run_id ?? "", hourly?.run_id ?? ""].join(","),
    previous: snap === undefined ? "" : await previousOf(ctx, snap, shown),
  };
}

function reviewProof(publication: string, seen: string, status: string, sha: string, evidence: string): string {
  return Buffer.from(canon([publication, seen, status, sha, evidence]), "utf8").toString("base64url");
}

function proofOf(current: ReadyCase): string {
  const { view } = current;
  return reviewProof(current.publication, view.updated_at, view.status, current.sha, current.digest);
}

export function caseHandoffProof(form: URLSearchParams | null): string | null {
  const proof = formValue(form, "door", 800);
  return proof !== null && HANDOFF.test(proof) ? proof : null;
}

function dispositionRefusal(kind: CaseKind, current: ReadyCase, proof: string): CaseConflict | null {
  if (proofOf(current) !== proof) return "case_stale";
  return caseKindsFor(current.view.status).includes(kind) ? null : "case_not_open";
}

export type EvidenceChange =
  | { readonly kind: "added" | "removed"; readonly row: Evidence }
  | { readonly kind: "changed"; readonly row: Evidence; readonly before: Evidence };

function evidenceChanges(before: readonly Evidence[], after: readonly Evidence[]): EvidenceChange[] {
  const old = new Map(before.map((row) => [row.id, row]));
  const now = new Set(after.map((row) => row.id));
  const changes: EvidenceChange[] = [];
  for (const row of after) {
    const prior = old.get(row.id);
    if (prior === undefined) changes.push({ kind: "added", row });
    else if (evidenceKey(prior) !== evidenceKey(row)) changes.push({ kind: "changed", row, before: prior });
  }
  for (const row of before) if (!now.has(row.id)) changes.push({ kind: "removed", row });
  return changes;
}

export type CaseRefusalDetail = {
  readonly refusal: CaseFormRefusal;
  readonly id?: string;
  readonly survivor?: string;
  readonly changes?: readonly EvidenceChange[];
  readonly evidenceUnavailable?: boolean;
  readonly through?: string;
};

type CaseFormOutcome =
  | {
      readonly ok: true;
      readonly fields: string;
      readonly view: Case;
      readonly through: string;
      readonly proof: string;
    }
  | ({ readonly ok: false } & CaseRefusalDetail);

export async function caseForm(ctx: RequestContext, kind: CaseKind, form: URLSearchParams): Promise<CaseFormOutcome> {
  const id = formValue(form, "case_id", 64) ?? "";
  const seen = formValue(form, "case_seen", 40) ?? "";
  const status = formValue(form, "case_status", 16) ?? "";
  const sha = formValue(form, "case_sha256", 64) ?? "";
  const evidence = formValue(form, "case_evidence", 43) ?? "";
  const publication = formValue(form, "case_publication", 80) ?? "";
  const [selected, full, hourly] = publication.split(",");
  const reason = formValue(form, "reason", 32) ?? "";
  if (
    !CASE_ID.test(id) ||
    !INSTANT.test(seen) ||
    !CASE_ID.test(sha) ||
    !DIGEST.test(evidence) ||
    !RunId.safeParse(selected).success ||
    (full !== "" && !RunId.safeParse(full).success) ||
    (hourly !== "" && !RunId.safeParse(hourly).success) ||
    !(CASE_REASONS[kind] as readonly string[]).includes(reason)
  ) {
    return { ok: false, refusal: "bad_form" };
  }
  const current = await currentCase(ctx, id);
  const proof = reviewProof(publication, seen, status, sha, evidence);
  const refusal = current.ok ? dispositionRefusal(kind, current, proof) : current.refusal;
  if (current.ok && refusal === null) {
    const { view, through } = current;
    return {
      ok: true,
      fields: canon({ case_id: view.case_id, case_sha256: current.sha, through, reason }),
      view,
      through,
      proof,
    };
  }
  const latest = current.view?.evidence;
  const before =
    latest === undefined || current.view?.evidence_review?.digest === evidence
      ? undefined
      : await previousEvidence(ctx, form, id, evidence);
  return {
    ok: false,
    refusal: refusal ?? "bad_form",
    id,
    ...(current.ok
      ? { through: current.through }
      : current.survivor === undefined
        ? {}
        : { survivor: current.survivor }),
    ...(before === null
      ? { evidenceUnavailable: true }
      : before === undefined || latest === undefined
        ? {}
        : {
            changes: evidenceChanges(before, latest),
          }),
  };
}

export async function caseSignRefusal(
  ctx: RequestContext,
  kind: CaseKind,
  decision: CaseDecision,
  proof: string,
): Promise<CaseRefusalDetail | null> {
  const id = decision.case_id;
  const current = await currentCase(ctx, id);
  if (!current.ok) return { ...current, id };
  const refusal = dispositionRefusal(kind, current, proof);
  return refusal === null ? null : { refusal, id };
}

// The ledger takes whole UTC seconds, so a fractional update rounds up to include the last record.
function throughOf(updatedAt: string): string {
  return formatUtcSeconds(Math.ceil(Date.parse(updatedAt) / 1000) * 1000);
}

/** What one baseline finding shows a keeper could teach: one principal, one dimension, one value. */
export interface Teach {
  readonly principal_h: string;
  readonly dimension: AcceptDimension;
  readonly value: string;
}

// V-043's checks by the dimension each is learned in.
const V043_DIMENSION: Readonly<Record<string, AcceptDimension>> = {
  NEW_API_FAMILY: "api_family",
  NEW_REGION: "region",
  NEW_UA_CLASS: "ua_class",
  NEW_HOUR: "hour",
  FIRST_PRIVILEGED_USE: "tier",
};

const text = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);

/**
 * The one value a baseline finding could teach, from its own facts; null for any other finding, and for a row that
 * folds many values into one (it names none).
 */
export function teachOf(f: Pick<Finding, "rule_id" | "facts">): Teach | null {
  const facts = f.facts as Readonly<Record<string, unknown>>;
  const principal_h = text(facts.principal_h);
  if (principal_h === null) return null;
  if (f.rule_id !== "V-043" || facts.noisy === true) return null;
  const check = text(facts.check);
  const dimension = check === null || !Object.hasOwn(V043_DIMENSION, check) ? undefined : V043_DIMENSION[check];
  const display = projectFactValue("value", facts.value);
  return dimension === undefined || typeof facts.value !== "string" || !display.meaningful
    ? null
    : { principal_h, dimension, value: display.value };
}

export const TEACH_FORM_REFUSALS = Object.freeze(["teach_none", "teach_changed"] as const);
export type TeachFormRefusal = (typeof TEACH_FORM_REFUSALS)[number];

/**
 * A baseline.accept's fields from its form and the finding as the last run's board holds it. The form names the value
 * the page showed; a value the board does not show now is stale. The reason is the keeper's note.
 */
export function teachForm(
  form: URLSearchParams,
  finding: Pick<Finding, "finding_id" | "rule_id" | "facts">,
  note: string,
): { readonly ok: true; readonly fields: string } | { readonly ok: false; readonly refusal: TeachFormRefusal } {
  const t = teachOf(finding);
  if (t === null) return { ok: false, refusal: "teach_none" };
  if ((formValue(form, "teach_value", 128) ?? "") !== t.value) return { ok: false, refusal: "teach_changed" };
  return {
    ok: true,
    fields: canon({
      principal_h: t.principal_h,
      dimension: t.dimension,
      value: t.value,
      cites: [finding.finding_id],
      reason: note,
    }),
  };
}
