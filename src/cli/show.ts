import { BASELINE_WORD } from "../console/words/run-gaps.js";
import { RUN_STATE_WORDS } from "../console/words/status.js";
import { isoDateTimeWords } from "../console/words/when.js";
import type { LoadedConfig } from "../model/config.js";
import { UsageError, WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { type Finding, RuleId } from "../model/finding.js";
import { countOpenFindings } from "../model/finding-counts.js";
import { NOT_PUSHED } from "../model/ledger.js";
import { clusterObservation } from "../model/manifest.js";
import { isOwnFinding } from "../model/own-finding.js";
import {
  Eid,
  FindingId,
  type FindingId as FindingIdT,
  Gid,
  type JsonValue,
  RunId,
  SuppressionId,
  Tid,
} from "../model/primitives.js";
import {
  type CollectorReceipt,
  type DenialCause,
  preCallSkip,
  type ReceiptStatus,
  receiptReadGaps,
} from "../model/receipt.js";
import type { Suppression } from "../model/suppression.js";
import { applySuppressions, type SuppressionOutcome } from "../policy/bind.js";
import { shortCommand } from "../release/command.js";
import { STATE_WORD } from "../render/dashboard.js";
import { keyPostureWords } from "../render/key-posture.js";
import { clusterRatioNote, clusterRatios } from "../render/layouts.js";
import { type CatalogEntry, catalogEntry, loadCatalog } from "../rules/catalog.js";
import {
  type EvidenceScan,
  evidenceLines,
  originalEvidenceRefs,
  projectEvent,
  projectEvidence,
  projectedScalars,
  projectRecord,
  projectRecordScope,
  safeEvidenceText,
  scanRecordedFinding,
  trailEvidenceRefs,
} from "../rules/evidence-view.js";
import {
  BundleReader,
  type EventView,
  type EvidenceView,
  type FindingView,
  type GroupView,
  type RunView,
  type SuppressionView,
} from "../state/show.js";
import { type BundleDeps, bundleUri, openStore, pretty, SEP } from "./bundle.js";
import { noticeRefusals } from "./read-refusal.js";
import { wrapLine } from "./terminal.js";
import type { CommandHandler } from "./types.js";
import { SHOW_WORDS } from "./words.js";

// `warden show <id>`: the bundle reader. `readShow` reads what the state bucket holds for an id: handles, keyed hashes
// and enum tokens, never a value (the bundle carries none). `showText` prints it for a person and `showJson` prints
// the record. An unknown id exits 1.

const DAY_MS = 24 * 3600 * 1000;
const COLUMNS = 80;
const FIELDS_SHOWN = 40;

export type ShowView =
  | { kind: "run"; view: RunView }
  | ({ kind: "finding"; view: FindingView } & FindingReads)
  | { kind: "evidence"; view: EvidenceView }
  | { kind: "event"; view: EventView }
  | { kind: "group"; view: GroupView }
  | {
      kind: "suppression";
      suppression: Suppression;
      view: SuppressionView;
      outcomes: ReadonlyMap<FindingIdT, SuppressionOutcome>;
      now: Date;
    }
  | { kind: "rule"; row: CatalogEntry };

/** What a finding's evidence needs from other runs: the scan that recorded it, and its trail records. */
interface FindingReads {
  origin?: { scan: EvidenceScan; records: FindingView["cited"] } | undefined;
  events?: EventView["record"][] | undefined;
}

function notFound(id: string, where: string, reader: BundleReader): WardenError {
  return new WardenError("NOT_FOUND", ExitCode.FAILED, `${id}: not found in ${where} (${bundleUri(reader.store)})`);
}

// A stored value can hold a line break or a terminal escape: each line stays one line, in the terminal's own colours.
const print = (lines: readonly string[]): string =>
  `${lines.map((line) => line.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ")).join("\n")}\n`;

/** One labelled line: the label column, then one fact. */
const fact = (label: string, words: string): string => `  ${label.padEnd(9)}  ${words}`;

const count = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

const stateWord = (state: string): string => STATE_WORD[state] ?? state.toLowerCase();

const whichRun = (v: { run_id: RunId; latest: boolean }): string =>
  v.latest ? "the latest run" : `an older run (${v.run_id})`;

function placeWords(scope: { account: string; region?: string | null; cluster?: string | null } | null): string {
  return [
    `account ${scope?.account ?? "unknown"}`,
    ...(scope?.region == null ? [] : [`Region ${scope.region}`]),
    ...(scope?.cluster == null ? [] : [`cluster ${scope.cluster}`]),
  ].join(", ");
}

function countBy<T>(items: readonly T[], key: (t: T) => string): Record<string, number> {
  const counts = new Map<string, number>();
  for (const item of items) counts.set(key(item), (counts.get(key(item)) ?? 0) + 1);
  return Object.fromEntries([...counts.entries()].sort());
}

const READ_WORD: Readonly<Record<ReceiptStatus, string>> = {
  OK: "complete",
  PARTIAL: "partial",
  FAILED: "failed",
  SKIPPED: "skipped",
  SUSPECT_ZERO: "suspiciously empty",
};

/** What became of the run's own delivery. Only a 2xx answer is an acceptance, and 204 marks a run that sent nothing. */
function deliveryWords(post: RunView["post"]): string {
  if (post === null) return SHOW_WORDS.notConfirmed;
  const status = post.push_status;
  if (status === "pending") return status;
  if (status === NOT_PUSHED) return SHOW_WORDS.notSent;
  return typeof status === "number" && status >= 200 && status < 300
    ? `accepted ${isoDateTimeWords(post.posted_at)}`
    : `not accepted (${status})`;
}

/** The estate's counts, with Warden's findings about itself beside them. */
function boardCounts(board: NonNullable<RunView["board"]>) {
  const estate = board.findings.filter((f) => !isOwnFinding(f));
  const { open, by } = countOpenFindings(estate, (f) => f.severity.assigned);
  return {
    open,
    total: estate.length,
    critical: by.critical,
    high: by.high,
    self_checks: board.findings.length - estate.length,
    by_state: countBy(estate, (f) => f.state),
    report_hash: board.report_hash,
  };
}

function findingsFacts(board: RunView["board"]): string[] {
  if (board === null) return [fact("Findings", "not recorded for this run")];
  const c = boardCounts(board);
  return [
    fact("Findings", `${c.open} open of ${c.total} (${c.critical} critical, ${c.high} high)`),
    ...(c.self_checks === 0
      ? []
      : [fact("Warden", `${count(c.self_checks, "finding")} about Warden itself, counted apart`)]),
  ];
}

function comparedWords(m: NonNullable<RunView["manifest"]>): string {
  const unread = m.coverage.receipts.some((r) =>
    r.read_observations?.some((read) => read.subject === "baseline_history" && read.status === "unread"),
  );
  if (unread) return "not compared in this run";
  if (m.baseline_run_id === null) return "with no earlier run";
  const doubt = m.baseline_status === "OK" ? "" : `, ${BASELINE_WORD[m.baseline_status] ?? BASELINE_WORD.UNVERIFIED}`;
  return `with run ${m.baseline_run_id}${doubt}`;
}

type Cluster = NonNullable<RunView["manifest"]>["coverage"]["clusters"][number];

// One row per cluster, named, with how it was read: a cluster can be dark here, but it can never be absent.
function clusterLines(x: Cluster): string[] {
  const inside =
    x.inside_read_at !== undefined
      ? `read from inside ${isoDateTimeWords(x.inside_read_at)}`
      : `not read from inside: ${x.inside_reason === "NoInClusterReader" ? "no reader in the cluster" : (x.inside_reason ?? "no reason recorded")}`;
  return [
    `  ${x.name} (${x.account}, ${x.region})${clusterObservation(x) === "excluded" ? ", excluded by configuration" : ""}`,
    `    ${x.observed_from_aws === true ? "read from AWS" : "AWS read not confirmed"}; ${inside}`,
  ];
}

/** The policy layer AWS named. A denial there is an explicit deny or a missing grant: the receipt does not say which. */
const DENIAL_LAYER: Readonly<Record<DenialCause, string>> = {
  IdentityPolicy: "identity policy",
  PermissionBoundary: "permission boundary",
  ScpDeny: "service control policy",
  VpceDeny: "VPC endpoint policy",
  ResourcePolicy: "resource policy",
};

/** An older receipt can say OK over a resource it listed and could not read. */
function readStatus(r: CollectorReceipt): ReceiptStatus {
  return r.status === "OK" && receiptReadGaps(r).length > 0 ? "PARTIAL" : r.status;
}

/** What a receipt says went wrong, and how far its read got. Nothing, for a read with no error, denial or gap. */
function receiptLines(r: CollectorReceipt): string[] {
  const gaps = receiptReadGaps(r);
  const failed = r.controls.filter((c) => c.status === "FAIL").map((c) => c.control_id);
  const denied = r.expected_actions_denied;
  if (r.status === "OK" && r.errors.length + failed.length + denied.length === 0) return [];
  const read = [
    count(r.pages, "page"),
    count(r.items, "item"),
    ...(r.pages_skipped === undefined ? [] : [`${count(r.pages_skipped, "page")} skipped`]),
    ...(r.next_token_exhausted ? [] : ["not everything was read"]),
  ];
  return [
    `  ${r.collector}, ${r.account}/${r.cluster ?? r.region ?? "?"}: ${readStatus(r)}${r.reason === undefined ? "" : ` ${r.reason}`}`,
    ...r.errors.map((error) => {
      const gap = gaps.find((g) => g.error === error);
      if (gap !== undefined) return `    ${gap.detail}`;
      const layer = error.cause === undefined ? "" : ` (${DENIAL_LAYER[error.cause]})`;
      return `    ${error.api}: ${error.code}, ${count(error.count, "time")}${layer}`;
    }),
    ...(denied.length === 0 ? [] : [`    Permissions denied: ${denied.join(", ")}`]),
    ...(failed.length === 0 ? [] : [`    Controls failed: ${failed.join(", ")}`]),
    ...(preCallSkip(r) ? [] : [`    Read: ${read.join(", ")}`]),
  ];
}

/** Each value whole and on its own row, to compare with the run's ledger record. */
const hashLines = (hashes: readonly (readonly [string, string])[]): string[] => [
  "",
  "Hashes",
  ...hashes.flatMap(([name, value]) => [`  ${name}`, `    ${value}`]),
];

export function renderRun(v: RunView): string {
  const m = v.manifest;
  if (m === null) {
    return print([
      `Run ${v.run_id}: stopped before it wrote its summary`,
      ...findingsFacts(v.board),
      fact("Delivery", deliveryWords(v.post)),
      ...(v.board === null ? [] : hashLines([["Report hash", v.board.report_hash]])),
    ]);
  }
  const c = m.coverage;
  const regions = Object.values(c.regions_by_account).reduce((n, r) => n + r.length, 0);
  const reads = Object.entries(countBy(c.receipts, (r) => READ_WORD[readStatus(r)])).map(([word, n]) => `${n} ${word}`);
  const troubled = c.receipts.flatMap(receiptLines);
  return print([
    `Run ${m.run_id}: ${RUN_STATE_WORDS[m.state]} (${v.latest ? "latest" : "older"})`,
    fact("Time", `${isoDateTimeWords(m.started)} to ${isoDateTimeWords(m.finished)}`),
    ...findingsFacts(v.board),
    fact("Coverage", `${count(c.accounts.length, "account")}, ${count(regions, "Region")}`),
    // Both ratios over the discovered count, the same two the digest and the console print.
    fact("Clusters", clusterRatioNote(clusterRatios(c))),
    fact("Reads", reads.join(", ") || "none"),
    fact("Controls", `${c.controls.fail} failed, ${c.controls.pass} passed, ${c.controls.na} not applicable`),
    fact("Org mode", c.org_mode),
    fact("Delivery", deliveryWords(v.post)),
    fact("Compared", comparedWords(m)),
    ...hashLines([
      ["Report hash", m.report_hash],
      ["Chain hash", m.chain_hash],
      ["Image digest", m.image_digest],
    ]),
    ...(c.clusters.length === 0 ? [] : ["", "Clusters", ...c.clusters.flatMap(clusterLines)]),
    ...(troubled.length === 0 ? [] : ["", "Reads with gaps or errors", ...troubled]),
  ]);
}

function runRecord(v: RunView): Record<string, unknown> {
  const { evidence_index, ...manifest } = v.manifest ?? { evidence_index: {} };
  const post = v.post;
  return {
    latest: v.latest,
    manifest: v.manifest === null ? null : manifest,
    evidence_records: v.manifest === null ? null : Object.keys(evidence_index).length,
    delivery:
      post === null
        ? null
        : {
            push_status: post.push_status,
            posted_at: post.posted_at,
            attempts: post.attempts,
            payloads: post.payloads,
            digest_sha256: post.digest_sha256,
          },
    findings: v.board === null ? null : boardCounts(v.board),
  };
}

const findingRow = (f: Finding) => ({
  finding_id: f.finding_id,
  rule_id: f.rule_id,
  state: f.state,
  severity: f.severity.assigned,
  title: f.title,
});

const findingLines = (f: Finding): string[] => [
  `  ${f.finding_id}: ${f.title}`,
  `    ${f.severity.assigned}, ${stateWord(f.state)}, ${f.rule_id}`,
];

function findingEvidence(v: FindingView, { origin, events }: FindingReads) {
  return projectEvidence(v.finding, {
    records: v.cited,
    missing: v.scan && scanRecordedFinding(v.scan, v.finding) ? v.missing : [],
    events,
    ...(v.scan === undefined ? {} : { scan: v.scan }),
    ...(origin === undefined ? {} : { origin }),
  });
}

const postureWords = (f: Finding): string[] => (f.rule_id === "V-010" ? keyPostureWords(projectedScalars(f)) : []);

export function renderFinding(
  v: FindingView,
  origin?: FindingReads["origin"],
  events?: FindingReads["events"],
): string {
  const f = v.finding;
  const evidence = findingEvidence(v, { origin, events });
  const { assigned, floor, ceiling } = f.severity;
  const sessions = new Map(evidence.sessions.map(({ resource, event }) => [resource, event]));
  const posture = postureWords(f);
  return print([
    `Finding ${f.finding_id}: ${f.title}`,
    fact("Severity", `${assigned} (rule range: ${floor === ceiling ? `${floor} only` : `${floor} to ${ceiling}`})`),
    fact("State", `${stateWord(f.state)}, in ${whichRun(v)}`),
    fact("Rule", f.rule_id),
    fact("Where", placeWords(evidence.scope)),
    fact("Seen", `first ${isoDateTimeWords(f.first_seen)}; last ${isoDateTimeWords(f.last_seen)}`),
    ...(f.group_id === undefined ? [] : [fact("Group", f.group_id)]),
    ...(f.suppression === undefined
      ? []
      : [fact("Exception", `${f.suppression.id}, until ${isoDateTimeWords(f.suppression.expires)}`)]),
    ...(f.resources.length === 0 ? [] : ["  Resources"]),
    ...f.resources.map((r) => {
      const event = r.type === "AWS::STS::Session" ? sessions.get(r.handle) : undefined;
      return `    ${r.handle} (${r.type}, ${r.asset_class})${event === undefined ? "" : `, event ${event}`}`;
    }),
    ...(posture.length === 0 ? [] : ["", "Keys and MFA", ...posture.map((line) => `  ${line}`)]),
    "",
    "Evidence",
    ...evidenceLines(evidence).map((line) => `  ${line}`),
  ]);
}

function findingRecord(v: FindingView, reads: FindingReads): Record<string, unknown> {
  const f = v.finding;
  const { assigned, floor, ceiling } = f.severity;
  const posture = postureWords(f);
  return {
    run_id: v.run_id,
    latest: v.latest,
    rule_id: f.rule_id,
    rule_version: f.rule_version,
    title: f.title,
    state: f.state,
    severity: { assigned, floor, ceiling },
    first_seen: f.first_seen,
    last_seen: f.last_seen,
    age_days: f.age_days,
    resources: f.resources.map((r) => ({ handle: r.handle, type: r.type, asset_class: r.asset_class })),
    ...(f.group_id === undefined ? {} : { group_id: f.group_id }),
    ...(f.suppression === undefined ? {} : { suppression: { id: f.suppression.id, expires: f.suppression.expires } }),
    ...(posture.length === 0 ? {} : { key_posture: posture }),
    evidence: findingEvidence(v, reads),
  };
}

/** Every recorded field by its path, one line each. */
function fieldLines(value: JsonValue | undefined, path = ""): string[] {
  if (value !== null && typeof value === "object") {
    const children = Array.isArray(value)
      ? value.map((child, i): [string, JsonValue] => [`${path}[${i}]`, child])
      : Object.entries(value).map(([key, child]): [string, JsonValue] => [path === "" ? key : `${path}.${key}`, child]);
    if (children.length > 0) return children.flatMap(([at, child]) => fieldLines(child, at));
  }
  if (path === "") return ["  none"];
  return [`  ${path} = ${value === null || typeof value === "object" ? "none" : String(value)}`];
}

function renderEvidence(v: EvidenceView): string {
  const r = v.record;
  const projected = projectRecord(r) as { material?: JsonValue };
  const fields = fieldLines(projected.material);
  const more = fields.length - FIELDS_SHOWN;
  return print([
    `Evidence ${r.eid}: ${r.kind}`,
    fact("Resource", `${r.resource.handle} (${safeEvidenceText(r.resource.type)}, ${r.asset_class})`),
    fact("Where", placeWords(projectRecordScope(r.source))),
    fact("Read", `${safeEvidenceText(r.source.api)}, ${isoDateTimeWords(r.observed_at)}`),
    fact(
      "Kept",
      v.source === "evidence" ? `as a finding cited it, in ${whichRun(v)}` : `in the snapshot of ${whichRun(v)}`,
    ),
    "",
    "Recorded fields",
    ...fields.slice(0, FIELDS_SHOWN),
    ...(more > 0 ? [`  and ${more} more in the full record`] : []),
  ]);
}

function renderEvent(v: EventView): string {
  const t = v.record;
  return print([
    `Event ${t.tid}: ${safeEvidenceText(t.event_name)}`,
    fact("Service", safeEvidenceText(t.event_source)),
    fact("Time", isoDateTimeWords(t.time)),
    fact("Where", placeWords(projectRecordScope(t))),
    fact(
      "Caller",
      `${t.principal.handle} (${t.principal.type})${t.principal.is_deployer ? ", a declared deployer" : ""}`,
    ),
    fact("Change", t.read_only ? "no, this call only reads" : "yes, this call can change things"),
    ...(t.error_code === undefined ? [] : [fact("Error", safeEvidenceText(t.error_code))]),
    fact("Network", t.src.ip_class),
    fact("Client", t.ua_class),
  ]);
}

function renderGroup(v: GroupView): string {
  return print([
    `Group ${v.gid}: ${count(v.findings.length, "finding")} in the latest run`,
    ...v.findings.flatMap(findingLines),
  ]);
}

const OUTCOME_WORDS: Readonly<Record<SuppressionOutcome, string>> = SHOW_WORDS.outcome;

const daysLeft = (s: Suppression, now: Date): number => Math.ceil((Date.parse(s.expires) - now.getTime()) / DAY_MS);

function matchLines(view: SuppressionView, outcomes: ReadonlyMap<FindingIdT, SuppressionOutcome>): string[] {
  if (view.run_id === null) return ["", SHOW_WORDS.noRun];
  if (view.suppressed.length > 0) return [fact("Silences", view.suppressed.map((f) => f.finding_id).join(", "))];
  if (view.matching.length === 0) return ["", SHOW_WORDS.silencesNothing];
  return [
    "",
    "Matched, but not silenced",
    ...view.matching.flatMap((f) => {
      const outcome = outcomes.get(f.finding_id);
      return [...findingLines(f), `    ${outcome === undefined ? "No reason is recorded." : OUTCOME_WORDS[outcome]}`];
    }),
  ];
}

function renderSuppression({
  suppression: s,
  view,
  outcomes,
  now,
}: Extract<ShowView, { kind: "suppression" }>): string {
  const left = daysLeft(s, now);
  return print([
    `Exception ${s.id}: ${left > 0 ? `in force, ${count(left, "day")} left` : "expired"}`,
    fact(left > 0 ? "Expires" : "Expired", isoDateTimeWords(s.expires)),
    fact("Rule", s.rule_id),
    fact("Covers", `findings up to ${s.max_severity}`),
    fact("Reason", s.reason.replaceAll("_", " ")),
    fact("Owner", s.owner),
    ...matchLines(view, outcomes),
  ]);
}

function suppressionRecord(v: Extract<ShowView, { kind: "suppression" }>): Record<string, unknown> {
  const { suppression: s, view, outcomes, now } = v;
  return {
    rule_id: s.rule_id,
    reason: s.reason,
    owner: s.owner,
    max_severity: s.max_severity,
    expires: s.expires,
    days_left: daysLeft(s, now),
    run_id: view.run_id,
    applied_to: view.suppressed.map((f) => f.finding_id),
    not_applied:
      view.suppressed.length > 0
        ? []
        : view.matching.map((f) => ({ ...findingRow(f), outcome: outcomes.get(f.finding_id) ?? null })),
  };
}

function idOf(v: ShowView): string {
  switch (v.kind) {
    case "run":
      return v.view.run_id;
    case "finding":
      return v.view.finding.finding_id;
    case "evidence":
      return v.view.record.eid;
    case "event":
      return v.view.record.tid;
    case "group":
      return v.view.gid;
    case "suppression":
      return v.suppression.id;
    case "rule":
      return v.row.id;
  }
}

function render(v: ShowView): string {
  switch (v.kind) {
    case "run":
      return renderRun(v.view);
    case "finding":
      return renderFinding(v.view, v.origin, v.events);
    case "evidence":
      return renderEvidence(v.view);
    case "event":
      return renderEvent(v.view);
    case "group":
      return renderGroup(v.view);
    case "suppression":
      return renderSuppression(v);
    case "rule":
      return print([`${v.row.id}${SEP}${v.row.title}`, v.row.what, "The console lists its findings."]);
  }
}

/** The record as a person reads it, at 80 columns. An id is never split. */
export function showText(v: ShowView): string {
  const lines = render(v)
    .trimEnd()
    .split("\n")
    .flatMap((line) => wrapLine(line, COLUMNS));
  return `${[...lines, "", `Full record: ${shortCommand("show", idOf(v), ["--json"])}`].join("\n")}\n`;
}

function record(v: ShowView): Record<string, unknown> {
  switch (v.kind) {
    case "run":
      return runRecord(v.view);
    case "finding":
      return findingRecord(v.view, v);
    case "evidence":
      return {
        run_id: v.view.run_id,
        latest: v.view.latest,
        source: v.view.source,
        record: projectRecord(v.view.record),
      };
    case "event":
      return { run_id: v.view.run_id, latest: v.view.latest, record: projectEvent(v.view.record) };
    case "group":
      return { run_id: v.view.run_id, findings: v.view.findings.map(findingRow) };
    case "suppression":
      return suppressionRecord(v);
    case "rule":
      return { title: v.row.title, what: v.row.what };
  }
}

/** The record as one object with sorted keys. It holds what the lines hold in full, and no value the lines withhold. */
export const showJson = (v: ShowView): string => pretty({ v: 1, kind: v.kind, id: idOf(v), ...record(v) });

function readRule(id: RuleId): ShowView {
  const row = catalogEntry(loadCatalog(), id);
  if (row === undefined) throw new WardenError("NOT_FOUND", ExitCode.FAILED, `${id}: not in the built-in rule catalog`);
  return { kind: "rule", row };
}

async function readShow(reader: BundleReader, config: LoadedConfig, id: string, now: Date): Promise<ShowView> {
  if (FindingId.safeParse(id).success) {
    const v = await reader.finding(id);
    if (v === null) throw notFound(id, "the boards of the last runs", reader);
    const refs = originalEvidenceRefs(v.finding, v.cited);
    const trail = new Set(trailEvidenceRefs(v.finding));
    const own = v.scan !== undefined && scanRecordedFinding(v.scan, v.finding);
    const origin = !own && (refs.length || trail.size) ? await reader.originalEvidence(v, refs) : undefined;
    const run = own ? v.run_id : origin?.scan.run_id;
    const snapshot = run && trail.size ? await reader.store.getSnapshot(run).catch(() => null) : null;
    const events =
      snapshot && snapshot.run_id === run && snapshot.instance_id === config.config.instance_id
        ? snapshot.events.filter((event) => trail.has(event.tid))
        : undefined;
    return { kind: "finding", view: v, origin, events };
  }
  if (Eid.safeParse(id).success) {
    const view = await reader.evidence(id);
    if (view === null) throw notFound(id, "the cited records and the latest snapshot", reader);
    return { kind: "evidence", view };
  }
  if (Tid.safeParse(id).success) {
    const view = await reader.event(id);
    if (view === null) throw notFound(id, "the latest snapshots", reader);
    return { kind: "event", view };
  }
  if (Gid.safeParse(id).success) {
    const view = await reader.group(id);
    if (view === null) {
      throw new WardenError("NOT_FOUND", ExitCode.FAILED, `${id}: ${SHOW_WORDS.emptyGroup}`);
    }
    return { kind: "group", view };
  }
  if (SuppressionId.safeParse(id).success) {
    const s = config.suppressions.find((x) => x.id === id);
    // a suppression is a signed ledger record; this command reads the configuration, which holds none of them.
    if (s === undefined) {
      throw new WardenError("NOT_FOUND", ExitCode.FAILED, `${id}: ${SHOW_WORDS.exceptionElsewhere}`);
    }
    const view = await reader.suppression(id, s.fingerprint);
    // The engine's own binding decides why a present fingerprint is not silenced (I8), on the same records.
    const outcomes = new Map<FindingIdT, SuppressionOutcome>();
    if (view.run_id !== null && view.matching.length > 0 && view.suppressed.length === 0) {
      const byEid = new Map<string, Awaited<ReturnType<BundleReader["citedRecords"]>>["records"][number]>();
      for (const f of view.matching) {
        for (const r of (await reader.citedRecords(view.run_id, f)).records) byEid.set(r.eid, r);
      }
      const report = applySuppressions(view.matching, [s], now.toISOString(), {
        records: { byEid: (eid) => byEid.get(eid) },
      });
      for (const d of report.decisions) outcomes.set(d.finding_id, d.outcome);
    }
    return { kind: "suppression", suppression: s, view, outcomes, now };
  }
  if (RunId.safeParse(id).success) {
    const view = await reader.run(id);
    if (view === null) throw notFound(id, "runs/", reader);
    return { kind: "run", view };
  }
  throw new UsageError(`show: ${id} is not a known id shape`);
}

export interface ShowDeps extends BundleDeps {
  now?: () => Date;
}

export function makeShowCommand(deps: ShowDeps = {}): CommandHandler {
  return async (ctx) => {
    if (ctx.command.name !== "show") throw new UsageError("show handler invoked for another command");
    if (ctx.config === undefined) throw new UsageError("show needs a loaded configuration");
    const stdout = ctx.stdout ?? ((text: string) => void process.stdout.write(text));
    const form = ctx.command.json === true ? showJson : showText;
    if (RuleId.safeParse(ctx.command.id).success) {
      stdout(form(readRule(ctx.command.id)));
      return { kind: "exit", code: ExitCode.OK };
    }
    const handle = openStore(ctx.config, ctx.env ?? process.env, ctx.log, deps);
    const seen: { refusal?: unknown } = {};
    const store = noticeRefusals(handle.store, seen);
    try {
      const reader = new BundleReader(store);
      const view = await readShow(reader, ctx.config, ctx.command.id, deps.now?.() ?? new Date());
      if (seen.refusal !== undefined) throw seen.refusal;
      stdout(form(view));
      return { kind: "exit", code: ExitCode.OK };
    } catch (e) {
      if (seen.refusal !== undefined) throw seen.refusal;
      throw e;
    } finally {
      handle.close();
    }
  };
}

export const showCommand: CommandHandler = makeShowCommand();
