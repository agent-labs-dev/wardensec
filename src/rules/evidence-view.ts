import { CREDENTIAL_DETECTOR_IDS } from "../fieldpolicy/detectors.js";
import { markerReason, withholdingReason } from "../fieldpolicy/finding-value.js";
import { aboutDecoy, DECOY, EMBER_TARGET_FIELD } from "../model/decoy-words.js";
import { GUARD_DUTY_FINDING_TYPE, guardDutyTypeName } from "../model/guardduty.js";
import type { Coverage, DetectorId, EventRecord, EvidenceRecord, Finding, JsonValue } from "../model/index.js";
import { type Eid, RunId, sha256Hex, Tid } from "../model/primitives.js";
import { ahashFor } from "../normalise/canonical.js";
import { sweep } from "../redact/redact.js";
import { eventAhash } from "./build.js";
import { detectorAbsentRegions, detectorListingWords, FINDING_CHECKS } from "./finding-checks.js";
import { findingContextWords } from "./finding-words.js";
import { identifierReason, identifierShape } from "./identifier-shapes.js";
import { legendFor, PROJECTED_FACT_LEGEND } from "./legend.js";

const CITED_RECORDS_MAX = 6;
const VALUES_MAX = 8;
const SESSIONS_MAX = 8;
const ENTRIES_MAX = 6;
const FACTS_MAX = 40;
const KEYED = /(?:_h|_sha256)(?:\[\d*\])?$/;
const BAIT = "Value withheld by the instruction-bait check.";
const HASH = "Kept as a keyed hash.";
const NAME = "Name withheld from evidence.";
const MISSING = "Not recorded.";
const SCALAR_PREFIX = 56;
const SCALAR_MAX = 80;
const WITHHELD = "Value withheld by the secret check.";

function projectedFactKeys(ruleId: string): readonly string[] | undefined {
  if (/^(?:CR|P)-[0-9]{3}$/.test(ruleId)) return ["custom_rule_version", "last_call_at", "source"];
  const legend = Object.hasOwn(PROJECTED_FACT_LEGEND, ruleId)
    ? PROJECTED_FACT_LEGEND[ruleId as Finding["rule_id"]]
    : undefined;
  const extra = Object.hasOwn(FINDING_CHECKS, ruleId) ? FINDING_CHECKS[ruleId]?.fields : undefined;
  if (legend === undefined && extra === undefined) return undefined;
  return [...new Set([...Object.keys(legend ?? {}), ...(extra ?? [])])].filter((key) => !KEYED.test(key)).sort();
}

export function decidingEvidence(ruleId: string, checkId: string) {
  const rule = Object.hasOwn(FINDING_CHECKS, ruleId) ? FINDING_CHECKS[ruleId] : undefined;
  const check = rule?.groups.find(({ checks }) => checks.includes(checkId));
  return check === undefined
    ? undefined
    : { evidence: check.evidence, fields: check.fields ?? projectedFactKeys(ruleId) ?? [] };
}

function decisionOf(finding: Pick<Finding, "rule_id" | "facts">) {
  const rule = Object.hasOwn(FINDING_CHECKS, finding.rule_id) ? FINDING_CHECKS[finding.rule_id] : undefined;
  const check = rule?.fact === undefined ? "" : String(finding.facts[rule.fact] ?? "");
  return decidingEvidence(finding.rule_id, check);
}

function withheldText(value: string, hint?: string, account?: string, kind?: string): string | undefined {
  // An identifier (identifier-shapes.ts) keeps every shaped detector and the entropy check on its owner-written parts;
  // only the run-together entropy sweep, which reads an AWS-written ARN or id as a key, is left out below.
  const shape = identifierShape(value, kind ?? hint);
  const reason =
    markerReason(value) ??
    (shape === undefined ? withholdingReason(value, hint) : identifierReason(value, shape, hint));
  if (reason === "instruction") return BAIT;
  if (reason !== undefined) return WITHHELD;
  // The phone pattern also matches the validated account ID already named in this record's scope.
  const own = value === account && /^\d{12}$/.test(value);
  const keep: DetectorId[] = [
    "ipv4",
    "ipv6",
    ...(own ? (["phone"] as const) : []),
    ...(shape ? ["high_entropy" as const] : []),
  ];
  return sweep(value, { packs: ["core", "crypto"], keep }).hits === 0 ? undefined : WITHHELD;
}

export function safeEvidenceText(value: string, hint?: string): string {
  return withheldText(value, hint) ?? value;
}

/** A resource's name as a row shows it: its type tells an AWS name from free text; undefined when it is withheld. */
export function resourceNameText(name: string, type?: string): string | undefined {
  return withheldText(name, undefined, undefined, type) === undefined ? name : undefined;
}

/** A resource's name, or the withheld sentence: the name's type tells an AWS name from free text. */
export function safeResourceName(name: string, type?: string): string {
  return withheldText(name, undefined, undefined, type) ?? name;
}

/** Whether a projected text is the secret check's withheld sentence. */
export const isWithheldText = (text: string): boolean => text === WITHHELD;

function accountText(value: string): string {
  return withheldText(value, undefined, value) ?? value;
}

function markerWords(value: string): string | undefined {
  const reason = markerReason(value);
  if (reason === "instruction") return BAIT;
  return reason === undefined ? undefined : WITHHELD;
}

export function findingText(value: string): string {
  return markerWords(value) ?? value;
}

export function projectFactValue(field: string, value: unknown): { value: string; meaningful: boolean } {
  if (KEYED.test(field)) return { value: HASH, meaningful: false };
  if (typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value)))
    return { value: String(value), meaningful: true };
  if (typeof value !== "string" || value.trim() === "") return { value: MISSING, meaningful: false };
  const reason = /^STR#\d+$/.test(value) ? NAME : markerWords(value);
  if (reason !== undefined) return { value: reason, meaningful: false };
  if (value.length > SCALAR_MAX) {
    const sliced = value.slice(0, SCALAR_PREFIX).replace(/[\uD800-\uDBFF]$/, "");
    const space = sliced.lastIndexOf(" ");
    const head = space > SCALAR_PREFIX / 2 ? sliced.slice(0, space) : sliced;
    return { value: `${head}…`, meaningful: false };
  }
  return { value, meaningful: true };
}

type Scalar = Finding["facts"][string];

export function projectedScalars(finding: Pick<Finding, "rule_id" | "facts">): Readonly<Record<string, Scalar>> {
  const keys = decisionOf(finding)?.fields ?? projectedFactKeys(finding.rule_id) ?? [];
  const lifecycleFields = ["reminder_days", "resolved_days_ago"];
  return Object.fromEntries(
    [...keys, ...lifecycleFields].flatMap((field) => {
      const value = finding.facts[field];
      return value !== undefined && projectFactValue(field, value).meaningful ? [[field, value]] : [];
    }),
  );
}

/**
 * Why the engine pinned a finding to INFO before calibration, if it did: activity wholly before Watch began
 * (rules/engine.ts historyOf) or the install's own deployment acting (install_own). Null for any other grade.
 */
export function pinnedGrade(f: Pick<Finding, "facts" | "severity">): "before_watch" | "own" | null {
  const { floor, ceiling } = f.severity;
  if (floor !== "info" || ceiling !== "info") return null;
  if (f.facts.before_install === true) return "before_watch";
  if (f.facts.install_own === true) return "own";
  return null;
}

interface ScopeInput {
  account: string | { id: string; alias?: string };
  region?: string;
  cluster?: string;
}

export function projectScope(input: ScopeInput) {
  return scopeWords(input, findingText);
}

export function projectRecordScope(input: ScopeInput) {
  return scopeWords(input, safeEvidenceText);
}

function scopeWords(input: ScopeInput, words: (value: string, hint?: string) => string) {
  return {
    account: accountText(typeof input.account === "string" ? input.account : input.account.id),
    region: input.region === undefined ? null : words(input.region),
    cluster: input.cluster === undefined ? null : words(input.cluster, "cluster"),
  };
}

export function projectAccount({ account: input }: { account: { id: string; alias?: string } }): {
  id: string;
  alias?: string;
} {
  return {
    id: accountText(input.id),
    ...(input.alias === undefined ? {} : { alias: safeEvidenceText(input.alias) }),
  };
}

export function projectGuardDutyGroup(finding: Finding): { group?: string; type?: string } {
  const { native_entity_h, native_type, resource_type } = finding.facts;
  if (typeof native_type !== "string") return {};
  const type = guardDutyTypeName(native_type);
  if (markerReason(native_type) === undefined && !GUARD_DUTY_FINDING_TYPE.test(type)) return {};
  return {
    type: projectFactValue("native_type", type).value,
    ...(typeof native_entity_h !== "string"
      ? {}
      : {
          group: sha256Hex(
            JSON.stringify([finding.account, finding.region, resource_type, native_type, native_entity_h]),
          ),
        }),
  };
}

type CitationInput = Pick<Finding, "evidence"> | { evidence: readonly string[] };

export function projectRefs(input: CitationInput): string[] {
  return input.evidence.map((cite) => (typeof cite === "string" ? cite : cite.ref));
}

export function projectSessions(
  finding: CitationInput & { rule_id: string; resources: readonly { type: string; handle: string }[] },
): { resource: string; event: string }[] {
  if (FINDING_CHECKS[finding.rule_id]?.sessionEvents !== true) return [];
  const refs = projectRefs(finding);
  // V-018 writes each shown session's event first, in the same order as the session resources.
  return finding.resources
    .filter((row) => row.type === "AWS::STS::Session")
    .slice(0, SESSIONS_MAX)
    .flatMap((row, i) => {
      const event = refs[i];
      return event?.startsWith("t/") === true ? [{ resource: row.handle, event }] : [];
    });
}

export function projectBoardCitations(finding: Pick<Finding, "evidence">): { ref: string; fields: string[] }[] {
  // A row lists no call here but one: the call on a decoy, by which every page knows that its caller may be named.
  const onDecoy = finding.evidence.find((cite) => cite.fields.includes(EMBER_TARGET_FIELD));
  if (onDecoy !== undefined) return [{ ref: onDecoy.ref, fields: [EMBER_TARGET_FIELD] }];
  const refs = evidenceRefs(finding);
  return refs.map((ref) => ({
    ref,
    fields: [...new Set(finding.evidence.filter((cite) => cite.ref === ref).flatMap((cite) => cite.fields))]
      .filter((field) => field.length <= 160)
      .slice(0, VALUES_MAX)
      .map(findingText),
  }));
}

function fingerprintWords(detector: DetectorId): string {
  return detector === "instruction_bait"
    ? BAIT
    : CREDENTIAL_DETECTOR_IDS.has(detector)
      ? WITHHELD
      : "Fingerprint kept without its value.";
}

function protectedField(record: EvidenceRecord, path: string): string | undefined {
  const fp = Object.hasOwn(record.fingerprints, path) ? record.fingerprints[path] : undefined;
  if (fp !== undefined) return fingerprintWords(fp.detector);
  return Object.hasOwn(record.untrusted, path) ? NAME : undefined;
}

interface Leaf {
  path: string;
  value: unknown;
}

function citedLeaves(record: EvidenceRecord, path: string): Leaf[] {
  if (path.startsWith("fingerprints.")) {
    return [{ path, value: protectedField(record, path.slice("fingerprints.".length)) ?? MISSING }];
  }

  function read(value: unknown, parts: readonly string[], prefix: string): Leaf[] {
    const [part, ...rest] = parts;
    if (part === undefined) return [{ path: prefix, value }];
    const match = /^([^[]+)(?:\[(\d*)\])?$/.exec(part);
    const key = match?.[1];
    if (key === undefined) return [];
    const childPath = prefix === "" ? key : `${prefix}.${key}`;
    const child =
      value !== null && typeof value === "object" && Object.hasOwn(value, key)
        ? (value as Record<string, unknown>)[key]
        : undefined;
    const index = match?.[2];
    if (index === undefined) return read(child, rest, childPath);
    if (!Array.isArray(child)) return [];
    if (index === "") {
      const leaves: Leaf[] = [];
      for (let i = 0; i < child.length && leaves.length <= ENTRIES_MAX; i++) {
        leaves.push(...read(child[i], rest, `${childPath}[${i}]`).slice(0, ENTRIES_MAX + 1 - leaves.length));
      }
      return leaves;
    }
    const at = Number(index);
    return read(child[at], rest, `${childPath}[${at}]`);
  }

  const leaves = read(record, path.split("."), "");
  return leaves.length === 0 ? [{ path, value: undefined }] : leaves;
}

function valueWords(record: EvidenceRecord, path: string, value: unknown, depth = 0): string {
  const protectedValue = protectedField(record, path);
  if (protectedValue !== undefined) return protectedValue;
  if (value === null || typeof value !== "object") {
    const field = path.split(".").at(-1) ?? path;
    if (typeof value === "string" && !KEYED.test(field)) {
      const reason = withheldText(value, field, record.source.account);
      if (reason !== undefined) return reason;
    }
    return projectFactValue(field, value).value;
  }
  if (depth >= 2) return "Structured value withheld.";
  if (Array.isArray(value)) {
    const shown = value.slice(0, ENTRIES_MAX).map((entry, i) => valueWords(record, `${path}[${i}]`, entry, depth + 1));
    return shown.length === 0
      ? "none"
      : `${shown.join("; ")}${value.length > shown.length ? `; and ${value.length - shown.length} more` : ""}`;
  }
  const entries = Object.entries(value);
  const pair = entries.length === 2 && Object.hasOwn(value, "Name") && Object.hasOwn(value, "Status");
  const shown = entries.slice(0, 4).map(([key, child]) => {
    const words = valueWords(record, `${path}.${key}`, child, depth + 1);
    return pair ? words : `${projectFactValue("", safeEvidenceText(key)).value} ${words}`;
  });
  return shown.length === 0
    ? "none"
    : `${shown.join(pair ? " " : ", ")}${entries.length > shown.length ? `, and ${entries.length - shown.length} more` : ""}`;
}

function recordData(value: JsonValue, path: string, account: string, record?: EvidenceRecord): JsonValue {
  const protectedValue = record === undefined ? undefined : protectedField(record, path);
  if (protectedValue !== undefined) return protectedValue;
  const field = path.split(".").at(-1) ?? path;
  if (KEYED.test(field)) return HASH;
  if (typeof value === "string") return /^STR#\d+$/.test(value) ? NAME : (withheldText(value, field, account) ?? value);
  if (Array.isArray(value)) return value.map((entry, i) => recordData(entry, `${path}[${i}]`, account, record));
  if (value !== null && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([key, child]) => [
        safeEvidenceText(key),
        recordData(child, path === "" ? key : `${path}.${key}`, account, record),
      ]),
    );
  return value;
}

export function projectRecord(record: EvidenceRecord): JsonValue {
  const { untrusted, fingerprints, ...data } = record;
  return recordData(
    {
      ...data,
      untrusted: Object.fromEntries(Object.keys(untrusted).map((key) => [key, NAME])),
      fingerprints: Object.fromEntries(
        Object.entries(fingerprints).map(([key, fp]) => [key, fingerprintWords(fp.detector)]),
      ),
    },
    "",
    record.source.account,
    record,
  );
}

export function projectEvent(record: EventRecord): JsonValue {
  return recordData(record, "", record.account);
}

interface CitedValue {
  readonly field: string;
  readonly value: string;
  readonly meaning?: string;
}

export interface CitedRecord {
  readonly ref: string;
  readonly api: string;
  readonly account: string;
  readonly region: string;
  readonly cluster: string | null;
  readonly observed_at: string | null;
  // The run whose saved copy this is, when that copy is the exact version the finding cited; null otherwise.
  readonly run: string | null;
  readonly values: readonly CitedValue[];
  readonly note: string | null;
}

export interface EvidenceView {
  readonly deciding_read?: string;
  readonly records_label?: string;
  readonly scope: { account: string; region: string | null; cluster: string | null } | null;
  readonly facts: readonly CitedValue[];
  readonly records: readonly CitedRecord[];
  readonly notes: readonly string[];
  readonly sessions: readonly { resource: string; event: string }[];
}

type EvidenceBasis = Pick<
  Finding,
  "rule_id" | "facts" | "evidence" | "account" | "region" | "cluster" | "coverage_note" | "last_seen" | "resources"
>;

export function evidenceRefs(finding: Pick<Finding, "evidence">): string[] {
  return [...new Set(projectRefs(finding).filter((ref) => ref.startsWith("e/")))].slice(0, CITED_RECORDS_MAX);
}

export function trailEvidenceRefs(finding: Pick<Finding, "evidence" | "rule_id" | "resources">): string[] {
  const all = [...new Set(projectRefs(finding).filter((ref) => Tid.safeParse(ref).success))];
  const preview = all.length > CITED_RECORDS_MAX ? [...all.slice(0, CITED_RECORDS_MAX - 1), ...all.slice(-1)] : all;
  // The session list already shows up to eight distinct identities, each with its own citation.
  const sessions = projectSessions(finding)
    .map(({ event }) => event)
    .filter((ref) => Tid.safeParse(ref).success);
  return [...new Set([...sessions, ...preview])];
}

export function verifiedTrailEvent(finding: Pick<Finding, "last_seen" | "evidence">, event: EventRecord): boolean {
  if (Date.parse(event.time) > Date.parse(finding.last_seen)) return false;
  const digest = eventAhash(event);
  return finding.evidence.some((cite) => cite.ref === event.tid && cite.ahash_at_eval === digest);
}

function inventoryDigest(record: EvidenceRecord): string | null {
  const digest = ahashFor(record.material, record.fingerprints);
  return digest === record.ahash ? digest : null;
}

export function changedCitedRefs(
  findings: readonly Finding[],
  store: { events: { get(id: Tid): EventRecord | undefined }; evidence: { get(id: Eid): EvidenceRecord | undefined } },
): Set<string> {
  const changed = new Set<string>();
  for (const finding of findings) {
    for (const cite of finding.evidence) {
      if (cite.ref.startsWith("t/")) {
        const event = store.events.get(cite.ref as Tid);
        if (event && !verifiedTrailEvent(finding, event)) changed.add(cite.ref);
      } else {
        const record = store.evidence.get(cite.ref as Eid);
        if (record && inventoryDigest(record) !== cite.ahash_at_eval) changed.add(cite.ref);
      }
    }
  }
  return changed;
}

/** Whether a call was made with a decoy (`caller`) or on one (`target`). */
export const touchesDecoy = (e: Pick<EventRecord, "ember">, via: "caller" | "target"): boolean =>
  e.ember?.some((touch) => touch.via === via) === true;

type Cites = { readonly fields: readonly string[] };
interface AboutThings {
  readonly rule_id: string;
  readonly cited?: readonly Cites[] | undefined;
  readonly evidence?: readonly (string | Cites)[];
}

/** Whether a finding about a decoy says itself that its caller is someone else. An older release did not say. */
export const saysDecoyWasTarget = (f: Pick<AboutThings, "cited" | "evidence">): boolean =>
  (f.cited ?? f.evidence ?? []).some((c) => typeof c !== "string" && c.fields.includes(EMBER_TARGET_FIELD));

/** A stored finding whose saved calls prove its caller, marked as this release marks its own. */
export function decoyWasTarget<T extends { readonly evidence: readonly string[] }>(f: T) {
  const [ref] = f.evidence;
  return ref === undefined ? f : { ...f, cited: [{ ref, fields: [EMBER_TARGET_FIELD] }] };
}

/**
 * The things of a finding that a reader may see. One about a decoy names its caller, and only where it says that the
 * caller is someone else: one call can be made with a decoy and on another, and an older release named it for both.
 */
export function nameable<T extends { readonly type: string }>(f: AboutThings, things: readonly T[]): readonly T[] {
  if (!aboutDecoy(f)) return things;
  return saysDecoyWasTarget(f) ? things.filter(({ type }) => type.startsWith("principal:")) : [];
}

/**
 * Whether the saved calls of a finding about a decoy prove that its caller had none: every call it was made from is
 * there as it was cited, and each was made on a decoy and with none, whatever other findings say of the same call.
 */
export function callerHadNoDecoy(
  finding: Pick<Finding, "evidence" | "facts" | "last_seen">,
  events: ReadonlyMap<string, EventRecord>,
): boolean {
  const { evidence, facts } = finding;
  if (evidence.length === 0 || (typeof facts.events === "number" && facts.events > evidence.length)) return false;
  return evidence.every(({ ref }) => {
    const event = events.get(ref);
    return (
      event !== undefined &&
      verifiedTrailEvent(finding, event) &&
      touchesDecoy(event, "target") &&
      !touchesDecoy(event, "caller")
    );
  });
}

function trailRecords(finding: EvidenceBasis, events: readonly EventRecord[], run: string | null): CitedRecord[] {
  const byId = new Map(events.map((event) => [event.tid, event]));
  return trailEvidenceRefs(finding).flatMap((ref) => {
    const event = byId.get(ref as Tid);
    if (event === undefined || !verifiedTrailEvent(finding, event)) return [];
    const decoy = aboutDecoy(finding) && touchesDecoy(event, "target");
    const resources = decoy ? [] : event.resources;
    return [
      {
        ref,
        api: safeEvidenceText(event.event_name),
        account: accountText(event.account),
        region: safeEvidenceText(event.region),
        cluster: null,
        observed_at: event.time,
        run,
        values: [
          { field: "Source", value: safeEvidenceText(event.event_source) },
          { field: "Result", value: event.error_code === undefined ? "Succeeded" : safeEvidenceText(event.error_code) },
          ...(decoy ? [{ field: "Resource", value: DECOY }] : []),
          ...resources.slice(0, VALUES_MAX - 2).map((r) => ({
            field: "Resource",
            value: safeEvidenceText(`${r.type} ${r.handle}`),
          })),
        ],
        note: event.resources.length > VALUES_MAX - 2 ? "More resources were left out of this view." : null,
      },
    ];
  });
}

export interface EvidenceScan {
  readonly coverage?: Pick<Coverage, "receipts">;
  readonly run_id: string;
  readonly started: string;
  readonly finished: string;
}

export function usesListingReceipts(finding: Pick<Finding, "rule_id" | "facts">): boolean {
  return (
    finding.rule_id === "V-002" &&
    (finding.facts.check === "gd_detector_absent" || finding.facts.check === "trail_coverage")
  );
}

function trailListingRead(scan: EvidenceScan | undefined, account: string): string {
  const receipts = scan?.coverage?.receipts.filter(
    (r) => r.collector === "cloudtrail-posture" && r.account === account,
  );
  const read = "Deciding read: cloudtrail:DescribeTrails.";
  if (!receipts?.length) return `${read} Matching scan receipts are unavailable.`;
  return `${read} Account ${account}, scan ${RunId.safeParse(scan?.run_id).success ? scan?.run_id : "unavailable"}. Regional posture receipts: ${receipts.map((r) => `${r.region} ${r.status}`).join(", ")}.`;
}

export function scanRecordedFinding(scan: EvidenceScan, finding: Pick<Finding, "last_seen">): boolean {
  const at = Date.parse(finding.last_seen);
  return Date.parse(scan.started) <= at && at <= Date.parse(scan.finished);
}

function materialField(path: string): boolean {
  return /^(?:material|fingerprints)\./.test(path);
}

export function originalEvidenceRefs(finding: Pick<Finding, "evidence">, records: readonly EvidenceRecord[]): string[] {
  const refs = new Set(evidenceRefs(finding));
  return [
    ...new Set(
      finding.evidence
        .filter(
          (cite) =>
            refs.has(cite.ref) &&
            (cite.fields.some((path) => !materialField(path)) ||
              !records.some((row) => row.eid === cite.ref && inventoryDigest(row) === cite.ahash_at_eval)),
        )
        .map((cite) => cite.ref),
    ),
  ];
}

type RecordRead = {
  board?: ScopeInput & { evidence: readonly string[] };
  records: readonly EvidenceRecord[];
  scan?: EvidenceScan;
  events?: readonly EventRecord[] | undefined;
  missing?: readonly string[];
  findingUrl?: string;
  origin?: { scan: EvidenceScan; records: readonly EvidenceRecord[] };
};

export function projectEvidence(finding: EvidenceBasis | null, read: RecordRead): EvidenceView {
  if (finding === null) {
    const board = read.board;
    return {
      scope: board === undefined ? null : projectScope(board),
      facts: [],
      records: [],
      sessions: [],
      notes: ["The finding's evidence could not be read just now."],
    };
  }
  const { records, scan, findingUrl } = read;
  const scope = projectScope(finding);

  const keys = projectedFactKeys(finding.rule_id);
  if (keys === undefined)
    return { scope, facts: [], records: [], sessions: [], notes: ["This rule has no safe evidence view."] };
  const deciding = decisionOf(finding);
  const present = (deciding?.fields ?? keys).filter((key) => Object.hasOwn(finding.facts, key));
  const legend = legendFor(finding.rule_id, present);
  const facts = present.slice(0, FACTS_MAX).map((field) => {
    const meaning = legend?.[field];
    return {
      field,
      value: projectFactValue(field, finding.facts[field]).value,
      ...(meaning === undefined
        ? {}
        : { meaning: `${meaning.means} (${meaning.derived ? "computed by the rule" : "read from the cited record"})` }),
    };
  });
  const recordsLabel = usesListingReceipts(finding) ? deciding?.evidence : undefined;
  const notes = deciding === undefined || recordsLabel !== undefined ? [] : [deciding.evidence];
  notes.push(...findingContextWords(finding.rule_id, projectedScalars(finding)));
  const withheld = Object.keys(finding.facts).length - present.length;
  if (withheld > 0 && deciding === undefined) notes.push(`${withheld} internal or unlisted facts were withheld.`);
  if (finding.coverage_note !== undefined) notes.push(findingText(finding.coverage_note));
  if (present.length > FACTS_MAX) notes.push(`${present.length - FACTS_MAX} more facts were left out of this view.`);
  const refs = evidenceRefs(finding);
  const citations = new Map(refs.map((ref) => [ref, [] as Finding["evidence"]]));
  for (const cite of finding.evidence) citations.get(cite.ref)?.push(cite);
  const rule = FINDING_CHECKS[finding.rule_id];
  const sessions = projectSessions(finding);
  const eventsRun = read.origin?.scan.run_id ?? scan?.run_id;
  const shown = trailRecords(
    finding,
    read.events ?? [],
    eventsRun !== undefined && RunId.safeParse(eventsRun).success ? eventsRun : null,
  );
  const total = new Set(projectRefs(finding)).size;
  const trailTotal = new Set(projectRefs(finding).filter((ref) => Tid.safeParse(ref).success)).size;
  if (shown.length < trailTotal) {
    const missing = trailTotal - shown.length;
    notes.push(
      missing === 1
        ? "One cited trail record is unavailable in this view."
        : `${missing} cited trail records are unavailable in this view.`,
    );
  }
  if (
    read.events !== undefined &&
    trailEvidenceRefs(finding).some((ref) => !read.events?.some((event) => event.tid === ref))
  )
    notes.push("Evidence not retained: the recording snapshot has no matching event.");
  const omitted = total - refs.length - trailTotal;
  if (omitted > 0) notes.push(`${omitted} more cited records were left out of this view.`);
  let versionMissing = false;
  const evaluationTime = Date.parse(finding.last_seen);
  const ownScan = scan !== undefined && scanRecordedFinding(scan, finding);
  const previous =
    read.origin !== undefined && scanRecordedFinding(read.origin.scan, finding) ? read.origin : undefined;
  const scanId = ownScan ? scan.run_id : previous?.scan.run_id;
  const origin =
    scanId !== undefined
      ? `scan ${safeEvidenceText(scanId)}`
      : `the scan that recorded this finding at ${safeEvidenceText(finding.last_seen)}`;
  if (findingUrl !== undefined && refs.some((ref) => !records.some((record) => record.eid === ref)))
    notes.push(`Open ${findingUrl} for the evidence behind this finding.`);
  for (const [ref, cited] of citations) {
    const earlier = previous?.records.find(
      (r) => r.eid === ref && cited.some((c) => c.ahash_at_eval === inventoryDigest(r)),
    );
    const record = earlier ?? records.find((r) => r.eid === ref);
    if (record === undefined) {
      if (read.missing?.includes(ref))
        notes.push(`Evidence not retained: ${origin} has no saved copy of the cited record.`);
      else if (findingUrl === undefined) notes.push(`A cited record could not be read from ${origin}.`);
      continue;
    }
    const digest = inventoryDigest(record);
    const matched = cited.filter((cite) => cite.ahash_at_eval === digest);
    if (matched.length !== cited.length) notes.push("Some citations did not match the saved record.");
    if (matched.length === 0) continue;
    const exactVersion = record.collector_run_id === scanId && Date.parse(record.observed_at) <= evaluationTime;
    const unique = [...new Set(matched.flatMap((cite) => cite.fields))];
    const priority = rule?.firstCitedFields ?? [];
    const fields = [
      ...priority.filter((path) => unique.includes(path)),
      ...unique.filter((path) => !priority.includes(path)),
    ];
    const values: CitedValue[] = [];
    let capped = fields.length > VALUES_MAX;
    for (const path of fields.slice(0, VALUES_MAX)) {
      const label = path.length > 160 ? "Field" : safeEvidenceText(path.replace(/^material\./, ""));
      const unproven = !exactVersion && !materialField(path);
      versionMissing ||= unproven;
      const reason =
        path.length > 160
          ? "Field path exceeds the display limit."
          : unproven
            ? "The record version for this field could not be established."
            : markerWords(path);
      const leaves = reason === undefined ? citedLeaves(record, path) : [];
      const next =
        reason === undefined
          ? leaves.map((leaf) => ({
              field: safeEvidenceText(leaf.path.replace(/^material\./, "")),
              value: leaf.path.startsWith("fingerprints.")
                ? String(leaf.value)
                : valueWords(record, leaf.path, leaf.value),
            }))
          : [{ field: label, value: reason }];
      capped ||= next.length > ENTRIES_MAX;
      values.push(...next.slice(0, ENTRIES_MAX));
    }
    const place = projectRecordScope(record.source);
    shown.push({
      ref,
      api: safeEvidenceText(record.source.api),
      ...place,
      region: place.region ?? "Unknown",
      observed_at: exactVersion ? safeEvidenceText(record.observed_at) : null,
      run: exactVersion && RunId.safeParse(record.collector_run_id).success ? record.collector_run_id : null,
      values,
      note:
        fields.length === 0
          ? "The rule cited this record without naming individual fields."
          : capped
            ? "More fields or list entries were left out of this view."
            : null,
    });
  }
  if (versionMissing) notes.push(`Some cited fields could not be verified against ${origin}.`);
  if (facts.length === 0 && shown.length === 0 && notes.length === 0)
    notes.push("No deciding facts or evidence records were saved.");
  const recording = ownScan ? scan : previous?.scan;
  const absentRegions = detectorAbsentRegions(finding);
  return {
    scope,
    ...(recordsLabel !== undefined && finding.facts.check === "trail_coverage"
      ? {
          records_label: recordsLabel,
          deciding_read: trailListingRead(recording, finding.account),
        }
      : {}),
    ...(recordsLabel !== undefined && absentRegions.length > 0
      ? {
          deciding_read: absentRegions
            .map((region) => {
              const listing = recording?.coverage?.receipts.filter(
                (r) => r.collector === "guardduty" && r.account === finding.account && r.region === region,
              );
              return (
                detectorListingWords(
                  region,
                  !!listing?.length && listing.every((r) => r.status === "OK" && r.items === 0),
                ) +
                (listing?.length
                  ? ` Receipt: account ${scope.account}, Region ${region}, scan ${RunId.safeParse(recording?.run_id).success ? recording?.run_id : "unavailable"}; ${listing.map((r) => `${r.status}, ${r.items} items`).join("; ")}.`
                  : ` Matching GuardDuty receipt unavailable for account ${scope.account}, Region ${region}, ${origin}.`)
              );
            })
            .join(" "),
          records_label: recordsLabel,
        }
      : {}),
    facts,
    records: shown,
    sessions: "events" in read ? sessions.filter(({ event }) => shown.some((row) => row.ref === event)) : sessions,
    notes,
  };
}

export function evidenceLines(view: EvidenceView): string[] {
  const valueLine = (v: CitedValue) => `- ${v.field} = ${v.value}${v.meaning === undefined ? "" : ` - ${v.meaning}`}`;
  return [
    ...(view.deciding_read === undefined ? [] : [view.deciding_read]),
    ...(view.records_label === undefined ? view.facts.map(valueLine) : view.records.length ? [view.records_label] : []),
    ...view.records.flatMap((r) => [
      `${r.api} (${r.ref}), account ${r.account}, ${r.region}${r.cluster === null ? "" : `, cluster ${r.cluster}`}${r.observed_at === null ? ", cited read time unavailable" : `, read ${r.observed_at}`}`,
      ...r.values.map(valueLine),
      ...(r.note === null ? [] : [r.note]),
    ]),
    ...(view.records_label === undefined ? [] : view.facts.map(valueLine)),
    ...view.sessions.map(({ resource, event }) => `Session ${resource}: ${event}`),
    ...view.notes,
  ];
}
