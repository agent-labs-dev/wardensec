import type { CaseResponseFacts } from "../console/model/case-response.js";
import { CaseIndex } from "../model/case-index.js";
import { RunId, sha256Hex, stateKeys } from "../model/index.js";
import type { CaseRecord, CasesResult } from "../run/steps/common.js";
import { isStateError } from "../state/errors.js";
import { type Ledger, ulidTimeMs } from "../state/ledger.js";
import { verifyRc } from "../state/rc.js";
import { ulidFloor } from "../state/run-listing.js";
import type { ListedObject } from "../state/s3.js";
import { objectBytes, type StateStore } from "../state/s3.js";
import { storedCondition } from "../state/stored-merge.js";
import { readStoredVersion } from "../state/stored-version.js";
import {
  affectedLines,
  isReporterLine,
  type MailDraft,
  mailText,
  nameAffected,
  namedAccount,
  sameEndingLines,
  wrapWords,
} from "../witness/courier/mail.js";
import type { DeliveryStatement, MailSendDeps } from "../witness/courier/run.js";
import { type WebhookTarget, within } from "../witness/courier/webhook.js";
import {
  CASE_NOTICE_KEEP,
  CASE_NOTICE_KEEP_DAYS,
  CASE_NOTICE_MAX,
  CaseNoticeLedger,
  caseNoticeDraft,
  caseNoticeFacts,
  caseNoticeKey,
  casePath,
  sentSetOf,
} from "./case-notice.js";
import { markedRows, noteEarlierRefusals, noteRefusal } from "./case-outbox-refusal.js";
import {
  awaitsRoom,
  boundScopes,
  compactOutbox,
  compareRef,
  emailedCase,
  endedRows,
  isOver,
  isPending,
  neededRows,
  noticeOf,
  OUTBOX_MARK,
  OUTBOX_MARK_BYTES,
  outboxBytes,
  type Ref,
  RUNS_RESERVED,
  raisedRows,
  refKey,
  rowBytes,
  rowRef,
  wasTold,
} from "./case-outbox-room.js";
import {
  CASE_NOTICE_ACK_GRACE_MS,
  CASE_NOTICE_RETRY_WAITS_MS,
  CASE_NOTICE_TRY_MAX,
  CASE_OUTBOX_MAX_BYTES,
  CaseNoticeIntent,
  CaseNoticeOutbox,
  CURSOR_END,
  caseNoticeReference,
  OUTBOX_MAX,
  type OutboxEntry,
} from "./case-outbox-shapes.js";
import {
  type SlackSendDeps,
  type SlackWebhookTarget,
  sendSlackWebhook,
  slackWebhookFingerprint,
  slackWithheldDraft,
} from "./slack-webhook.js";
import { CASE_WORDS } from "./words.js";

const MAX_INTENT_BYTES = 1024 * 1024;
const MAX_INDEX_BYTES = 4 * 1024 * 1024;
const RETENTION_MS = CASE_NOTICE_KEEP_DAYS * 86_400_000;
const VERIFY_MAX = 8;
const iso = (ms: number) => new Date(ms).toISOString();
const parse = (b: Uint8Array) => JSON.parse(Buffer.from(b).toString("utf8")) as unknown;
const profiles = ["full", "log"] as const;

// Names the attacked account in a line of the stored draft, unless it is the install's own. The stored subject names no
// account: an earlier release that sends this draft ends every subject with the install's. The draft keeps only the last
// four digits, so an account that shares them with the install's is told apart here, where both are known in full.
const aboutAccount = (draft: MailDraft, account: string | undefined, home: string | undefined): MailDraft => ({
  ...draft,
  lines: [...draft.lines, ...(account === home ? [] : affectedLines(account)), ...sameEndingLines(account, home)],
});

export function caseNoticeIntentOf(
  instance_id: CaseNoticeIntent["instance_id"],
  profile: CaseNoticeIntent["profile"],
  report_hash: string,
  index: CaseIndex,
  index_sha256: string,
  result: CasesResult,
  responseFor: (record: CaseRecord) => CaseResponseFacts,
  /** The account the install runs in. */
  home?: string,
): CaseNoticeIntent {
  const byId = new Map(index.cases.map((e) => [e.case_id, e]));
  const decisions = new Map(result.cases.map((r) => [r.case.case_id, r]));
  const candidates = result.notices.flatMap((n) => {
    const e = byId.get(n.case_id);
    const r = decisions.get(n.case_id);
    const account = r?.case.headline.slots.account;
    if (e === undefined || r === undefined || r.case.origin === "model-found" || e.case_sha256 !== r.case_sha256)
      return [];
    if (n.kind === "under_attack" ? e.status !== "active_attack" : e.phase !== "blind") return [];
    return [
      {
        case_id: n.case_id,
        case_sha256: e.case_sha256,
        kind: n.kind,
        since: n.since,
        severity: n.severity,
        ...(n.continues === true ? { continues: true as const } : {}),
        draft: aboutAccount(
          caseNoticeDraft(caseNoticeFacts(r, n, responseFor(r))),
          account === undefined ? undefined : String(account),
          home,
        ),
      },
    ];
  });
  const closed = index.cases
    .filter((e) => e.status === "closed")
    .map((e) => ({ case_id: e.case_id, at: e.updated_at }));
  return CaseNoticeIntent.parse({
    v: 1,
    instance_id,
    profile,
    run_id: index.run_id,
    report_hash,
    index_sha256,
    detected_at: result.detected_at ?? index.at,
    candidates,
    closed,
  });
}

export async function writeCaseNoticeIntent(
  store: Pick<StateStore, "putJsonOnce" | "scope">,
  intent: CaseNoticeIntent,
): Promise<ListedObject> {
  const writes: ListedObject[] = [];
  await store.putJsonOnce(
    CaseNoticeIntent,
    stateKeys.caseNoticeIntent(store.scope, intent.run_id),
    intent,
    (o, outcome) => {
      if (outcome !== "refused") writes.push(o);
    },
  );
  const written = writes[0];
  if (written === undefined || written.bytes > MAX_INTENT_BYTES) throw new Error("Case notice intent write unbound");
  return written;
}

type ReadLedger = Pick<Ledger, "readStream" | "withProfile">;

type Proof = { intent: CaseNoticeIntent; index: CaseIndex; committed_at: string };
type Inspection = { affected?: string[]; proof?: Proof; rejected?: true };

async function inspectIntent(store: StateStore, ledger: ReadLedger, ref: Ref): Promise<Inspection> {
  const source = store.withProfile(ref.profile);
  const intentKey = stateKeys.caseNoticeIntent(source.scope, ref.run_id);
  const indexKey = stateKeys.runCases(source.scope, ref.run_id);
  const [recordRead, sealedRead, intentRead, indexRead] = await Promise.allSettled([
    ledger.withProfile(ref.profile).readStream(ref.run_id),
    source.getObjectsList(ref.run_id),
    source.getBytes(intentKey, MAX_INTENT_BYTES),
    source.getBytes(indexKey, MAX_INDEX_BYTES),
  ]);
  const result = recordRead.status === "fulfilled" ? recordRead.value : null;
  const record = result?.record;
  const sealed = sealedRead.status === "fulfilled" ? sealedRead.value : null;
  const committed =
    record?.rc !== undefined &&
    result !== null &&
    !result.rewritten &&
    result.refused === null &&
    result.ingested_at !== null &&
    record.profile === ref.profile &&
    record.instance_id === store.instance_id &&
    sealed !== null &&
    verifyRc([record], { objects: new Map([[ref.run_id, sealed.bytes]]) }).ok;
  if (committed && (record.state === "FAILED" || !sealed.list.some((o) => o.key === intentKey)))
    return { rejected: true };

  if (indexRead.status !== "fulfilled" || indexRead.value === null) return {};
  const indexBytes = indexRead.value;
  const index = CaseIndex.parse(parse(indexBytes));
  if (index.run_id !== ref.run_id) return {};
  const cases = new Map(index.cases.map((c) => [c.case_id, c]));
  // A readable immutable index scopes a gap even when the intent or its seal is unreadable.
  // This hint cannot authorize sending a notice.
  const affected = [...cases.keys()];
  if (intentRead.status !== "fulfilled" || intentRead.value === null) return { affected };
  const intentBytes = intentRead.value;
  let intent: CaseNoticeIntent;
  try {
    intent = CaseNoticeIntent.parse(parse(intentBytes));
  } catch {
    return { affected };
  }
  if (
    intent.instance_id !== store.instance_id ||
    intent.profile !== ref.profile ||
    intent.run_id !== ref.run_id ||
    intent.index_sha256 !== sha256Hex(indexBytes)
  )
    return {};
  if (
    intent.candidates.some((candidate) => {
      const c = cases.get(candidate.case_id);
      return (
        c === undefined ||
        c.origin === "model-found" ||
        c.case_sha256 !== candidate.case_sha256 ||
        (candidate.kind === "under_attack" ? c.status !== "active_attack" : c.phase !== "blind")
      );
    }) ||
    intent.closed.some((cl) => {
      const c = cases.get(cl.case_id);
      return c?.status !== "closed" || c.updated_at !== cl.at;
    })
  )
    return {};
  const entryMatches = (key: string, bytes: Uint8Array) =>
    sealed?.list.some(
      (entry) =>
        entry.key === key &&
        entry.sha256 === sha256Hex(bytes) &&
        entry.bytes === bytes.length &&
        entry.bucket !== "spool",
    ) === true;
  if (
    !committed ||
    intent.report_hash !== record.report_hash ||
    !entryMatches(intentKey, intentBytes) ||
    !entryMatches(indexKey, indexBytes)
  )
    return { affected };
  return { affected, proof: { intent, index, committed_at: iso(result.ingested_at as number) } };
}

async function readOutbox(store: Pick<StateStore, "scope" | "getBytesWithEtag">) {
  const key = stateKeys.caseNoticeOutbox(store.scope);
  let written: number | undefined;
  const { etag, value } = await readStoredVersion(
    () => store.getBytesWithEtag(key, CASE_OUTBOX_MAX_BYTES),
    ({ bytes, lastModified }) => {
      written = lastModified;
      return CaseNoticeOutbox.parse(parse(bytes));
    },
  );
  return {
    etag,
    written,
    value: value ?? { v: 1 as const, rows: [], checked: [], closed: [], discovery: "complete" as const, cursors: {} },
  };
}

// All profiles compete on the same instance-scoped ETag. A failed CAS never authorizes a send.
// `update` also gets the time (epoch ms) of the write it builds on, where the store tells it.
async function mutate(
  store: StateStore,
  update: (o: CaseNoticeOutbox, written: number | undefined) => CaseNoticeOutbox | null,
): Promise<boolean> {
  for (let attempt = 0; attempt < 8; attempt++) {
    const before = await readOutbox(store);
    const after = update(before.value, before.written);
    if (after === null) return false;
    const body = JSON.stringify(CaseNoticeOutbox.parse(after));
    if (before.etag !== null && body === JSON.stringify(before.value)) return false;
    const bytes = objectBytes(body);
    if (bytes.length > CASE_OUTBOX_MAX_BYTES) throw new Error("Case notice outbox over its budget");
    try {
      await store.putBytesConditional(
        stateKeys.caseNoticeOutbox(store.scope),
        bytes,
        "application/json",
        storedCondition(before.etag),
      );
      return true;
    } catch (e) {
      if (!isStateError(e, "STATE_PRECONDITION_FAILED")) throw e;
    }
  }
  throw new Error("Case notice outbox remained contended");
}

async function legacyHistory(store: StateStore): Promise<ReadonlySet<string>> {
  const sets = await Promise.all(
    profiles.map(async (p) => {
      const scope = store.withProfile(p);
      const b = await scope.getBytes(stateKeys.caseNotices(scope.scope), CASE_OUTBOX_MAX_BYTES);
      const set = sentSetOf(b === null ? null : parse(b));
      if (set === null) throw new Error("Legacy case notice ledger unreadable");
      return set;
    }),
  );
  return new Set(sets.flatMap((s) => [...s]));
}

const episodeId = (instance: string, caseId: string, kind: OutboxEntry["kind"], boundary: string | undefined) =>
  sha256Hex(`warden-case-episode-v1\0${instance}\0${caseId}\0${kind}\0${boundary ?? ""}`);

type Target = NonNullable<OutboxEntry["target"]>;
// The signed chat and webhook channels a case alert goes to beside the email.
interface CaseSlack {
  // Null means the effective signed channel set could not be read.
  readonly signed: readonly Target[] | null;
  readonly staged: readonly SlackWebhookTarget[];
  readonly deps: Omit<SlackSendDeps, "deadline" | "now" | "signal" | "singleAttempt" | "withheldDraft">;
  // How long one sweep may spend on Slack, over all its posts. Time spent on email, proofs or storage is not counted.
  readonly budgetMs: number;
  readonly record?: (statement: DeliveryStatement) => void;
  // The signed webhooks among `signed`. They share the channels' turns and budget, so a dead one holds no Slack room.
  readonly hooks?: {
    // Those this sweep can reach and sign for. One that is not here waits.
    readonly targets: readonly WebhookTarget[];
    // `fixed` replaces a text the gate refuses. Each call is one try, with a delivery id of its own.
    readonly send: (
      target: WebhookTarget,
      entry: OutboxEntry,
      draft: MailDraft,
      fixed: MailDraft,
      deadline: number,
      signal: AbortSignal | undefined,
    ) => Promise<DeliveryStatement>;
  };
}

function legacySuppresses(
  legacy: ReadonlySet<string>,
  candidate: Pick<OutboxEntry, "case_id" | "kind" | "since" | "continues">,
  boundary: string | undefined,
): boolean {
  if (legacy.has(caseNoticeKey(candidate)) && boundary === undefined) return true;
  const prefix = `${candidate.case_id}|${candidate.kind}|`;
  for (const key of legacy) {
    if (!key.startsWith(prefix)) continue;
    const since = key.slice(prefix.length);
    if (boundary !== undefined && since <= boundary) continue;
    if (candidate.kind === "under_attack" && !legacy.has(`${candidate.case_id}|closed|${since}`)) return true;
    if (candidate.kind === "blinded" && (candidate.continues === true || since === candidate.since)) return true;
  }
  return false;
}

// Whether an earlier run still has news of the case. Its email on record says all of it was read but the alerts that
// wait for room or for a channel, and those hold no later email.
const holdsCase = (r: CaseNoticeOutbox["checked"][number], id: string, emailed: (caseOfRun: string) => boolean) =>
  r.affected === undefined ||
  (r.affected.includes(id) && r.applied?.includes(id) !== true && !emailed(`${refKey(r)}/${id}`));

type IndexedCase = CaseIndex["cases"][number];

const statusChanges = (entry: IndexedCase) =>
  entry.history?.changes.flatMap((c) => (c.kind === "status" && c.case_id === entry.case_id ? [c] : [])) ?? [];

// When the case closed, by its own history. `updated_at` does not tell: it is the last evidence, and a close leaves it.
function closedOn(entry: IndexedCase): string | undefined {
  const last = statusChanges(entry).at(-1);
  return last?.to === "closed" ? last.at : undefined;
}

// Whether a closed case only carries the closure that the row's episode began after. When the history does not tell, a
// closure older than the evidence an attack reopened on is still the first: a second one would hold that evidence. A
// blind episode starts when its logs stop, which is no evidence of the case. With a history, only v0.1.0's closing time
// needs this: it is the last evidence, before the closure in the history. A new closure of an attack that reopened on
// older evidence then shows as a second one since that evidence.
function carriesBoundary(entry: IndexedCase, r: OutboxEntry): boolean {
  if (r.boundary === undefined || entry.updated_at > r.boundary) return false;
  const on = closedOn(entry);
  if (on === undefined) return r.kind === "under_attack" && r.since > entry.updated_at;
  if (r.boundary !== entry.updated_at || on >= r.detected_at) return false;
  return (
    on <= r.since || statusChanges(entry).filter((c) => c.to === "closed" && c.at >= entry.updated_at).length === 1
  );
}

/**
 * The end that a closed case gives its episodes of one kind. `known` is the end on record, and `open` are the rows of
 * earlier runs that it did not end. A closure on record keeps its time, however many runs carry it, so a run that
 * overlapped a reopened attack does not end that. A new one ends the alerts of the runs before it, and is never dated
 * after the run that saw it: a shorter run may see the case reopen before a longer one is done.
 */
function closingTime(
  entry: IndexedCase,
  seenAt: string,
  known: string | undefined,
  open: readonly OutboxEntry[],
): string {
  const on = closedOn(entry);
  const carried = known !== undefined && (on === undefined ? open.length === 0 : on <= known);
  const left = open.filter((r) => !isOver(r, on)).map((r) => (r.detected_at < seenAt ? r.detected_at : seenAt));
  const times = carried ? [known] : [on ?? seenAt, ...left];
  return times.reduce((last, t) => (t > last ? t : last), entry.updated_at);
}

// What one closing time and one entry in a run's applied list add to the record, at most.
const CLOSED_BYTES = 130;
const APPLIED_BYTES = 70;

/**
 * Adds one verified run to the outbox: every case's email first, then the alerts to channels, which stop at the marks.
 * The case lists it leaves may pass their budget: the caller bounds them once every run at hand is added.
 * A case with an alert that did not fit stays unapplied, and a later sweep adds the rest. `wanted` is how many rows the
 * run would add in all when some did not fit, and zero when none was refused. `mayHaveEnded` tells whether a later run
 * ends, or may end, the episode of an email on record: its channels then wait, for they are owed nothing late.
 */
function applyIntent(
  base: CaseNoticeOutbox,
  { intent, index, committed_at }: Proof,
  legacy: ReadonlySet<string>,
  slack: CaseSlack | undefined,
  known: CaseNoticeOutbox["checked"][number],
  mayHaveEnded: (email: OutboxEntry) => boolean,
): { next: CaseNoticeOutbox; wanted: number } {
  const earlier = base.checked.filter((r) => !r.processed && compareRef(r, intent) < 0);
  // This stands whether or not the signed channels could be read: they hold no later email either.
  const emails = new Set(base.rows.filter((r) => r.target === undefined).map(emailedCase));
  const emailed = (caseOfRun: string) => emails.has(caseOfRun);
  const applied = new Set(known.applied);
  const closed = new Map(base.closed.map((c) => [c.case_id, c.at]));
  const blindEnded = new Map(base.blind_ended?.map((c) => [c.case_id, c.at]));
  const rows = [...base.rows];
  const ids = new Set(rows.map((r) => r.id));
  let bytes = outboxBytes(boundScopes(base)) + APPLIED_BYTES * index.cases.length;
  let wanted = 0;
  let refused = false;
  const admit = (additions: readonly OutboxEntry[], maxRows: number, maxBytes: number): boolean => {
    if (additions.length === 0) return true;
    const size = additions.reduce((sum, r) => sum + rowBytes(r), 0);
    wanted += additions.length;
    if (rows.length + additions.length > maxRows || bytes + size > maxBytes) {
      refused = true;
      return false;
    }
    rows.push(...additions);
    for (const r of additions) ids.add(r.id);
    bytes += size;
    return true;
  };
  const toChannels: { id: string; additions: OutboxEntry[] }[] = [];
  // Earlier runs, each with the cases it has nothing left to add for: its episodes ended after their email was taken and
  // before its channels had room.
  const over = new Map<string, string[]>();
  for (const entry of index.cases) {
    const id = entry.case_id;
    if (applied.has(id) || earlier.some((r) => holdsCase(r, id, emailed))) continue;
    const closing = (map: ReadonlyMap<string, string>, kind: OutboxEntry["kind"]) => {
      if (entry.status !== "closed") return undefined;
      const known = map.get(id);
      const own = rows.filter((r) => r.case_id === id && r.kind === kind);
      if (own.some((r) => r.boundary === known && carriesBoundary(entry, r))) return known;
      const open = own.filter((r) => compareRef(rowRef(r), intent) < 0 && !isOver(r, known));
      return closingTime(entry, index.at, known, open);
    };
    // A readable non-blind observation ends an existing blind episode, but not one that a later run judged after it.
    const sighted =
      entry.phase !== "blind" &&
      rows.some(
        (r) =>
          r.case_id === id &&
          r.kind === "blinded" &&
          !isOver(r, blindEnded.get(id)) &&
          isOver(r, index.at) &&
          (compareRef(rowRef(r), intent) < 0 || r.detected_at <= index.at),
      );
    const blindEnd = closing(blindEnded, "blinded") ?? (sighted ? index.at : undefined);
    const ends = [
      { map: closed, end: closing(closed, "under_attack") },
      { map: blindEnded, end: blindEnd },
    ].flatMap(({ map, end }) => (end !== undefined && (map.get(id) ?? "") < end ? [{ map, end }] : []));
    const newEnds = ends.filter(({ map }) => !map.has(id));
    const endBytes = newEnds.length * CLOSED_BYTES;
    if (newEnds.some(({ map }) => map.size >= OUTBOX_MAX) || bytes + endBytes > CASE_OUTBOX_MAX_BYTES) {
      refused = true;
      continue;
    }
    const boundaryOf = (kind: OutboxEntry["kind"]) => {
      const map = kind === "under_attack" ? closed : blindEnded;
      return ends.find((e) => e.map === map)?.end ?? map.get(id);
    };
    const toEmail: OutboxEntry[] = [];
    const additions: OutboxEntry[] = [];
    let ready = true;
    for (const c of intent.candidates.filter((x) => x.case_id === id)) {
      const end = boundaryOf(c.kind);
      // This run's own email keeps its episode, whatever end came on record since.
      const own = rows.find(
        (r) => r.target === undefined && r.kind === c.kind && emailedCase(r) === `${refKey(intent)}/${id}`,
      );
      // The episode ended after this run. Its channels are still owed the alert when nobody took this run's email.
      const late = own === undefined ? end !== undefined && end > index.at : isOver(own, end);
      if (late && (own === undefined || wasTold(own))) continue;
      const boundary = own === undefined ? end : own.boundary;
      const episode = own?.episode ?? episodeId(intent.instance_id, id, c.kind, boundary);
      const prior =
        own ??
        rows.find(
          (r) =>
            r.target === undefined &&
            r.case_id === id &&
            r.kind === c.kind &&
            (r.episode === episode || (r.episode === undefined && r.detected_at > (boundary ?? ""))),
        );
      if (prior !== undefined && refKey(rowRef(prior)) !== refKey(intent)) continue;
      if (prior === undefined && legacySuppresses(legacy, c, boundary)) continue;
      if (toEmail.some((r) => r.episode === episode)) continue;
      const { draft: _, ...facts } = c;
      const notice: OutboxEntry = {
        ...facts,
        id: episode,
        episode,
        ...(boundary === undefined ? {} : { boundary }),
        source_profile: intent.profile,
        source_run_id: intent.run_id,
        detected_at: intent.detected_at,
        committed_at,
        state: "pending",
      };
      if (prior === undefined) toEmail.push(notice);
      const notice_id = prior?.id ?? episode;
      const missing = (slack?.signed ?? [])
        .map((target) => ({ target, id: sha256Hex(`${notice_id}\0slack\0${target.channel_id}\0${target.fp}`) }))
        .filter(({ id: targetId }) => !ids.has(targetId));
      const holds = missing.length > 0 && prior !== undefined && wasTold(prior) && mayHaveEnded(prior);
      if (slack?.signed === null || holds) ready = false;
      else additions.push(...missing.map((m) => ({ ...notice, notice_id, ...m })));
    }
    if (!admit(toEmail, OUTBOX_MAX, CASE_OUTBOX_MAX_BYTES - endBytes)) {
      wanted += additions.length;
      continue;
    }
    for (const { map, end } of ends) map.set(id, end);
    bytes += endBytes;
    for (const r of ends.length === 0 ? [] : earlier) {
      if (!r.affected?.includes(id) || r.applied?.includes(id)) continue;
      const own = rows.filter((e) => e.target === undefined && emailedCase(e) === `${refKey(r)}/${id}`);
      if (own.length === 0 || !own.every((e) => isOver(e, boundaryOf(e.kind)) && wasTold(e))) continue;
      over.set(refKey(r), [...(over.get(refKey(r)) ?? []), id]);
      bytes += APPLIED_BYTES;
    }
    if (ready) toChannels.push({ id, additions });
  }
  for (const { id, additions } of toChannels) {
    let whole = true;
    for (const r of additions) if (!admit([r], OUTBOX_MARK, OUTBOX_MARK_BYTES)) whole = false;
    if (whole) applied.add(id);
  }
  const processed = index.cases.every((entry) => applied.has(entry.case_id));
  const checked = base.checked.map((r) =>
    refKey(r) !== refKey(intent)
      ? { ...r, ...(over.has(refKey(r)) && { applied: [...(r.applied ?? []), ...(over.get(refKey(r)) ?? [])] }) }
      : {
          profile: r.profile,
          run_id: r.run_id,
          checked_at: r.checked_at,
          processed,
          ...(!processed && {
            ...(r.inspected === undefined ? {} : { inspected: r.inspected }),
            affected: index.cases.map((c) => c.case_id),
            applied: [...applied],
          }),
        },
  );
  const next: CaseNoticeOutbox = {
    ...base,
    rows,
    checked,
    closed: [...closed].map(([case_id, at]) => ({ case_id, at })),
    blind_ended: [...blindEnded].map(([case_id, at]) => ({ case_id, at })),
    ...(refused ? { discovery: "partial", catalogued: false } : {}),
  };
  return { next, wanted: refused ? wanted : 0 };
}

const DISCOVERY_PAGE = 128;
// What a newly listed run adds to the record, at most.
const CHECKED_BYTES = 200;
// No run lasts this long, so a run that started before it has written its alerts or never will.
const RUN_SETTLED_MS = 86_400_000;
const triesOf = (r: OutboxEntry): NonNullable<OutboxEntry["tries"]> => r.tries ?? [];
// What decides whether a waiting row may be tried now. When it changed, another sweep tried the row.
const turnOf = (r: OutboxEntry) => JSON.stringify([triesOf(r), r.retry_after]);
// A pending row with this reason belongs to a notice whose legacy marker this outbox wrote, or may have written, with no
// try recorded since. That marker is ours, so it must not suppress the notice or its other destinations.
const markerIsOurs = (r: OutboxEntry) => r.state === "pending" && r.withheld_reason === "ownership";
const claimMarker = (rows: readonly OutboxEntry[], entry: OutboxEntry): OutboxEntry[] =>
  rows.map((r) =>
    r.state === "pending" && noticeOf(r) === noticeOf(entry) ? { ...r, withheld_reason: "ownership" } : r,
  );

// Whether the notice was tried before, or its legacy marker is ours, by the rows as they stand.
const noticeClaimed = (o: CaseNoticeOutbox, entry: OutboxEntry): boolean => {
  const marked = markedRows(o);
  return o.rows.some(
    (r) =>
      noticeOf(r) === noticeOf(entry) &&
      (r.attempt_at !== undefined || triesOf(r).length > 0 || markerIsOurs(r) || marked(r)),
  );
};

// Notes the refusal of `entry`. A refused address needs no time on record, only whose the marker is, for a destination
// that has no row yet. It is noted only when no other row will say so: notes share their room with the ends of cases.
function noteRefused(
  o: CaseNoticeOutbox,
  entry: OutboxEntry,
  reason: OutboxEntry["withheld_reason"],
  at: string,
  ours: boolean,
): CaseNoticeOutbox {
  if (reason === "delivery_gate") return noteRefusal(o, entry.id, at, ours);
  const marked = markedRows(o);
  const said = o.rows.some(
    (r) =>
      noticeOf(r) === noticeOf(entry) && (triesOf(r).length > 0 || marked(r) || (r.id !== entry.id && isPending(r))),
  );
  return !ours || said ? o : noteRefusal(o, entry.id, at, true);
}

const channelOf = (r: OutboxEntry) => r.target?.channel_id;
// A row that had its turn goes behind the other waiting rows. A Slack row takes its channel's waiting rows with it, so
// the next sweep starts with the channels that have waited longest.
function requeue(rows: readonly OutboxEntry[], entry: OutboxEntry): OutboxEntry[] {
  const moves = (r: OutboxEntry) =>
    isPending(r) && (r.id === entry.id || (entry.target !== undefined && channelOf(r) === channelOf(entry)));
  const moved = rows.filter(moves);
  return [
    ...rows.filter((r) => !moves(r)),
    ...moved.filter((r) => r.id !== entry.id),
    ...moved.filter((r) => r.id === entry.id),
  ];
}

// The least share a channel has of one sweep, and the least time a try starts with: with less, the provider may take the
// alert and the try still end as unanswered.
const SLACK_CHANNEL_MIN_MS = 2_000;
const TRY_MIN_MS = 1_000;

// Shares one sweep's Slack time and turns between the channels. Channels take turns, each with a share that the others
// cannot use up, and one that failed or used its share stands back while another channel still waits.
class SlackTurns {
  readonly rows: readonly OutboxEntry[];
  private leftMs: number;
  private turns = 0;
  private readonly shareMs: number;
  private readonly tryMinMs: number;
  private readonly usedMs = new Map<string | undefined, number>();
  private readonly done = new Set<string | undefined>();

  constructor(due: readonly OutboxEntry[], budgetMs: number) {
    const queues = new Map<string | undefined, OutboxEntry[]>();
    for (const row of due) queues.set(channelOf(row), [...(queues.get(channelOf(row)) ?? []), row]);
    const rows: OutboxEntry[] = [];
    for (let round = 0; rows.length < due.length; round++)
      for (const queue of queues.values()) rows.push(...queue.slice(round, round + 1));
    this.rows = rows;
    this.leftMs = budgetMs;
    this.tryMinMs = Math.min(budgetMs, TRY_MIN_MS);
    this.shareMs = Math.max(budgetMs / Math.max(1, queues.size), SLACK_CHANNEL_MIN_MS);
  }

  /** How long the row may take now. Zero leaves it pending, untouched, for the next sweep. */
  take(row: OutboxEntry): number {
    const channel = channelOf(row);
    if (this.leftMs <= 0 || this.turns >= CASE_NOTICE_MAX) return 0;
    const later = new Set(this.rows.slice(this.rows.indexOf(row) + 1).map(channelOf));
    const others = [...later].filter((c) => c !== channel && !this.done.has(c));
    if (this.done.has(channel) && others.length > 0) return 0;
    // What the waiting channels have not used of their shares stays theirs.
    const held = others.reduce((sum, c) => sum + this.unusedMs(c), 0);
    const allowed = Math.min(this.leftMs, Math.max(this.unusedMs(channel), this.leftMs - held));
    if (allowed < this.tryMinMs) return 0;
    this.turns++;
    return allowed;
  }

  private unusedMs(channel: string | undefined): number {
    return Math.max(0, this.shareMs - (this.usedMs.get(channel) ?? 0));
  }

  spend(row: OutboxEntry, allowedMs: number, tookMs: number, answered: boolean): void {
    const channel = channelOf(row);
    // Time past what the row was given is not taken from the other channels.
    this.leftMs -= Math.min(tookMs, allowedMs);
    const used = (this.usedMs.get(channel) ?? 0) + tookMs;
    this.usedMs.set(channel, used);
    if (!answered || used >= this.shareMs) this.done.add(channel);
  }
}

// Puts back a reserved row for which no request was started: it spends no try, waits as long as it did before the
// reservation, and goes behind the other waiting rows. `entry` is the row as it was reserved.
function putBack(
  o: CaseNoticeOutbox,
  entry: OutboxEntry,
  started: string,
  ours: boolean,
  hold: Pick<OutboxEntry, "bridge_held"> = {},
): CaseNoticeOutbox | null {
  const row = o.rows.find((r) => r.id === entry.id && r.attempt_at === started && r.state === "attempting");
  if (row === undefined) return null;
  const { attempt_at: _, ...waiting } = row;
  const { retry_after } = entry;
  const back: OutboxEntry = {
    ...waiting,
    ...(retry_after === undefined ? {} : { retry_after }),
    ...hold,
    state: "pending",
  };
  const rows = requeue([...o.rows.filter((r) => r.id !== entry.id), back], entry);
  return { ...o, rows: ours ? claimMarker(rows, entry) : rows };
}

// Records one try that did not end in acceptance. The notice waits and is tried again, or, past the last try, fails.
function afterTry(r: OutboxEntry, outcome: "send_failed" | "no_reply", atMs: number): OutboxEntry {
  const { attempt_at, retry_after: _, ...row } = r;
  const tries = [...triesOf(r), { at: attempt_at ?? iso(atMs), outcome }].slice(-CASE_NOTICE_TRY_MAX);
  if (tries.length >= CASE_NOTICE_TRY_MAX)
    return { ...row, state: "failed", attempt_at: attempt_at ?? iso(atMs), tries };
  const wait = CASE_NOTICE_RETRY_WAITS_MS[tries.length - 1] ?? 0;
  return { ...row, state: "pending", tries, retry_after: iso(atMs + wait) };
}
const deliveryLane = (r: OutboxEntry) => `${r.case_id}/${r.target?.channel_id ?? "sns"}`;
const orderRows = (a: OutboxEntry, b: OutboxEntry) =>
  compareRef(rowRef(a), rowRef(b)) || Number(a.kind !== "blinded") - Number(b.kind !== "blinded");

const cursorAt = (ms: number): string => `${ulidFloor(ms)}${CURSOR_END}`;
const cursorOf = (o: CaseNoticeOutbox, profile: Ref["profile"]) => {
  const cursor = o.cursors[profile];
  return cursor?.endsWith(CURSOR_END) ? cursor : undefined;
};

interface IntentListing {
  readonly profile: Ref["profile"];
  readonly from: string | undefined;
  /** Whether the listing reached the end, and whether part of it failed. */
  readonly complete: boolean;
  readonly unread: boolean;
  readonly refs: readonly Ref[];
  /** The last run listed: every run up to it is in `refs`, or came before `from`. */
  readonly next: string | undefined;
}

/**
 * Lists one profile's runs with alerts, from its cursor on. Runs past the cursor are listed again by every sweep, for a
 * run that started before them may write its alerts late. The listing goes on over pages that hold a run on record, and
 * stops after a page of new runs only: the next sweep goes on from there.
 */
async function listIntents(
  store: StateStore,
  profile: Ref["profile"],
  floor: number,
  from: string | undefined,
  known: ReadonlySet<string>,
): Promise<IntentListing> {
  const scope = store.withProfile(profile);
  const dir = stateKeys.caseNoticeIntents(scope.scope);
  const refs: Ref[] = [];
  const ended = (complete: boolean, unread: boolean): IntentListing => ({
    profile,
    from,
    complete,
    unread,
    refs,
    next: refs.at(-1)?.run_id ?? from,
  });
  let startAfter = from === undefined ? undefined : stateKeys.caseNoticeIntent(scope.scope, from);
  // The runs on record fill no more pages than this, so a run that is not on record is always reached.
  for (let walked = 0; walked <= OUTBOX_MAX; ) {
    const found = await scope
      .listKeys(dir, {
        keepPartial: true,
        sinceMs: floor,
        maxPages: 1,
        maxKeys: DISCOVERY_PAGE,
        ...(startAfter === undefined ? {} : { startAfter }),
      })
      .catch(() => null);
    if (found === null) return ended(false, true);
    const page = found.keys.flatMap((key): Ref[] => {
      const id = RunId.safeParse(key.slice(dir.length, -5));
      return key.startsWith(dir) && key.endsWith(".json") && id.success ? [{ profile, run_id: id.data }] : [];
    });
    refs.push(...page);
    startAfter = found.keys.at(-1);
    if (found.complete || found.failure !== undefined || startAfter === undefined)
      return ended(found.complete, found.failure !== undefined);
    if (page.length > 0 && !page.some((r) => known.has(refKey(r)))) break;
    walked += found.keys.length;
  }
  return ended(false, false);
}

interface Discovered {
  /** Whether every run up to this one is on record, by this sweep's own listings: only then may its alerts be added. */
  readonly recorded: (ref: Ref) => boolean;
  /** Whether the last sweep left something out for want of room. */
  readonly wasShort: boolean;
  /** Whether every run with alerts is on record: a later one that ended an attack is then among them. */
  readonly whole: boolean;
}

/** Records the runs whose alerts are still to be read. Undefined when this sweep could not record any. */
async function discover(
  store: StateStore,
  floor: number,
  at: number,
  owned: boolean,
  activeRunMs: number | undefined,
  current?: Ref,
): Promise<Discovered | undefined> {
  const before = await readOutbox(store);
  const activeFloor = activeRunMs === undefined ? undefined : at - activeRunMs;
  const active =
    !owned || activeFloor === undefined
      ? []
      : await Promise.all(
          profiles.map(async (profile) => {
            const listing = await store
              .withProfile(profile)
              .listRunsSince(activeFloor)
              .catch(() => null);
            return {
              complete: listing !== null && !listing.truncated,
              refs: (listing?.runs ?? [])
                .filter((r) => r.started && !r.post && !r.died && !r.unrecorded)
                .map((r): Ref => ({ profile, run_id: r.run_id })),
            };
          }),
        );
  const onRecord = new Set(before.value.checked.map(refKey));
  const listing = await Promise.all(
    profiles.map((profile) => listIntents(store, profile, floor, cursorOf(before.value, profile), onRecord)),
  );
  const complete = listing.every((l) => l.complete);
  let discovered: Discovered | undefined;
  await mutate(store, (stored, written) => {
    const o = noteEarlierRefusals(stored, iso(written ?? at));
    discovered = undefined;
    // Another sweep may have moved a cursor on since. What it passed is on record, or was read in full and left.
    if (listing.some((l) => (cursorOf(o, l.profile) ?? "") < (l.from ?? ""))) return null;
    const lists = listing.map((l): IntentListing => {
      const from = cursorOf(o, l.profile);
      if (from === l.from || from === undefined) return l;
      const next = l.next !== undefined && l.next > from ? l.next : from;
      return { ...l, from, next, refs: l.refs.filter((r) => r.run_id > from) };
    });
    const refs = lists.flatMap((l) => l.refs);
    if (current !== undefined && ulidTimeMs(current.run_id) >= floor) refs.push(current);
    const covers = (l: IntentListing, run_id: string) => l.complete || run_id <= (l.next ?? "");
    // Whether the listings reach this far.
    const reached = (run_id: string) => lists.every((l) => covers(l, run_id));
    const checked = new Map(
      o.checked
        .filter((r) => {
          const started = ulidTimeMs(r.run_id);
          // A run past its time leaves once a listing made since shows that it wrote no alerts.
          if (r.started_only && activeFloor !== undefined && started < activeFloor)
            return !lists.some((l) => l.profile === r.profile && covers(l, r.run_id));
          return !r.processed || started >= floor;
        })
        .map((r) => [refKey(r), r]),
    );
    const initial = (r: Ref) => ({ ...r, checked_at: iso(at), processed: false });
    for (const ref of active.flatMap((l) => l.refs)) {
      if (!checked.has(refKey(ref))) checked.set(refKey(ref), { ...initial(ref), started_only: true as const });
    }
    for (const ref of refs) {
      const old = checked.get(refKey(ref));
      if (old === undefined || old.started_only) checked.set(refKey(ref), initial(ref));
    }
    const ownership = owned && active.every((l) => l.complete) && lists.every((l) => !l.unread) ? "exclusive" : "held";
    const closed = new Map(o.closed.map((r) => [r.case_id, r.at]));
    const blindEnded = new Map(o.blind_ended?.map((r) => [r.case_id, r.at]));
    // A try whose outcome was never written may or may not have reached the provider: it is tried again, after the
    // notices that still wait for a first try.
    const unanswered = (r: OutboxEntry) =>
      r.state === "attempting" &&
      r.attempt_at !== undefined &&
      at - Date.parse(r.attempt_at) >= CASE_NOTICE_ACK_GRACE_MS;
    const ended = endedRows(o);
    const needed = neededRows(o);
    const raised = raisedRows(o, at);
    const kept = o.rows.filter((r) => {
      const end = (r.kind === "under_attack" ? closed : blindEnded).get(r.case_id);
      return (
        needed(r) ||
        raised(r) ||
        end === undefined ||
        !ended(r, end) ||
        Date.parse(end) >= floor ||
        Date.parse(r.committed_at) >= floor
      );
    });
    const rows = [
      ...kept.filter((r) => !unanswered(r)),
      ...kept.filter(unanswered).map((r) => afterTry(r, "no_reply", at)),
    ];
    const known = new Set(o.checked.map(refKey));
    const held = [...checked.values()].filter((r) => known.has(refKey(r)));
    // Oldest first, so the run that others wait for is the next to find room.
    const found = [...checked.values()].filter((r) => !known.has(refKey(r))).sort(compareRef);
    const place = new Map(found.map((r, i) => [refKey(r), i]));
    // Where a profile's next listing starts when only the first `n` of `found` are added: past all that this one covered
    // and found settled, and before the first run left out.
    const cursorPast = (l: IntentListing, n: number): string | undefined => {
      if (!l.complete && l.next === undefined) return l.from;
      const out = l.refs.find((r) => (place.get(refKey(r)) ?? -1) >= n);
      const ends = [out?.run_id, l.complete ? undefined : l.next].flatMap((id) =>
        id === undefined ? [] : [ulidTimeMs(id)],
      );
      const cursor = cursorAt(Math.ceil(Math.min(at - RUN_SETTLED_MS, ...ends)) - 1);
      return l.from !== undefined && l.from > cursor ? l.from : cursor;
    };
    const room = CASE_OUTBOX_MAX_BYTES - outboxBytes({ ...o, rows, checked: held });
    const read = held
      .filter((r) => r.processed)
      .sort(compareRef)
      .map((r) => ({ ref: r, key: refKey(r), bytes: JSON.stringify(r).length }));
    // The runs read in full that leave so that the first `n` of `found` fit, oldest first; null when these do not fit.
    // Only runs that the cursors then pass may leave, for no later listing brings those back.
    const leavingFor = (n: number): Set<string> | null => {
      const last = found[n - 1];
      const most = OUTBOX_MAX - (last === undefined || reached(last.run_id) ? 0 : RUNS_RESERVED);
      let places = most - held.length - n;
      let bytes = room - n * CHECKED_BYTES;
      const leaving = new Set<string>();
      if (n === 0 || (places >= 0 && bytes >= 0)) return leaving;
      const cursors = new Map(lists.map((l) => [l.profile, cursorPast(l, n)]));
      for (const r of read) {
        if (places >= RUNS_RESERVED && bytes >= 0) break;
        if (r.ref.run_id > (cursors.get(r.ref.profile) ?? "")) continue;
        leaving.add(r.key);
        places++;
        bytes += r.bytes;
      }
      return places >= 0 && bytes >= 0 ? leaving : null;
    };
    let fits = Math.min(found.length, OUTBOX_MAX - held.length + read.length);
    let leaving = leavingFor(fits);
    while (leaving === null) leaving = leavingFor(--fits);
    const gone = leaving;
    // The runs that did not fit are the newest. A later sweep lists them again. Until then only the runs before them add
    // their cases, for one of those may come before any other; the alerts already queued still go.
    const refused = found[fits];
    const wasShort = o.catalogued === false;
    discovered = {
      recorded: (ref) => reached(ref.run_id) && (refused === undefined || compareRef(ref, refused) < 0),
      wasShort,
      whole: complete && refused === undefined,
    };
    // A sweep that may add nothing leaves standing what the last one found missing.
    const short = refused !== undefined || (ownership === "held" && wasShort);
    const partial = !complete || short || (ownership === "held" && o.discovery === "partial");
    return {
      ...o,
      ownership,
      discovery: partial ? "partial" : "complete",
      // Absent while there is more to list: false is only for want of room.
      catalogued: short ? false : complete || undefined,
      // Advance the cursor in the same CAS that records every ref it passes.
      cursors: Object.fromEntries(lists.map((l) => [l.profile, cursorPast(l, fits)])),
      checked: [...held.filter((r) => !gone.has(refKey(r))), ...found.slice(0, fits)],
      rows,
    };
  });
  return discovered;
}

// Reserve the predecessor's deduplication key before making any external request. Both legacy profiles read the full
// ledger. This is a rollback bridge after the old writers drain. Only ended episodes leave the ledger: past `floor` by
// age, and oldest first when this write would not fit. A page and its close leave together, for a page without its close
// reads as an attack still open. An open page, a pair of which the log ledger holds either part, and the entry's own key
// never leave.
// `marker.ours` ends true when this call added the entry's marker, or may have: a write with an unknown outcome counts.
async function projectLegacy(
  store: StateStore,
  outbox: CaseNoticeOutbox,
  floor: number,
  entry?: OutboxEntry,
  marker: { ours: boolean } = { ours: false },
) {
  const key = stateKeys.caseNotices(store.scope);
  const logStore = store.withProfile("log");
  const ends = new Map(outbox.closed.map((c) => [c.case_id, c.at]));
  const blindEnds = new Map(outbox.blind_ended?.map((c) => [c.case_id, c.at]));
  for (let attempt = 0; attempt < 8; attempt++) {
    const [full, log] = await Promise.all([
      readStoredVersion(
        () => store.getBytesWithEtag(key, CASE_OUTBOX_MAX_BYTES),
        ({ bytes }) => CaseNoticeLedger.parse(parse(bytes)).sent,
      ),
      logStore.getBytes(stateKeys.caseNotices(logStore.scope), CASE_OUTBOX_MAX_BYTES),
    ]);
    const sent = full.value ?? [];
    const other = log === null ? [] : CaseNoticeLedger.parse(parse(log)).sent;
    const entries = new Map(sent.map((e) => [e.key, e]));
    let adds = false;
    let ownKey: string | undefined;
    if (entry !== undefined) {
      // The legacy sender compares onset literally. A reopened episode can be observed with an onset before its close.
      const since =
        entry.kind === "under_attack" && entry.boundary !== undefined && entry.since <= entry.boundary
          ? iso(Date.parse(entry.boundary) + 1)
          : entry.since;
      const own = caseNoticeKey({ ...entry, since });
      adds = !entries.has(own) && !other.some((e) => e.key === own);
      entries.set(own, { key: own, since });
      ownKey = own;
    }
    for (const page of [...entries.values(), ...other]) {
      const [caseId, kind, since] = page.key.split("|");
      if (caseId === undefined || kind !== "under_attack" || since === undefined || (ends.get(caseId) ?? "") < since)
        continue;
      const closed = `${caseId}|closed|${since}`;
      entries.set(closed, { key: closed, since: page.since });
    }
    const foreign = new Set(other.map((e) => e.key));
    const ended = [...entries.keys()]
      .flatMap((pageKey) => {
        const [caseId, kind, since] = pageKey.split("|");
        if (caseId === undefined || since === undefined || pageKey === ownKey || foreign.has(pageKey)) return [];
        const end = (kind === "blinded" ? blindEnds : ends).get(caseId) ?? "";
        if (kind === "blinded") return end >= since ? [{ keys: [pageKey], last: end, covered: true }] : [];
        const close = `${caseId}|closed|${since}`;
        if (kind !== "under_attack" || !entries.has(close) || foreign.has(close)) return [];
        // Without a closing time in the outbox, only age proves that nothing will ask for the page again.
        return [{ keys: [pageKey, close], last: end > since ? end : since, covered: end >= since }];
      })
      .sort((a, b) => a.last.localeCompare(b.last));
    for (const { keys, last, covered } of ended)
      if (Date.parse(last) < floor || (covered && entries.size > CASE_NOTICE_KEEP))
        for (const k of keys) entries.delete(k);
    // One entry can leave as another arrives, so the count alone does not show a change.
    if (entries.size === sent.length && sent.every((e) => entries.has(e.key))) return;
    // On capacity failure, keep the notice pending. There must be room for its rollback marker before dispatch.
    if (entries.size > CASE_NOTICE_KEEP) throw new Error("Legacy notice ledger is full");
    const bytes = objectBytes(JSON.stringify(CaseNoticeLedger.parse({ v: 1, sent: [...entries.values()] })));
    const before = marker.ours;
    marker.ours ||= adds;
    try {
      await store.putBytesConditional(key, bytes, "application/json", storedCondition(full.etag));
      return;
    } catch (e) {
      // A request the client repeated can be refused because its first copy landed: the ledger then holds our bytes.
      const readback = await store.getBytes(key, CASE_OUTBOX_MAX_BYTES).catch(() => null);
      if (readback !== null && Buffer.from(readback).equals(Buffer.from(bytes))) return;
      if (!isStateError(e, "STATE_PRECONDITION_FAILED")) throw e;
      marker.ours = before;
    }
  }
  throw new Error("Legacy notice ledger remained contended");
}

function unresolvedEarlier(o: CaseNoticeOutbox, row: OutboxEntry) {
  const emailed = (caseOfRun: string) => o.rows.some((r) => r.target === undefined && emailedCase(r) === caseOfRun);
  return o.checked.some((r) => !r.processed && compareRef(r, rowRef(row)) < 0 && holdsCase(r, row.case_id, emailed));
}

/**
 * Makes room in the record before a sweep adds to it. `onShed` hears of the waiting alerts that left as soon as the
 * write is known to have landed, or may have: whatever fails later in the sweep, a dropped alert is never unsaid.
 */
async function compact(
  store: StateStore,
  legacy: ReadonlySet<string>,
  floor: number,
  at: number,
  onShed: ((count: number) => void) | undefined,
): Promise<void> {
  // The waiting alerts that writes tried to drop. One seen again on a later read did not leave.
  const dropped = new Set<string>();
  const seen = (o: CaseNoticeOutbox) => {
    for (const r of o.rows) dropped.delete(r.id);
  };
  try {
    await mutate(store, (o, written) => {
      seen(o);
      const dated = noteEarlierRefusals(o, iso(written ?? at));
      const next = boundScopes(compactOutbox(dated, legacy, floor, at) ?? dated);
      const kept = new Set(next.rows.map((r) => r.id));
      for (const r of o.rows) if (isPending(r) && !kept.has(r.id)) dropped.add(r.id);
      return next === o ? null : next;
    });
  } catch (e) {
    const after = dropped.size === 0 ? null : await readOutbox(store).catch(() => null);
    if (after !== null) seen(after.value);
    throw e;
  } finally {
    if (dropped.size > 0) onShed?.(dropped.size);
  }
}

export class CaseNoticeWriterUnproved extends Error {}

export async function sweepCaseNotices(input: {
  store: StateStore;
  ledger: ReadLedger;
  now: () => number;
  mail: MailSendDeps;
  slack?: CaseSlack;
  owned?: boolean;
  stillOwned?: () => Promise<boolean>;
  activeRunMs?: number;
  current?: Ref;
  /** Take only notices whose one try failed at or after this instant, and do not wait for their `retry_after`. */
  retryFailedSince?: number;
  /** The instant (epoch ms, by `now`) past which nothing is sent. A try near it gets only the time that is left. */
  until?: number;
  /** Aborted, nothing more is sent and a request in flight ends. `mail` must end its own publish on the same signal. */
  signal?: AbortSignal;
  /** How many alerts that waited on a channel were dropped to make room for emails, as soon as they are gone. */
  onShed?: (count: number) => void;
  /** An alert's first try failed, as soon as that is on record: whatever fails later in the sweep, it still counts. */
  onFailedFirst?: () => void;
}): Promise<void> {
  const { ledger, now, mail, slack, signal } = input;
  const store = input.store.withProfile("full");
  const at = now();
  const owned = input.owned === true;
  const floor = at - RETENTION_MS;
  const timeLeft = () => (input.until === undefined ? null : input.until - now());
  const outOfTime = () => signal?.aborted === true || (timeLeft() ?? Number.POSITIVE_INFINITY) < TRY_MIN_MS;
  if (owned) {
    // Before anything is added, so a record at its limit cannot stop its own pruning. An unread ledger throws below.
    const held = await legacyHistory(store).catch(() => null);
    if (held !== null) await compact(store, held, floor, at, input.onShed);
  }
  const discovered = await discover(store, floor, at, owned, input.activeRunMs, input.current);
  if (!owned || signal?.aborted) return;
  const legacy = await legacyHistory(store);
  const inspections = new Map<string, Promise<Inspection>>();
  const inspect = (ref: Ref) => {
    const key = refKey(ref);
    const inspection = inspections.get(key) ?? inspectIntent(store, ledger, ref).catch((): Inspection => ({}));
    inspections.set(key, inspection);
    return inspection;
  };
  const backlog = (await readOutbox(store)).value.checked.filter((r) => !r.processed);
  const fresh = backlog.filter((r) => r.inspected !== true);
  const retry = backlog.filter((r) => r.inspected === true);
  const firstReads = VERIFY_MAX / 2;
  const waiting = [...fresh.slice(0, firstReads), ...retry, ...fresh.slice(firstReads)].slice(0, VERIFY_MAX);
  const verified = await Promise.all(waiting.map(async (ref) => ({ ref, inspection: await inspect(ref) })));
  // Whether a run after `ref` ended the episode of this email, or may have: it is not read in full yet, and no earlier
  // sweep tried to. A run that stays unreadable stops holding the channels at the second sweep.
  const seen = new Set([
    ...retry.map(refKey),
    ...verified.filter((v) => v.inspection.proof !== undefined || v.inspection.rejected).map((v) => refKey(v.ref)),
  ]);
  const endedAfter = (o: CaseNoticeOutbox, ref: Ref) => (email: OutboxEntry) =>
    discovered?.whole !== true ||
    o.checked.some((r) => !r.processed && !r.started_only && !seen.has(refKey(r)) && compareRef(r, ref) > 0) ||
    verified.some((v) => {
      const index = compareRef(v.ref, ref) > 0 ? v.inspection.proof?.index : undefined;
      const entry = index?.cases.find((c) => c.case_id === email.case_id);
      if (index === undefined || entry === undefined) return false;
      // A later run that carries the closure this episode began after ends nothing.
      if (entry.status === "closed")
        return !carriesBoundary(entry, email) && (closedOn(entry) ?? index.at) > (email.boundary ?? "");
      return email.kind === "blinded" && entry.phase !== "blind" && isOver(email, index.at);
    });
  // Publish the verified scope of each gap before applying later refs. Requeue read attempts in the same CAS.
  await mutate(store, (o) => {
    if (o.ownership !== "exclusive") return null;
    const remaining = new Map(o.checked.map((r) => [refKey(r), r]));
    for (const { ref, inspection } of verified) {
      const key = refKey(ref);
      const old = remaining.get(key);
      if (old === undefined || old.processed) continue;
      remaining.delete(key);
      remaining.set(key, {
        ...old,
        checked_at: iso(at),
        processed: inspection.rejected === true,
        inspected: true,
        ...(inspection.affected === undefined ? {} : { affected: inspection.affected }),
      });
    }
    let next: CaseNoticeOutbox = { ...o, checked: [...remaining.values()] };
    for (const { ref, inspection } of verified.sort((a, b) => compareRef(a.ref, b.ref))) {
      if (discovered?.recorded(ref) !== true) continue;
      const known = next.checked.find((r) => refKey(r) === refKey(ref));
      if (known === undefined || known.processed || inspection.proof === undefined) continue;
      const add = (base: CaseNoticeOutbox, proof: Proof) =>
        applyIntent(base, proof, legacy, slack, known, endedAfter(base, ref));
      const first = add(next, inspection.proof);
      const roomier = first.wanted === 0 ? null : compactOutbox(next, legacy, floor, at, first.wanted);
      next = roomier === null ? first.next : add(roomier, inspection.proof).next;
    }
    // Last, so every run read here holds the cases it named while the others were added.
    next = boundScopes(next);
    // An alert left out before may belong to a run not read in this sweep: it still waits for room.
    return discovered?.wasShort && awaitsRoom(next, at) ? { ...next, discovery: "partial", catalogued: false } : next;
  });
  const outbox = (await readOutbox(store)).value;
  if (outbox.ownership !== "exclusive") return;
  const { retryFailedSince } = input;
  const isDue = (row: OutboxEntry) => {
    if (retryFailedSince === undefined) return row.retry_after === undefined || Date.parse(row.retry_after) <= at;
    const [first, ...more] = triesOf(row);
    return first !== undefined && more.length === 0 && Date.parse(first.at) >= retryFailedSince;
  };
  const heads = new Map<string, OutboxEntry>();
  for (const row of outbox.rows) {
    if (!isPending(row)) continue;
    const first = heads.get(deliveryLane(row));
    if (first === undefined || orderRows(row, first) < 0) heads.set(deliveryLane(row), row);
  }
  const due = outbox.rows.filter((row) => {
    const head = heads.get(deliveryLane(row));
    return (
      row.state === "pending" &&
      head?.state === "pending" &&
      orderRows(row, head) === 0 &&
      isDue(row) &&
      !unresolvedEarlier(outbox, row) &&
      (row.target === undefined ? mail.publish !== null : slackReady(slack, row.target))
    );
  });
  // Email goes first, with a limit of its own: no Slack backlog can hold it.
  const emails = due.filter((row) => row.target === undefined).slice(0, CASE_NOTICE_MAX);
  const slackTurns = new SlackTurns(
    due.filter((row) => row.target !== undefined),
    slack?.budgetMs ?? 0,
  );
  let bridgeError: unknown;
  for (const entry of [...emails, ...slackTurns.rows]) {
    if (outOfTime()) break;
    const slackMs = entry.target === undefined ? 0 : slackTurns.take(entry);
    if (entry.target !== undefined && slackMs <= 0) continue;
    const { proof } = await inspect(rowRef(entry));
    const candidate = proof?.intent.candidates.find((c) => caseNoticeKey(c) === caseNoticeKey(entry));
    const draft =
      candidate === undefined
        ? null
        : {
            ...nameAffected(candidate.draft),
            lines: [...candidate.draft.lines, CASE_WORDS.noticeId(caseNoticeReference(noticeOf(entry)))],
          };
    // A notice already tried, or already put back, keeps saying that its marker is ours.
    const marker = { ours: noticeClaimed(outbox, entry) };
    const dispatch =
      !marker.ours && legacySuppresses(legacy, entry, entry.boundary)
        ? "legacy"
        : draft === null
          ? null
          : transportFor(entry, draft, mail, slack, now, signal);
    if (draft === null || dispatch === null) {
      await mutate(store, (o) => {
        const row = o.rows.find((r) => r.id === entry.id && r.state === "pending");
        if (row === undefined) return null;
        const { proof_unread: _, ...readable } = row;
        return {
          ...o,
          rows: [...o.rows.filter((r) => r.id !== row.id), draft === null ? { ...row, proof_unread: true } : readable],
        };
      });
      continue;
    }
    const started = iso(now());
    let reserved = entry;
    const won = await mutate(store, (o) => {
      const live = o.rows.find((r) => r.id === entry.id && r.state === "pending");
      // An earlier turn of this sweep may have written the notice's marker, so the live rows say whose it is.
      marker.ours = noticeClaimed(o, entry);
      if (
        (dispatch === "legacy" && marker.ours) ||
        o.ownership !== "exclusive" ||
        unresolvedEarlier(o, entry) ||
        live === undefined ||
        turnOf(live) !== turnOf(entry) ||
        o.rows.some((r) => isPending(r) && deliveryLane(r) === deliveryLane(entry) && orderRows(r, entry) < 0)
      )
        return null;
      reserved = live;
      // A refusal is not a try, so the notice's other destinations keep the evidence that the marker is ours.
      const rows = typeof dispatch === "string" && marker.ours ? claimMarker(o.rows, entry) : o.rows;
      return {
        ...(typeof dispatch === "string" ? noteRefused(o, entry, dispatch, started, marker.ours) : o),
        rows: rows.map((r) => {
          if (r.id !== entry.id) return r;
          const { proof_unread: _, bridge_held: _bridge, retry_after: _wait, withheld_reason: _ours, ...row } = r;
          return typeof dispatch === "string"
            ? { ...row, state: "withheld", withheld_reason: dispatch }
            : { ...row, state: "attempting", attempt_at: started };
        }),
      };
    });
    if (!won || typeof dispatch === "string") continue;
    try {
      const boundary = (await readOutbox(store)).value;
      if (boundary.ownership !== "exclusive") throw new Error("Case notice writer ownership is held");
      await projectLegacy(store, boundary, floor, entry, marker);
    } catch (e) {
      // No request was started. Requeue fairly and keep the compatibility hold visible to the operator.
      await mutate(store, (o) => putBack(o, reserved, started, marker.ours, { bridge_held: true }));
      bridgeError ??= e;
      continue;
    }
    // The last proof before the request. A proof that fails or cannot be read starts no request and settles nothing: the
    // notice waits, and the next sweep that proves ownership sends it.
    const stillOwned = await (async () =>
      (input.stillOwned === undefined || (await input.stillOwned())) &&
      (await readOutbox(store)).value.ownership === "exclusive")().catch(() => false);
    if (!stillOwned) {
      bridgeError ??= new CaseNoticeWriterUnproved("Case notice writer ownership unproved");
      await mutate(store, (o) => {
        const back = putBack(o, reserved, started, marker.ours);
        return back === null ? null : { ...back, ownership: "held" };
      });
      continue;
    }
    const sending = now();
    const left = timeLeft();
    const outcome = outOfTime()
      ? ("not_attempted" as const)
      : await within(dispatch(Math.min(slackMs, left ?? slackMs)), left, signal).catch(() => "send_failed" as const);
    if (entry.target !== undefined)
      slackTurns.spend(
        entry,
        slackMs,
        Math.max(0, now() - sending),
        outcome !== "send_failed" && outcome !== "not_attempted",
      );
    if (outcome === "not_attempted") {
      await mutate(store, (o) => putBack(o, reserved, started, marker.ours));
      continue;
    }
    const ack = iso(now());
    const refused = outcome === "delivery_gate" || outcome === "target";
    let failedFirst = false;
    await mutate(store, (o) => {
      let settled = false;
      const rows = (refused && marker.ours ? claimMarker(o.rows, entry) : o.rows).map((r): OutboxEntry => {
        if (r.id !== entry.id || r.attempt_at !== started || r.state !== "attempting") return r;
        const taken = [...triesOf(r), { at: started, outcome: "provider_accepted" as const }];
        const tries = taken.slice(-CASE_NOTICE_TRY_MAX);
        if (outcome === "provider_accepted") return { ...r, state: outcome, acknowledged_at: ack, tries };
        if (outcome === "send_failed") return afterTry(r, outcome, Date.parse(ack));
        const { attempt_at: _, ...row } = r;
        settled = true;
        return outcome === "fixed_accepted"
          ? { ...row, state: "withheld", withheld_reason: "delivery_gate", tries }
          : { ...row, state: "withheld", withheld_reason: outcome };
      });
      // Read from the row, so a write that landed although it was reported as refused counts too.
      const [first, ...more] = rows.find((r) => r.id === entry.id)?.tries ?? [];
      failedFirst = first?.at === started && first.outcome === "send_failed" && more.length === 0;
      const noted = settled && refused ? noteRefused(o, entry, outcome, ack, marker.ours) : o;
      return { ...noted, rows: requeue(rows, entry) };
    });
    if (failedFirst) input.onFailedFirst?.();
  }
  if (bridgeError !== undefined) throw bridgeError;
  if (outOfTime()) return;
  // A close must also reach the rollback ledger when no new notice was due.
  const latest = (await readOutbox(store)).value;
  if (latest.ownership === "exclusive" && latest.closed.length + (latest.blind_ended?.length ?? 0) !== 0)
    await projectLegacy(store, latest, floor);
}

const isSigned = (slack: CaseSlack, { channel_id, fp }: Target) =>
  slack.signed?.some((s) => s.channel_id === channel_id && s.fp === fp) === true;
const stagedFor = (slack: CaseSlack, { channel_id, fp }: Target) =>
  slack.staged.find((s) => s.channel_id === channel_id && slackWebhookFingerprint(s.url) === fp);
const hookFor = (slack: CaseSlack, { channel_id, fp }: Target) =>
  slack.hooks?.targets.find((t) => t.target_id === channel_id && slackWebhookFingerprint(t.url) === fp);
// Whether a turn can settle the row. A signed channel whose address is not staged yet waits without using one.
const slackReady = (slack: CaseSlack | undefined, target: Target): boolean =>
  slack?.signed != null &&
  (!isSigned(slack, target) || (stagedFor(slack, target) ?? hookFor(slack, target)) !== undefined);

// `fixed_accepted`: the check held back the details, and the provider took the fixed alert in their place.
type Dispatched = "provider_accepted" | "fixed_accepted" | "send_failed" | "delivery_gate" | "target" | "not_attempted";
type Dispatch = (slackMs: number) => Promise<Dispatched>;

// What goes out when the safety check refuses an alert's own text: the state, the account's last four digits, where to
// read the case, which install reported it, the Notice ID. When the check refuses this too, an email still has the words
// that name no case (slackWithheldDraft).
function caseWithheldDraft(entry: OutboxEntry, { subject, lines }: MailDraft): MailDraft {
  const path = casePath(entry.case_id);
  const account = namedAccount(subject);
  return {
    subject: `${CASE_WORDS.heldBackSubject}${account === null ? "" : ` (account ending ${account})`}`,
    lines: [
      ...wrapWords(CASE_WORDS.heldBack(entry.kind)),
      ...(path === null ? [] : [CASE_WORDS.casePage(path)]),
      ...lines.filter(isReporterLine),
      CASE_WORDS.noticeId(caseNoticeReference(noticeOf(entry))),
    ],
  };
}

// What one try by chat webhook did. A withheld alert is settled once its fixed text landed or was itself refused; a
// fixed text that did not land is tried again like any other.
function outcomeOf(st: DeliveryStatement): Dispatched {
  if (st.outcome === "delivered") return "provider_accepted";
  if (st.reason === "withheld") return st.attempts > 0 ? "fixed_accepted" : "delivery_gate";
  if (st.attempts > 0) return "send_failed";
  // Only a refused address is final. Out of time, or no route found yet, says nothing about the channel.
  return st.outcome === "refused" ? "target" : "not_attempted";
}

function transportFor(
  entry: OutboxEntry,
  draft: MailDraft,
  mail: MailSendDeps,
  slack: CaseSlack | undefined,
  now: () => number,
  signal: AbortSignal | undefined,
): Dispatch | "delivery_gate" | "target" | null {
  if (entry.target === undefined) {
    const publish = mail.publish;
    if (publish === null) return null;
    const gated = mail.gate(mail.frame(draft), "notice");
    if (!gated.ok) {
      const code = (gated.codes[0] ?? "").split(" ", 1)[0] ?? "";
      const fixed = [caseWithheldDraft(entry, draft), slackWithheldDraft("notice", code)]
        .map((d) => mail.gate(mail.frame(d), "notice"))
        .find((g) => g.ok);
      if (fixed?.ok !== true) return "delivery_gate";
      return async () => {
        await publish(fixed.mail.subject, mailText(fixed.mail));
        return "fixed_accepted";
      };
    }
    return async () => {
      await publish(gated.mail.subject, mailText(gated.mail));
      return "provider_accepted";
    };
  }
  if (slack?.signed == null) return null;
  if (!isSigned(slack, entry.target)) return "target";
  const { hooks } = slack;
  const hook = hookFor(slack, entry.target);
  if (hooks !== undefined && hook !== undefined)
    return async (ms) =>
      outcomeOf(await hooks.send(hook, entry, draft, caseWithheldDraft(entry, draft), now() + ms, signal));
  const target = stagedFor(slack, entry.target);
  if (target === undefined) return null;
  return async (slackMs) => {
    const deadline = now() + slackMs;
    const result = await sendSlackWebhook(target, draft, "notice", {
      ...slack.deps,
      now,
      deadline,
      ...(signal === undefined ? {} : { signal }),
      singleAttempt: true,
      withheldDraft: () => caseWithheldDraft(entry, draft),
    });
    slack.record?.(result);
    return outcomeOf(result);
  };
}
