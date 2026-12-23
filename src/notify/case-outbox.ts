import type { CaseResponseFacts } from "../console/model/case-response.js";
import { CaseIndex } from "../model/case-index.js";
import { RunId, sha256Hex, stateKeys } from "../model/index.js";
import type { CaseRecord, CasesResult } from "../run/steps/common.js";
import { isStateError } from "../state/errors.js";
import { type Ledger, ulidTimeMs } from "../state/ledger.js";
import { verifyRc } from "../state/rc.js";
import type { ListedObject } from "../state/s3.js";
import { objectBytes, type StateStore } from "../state/s3.js";
import { storedCondition } from "../state/stored-merge.js";
import { readStoredVersion } from "../state/stored-version.js";
import { type MailDraft, mailText } from "../witness/courier/mail.js";
import type { MailSendDeps } from "../witness/courier/run.js";
import {
  CASE_NOTICE_KEEP,
  CASE_NOTICE_KEEP_DAYS,
  CASE_NOTICE_MAX,
  CaseNoticeLedger,
  caseNoticeDraft,
  caseNoticeFacts,
  caseNoticeKey,
  sentSetOf,
} from "./case-notice.js";
import {
  CASE_NOTICE_ACK_GRACE_MS,
  CASE_NOTICE_RETRY_WAITS_MS,
  CASE_NOTICE_TRY_MAX,
  CASE_OUTBOX_MAX_BYTES,
  CaseNoticeIntent,
  CaseNoticeOutbox,
  caseNoticeReference,
  OUTBOX_MAX,
  type OutboxEntry,
} from "./case-outbox-shapes.js";
import {
  type SlackSendDeps,
  type SlackWebhookTarget,
  sendSlackWebhook,
  slackWebhookFingerprint,
} from "./slack-webhook.js";

const MAX_INTENT_BYTES = 1024 * 1024;
const MAX_INDEX_BYTES = 4 * 1024 * 1024;
const RETENTION_MS = CASE_NOTICE_KEEP_DAYS * 86_400_000;
const VERIFY_MAX = 8;
const iso = (ms: number) => new Date(ms).toISOString();
const parse = (b: Uint8Array) => JSON.parse(Buffer.from(b).toString("utf8")) as unknown;
const profiles = ["full", "log"] as const;

export function caseNoticeIntentOf(
  instance_id: CaseNoticeIntent["instance_id"],
  profile: CaseNoticeIntent["profile"],
  report_hash: string,
  index: CaseIndex,
  index_sha256: string,
  result: CasesResult,
  responseFor: (record: CaseRecord) => CaseResponseFacts,
): CaseNoticeIntent {
  const byId = new Map(index.cases.map((e) => [e.case_id, e]));
  const decisions = new Map(result.cases.map((r) => [r.case.case_id, r]));
  const candidates = result.notices.flatMap((n) => {
    const e = byId.get(n.case_id);
    const r = decisions.get(n.case_id);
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
        draft: caseNoticeDraft(caseNoticeFacts(r, n, responseFor(r))),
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

type Ref = Pick<CaseNoticeIntent, "profile" | "run_id">;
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
  const { etag, value } = await readStoredVersion(
    () => store.getBytesWithEtag(key, CASE_OUTBOX_MAX_BYTES),
    ({ bytes }) => CaseNoticeOutbox.parse(parse(bytes)),
  );
  return {
    etag,
    value: value ?? { v: 1 as const, rows: [], checked: [], closed: [], discovery: "complete" as const, cursors: {} },
  };
}

// All profiles compete on the same instance-scoped ETag. A failed CAS never authorizes a send.
async function mutate(store: StateStore, update: (o: CaseNoticeOutbox) => CaseNoticeOutbox | null): Promise<boolean> {
  for (let attempt = 0; attempt < 8; attempt++) {
    const before = await readOutbox(store);
    const after = update(before.value);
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

const refKey = (r: Ref) => `${r.profile}/${r.run_id}`;
const compareRef = (a: Ref, b: Ref) => a.run_id.localeCompare(b.run_id) || a.profile.localeCompare(b.profile);
const episodeId = (instance: string, caseId: string, kind: OutboxEntry["kind"], boundary: string | undefined) =>
  sha256Hex(`warden-case-episode-v1\0${instance}\0${caseId}\0${kind}\0${boundary ?? ""}`);

type Target = NonNullable<OutboxEntry["target"]>;
interface CaseSlack {
  // Null means the effective signed channel set could not be read.
  readonly signed: readonly Target[] | null;
  readonly staged: readonly SlackWebhookTarget[];
  readonly deps: SlackSendDeps;
  readonly record?: (statement: Awaited<ReturnType<typeof sendSlackWebhook>>) => void;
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

function endsAt(map: Map<string, string>, caseId: string, at: string) {
  if ((map.get(caseId) ?? "") < at) map.set(caseId, at);
}

function applyIntent(
  base: CaseNoticeOutbox,
  { intent, index, committed_at }: Proof,
  legacy: ReadonlySet<string>,
  slack: CaseSlack | undefined,
  known: CaseNoticeOutbox["checked"][number],
): CaseNoticeOutbox {
  const earlier = base.checked.filter((r) => !r.processed && compareRef(r, intent) < 0);
  const applied = new Set(known.applied);
  const closed = new Map(base.closed.map((c) => [c.case_id, c.at]));
  const blindEnded = new Map(base.blind_ended?.map((c) => [c.case_id, c.at]));
  const rows = [...base.rows];
  for (const entry of index.cases) {
    const id = entry.case_id;
    if (
      applied.has(id) ||
      earlier.some((r) => r.affected === undefined || (r.affected.includes(id) && !r.applied?.includes(id)))
    )
      continue;
    if (entry.status === "closed") endsAt(closed, id, entry.updated_at);
    // A carried closure keeps its original time. A readable non-blind observation ends an existing blind episode.
    if (entry.status === "closed") endsAt(blindEnded, id, entry.updated_at);
    else if (entry.phase !== "blind") {
      const lastEnd = blindEnded.get(id) ?? "";
      if (
        rows.some(
          (r) => r.case_id === id && r.kind === "blinded" && r.detected_at > lastEnd && r.detected_at <= index.at,
        )
      )
        endsAt(blindEnded, id, index.at);
    }
    const additions: OutboxEntry[] = [];
    let ready = true;
    for (const c of intent.candidates.filter((x) => x.case_id === id)) {
      const boundary = (c.kind === "under_attack" ? closed : blindEnded).get(id);
      if (boundary !== undefined && boundary > index.at) continue;
      const episode = episodeId(intent.instance_id, id, c.kind, boundary);
      const prior = rows.find(
        (r) =>
          r.target === undefined &&
          r.case_id === id &&
          r.kind === c.kind &&
          (r.episode === episode || (r.episode === undefined && r.detected_at > (boundary ?? ""))),
      );
      if (prior !== undefined && refKey(rowRef(prior)) !== refKey(intent)) continue;
      if (prior === undefined && legacySuppresses(legacy, c, boundary)) continue;
      if (additions.some((r) => r.episode === episode)) continue;
      if (slack?.signed === null) ready = false;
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
      if (prior === undefined) additions.push(notice);
      for (const target of slack?.signed ?? []) {
        const notice_id = prior?.id ?? episode;
        const targetId = sha256Hex(`${notice_id}\0slack\0${target.channel_id}\0${target.fp}`);
        if (!rows.some((r) => r.id === targetId)) additions.push({ ...notice, notice_id, id: targetId, target });
      }
    }
    if (rows.length + additions.length > OUTBOX_MAX || closed.size > OUTBOX_MAX || blindEnded.size > OUTBOX_MAX)
      return { ...base, discovery: "partial" };
    rows.push(...additions);
    if (ready) applied.add(id);
  }
  const processed = index.cases.every((entry) => applied.has(entry.case_id));
  const checked = base.checked.map((r) =>
    refKey(r) !== refKey(intent)
      ? r
      : {
          profile: r.profile,
          run_id: r.run_id,
          checked_at: r.checked_at,
          processed,
          ...(!processed && { affected: index.cases.map((c) => c.case_id), applied: [...applied] }),
        },
  );
  return {
    ...base,
    rows,
    checked,
    closed: [...closed].map(([case_id, at]) => ({ case_id, at })),
    blind_ended: [...blindEnded].map(([case_id, at]) => ({ case_id, at })),
  };
}

const DISCOVERY_PAGE = 128;
const isPending = (r: OutboxEntry) => r.state === "pending" || r.state === "attempting";
const triesOf = (r: OutboxEntry) => r.tries ?? [];

// Records one try that did not end in acceptance. The notice waits and is tried again, or, past the last try, fails.
function afterTry(r: OutboxEntry, outcome: "send_failed" | "no_reply", atMs: number): OutboxEntry {
  const { attempt_at, retry_after: _, ...row } = r;
  const tries = [...triesOf(r), { at: attempt_at ?? iso(atMs), outcome }].slice(-CASE_NOTICE_TRY_MAX);
  if (tries.length >= CASE_NOTICE_TRY_MAX)
    return { ...row, state: "failed", attempt_at: attempt_at ?? iso(atMs), tries };
  const wait = CASE_NOTICE_RETRY_WAITS_MS[tries.length - 1] ?? 0;
  return { ...row, state: "pending", tries, retry_after: iso(atMs + wait) };
}
const rowRef = (r: OutboxEntry): Ref => ({ profile: r.source_profile, run_id: r.source_run_id });
const deliveryLane = (r: OutboxEntry) => `${r.case_id}/${r.target?.channel_id ?? "sns"}`;
const orderRows = (a: OutboxEntry, b: OutboxEntry) =>
  compareRef(rowRef(a), rowRef(b)) || Number(a.kind !== "blinded") - Number(b.kind !== "blinded");

async function discover(
  store: StateStore,
  floor: number,
  at: number,
  owned: boolean,
  activeRunMs: number | undefined,
  current?: Ref,
) {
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
  const cursorOf = (o: CaseNoticeOutbox, profile: Ref["profile"]) =>
    o.catalogued === undefined ? undefined : o.cursors[profile];
  const listing = await Promise.all(
    profiles.map(async (profile) => {
      const scope = store.withProfile(profile);
      const dir = stateKeys.caseNoticeIntents(scope.scope);
      const from = cursorOf(before.value, profile);
      const found = await scope
        .listKeys(dir, {
          keepPartial: true,
          sinceMs: floor,
          maxPages: 1,
          maxKeys: DISCOVERY_PAGE,
          ...(from === undefined ? {} : { startAfter: stateKeys.caseNoticeIntent(scope.scope, from) }),
        })
        .catch(() => null);
      if (found === null) return { profile, from, complete: false, unread: true, refs: [], next: from };
      const refs = found.keys.flatMap((key): Ref[] => {
        const id = RunId.safeParse(key.slice(dir.length, -5));
        return key.startsWith(dir) && key.endsWith(".json") && id.success ? [{ profile, run_id: id.data }] : [];
      });
      const next = found.complete ? undefined : (refs.at(-1)?.run_id ?? from);
      return { profile, from, complete: found.complete, unread: found.failure !== undefined, refs, next };
    }),
  );
  const refs = listing.flatMap((l) => l.refs);
  if (current !== undefined && ulidTimeMs(current.run_id) >= floor) refs.push(current);
  const complete = listing.every((l) => l.complete);
  await mutate(store, (o) => {
    if (listing.some((l) => cursorOf(o, l.profile) !== l.from)) return null;
    const checked = new Map(
      o.checked
        .filter((r) => {
          const started = ulidTimeMs(r.run_id);
          if (r.started_only && activeFloor !== undefined && started < activeFloor) return false;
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
    const ownership =
      owned && active.every((l) => l.complete) && listing.every((l) => !l.unread) ? "exclusive" : "held";
    if (checked.size > OUTBOX_MAX) return { ...o, ownership: "held", discovery: "partial", catalogued: false };
    const closed = new Map(o.closed.map((r) => [r.case_id, r.at]));
    const blindEnded = new Map(o.blind_ended?.map((r) => [r.case_id, r.at]));
    return {
      ...o,
      ownership,
      discovery: complete ? "complete" : "partial",
      catalogued: complete || o.catalogued === true,
      // Advance the cursor in the same CAS that records every ref it passes.
      cursors: Object.fromEntries(listing.map((l) => [l.profile, l.next])),
      checked: [...checked.values()],
      rows: o.rows
        .filter((r) => {
          const end = (r.kind === "under_attack" ? closed : blindEnded).get(r.case_id);
          return (
            isPending(r) ||
            end === undefined ||
            end < r.detected_at ||
            Date.parse(end) >= floor ||
            Date.parse(r.committed_at) >= floor
          );
        })
        // A try whose outcome was never written may or may not have reached the provider: it is tried again.
        .map((r) =>
          r.state === "attempting" &&
          r.attempt_at !== undefined &&
          at - Date.parse(r.attempt_at) >= CASE_NOTICE_ACK_GRACE_MS
            ? afterTry(r, "no_reply", at)
            : r,
        ),
    };
  });
}

// Reserve the predecessor's deduplication key before making any external request. Both legacy profiles read the full
// ledger. Never evict a legacy marker to make this write fit. This is a rollback bridge after the old writers drain.
async function projectLegacy(store: StateStore, outbox: CaseNoticeOutbox, entry?: OutboxEntry) {
  const key = stateKeys.caseNotices(store.scope);
  const logStore = store.withProfile("log");
  const ends = new Map(outbox.closed.map((c) => [c.case_id, c.at]));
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
    if (entry !== undefined) {
      // The legacy sender compares onset literally. A reopened episode can be observed with an onset before its close.
      const since =
        entry.kind === "under_attack" && entry.boundary !== undefined && entry.since <= entry.boundary
          ? iso(Date.parse(entry.boundary) + 1)
          : entry.since;
      entries.set(caseNoticeKey({ ...entry, since }), { key: caseNoticeKey({ ...entry, since }), since });
    }
    for (const page of [...entries.values(), ...other]) {
      const [caseId, kind, since] = page.key.split("|");
      if (caseId === undefined || kind !== "under_attack" || since === undefined || (ends.get(caseId) ?? "") < since)
        continue;
      const closed = `${caseId}|closed|${since}`;
      entries.set(closed, { key: closed, since: page.since });
    }
    if (entries.size === sent.length) return;
    // On capacity failure, keep the notice pending. There must be room for its rollback marker before dispatch.
    if (entries.size > CASE_NOTICE_KEEP) throw new Error("Legacy notice ledger is full");
    const bytes = objectBytes(JSON.stringify(CaseNoticeLedger.parse({ v: 1, sent: [...entries.values()] })));
    try {
      await store.putBytesConditional(key, bytes, "application/json", storedCondition(full.etag));
      return;
    } catch (e) {
      if (isStateError(e, "STATE_PRECONDITION_FAILED")) continue;
      const readback = await store.getBytes(key, CASE_OUTBOX_MAX_BYTES).catch(() => null);
      if (readback !== null && Buffer.from(readback).equals(Buffer.from(bytes))) return;
      throw e;
    }
  }
  throw new Error("Legacy notice ledger remained contended");
}

function unresolvedEarlier(o: CaseNoticeOutbox, row: OutboxEntry) {
  return o.checked.some(
    (r) =>
      !r.processed &&
      compareRef(r, rowRef(row)) < 0 &&
      (r.affected === undefined || (r.affected.includes(row.case_id) && !r.applied?.includes(row.case_id))),
  );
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
}): Promise<void> {
  const { ledger, now, mail, slack } = input;
  const store = input.store.withProfile("full");
  const at = now();
  const owned = input.owned === true;
  await discover(store, at - RETENTION_MS, at, owned, input.activeRunMs, input.current);
  if (!owned) return;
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
    if (o.catalogued !== true) return next;
    for (const { ref, inspection } of verified.sort((a, b) => compareRef(a.ref, b.ref))) {
      const known = next.checked.find((r) => refKey(r) === refKey(ref));
      if (known !== undefined && !known.processed && inspection.proof !== undefined)
        next = applyIntent(next, inspection.proof, legacy, slack, known);
    }
    return next;
  });
  const outbox = (await readOutbox(store)).value;
  if (outbox.ownership !== "exclusive") return;
  const heads = new Map<string, OutboxEntry>();
  for (const row of outbox.rows) {
    if (!isPending(row)) continue;
    const first = heads.get(deliveryLane(row));
    if (first === undefined || orderRows(row, first) < 0) heads.set(deliveryLane(row), row);
  }
  const pending = outbox.rows
    .filter((row) => {
      const head = heads.get(deliveryLane(row));
      return (
        row.state === "pending" &&
        head?.state === "pending" &&
        orderRows(row, head) === 0 &&
        (row.retry_after === undefined || Date.parse(row.retry_after) <= at) &&
        !unresolvedEarlier(outbox, row) &&
        (row.target === undefined ? mail.publish !== null : slack?.signed != null)
      );
    })
    .slice(0, CASE_NOTICE_MAX);
  let bridgeError: unknown;
  for (const entry of pending) {
    const { proof } = await inspect(rowRef(entry));
    const candidate = proof?.intent.candidates.find((c) => caseNoticeKey(c) === caseNoticeKey(entry));
    const draft =
      candidate === undefined
        ? null
        : {
            ...candidate.draft,
            lines: [...candidate.draft.lines, `Notice ID: ${caseNoticeReference(entry.notice_id ?? entry.id)}`],
          };
    const attempted = outbox.rows.some(
      (r) =>
        (r.notice_id ?? r.id) === (entry.notice_id ?? entry.id) &&
        (r.attempt_at !== undefined || triesOf(r).length > 0),
    );
    const dispatch =
      !attempted && legacySuppresses(legacy, entry, entry.boundary)
        ? "legacy"
        : draft === null
          ? null
          : transportFor(entry, draft, mail, slack);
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
    const won = await mutate(store, (o) => {
      if (
        o.ownership !== "exclusive" ||
        unresolvedEarlier(o, entry) ||
        !o.rows.some((r) => r.id === entry.id && r.state === "pending") ||
        o.rows.some((r) => isPending(r) && deliveryLane(r) === deliveryLane(entry) && orderRows(r, entry) < 0)
      )
        return null;
      return {
        ...o,
        rows: o.rows.map((r) => {
          if (r.id !== entry.id) return r;
          const { proof_unread: _, bridge_held: _bridge, retry_after: _wait, ...row } = r;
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
      await projectLegacy(store, boundary, entry);
    } catch (e) {
      // No request was started. Requeue fairly and keep the compatibility hold visible to the operator.
      await mutate(store, (o) => {
        const row = o.rows.find((r) => r.id === entry.id && r.attempt_at === started && r.state === "attempting");
        if (row === undefined) return null;
        const { attempt_at: _, ...pending } = row;
        return {
          ...o,
          rows: [...o.rows.filter((r) => r.id !== entry.id), { ...pending, state: "pending", bridge_held: true }],
        };
      });
      bridgeError ??= e;
      continue;
    }
    const stillOwned =
      (input.stillOwned === undefined || (await input.stillOwned().catch(() => false))) &&
      (await readOutbox(store)).value.ownership === "exclusive";
    const outcome = stillOwned ? await dispatch().catch(() => "send_failed" as const) : "ownership";
    if (!stillOwned) bridgeError ??= new CaseNoticeWriterUnproved("Case notice writer ownership unproved");
    const ack = iso(now());
    await mutate(store, (o) => ({
      ...o,
      ...(stillOwned ? {} : { ownership: "held" }),
      rows: o.rows.map((r) => {
        if (r.id !== entry.id || r.attempt_at !== started || r.state !== "attempting") return r;
        if (outcome === "provider_accepted")
          return {
            ...r,
            state: outcome,
            acknowledged_at: ack,
            tries: [...triesOf(r), { at: started, outcome }].slice(-CASE_NOTICE_TRY_MAX),
          };
        if (outcome === "send_failed") return afterTry(r, outcome, Date.parse(ack));
        const { attempt_at: _, ...row } = r;
        return { ...row, state: "withheld", withheld_reason: outcome };
      }),
    }));
  }
  if (bridgeError !== undefined) throw bridgeError;
  // A close must also reach the rollback ledger when no new notice was due.
  const latest = (await readOutbox(store)).value;
  if (latest.ownership === "exclusive" && latest.closed.length !== 0) await projectLegacy(store, latest);
}

function transportFor(entry: OutboxEntry, draft: MailDraft, mail: MailSendDeps, slack: CaseSlack | undefined) {
  if (entry.target === undefined) {
    const publish = mail.publish;
    if (publish === null) return null;
    const gated = mail.gate(mail.frame(draft), "notice");
    if (!gated.ok) return "delivery_gate";
    return async () => {
      await publish(gated.mail.subject, mailText(gated.mail));
      return "provider_accepted" as const;
    };
  }
  const { channel_id, fp } = entry.target;
  if (slack?.signed == null) return null;
  if (!slack.signed.some((s) => s.channel_id === channel_id && s.fp === fp)) return "target";
  const target = slack.staged.find((s) => s.channel_id === channel_id && slackWebhookFingerprint(s.url) === fp);
  if (target === undefined) return null;
  return async () => {
    const result = await sendSlackWebhook(target, draft, "notice", { ...slack.deps, singleAttempt: true });
    slack.record?.(result);
    if (result.outcome === "delivered") return "provider_accepted" as const;
    if (result.withheld) return "delivery_gate" as const;
    return result.attempts === 0 ? ("target" as const) : ("send_failed" as const);
  };
}
