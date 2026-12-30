import { foundingTranscript } from "../authority/kernel/founding-transcript.js";
// The notary: the only writer of the authority ledger.
//
// Lambda `wardensec-authority-notary`, role `Wardensec-Authority-Notary`, alias `live`, concurrency-safe. It takes
// two invocations: `{op: "submit", record}` from the console role or an operator role, with the envelope a keeper
// signed (without a position: the notary chooses it), and `{op: "drain"}` from its 5-minute schedule. A submit may
// carry `door`, the address an invite or a reader's `people.set` was typed with (door-address.ts), or the opening of a
// `witness.channels`, `secret.stage` or genesis record (opening.ts): stored write-once once the record has landed,
// never logged or answered.
//
// Per submission:
//   1. Refuse anything over the size cap, not strict JSON, not a v2 envelope, not `ctx` v2, or for another instance,
//      account or generation, before any read. These cost nothing.
//   2. List the authority bucket afresh, read the mailbox, the commitment tags and the newest checkpoint, and fold
//      with the pinned kernel at Lambda time.
//   3. Place (place.ts): an exact-link record must name the head, else 409 re-sign; otherwise the lowest free key
//      above the head.
//   4. Admit (admit.ts): the fold over the listing plus this record must accept it at that position. Else the caller
//      gets the fold's word and nothing is written; that includes a record refused only for license.
//   5. Check the time left to sign_by again, then PutObject with If-None-Match: *. On a lost race it refolds: a
//      floating record is retried once, an exact one gets 409.
//
// Every outcome is one `authority.record.landed` or `authority.record.refused` line through obsLine, holding the
// position, the kind, the class, the refusal word and its closed cause and failed reads, and one count, `NotaryWritten`
// or `NotaryRefused`, as an embedded metric with no dimension (dashboards and the one presence alarm read them, nothing
// else). A record that landed while the run history could not be read says so (`run_facts: "unread"`): no first week was
// proven, so it waits its normal time. Storage failures answer `unavailable` and are not counted as refusals: the alarm says someone is feeding the notary junk.
//
// The notary is a gate, not an authority: every reader folds for itself. It imports no package.

import { createHash } from "node:crypto";
import { type EvidenceGap, evidenceLog, evidenceOf, foldEvidence, retryEvidence } from "../authority/evidence.js";
import {
  type AuthorityKind,
  type BodyHeader,
  KIND_CLASSES,
  type KindClass,
  MAX_SEQ,
  readBody,
  WINDOW_BEFORE_CREATED_MS,
} from "../authority/kernel/body.js";
import { type Now, parseUtcSeconds } from "../authority/kernel/clock.js";
import type { FoldDegradedCause, FoldState, FoldTrust } from "../authority/kernel/fold.js";
import { vetoCounts } from "../authority/kernel/locks.js";
import { readErrorCode } from "../authority/kernel/read.js";
import {
  type AuthorityRecord,
  MAX_GENESIS_RECORD_BYTES,
  parseEnvelope,
  recordKey,
  sizeCapFor,
} from "../authority/kernel/record.js";
import type { Candidate } from "../authority/kernel/walk.js";
import {
  MAX_OBJECT_BYTES,
  type ReleaseObjects,
  readTrustFacts,
  type TrustFactsCache,
} from "../authority/trust-facts.js";
import { AwsError } from "../awslite/http.js";
import { lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { type S3Client, s3Client } from "../awslite/s3.js";
import { retirementS3 } from "../awslite/s3-retirement.js";
import { iamClient } from "../awslite/svc/iam.js";
import { logsClient } from "../awslite/svc/logs.js";
import { INSTALL_ID_SHAPE } from "../install/hub-names.js";
import { type EmfMethod, emfLine } from "../obs/emf.js";
import { logId } from "../obs/fields.js";
import { type ObsLine, obsLine, writeLine } from "../obs/line.js";
import { readStockedFacts } from "../release/text.js";
import { admit, type NotaryRefusal } from "./admit.js";
import { DOOR_KINDS, doorAddress, doorBytes, doorKey } from "./door-address.js";
import { drainMailbox } from "./drain.js";
import { OPENING_KINDS, openingBytes, proveSeal } from "./opening.js";
import { MIN_SIGN_BY_LEFT_MS, occupiedPositions, place, storedBytes } from "./place.js";
import { type PublicationState, publicationReference, readPublicationState } from "./publication-state.js";
import {
  awsStore,
  type FoldFacts,
  foldInputOf,
  type LedgerRead,
  type NotaryStore,
  type PutOutcome,
  type ReadMiss,
  type StoreConfig,
} from "./store.js";

export { NOTARY_REFUSALS, type NotaryRefusal } from "./admit.js";

// Fixed names: neither carries an install id.
export const NOTARY_FUNCTION = "wardensec-authority-notary";
export const NOTARY_ROLE = "Wardensec-Authority-Notary";

// The embedded metrics, in the function's own log group.
export const NOTARY_NAMESPACE = "Wardensec/Notary";
export const NOTARY_WRITTEN = "NotaryWritten";
export const NOTARY_REFUSED = "NotaryRefused";

export interface NotaryConfig extends StoreConfig {
  readonly instance_id: string;
  readonly hub_account_id: string;
  readonly generation: number;
  readonly trust: FoldTrust;
  /** The release bucket the notary reads its release's trust facts from; absent, it reads none. */
  readonly release_bucket?: string;
}

export interface NotaryDeps {
  readonly config: NotaryConfig;
  readonly store: NotaryStore;
  /** The Lambda clock, epoch milliseconds. */
  readonly now: () => number;
  readonly log: ObsLine;
  readonly metric: EmfMethod;
  /**
   * The release bucket, read with the notary's own role: the trust facts its fold judges releases by. Absent, the
   * notary folds with what its environment names, and `install.params` is `params_unknown`.
   */
  readonly releaseObjects?: ReleaseObjects;
  /** Objects already read from the release bucket: they never change, so a warm function reads each once. */
  readonly releaseCache?: TrustFactsCache;
}

export type NotaryAnswer =
  | { readonly status: 200; readonly outcome: "landed"; readonly seq: number; readonly record_hash: string }
  | {
      readonly status: 400 | 409 | 422 | 503;
      readonly outcome: "refused";
      readonly reason: NotaryRefusal;
      readonly evidence?: readonly EvidenceGap[];
      /** The code S3 refused the record's write with. */
      readonly store_put?: string;
    }
  | { readonly status: 200; readonly outcome: "drained"; readonly landed: number; readonly refused: number }
  | { readonly status: 200; readonly outcome: "publication_state"; readonly publication: PublicationState }
  | { readonly status: 404; readonly outcome: "no_such_publication" };

export type Refused = Extract<NotaryAnswer, { outcome: "refused" }>;
export type Landed = Extract<NotaryAnswer, { outcome: "landed" }>;
/** Why a refusal came about, in closed words, for the log line only: never answered to the caller. */
export interface RefusalWhy {
  readonly cause?: FoldDegradedCause | null;
  readonly misses?: readonly ReadMiss[];
  readonly seq?: number;
}

/** What one landing comes to, with what only the log line says: the class the fold gave a landed record and whether the
 *  run history went unread, or why a refusal came. */
export type Outcome =
  | (Landed & { readonly cls: KindClass | null; readonly run_facts?: "unread" })
  | (Refused & { readonly why?: RefusalWhy });

/** An envelope that passed step 1, with its body header. */
export interface Checked {
  readonly record: AuthorityRecord;
  readonly header: BodyHeader;
  readonly foundingInvite?: boolean;
}

const STATUS: Readonly<Partial<Record<NotaryRefusal, 400 | 409 | 503>>> = Object.freeze({
  bad_request: 400,
  re_sign: 409,
  unavailable: 503,
  contended: 503,
});

const sha256Hex = (data: Uint8Array | string): string => createHash("sha256").update(data).digest("hex");

// The Lambda clock in whole seconds; the notary runs on it.
function nowOf(ms: number): Now {
  const t = Math.floor(ms / 1000) * 1000;
  return { early: t, late: t };
}

function refusal(reason: NotaryRefusal): Refused {
  return { status: STATUS[reason] ?? 422, outcome: "refused", reason };
}

/** How far ahead of the notary's clock a submitted record may be dated; the signer page refuses past the same. */
export const MAX_AHEAD_MS = 60_000;

// Whether a write begun at `nowMs` still lands inside the record's signing window.
function timeLeft(header: BodyHeader, nowMs: number): boolean {
  const signBy = parseUtcSeconds(header.sign_by);
  return signBy !== null && signBy - nowMs >= MIN_SIGN_BY_LEFT_MS;
}

// Step 1: everything that can be refused without reading storage. A record dated ahead of the notary's clock is
// refused here, before any fold: a genuine signature held back and handed in after a later one would otherwise read as
// a copy of the key.
export function precheck(raw: string, config: NotaryConfig, nowMs: number): Checked | NotaryRefusal {
  if (typeof raw !== "string") return "bad_request";
  if (raw.length > MAX_GENESIS_RECORD_BYTES) return "too_large";
  const bytes = Buffer.from(raw, "utf8");
  const env = parseEnvelope(bytes, { source: "mailbox" });
  if (!env.ok)
    return env.stray === "seq_mismatch" ? "seq_present" : env.stray === "bad_key" ? "bad_request" : env.stray;
  const body = readBody(env.record.body_c14n);
  if (!body.ok) return body.reason;
  const h = body.header;
  if (h.instance_id !== config.instance_id) return "foreign_instance";
  if (h.hub_account_id !== config.hub_account_id) return "foreign_account";
  if (h.generation !== config.generation) return "wrong_generation";
  const created = parseUtcSeconds(h.created);
  if (created === null || created > nowMs + MAX_AHEAD_MS) return "outside_window";
  if (!timeLeft(h, nowMs)) return "outside_window";
  // Stored with the widest position it could take, it must still fit its kind's cap.
  if (storedBytes(env.record, MAX_SEQ).length > sizeCapFor(h.kind)) return "too_large";
  return {
    record: env.record,
    header: h,
    ...(h.kind === "genesis" && body.body.invite !== undefined ? { foundingInvite: true } : {}),
  };
}

function classOf(state: FoldState, record: AuthorityRecord, kind: AuthorityKind): KindClass | null {
  const body = sha256Hex(record.body_c14n);
  const decided = state.decisions.find((d) => d.body_sha256 === body);
  if (decided !== undefined) return decided.cls;
  const classes = KIND_CLASSES[kind];
  return classes.length === 1 ? (classes[0] ?? null) : null;
}

export interface Folded {
  readonly read: LedgerRead;
  readonly state: FoldState;
  readonly now: Now;
  readonly facts: FoldFacts;
}

/** Storage could not be read: the reads that failed, each with its AWS error code (empty when none was named). */
export interface Unread {
  readonly unread: readonly ReadMiss[];
  readonly evidence?: readonly EvidenceGap[];
}

/** Reads the ledger and folds it at Lambda time; `unread` when a listing or the release facts could not be read. */
export async function readAndFold(
  deps: NotaryDeps,
  accepted?: (candidate: Candidate) => void,
): Promise<Folded | Unread> {
  const [readOut, trustOut] = await Promise.allSettled([deps.store.read(), trustOf(deps)]);
  const thrown: ReadMiss[] = [];
  if (readOut.status === "rejected") thrown.push({ read: "store", code: readErrorCode(readOut.reason) });
  if (trustOut.status === "rejected") thrown.push({ read: "release_facts", code: readErrorCode(trustOut.reason) });
  if (readOut.status === "rejected" || trustOut.status === "rejected") return { unread: thrown };
  const read: LedgerRead = readOut.value;
  const { trust, gaps } = trustOut.value;
  const evidence = [...(read.evidence_gaps ?? []), ...gaps];
  if (evidence.length) return { unread: read.misses ?? [], evidence };
  if (read.hub === null || read.mailbox === null) return { unread: read.misses ?? [] };
  const now = nowOf(deps.now());
  const f = facts(deps.config, trust);
  const input = foldInputOf(read, f);
  const state = foldEvidence(input, now, [], read.checkpoint_key, undefined, accepted ? { accepted } : undefined);
  if (evidenceOf(state).length) return { unread: read.misses ?? [], evidence: evidenceOf(state) };
  return { read, state, now, facts: f };
}

// The release trust facts: read from the release bucket when the notary has one, else what its environment names. The
// reader never throws and defaults nothing.
async function trustOf(deps: NotaryDeps): Promise<{ trust: FoldTrust; gaps: readonly EvidenceGap[] }> {
  const running = deps.config.trust.release;
  if (deps.releaseObjects === undefined || running === undefined) return { trust: deps.config.trust, gaps: [] };
  const { release_sha256, kernel_sha256 } = running;
  const t = await readTrustFacts(deps.releaseObjects, { release_sha256, kernel_sha256 }, deps.releaseCache);
  return { trust: { ...t.trust, models: deps.config.trust.models }, gaps: t.report.gaps ?? [] };
}

function facts(c: NotaryConfig, trust: FoldTrust): FoldFacts {
  return { bucket: c.bucket, generation: c.generation, sts_account_id: c.hub_account_id, trust };
}

// Whether the trial distrusts a live key on evidence worth keeping. A record may be dated up to WINDOW_BEFORE_CREATED_MS
// after the moment it was made, so one dated within that of the key's last use may only be an honest signature handed in
// out of order: it is refused and nothing is written. A copy of the key used later than that is recorded.
function provesClone(before: FoldState, after: FoldState, created: number): boolean {
  const marks = new Map<string, number>();
  for (const k of before.roster.keepers) {
    for (const c of k.credentials) if (c.state === "live") marks.set(c.credential_id, c.mark.last_counter_at);
  }
  return after.roster.keepers.some((k) =>
    k.credentials.some((c) => {
      const mark = c.state === "distrusted" ? marks.get(c.credential_id) : undefined;
      return mark !== undefined && created - mark > WINDOW_BEFORE_CREATED_MS;
    }),
  );
}

// A cancel the fold would accept and never count (vetoCounts): signed by the approver a removal removes, or with a
// passkey the record revokes. It is refused at the door, so nobody is told a change was canceled that still happens.
function vetoIsVain(state: FoldState, checked: Checked): boolean {
  if (checked.header.kind !== "veto") return false;
  const veto = readBody(checked.record.body_c14n);
  if (!veto.ok || typeof veto.body.ref_body_c14n !== "string") return false;
  const target = readBody(veto.body.ref_body_c14n);
  if (!target.ok) return false;
  const waiting = state.decisions.find((d) => d.body_sha256 === sha256Hex(veto.body.ref_body_c14n as string));
  const signer = checked.record.sig?.credential_id;
  if (waiting === undefined || signer === undefined) return false;
  const revoked = target.header.kind === "credential.revoke" ? target.body.credential_id : undefined;
  return !vetoCounts({
    kind: waiting.kind,
    cls: waiting.cls,
    signer_keeper: checked.header.actor,
    signer_credential: signer,
    subject: waiting.subject,
    revokes: typeof revoked === "string" ? [revoked] : [],
  });
}

// Whether an adoption's version is the one its release.txt names. The hash decides what runs, but the version is what a
// person reads, so an older genuine release under a newer name is refused. A release this bucket does not hold is left
// to the fold, which makes it wait the longest.
async function adoptsItsVersion(deps: NotaryDeps, checked: Checked): Promise<boolean> {
  if (checked.header.kind !== "release.adopt" || deps.releaseObjects === undefined) return true;
  const read = readBody(checked.record.body_c14n);
  if (!read.ok) return true;
  const { version, release_sha256 } = read.body;
  if (typeof version !== "string" || typeof release_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(release_sha256))
    return true;
  const key = `sha256/${release_sha256}`;
  const bytes = deps.releaseCache?.get(key) ?? (await deps.releaseObjects.get(key));
  if (bytes === null) return true;
  const text = readStockedFacts(bytes, release_sha256);
  if (!text.ok) throw new Error("the release text is unreadable");
  return text.facts.release.replace(/^v/, "") === version.replace(/^v/, "");
}

/**
 * Steps 2 to 5 for one checked envelope. Logs and counts nothing: the caller does. `direct` is a submission, whose
 * signer is waiting for the answer; a mailbox record was already folded by every reader and is only copied.
 */
export async function land(
  deps: NotaryDeps,
  checked: Checked,
  confirmation?: string,
  direct = false,
): Promise<Outcome> {
  if (checked.header.kind === "regenesis") return refusal("not_accepted");
  const transcript = checked.header.kind === "genesis" ? foundingTranscript(checked.record) : null;
  if (
    transcript !== null
      ? confirmation !== transcript.digest || confirmation !== transcript.confirmation
      : confirmation !== undefined
  )
    return refusal("bad_request");
  const exact = checked.header.link !== null && "prev" in checked.header.link;
  // The step 1 check is old by the time a write begins: the reads and the fold came between. A mailbox record is judged
  // by the time the mailbox dated it, so its copy may land later.
  const inTime = (): boolean => !direct || timeLeft(checked.header, deps.now());
  for (let attempt = 0; attempt < 2; attempt++) {
    const folded = await readAndFold(deps);
    if ("unread" in folded)
      return {
        ...refusal("unavailable"),
        why: { misses: folded.unread },
        ...(folded.evidence ? { evidence: folded.evidence } : {}),
      };
    const { read, state, now, facts: f } = folded;
    if (direct) {
      if (vetoIsVain(state, checked)) return refusal("not_vetoable");
      try {
        if (!(await adoptsItsVersion(deps, checked))) return refusal("bad_body");
      } catch (e) {
        return {
          ...refusal("unavailable"),
          why: { misses: [{ read: "release_facts", code: readErrorCode(e) }] },
        };
      }
    }
    const at = place(state.head, occupiedPositions(read.hub ?? []), checked.header.link);
    if (!at.ok) return refusal(at.reason);
    const stored = storedBytes(checked.record, at.seq);
    const verdict = admit(foldInputOf(read, f), { seq: at.seq, stored, lm: now.late }, now);
    if (!verdict.ok) {
      const evidence = evidenceOf(verdict.state);
      if (evidence.length) return { ...refusal("unavailable"), evidence };
      // When a cryptographically-verified signature proves a hardware/device-bound key was cloned, persist the
      // refused evidence record write-once at its position so every reader's fold distrusts the credential and raises
      // KEEPER_KEY_CLONED. Only triggered when a live credential newly transitions to distrusted, so repeat
      // submissions cannot write additional objects, and never inside the skew window (provesClone).
      if (
        (verdict.reason === "key_cloned" || verdict.reason === "bad_cosig") &&
        provesClone(state, verdict.state, parseUtcSeconds(checked.header.created) ?? 0)
      ) {
        let written: PutOutcome;
        try {
          written = await deps.store.put(recordKey(at.seq), stored, inTime);
        } catch (e) {
          const code = readErrorCode(e);
          return {
            ...refusal("unavailable"),
            ...(e instanceof AwsError ? { store_put: code } : {}),
            why: { misses: [{ read: "store_put", code }], seq: at.seq },
          };
        }
        if (written === "late") return refusal("outside_window");
        if (written === "taken") continue;
        return refusal(verdict.reason);
      }
      if (verdict.reason !== "degraded") return refusal(verdict.reason);
      return { ...refusal("degraded"), why: { cause: verdict.cause, misses: read.misses ?? [] } };
    }
    let outcome: PutOutcome;
    try {
      outcome = await deps.store.put(recordKey(at.seq), stored, inTime);
    } catch (e) {
      const code = readErrorCode(e);
      return {
        ...refusal("unavailable"),
        ...(e instanceof AwsError ? { store_put: code } : {}),
        why: { misses: [{ read: "store_put", code }], seq: at.seq },
      };
    }
    if (outcome === "written") {
      return {
        status: 200,
        outcome: "landed",
        seq: at.seq,
        record_hash: verdict.record_hash,
        cls: classOf(verdict.state, checked.record, checked.header.kind),
        ...(read.run_facts === null ? { run_facts: "unread" as const } : {}),
      };
    }
    if (outcome === "late") return refusal("outside_window");
    // Someone else took the key: refold. An exact record must be re-signed against the new head.
    if (exact) return refusal("re_sign");
  }
  return refusal("contended");
}

const MAX_MISSES_LOGGED = 8;

function whyFields(why: RefusalWhy | undefined) {
  const misses = (why?.misses ?? []).slice(0, MAX_MISSES_LOGGED).map((m) => ({
    read: m.read,
    code: logId("aws_error_code", m.code),
  }));
  return {
    ...(why?.cause === undefined ? {} : { cause: why.cause }),
    ...(misses.length === 0 ? {} : { reads: misses }),
    ...(why?.seq === undefined ? {} : { seq: why.seq }),
  };
}

/** Logs and counts one outcome. Only codes, positions and closed words are written. */
export function record(deps: Pick<NotaryDeps, "log" | "metric">, kind: AuthorityKind | null, answer: Outcome): void {
  if (answer.outcome === "landed") {
    deps.log.info("authority.record.landed", {
      seq: answer.seq,
      kind,
      class: answer.cls,
      ...(answer.run_facts === undefined ? {} : { run_facts: answer.run_facts }),
    });
    deps.metric(NOTARY_WRITTEN, 1);
    return;
  }
  const why = "why" in answer ? whyFields(answer.why) : {};
  if (answer.reason === "unavailable") {
    deps.log.error("authority.record.refused", {
      kind,
      reason: answer.reason,
      ...why,
      ...(answer.evidence ? { evidence: evidenceLog(answer.evidence) } : {}),
    });
    return;
  }
  deps.log.warn("authority.record.refused", { kind, reason: answer.reason, ...why });
  deps.metric(NOTARY_REFUSED, 1);
}

// A door address may come only with a kind that names a person, in the one shape the gate hands to Cognito. an opening
// (notary/opening.ts) may come only with `witness.channels`, `secret.stage` or genesis, and only when it proves the
// record's own fingerprints. Either is checked before anything is read, so a submission carrying a bad one is refused
// whole and writes nothing.
function doorOf(door: unknown, checked: Checked | NotaryRefusal): Uint8Array | null | "bad" {
  if (door === undefined) return typeof checked !== "string" && checked.foundingInvite ? "bad" : null;
  if (typeof checked === "string") return "bad";
  const kind = checked.header.kind;
  if (OPENING_KINDS.includes(kind)) {
    const seal = typeof door === "string" ? proveSeal(kind, checked.record.body_c14n, door) : null;
    return seal === null ? "bad" : openingBytes(seal);
  }
  const address = doorAddress(door);
  return address === null || !DOOR_KINDS.includes(kind) ? "bad" : doorBytes(address);
}

// After the record landed: the address, write-once under the record's body hash. The record counts whatever happens
// here, so a failure is a log line (kind and outcome only, never the address) and not a refusal.
async function storeDoor(deps: NotaryDeps, checked: Checked, bytes: Uint8Array): Promise<void> {
  let outcome: "written" | "taken" | "unavailable" = "unavailable";
  if (deps.store.putDoor !== undefined) {
    try {
      outcome = await deps.store.putDoor(doorKey(sha256Hex(checked.record.body_c14n)), bytes);
    } catch {
      outcome = "unavailable";
    }
  }
  if (outcome === "written") deps.log.info("authority.door.stored", { kind: checked.header.kind, outcome });
  else deps.log.warn("authority.door.stored", { kind: checked.header.kind, outcome });
}

async function submit(deps: NotaryDeps, raw: unknown, door?: unknown, confirmation?: string): Promise<NotaryAnswer> {
  const checked = typeof raw === "string" ? precheck(raw, deps.config, deps.now()) : "bad_request";
  const address = doorOf(door, checked);
  if (typeof checked === "string" || address === "bad") {
    const answer = refusal(typeof checked === "string" ? checked : "bad_request");
    record(deps, typeof checked === "string" ? null : checked.header.kind, answer);
    return answer;
  }
  const answer = await land(deps, checked, confirmation, true);
  record(deps, checked.header.kind, answer);
  if (answer.outcome === "landed") {
    if (address !== null) await storeDoor(deps, checked, address);
    return { status: 200, outcome: "landed", seq: answer.seq, record_hash: answer.record_hash };
  }
  // The detail is the log's, never the caller's, but for the code S3 refused the record's write with.
  const put = answer.store_put === undefined ? {} : { store_put: answer.store_put };
  return {
    status: answer.status,
    outcome: "refused",
    reason: answer.reason,
    ...put,
    ...(answer.evidence ? { evidence: answer.evidence } : {}),
  };
}

/** The notary over its dependencies: the Lambda entry below, and the tests, call this. */
export function createNotary(deps: NotaryDeps, installerAlias = false): (event: unknown) => Promise<NotaryAnswer> {
  return async (event) => {
    if (typeof event !== "object" || event === null || Array.isArray(event)) {
      const answer = refusal("bad_request");
      record(deps, null, answer);
      return answer;
    }
    const e = event as { readonly op?: unknown; readonly record?: unknown; readonly door?: unknown };
    const keys = Object.keys(e);
    if (installerAlias) {
      const confirmed = (event as { confirmed?: unknown }).confirmed;
      if (
        e.op === "submit" &&
        keys.length === 4 &&
        keys.includes("door") &&
        typeof confirmed === "string" &&
        /^[0-9a-f]{64}$/.test(confirmed)
      )
        return await submit(deps, e.record, e.door, confirmed);
      return refusal("bad_request");
    }
    if (e.op === "submit" && keys.length === 2 && keys.includes("record")) return await submit(deps, e.record);
    if (e.op === "submit" && keys.length === 3 && keys.includes("record") && keys.includes("door")) {
      return await submit(deps, e.record, e.door);
    }
    if (e.op === "drain" && keys.length === 1) return await drainMailbox(deps, { readAndFold, land, record });
    if (e.op === "read_publication" && keys.length === 2 && keys.includes("ref")) {
      const ref = publicationReference((event as { readonly ref?: unknown }).ref);
      if (!ref) return refusal("bad_request");
      const publication = await readPublicationState(ref, (accepted) => readAndFold(deps, accepted));
      if (publication === "no_such_publication") return { status: 404, outcome: "no_such_publication" };
      return publication ? { status: 200, outcome: "publication_state", publication } : refusal("unavailable");
    }
    const answer = refusal("bad_request");
    record(deps, null, answer);
    return answer;
  };
}

// ---------------------------------------------------------------------------------------------------------------
// The Lambda entry.

type Environment = Readonly<Record<string, string | undefined>>;

const AUTHORITY_BUCKET = /^wardensec-authority-(\d{12})-([a-z0-9-]{1,32})-g(\d{2})$/;
const DOOR_BUCKET = /^wardensec-release-(\d{12})-[a-z0-9-]{1,32}$/;
const MAILBOX_BUCKET = /^wardensec-mailbox-\d{12}-[a-z0-9-]{1,32}$/;
const BUCKET_NAME = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const CHECKPOINT_PREFIX = /^[A-Za-z0-9/_.-]{1,256}$/;
const ROLE_NAME = /^Wardensec-[A-Za-z0-9-]{1,52}$/;
const LEDGER_GROUP = /^\/wardensec\/ledger\/[a-z0-9-]{1,32}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const FUNCTION_ARN =
  /^arn:aws[a-z-]*:lambda:[a-z0-9-]+:(\d{12}):function:wardensec-authority-notary(:[A-Za-z0-9_-]+)?$/;

export class NotaryConfigError extends Error {
  override readonly name = "NotaryConfigError";
}

/** The account the function runs in, from the ARN Lambda invoked it by: AWS sets it, nothing in the event can. */
export function accountOf(context: unknown): string {
  const arn = (context as { invokedFunctionArn?: unknown } | null)?.invokedFunctionArn;
  const m = typeof arn === "string" ? FUNCTION_ARN.exec(arn) : null;
  if (m === null) throw new NotaryConfigError("the function ARN is not the ledger writer's");
  return m[1] as string;
}

/** The notary's configuration from its environment. Every value is checked against its shape. */
export function configFromEnvironment(env: Environment, account: string): NotaryConfig {
  const bucket = env.WARDEN_AUTHORITY_BUCKET ?? "";
  const b = AUTHORITY_BUCKET.exec(bucket);
  if (b === null) throw new NotaryConfigError("WARDEN_AUTHORITY_BUCKET is malformed");
  if (b[1] !== account) throw new NotaryConfigError("the ledger bucket names another account");
  const generation = Number(b[3]);
  if (generation < 1) throw new NotaryConfigError("the ledger bucket's generation is 01 to 99");
  // instance_id is the install id (memory decision instance-id), and the bucket the hub stack named must carry it too.
  const instanceId = env.WARDEN_INSTALL_ID ?? "";
  if (!INSTALL_ID_SHAPE.test(instanceId)) throw new NotaryConfigError("WARDEN_INSTALL_ID is unset or malformed");
  if (b[2] !== instanceId) throw new NotaryConfigError("the ledger bucket names another install");
  const mailbox = env.WARDEN_MAILBOX_BUCKET ?? "";
  if (mailbox !== "" && !MAILBOX_BUCKET.test(mailbox))
    throw new NotaryConfigError("WARDEN_MAILBOX_BUCKET is malformed");
  const hubRole = env.WARDEN_HUB_ROLE ?? "Wardensec-Hub-ReadOnly";
  if (!ROLE_NAME.test(hubRole)) throw new NotaryConfigError("WARDEN_HUB_ROLE is malformed");
  const cpBucket = env.WARDEN_CHECKPOINT_BUCKET ?? "";
  const cpPrefix = env.WARDEN_CHECKPOINT_PREFIX ?? "";
  if ((cpBucket === "") !== (cpPrefix === "")) {
    throw new NotaryConfigError("WARDEN_CHECKPOINT_BUCKET and WARDEN_CHECKPOINT_PREFIX go together");
  }
  if (
    cpBucket !== "" &&
    (!BUCKET_NAME.test(cpBucket) || !CHECKPOINT_PREFIX.test(cpPrefix) || cpPrefix.includes(".."))
  ) {
    throw new NotaryConfigError("the checkpoint location is malformed");
  }
  // The run ledger the run facts are read from. Optional: without it the notary folds without them, stricter.
  const ledgerGroup = env.WARDEN_LEDGER_LOG_GROUP ?? "";
  if (ledgerGroup !== "" && !LEDGER_GROUP.test(ledgerGroup)) {
    throw new NotaryConfigError("WARDEN_LEDGER_LOG_GROUP is malformed");
  }
  const releaseSha = env.WARDEN_RELEASE_SHA256 ?? "";
  const kernelSha = env.WARDEN_KERNEL_SHA256 ?? "";
  if ((releaseSha === "") !== (kernelSha === "")) {
    throw new NotaryConfigError("WARDEN_RELEASE_SHA256 and WARDEN_KERNEL_SHA256 go together");
  }
  if (releaseSha !== "" && (!SHA256_HEX.test(releaseSha) || !SHA256_HEX.test(kernelSha))) {
    throw new NotaryConfigError("the release digests are malformed");
  }
  // The release bucket whose door/ prefix this notary alone writes, in its own account. Optional: without it the notary
  // stores no door address, and the Door row says so.
  const doorBucket = env.WARDEN_DOOR_BUCKET ?? "";
  if (doorBucket !== "" && !(DOOR_BUCKET.exec(doorBucket)?.[1] === account)) {
    throw new NotaryConfigError("WARDEN_DOOR_BUCKET is malformed, or names another account");
  }
  const releaseBucket = env.WARDEN_RELEASE_BUCKET ?? "";
  if (releaseBucket !== "" && (releaseSha === "" || !BUCKET_NAME.test(releaseBucket))) {
    throw new NotaryConfigError("WARDEN_RELEASE_BUCKET is malformed, or names no release to read");
  }
  return {
    ...(releaseBucket === "" ? {} : { release_bucket: releaseBucket }),
    bucket,
    mailbox: mailbox === "" ? null : mailbox,
    hub_role: hubRole,
    checkpoint: cpBucket === "" ? null : { bucket: cpBucket, prefix: cpPrefix },
    ledger_group: ledgerGroup === "" ? null : ledgerGroup,
    ...(doorBucket === "" ? {} : { door_bucket: doorBucket }),
    instance_id: instanceId,
    hub_account_id: account,
    generation,
    trust: {
      models: [],
      ...(releaseSha === "" ? {} : { release: { release_sha256: releaseSha, kernel_sha256: kernelSha } }),
    },
  };
}

const RELEASE_LIST_PAGES = 10;

/** The release bucket through the notary's own S3 client: GetObject and ListObjectsV2 only; a missing key is null. */
export function awsliteReleaseObjects(s3: S3Client, bucket: string): ReleaseObjects {
  return {
    async get(key) {
      try {
        return new Uint8Array((await s3.getObject(bucket, key, { maxBytes: MAX_OBJECT_BYTES })).body);
      } catch (e) {
        if (e instanceof AwsError && e.status === 404) return null;
        throw e;
      }
    },
    async list(prefix) {
      const out: { key: string; lm: number }[] = [];
      let token: string | undefined;
      for (let page = 0; page < RELEASE_LIST_PAGES; page++) {
        const p = await retryEvidence(() =>
          s3.listObjects(bucket, { prefix, continuationToken: token, maxKeys: 1000 }),
        );
        for (const e of p.entries) out.push({ key: e.key, lm: e.lastModified.getTime() });
        if (!p.truncated) return out;
        if (p.nextContinuationToken === null || p.nextContinuationToken === token) break;
        token = p.nextContinuationToken;
      }
      throw new Error("release evidence listing was incomplete");
    },
  };
}

let warm: NotaryDeps | null = null;

export async function handler(event: unknown, context: unknown): Promise<NotaryAnswer> {
  const log = obsLine({ component: "notary" });
  if (warm === null) {
    try {
      const env: Environment = process.env;
      const config = configFromEnvironment(env, accountOf(context));
      const opts = { region: lambdaRegion(env), credentials: lambdaCredentialSource(env) };
      const s3 = s3Client(opts);
      warm = {
        config,
        store: awsStore(
          s3,
          iamClient(opts),
          config,
          logsClient(opts),
          retirementS3({ ...opts, expectedBucketOwner: config.hub_account_id }),
        ),
        ...(config.release_bucket === undefined
          ? {}
          : { releaseObjects: awsliteReleaseObjects(s3, config.release_bucket), releaseCache: new Map() }),
        now: Date.now,
        log,
        metric: emfLine({ namespace: NOTARY_NAMESPACE, write: writeLine }),
      };
    } catch {
      log.error("authority.record.refused", { kind: null, reason: "unavailable" });
      return refusal("unavailable");
    }
  }
  return await createNotary(
    warm,
    (context as { invokedFunctionArn?: string })?.invokedFunctionArn?.endsWith(":found") === true,
  )(event);
}
