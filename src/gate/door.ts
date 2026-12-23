import { createHash, randomUUID } from "node:crypto";
import { lockRow } from "../authority/kernel/classes.js";
import type { DecisionView, FoldState } from "../authority/kernel/fold.js";
import { emailHmac, sameHmac } from "../authority/people-hmac.js";
import { viewersWaiting } from "../authority/viewers-waiting.js";
import { holdEnds, VIEWER_NOTICE, VIEWER_REFUSED_NOTICE } from "../authority/words/viewer-notice.js";
import { AwsError, ProxyRefusedError, THROTTLE_CODES, TransportError } from "../awslite/http.js";
import type { CognitoClient, DoorUser } from "../awslite/svc/cognito.js";
import type { Subscription } from "../awslite/svc/sns.js";
import { doorAddress, doorKey, readDoorFile } from "../notary/door-address.js";
import { doorSealer } from "../notary/door-seal.js";
import type { GateCode } from "./api.js";
import type { JournalRecord } from "./journal.js";
import { type GateStore, newest, sequenceKey } from "./lease.js";
import {
  attemptKey,
  beginAttempt,
  finishRecord,
  gateDecision,
  recordDecision,
  refuseRecord,
  UNKNOWN_ATTEMPT,
} from "./record-refusal.js";

// The door: the Cognito users of the edge pool, derived from the ledger and kept by the install gate,
// the only component that writes to AWS on the ledger's behalf.
//
// After genesis a door user comes only from an effective `keeper.invite` (username `wd-<keeper_id>`) or `people.set`
// viewer (`wd-p_<first 32 hex of its email_hmac>`), approved viewers in their hold included (mailed at once, reading
// only once the record applies; a veto drops the door). The address is the one the notary stored, write-once,
// under the record's body hash (src/notary/door-address.ts). The gate hashes it under the people key and creates the
// user with AdminCreateUser only if that equals the record's own `email_hmac`: a swapped address is
// GATE_DOOR_ADDRESS_MISMATCH and no user, so neither a planted file nor a stack event can leak or redirect a door. A
// temporary password that lapses unused (7 days) is re-sent at most twice; then the row says the invitation was not
// accepted. A door whose person left the roster (a removed keeper, an expired invite, a reader set to none) is
// deleted at the next reconcile.
//
// Before genesis there is exactly one door, `wd-owner`, from the owner's address as the install gives it (wires the
// OwnerAddress secret). The gate keeps only its fingerprint, write-once, and never re-points it: any other address is
// refused. After genesis `wd-owner` is the genesis founder's door, kept while they are a keeper. A founder made by a
// regenesis gets `wd-<keeper_id>` from the address stored with the regenesis record, under the same HMAC rule; the
// removed founder's `wd-owner` is then deleted.
//
// Only `wd-` users are created, read or deleted. No address is logged, journaled, returned or put in a refusal.

export const OWNER_DOOR = "wd-owner";
/** Cognito's temporary-password validity on the edge pool (TemporaryPasswordValidityDays: 7). */
export const TEMP_PASSWORD_MS = 7 * 86_400_000;
/** A lapsed temporary password is re-sent at most this many times. */
export const DOOR_RESEND_MAX = 2;

export const DOOR_STATE_PREFIX = "gate/door/";
const OWNER_KEY = `${DOOR_STATE_PREFIX}owner.json`;
const OWNER_ACKNOWLEDGED_KEY = `${DOOR_STATE_PREFIX}owner-acknowledged.json`;
const OWNER_INVITED_KEY = `${DOOR_STATE_PREFIX}owner-invited.json`;
const RESEND_PREFIX = `${DOOR_STATE_PREFIX}resend/`;
const NOTICE_PREFIX = `${DOOR_STATE_PREFIX}notice/`;
const ACCESS_DAY_MS = lockRow("access").solo_lock_s * 1000;
const OWNER_CONTEXT = "wardensec.door.owner.v1\0";
const SHA256_HEX = /^[0-9a-f]{64}$/;
const LIST_PAGES = 20;

/**
 * A door's state, as Install › Door and Settings › People show it: `open` (signed in), `invited` (mailed, unused),
 * `resent`, `not_accepted` (lapsed after the re-sends: invite again), `no_address` (nothing stored for the record),
 * `mismatch`, `removed` (deleted this run), `unread` (Cognito, the store or the gate's own access failed). A sole approver's viewer
 * with no Witness: `held` (noticed on the pager, in the hold), `held_day` (nobody could be told: the access day),
 * `notice_refused` (the pager refused the notice: the access day), `cancelled` (cancelled after the notice, no door).
 * The pool refused the create, so there is no sign-in: `address_taken`, `mail_failed`, `create_refused`. Each run
 * requires a fresh signature to make the door after a refusal.
 */
export type DoorState =
  | "open"
  | "invited"
  | "resent"
  | "not_accepted"
  | "no_address"
  | "mismatch"
  | "removed"
  | "attempt_unrecorded"
  | "attempt_unknown"
  | "created_unconfirmed"
  | "unread"
  | "held"
  | "held_day"
  | "notice_refused"
  | "cancelled"
  | NoSignIn;

/** The pool refused to make a door, so its person has no sign-in. */
export type NoSignIn =
  | "address_taken"
  | "username_taken"
  | "identity_conflict"
  | "resend_failed"
  | "mail_failed"
  | "create_refused";

export interface DoorRow {
  readonly username: string;
  readonly record_sha256: string | null;
  readonly state: DoorState;
}

export interface DoorOutcome {
  readonly rows: readonly DoorRow[];
  readonly records: readonly JournalRecord[];
  readonly refusals: readonly { readonly code: GateCode; readonly detail: string }[];
}

export interface DoorDeps {
  /** The edge pool. */
  readonly poolId: string;
  readonly cognito: Pick<CognitoClient, "adminCreateUser" | "adminGetUser" | "adminDeleteUser" | "listDoorUsers">;
  /** The release bucket: `door/` read (the notary's), `gate/door/` written once (the gate's). */
  readonly store: GateStore;
  /** The install's people key (32 bytes), read only when a door is to be created. */
  readonly peopleKey: () => Promise<Uint8Array>;
  readonly now: () => number;
  /** Before genesis: the owner's address as the install gave it, or null. Absent, there is no pre-genesis door. */
  readonly ownerAddress?: () => Promise<string | null>;
  /** Wait for console health before creating a missing owner or recovering an uncertain invitation. */
  readonly ownerConsoleReady?: () => Promise<boolean>;
  /** The install's pager. Absent, no viewer notice can be sent. */
  readonly pager?: DoorPager;
}

/** Whether a pager listing holds a confirmed e-mail subscription: a pending, deleted or non-mail one tells nobody. */
export function pagerConfirmed(subs: readonly Pick<Subscription, "protocol" | "subscriptionArn">[]): boolean {
  return subs.some((x) => x.protocol === "email" && x.subscriptionArn.startsWith("arn:"));
}

export interface DoorPager {
  /** Sends one notice; throws when the topic refuses it. */
  readonly publish: (subject: string, text: string) => Promise<void>;
  /** Whether the pager has a confirmed subscription; null when it could not be read. */
  readonly confirmed: () => Promise<boolean | null>;
}

/** Cognito returns lowercase door names while the signed roster retains its keeper IDs. */
export function keeperDoor(keeper_id: string): string {
  return `wd-${keeper_id.toLowerCase()}`;
}

/** A reader's door username: `wd-p_` and the first 32 hex of their `email_hmac`. */
export function personDoor(email_hmac: string): string {
  if (!SHA256_HEX.test(email_hmac)) throw new RangeError("a person is an email_hmac");
  return `wd-p_${email_hmac.slice(0, 32).toLowerCase()}`;
}

/** What the gate keeps of the owner's address: a fingerprint, never the address. */
export function ownerFingerprint(address: string): string {
  return createHash("sha256").update(`${OWNER_CONTEXT}${address}`, "utf8").digest("hex");
}

interface Wanted {
  readonly username: string;
  readonly record_sha256: string | null;
  /** The `email_hmac` the stored address must hash to; null where the gate never creates (the founder's door). */
  readonly email_hmac: string | null;
  /** A viewer in their hold: their record has not applied, so the journal names no outcome for it. */
  readonly waiting?: true;
}

/** Every door the effective roster wants, by username. */
function wantedDoors(state: FoldState, now_ms: number): Map<string, Wanted> {
  const out = new Map<string, Wanted>();
  const { keepers, invites } = state.roster;
  for (const k of keepers) {
    if (k.state === "removed") continue;
    if (k.accept === null && k.confirmed_seq === 0) {
      // The genesis founder (genesis is position 0): the owner's door, fixed to the install's address.
      out.set(OWNER_DOOR, { username: OWNER_DOOR, record_sha256: null, email_hmac: null });
      continue;
    }
    if (k.accept === null) {
      // A regenesis founder: a door of their own, from the address the notary stored with the regenesis record and
      // checked against their email_hmac like any other. Never the old founder's wd-owner, which falls out of
      // `wanted` with its keeper and is deleted.
      const rec = state.decisions.find(
        (d) => d.kind === "regenesis" && d.status === "applied" && d.seq !== null && d.seq === k.confirmed_seq,
      );
      const username = keeperDoor(k.keeper_id);
      out.set(username, { username, record_sha256: rec?.body_sha256 ?? null, email_hmac: k.email_hmac });
      continue;
    }
    const inv = invites.find((i) => i.keeper_id === k.keeper_id);
    const username = keeperDoor(k.keeper_id);
    out.set(username, { username, record_sha256: inv?.body_sha256 ?? null, email_hmac: k.email_hmac });
  }
  const held = new Set(keepers.map((k) => k.keeper_id));
  for (const i of invites) {
    if (i.used || i.expires_ms <= now_ms || held.has(i.keeper_id)) continue;
    const username = keeperDoor(i.keeper_id);
    out.set(username, { username, record_sha256: i.body_sha256, email_hmac: i.email_hmac });
  }
  const by = new Map((state.people_records ?? []).map((r) => [r.email_hmac, r.body_sha256]));
  for (const p of state.people) {
    const username = personDoor(p.email_hmac);
    out.set(username, { username, record_sha256: by.get(p.email_hmac) ?? null, email_hmac: p.email_hmac });
  }
  for (const w of viewersWaiting(state)) {
    const username = personDoor(w.email_hmac);
    if (w.status !== "locked" || out.has(username)) continue;
    out.set(username, { username, record_sha256: w.body_sha256, email_hmac: w.email_hmac, waiting: true });
  }
  return out;
}

/**
 * The door usernames the effective roster wants, by the gate's own rule: what `warden door reissue` holds a door
 * to before it mails anyone, so the terminal and the gate cannot disagree about who has a door.
 */
export function wantedDoorNames(state: FoldState, now_ms: number): ReadonlySet<string> {
  return new Set(wantedDoors(state, now_ms).keys());
}

const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));

/** The re-sends already made for one door: how many, and when the last was. */
async function resends(store: GateStore, prefix: string): Promise<{ n: number; last_ms: number }> {
  const listed = await store.list(prefix, DOOR_RESEND_MAX + 1);
  let last = 0;
  for (const e of listed) last = Math.max(last, e.modified_ms ?? 0);
  return { n: listed.length, last_ms: last };
}

function signInIssue(user: DoorUser) {
  if (user.enabled === null) return "The sign-in pool did not report whether the user is enabled.";
  if (!user.enabled) return "The sign-in pool reports that the user is disabled.";
  return user.status === "CONFIRMED" || user.status === "FORCE_CHANGE_PASSWORD"
    ? null
    : "The sign-in pool did not report a usable sign-in status.";
}

function inviteAttempts(marker: string, create = false) {
  return `${DOOR_STATE_PREFIX}attempts/${create ? "create" : "resend"}/${marker.slice(DOOR_STATE_PREFIX.length)}/`;
}

async function sendDoor(
  deps: DoorDeps,
  username: string,
  send: { address: string; inviteMarker?: string } | { resend: true },
  marker: string,
  accepted: "invited" | "resent",
  sha: string | null = null,
): Promise<DoorState> {
  const signedCreate = sha !== null && "address" in send;
  const prefix = inviteAttempts(marker, "address" in send);
  const prior = signedCreate ? null : await newest(deps.store, prefix);
  if ("resend" in send && prior && prior.k >= 2) return "attempt_unknown";
  const receipt = () => enc({ v: 1, at_ms: deps.now() });
  try {
    await deps.cognito.adminCreateUser(deps.poolId, username, send);
  } catch (error) {
    const refusal = refusedSend(error, "resend" in send);
    if (refusal) {
      if (sha === null) {
        if (refusal.state !== "create_refused") await ownerRefusal(deps, refusal.aws, refusal.state);
      } else {
        if ("inviteMarker" in send && send.inviteMarker && refusal.state === "mail_failed")
          await deps.store.putIfAbsent(mailCleanupKey(sha), Buffer.from(send.inviteMarker));
        await refuseRecord(deps.store, sha, refusal.code, false, gateDecision);
      }
      throw error;
    }
    if (sendRefused(error)) return "unread";
    if (signedCreate) {
      const issue = await beginAttempt(deps.store, attemptKey(sha, "door-create"), username);
      return issue && issue !== UNKNOWN_ATTEMPT ? "attempt_unrecorded" : "attempt_unknown";
    }
    await deps.store.putIfAbsent(sequenceKey(prefix, (prior?.k ?? 0) + 1), receipt());
    return "attempt_unknown";
  }
  const proof =
    marker === OWNER_INVITED_KEY && (await newest(deps.store, inviteAttempts(marker, true)))
      ? OWNER_ACKNOWLEDGED_KEY
      : marker;
  await deps.store.putIfAbsent(proof, receipt());
  if (prior) await deps.store.putIfAbsent(sequenceKey(prefix, prior.k + 1), receipt());
  return prior && "resend" in send ? "resent" : accepted;
}

async function ownerInvitationConfirmed(store: GateStore): Promise<boolean> {
  if (sentAt(await store.get(OWNER_ACKNOWLEDGED_KEY)) !== null) return true;
  // Earlier gates could backfill this receipt from a user read after a lost create reply.
  return (
    sentAt(await store.get(OWNER_INVITED_KEY)) !== null &&
    (await newest(store, inviteAttempts(OWNER_INVITED_KEY, true))) === null
  );
}

/**
 * An existing door: `open` once its person has signed in; otherwise the temporary password, re-sent at most twice
 * once it lapsed. Each accepted re-send gets a write-once marker.
 */
async function keepDoor(
  deps: DoorDeps,
  user: DoorUser,
  record: string | null,
  legacyAccepted = false,
): Promise<DoorState> {
  if (signInIssue(user)) return "unread";
  if (user.status === "CONFIRMED") return "open";
  if (record === null && user.username.toLowerCase() !== OWNER_DOOR) return "unread";
  const prefix = `${RESEND_PREFIX}${record ?? OWNER_DOOR}/`;
  const sent = await resends(deps.store, prefix);
  const created =
    record !== null && sentAt(await deps.store.get(`${DOOR_STATE_PREFIX}created/${record}.json`)) !== null;
  // Shipped doors used the username for resend markers. Carry that budget only for a door accepted before per-record receipts.
  const legacy =
    record !== null && legacyAccepted && !created
      ? await resends(deps.store, `${RESEND_PREFIX}${user.username}/`)
      : { n: 0, last_ms: 0 };
  const count = sent.n + legacy.n;
  const last = Math.max(user.modified?.getTime() ?? 0, user.created?.getTime() ?? 0, sent.last_ms, legacy.last_ms);
  const marker = `${prefix}${sent.n + 1}.json`;
  const pending = await newest(deps.store, inviteAttempts(marker));
  if (!pending && deps.now() - last < TEMP_PASSWORD_MS) {
    if (count !== 0) return "resent";
    const confirmed =
      record === null
        ? (await ownerInvitationConfirmed(deps.store)) ||
          (!(await newest(deps.store, inviteAttempts(OWNER_INVITED_KEY, true))) &&
            !(await newest(deps.store, inviteAttempts(OWNER_INVITED_KEY))))
        : created || legacyAccepted;
    return confirmed ? "invited" : "created_unconfirmed";
  }
  if (count >= DOOR_RESEND_MAX) return "not_accepted";
  return sendDoor(deps, user.username, { resend: true }, marker, "resent", record);
}

const MISMATCH = (record: string | null) =>
  ({
    code: "GATE_DOOR_ADDRESS_MISMATCH",
    detail:
      record === null
        ? "the owner's door is fixed to the first address it was made for; another address is refused"
        : `the address stored for record ${record} does not hash to its email_hmac; no sign-in user was created`,
  }) as const;

type OwnerRefusal = { state: NoSignIn; refusals: DoorOutcome["refusals"] };

async function ownerRefusal(deps: DoorDeps, code: string, state?: NoSignIn): Promise<OwnerRefusal>;
async function ownerRefusal(deps: DoorDeps): Promise<OwnerRefusal | null>;
async function ownerRefusal(deps: DoorDeps, newCode?: string, newState?: NoSignIn): Promise<OwnerRefusal | null> {
  const key = `${DOOR_STATE_PREFIX}owner-conflict.json`;
  const retryable = newCode !== undefined && newState === "create_refused";
  const next = newCode === undefined ? null : Buffer.from(newState ? `${newCode}/${newState}` : newCode);
  if (next !== null && !retryable) await deps.store.putIfAbsent(key, next);
  const stored = retryable ? next : await deps.store.get(key);
  if (stored === null) {
    if (newCode) throw new Error("The pool refusal could not be recorded.");
    return null;
  }
  const [raw, saved] = Buffer.from(stored).toString().split("/");
  const code = raw && /^[A-Za-z]{1,64}$/.test(raw) ? raw : "IdentityConflict";
  const [state, gate] =
    code === "OwnerAddressMismatch"
      ? (["address_taken", "GATE_DOOR_ADDRESS_TAKEN"] as const)
      : poolRefusal(code, saved === "resend_failed", saved === "identity_conflict" || saved === undefined);
  if (state === "create_refused" && !retryable) return null;
  if (retryable) {
    return {
      state,
      refusals: [
        {
          code: gate,
          detail: `The setup pool refused the invitation (${code}). Check its configuration. The install service will retry.`,
        },
      ],
    };
  }
  if (state === "resend_failed" || state === "mail_failed" || state === "create_refused") {
    return {
      state,
      refusals: [
        {
          code: gate,
          detail: `The setup invitation was not delivered (${code}). Verify the owner account and run warden door reissue <e-mail> with the setup address.`,
        },
      ],
    };
  }
  const reason =
    code === "OwnerAddressMismatch"
      ? "The verified email assigned to wd-owner differs from the setup address."
      : `Cognito reported ${code}: ${state === "address_taken" ? "the setup email is already assigned to a pool user" : state === "username_taken" ? "the wd-owner username is already in use" : "the wd-owner identity conflicts with an existing user"}.`;
  const detail = [
    `${reason} Automatic invitations stopped.`,
    `Inspect the user pool in ${deps.poolId.split("_")[0]} and confirm which username holds the original setup address.`,
    "After resolving the conflict, run warden door reissue <e-mail> with the verified setup address.",
  ];
  return { state, refusals: detail.map((detail) => ({ code: gate, detail })) };
}

const mailCleanupKey = (sha: string) => attemptKey(sha, "door-mail-cleanup");

async function cleanFailedCreate(deps: DoorDeps, sha: string, username: string) {
  const bytes = await deps.store.get(mailCleanupKey(sha));
  if (!bytes) return;
  const marker = new TextDecoder().decode(bytes);
  const user = await deps.cognito.adminGetUser(deps.poolId, username);
  if (!marker || user?.inviteMarker !== marker || !user.subject || user.status !== "FORCE_CHANGE_PASSWORD") return;
  const key = attemptKey(sha, "door-mail-subject");
  const subject = Buffer.from(user.subject);
  if ((await deps.store.putIfAbsent(key, subject)) === "exists") {
    const first = await deps.store.get(key);
    if (!first || !subject.equals(first)) return;
  }
  await deps.cognito.adminDeleteUser(deps.poolId, username, { subject: user.subject, marker });
}

async function preGenesisDoor(deps: DoorDeps): Promise<DoorOutcome> {
  const none: DoorOutcome = { rows: [], records: [], refusals: [] };
  if (deps.ownerAddress === undefined) return none;
  const row = (state: DoorState): DoorOutcome => ({
    rows: [{ username: OWNER_DOOR, record_sha256: null, state }],
    records: [],
    refusals: state === "mismatch" ? [MISMATCH(null)] : [],
  });
  const raw = await deps.ownerAddress();
  const address = raw === null ? null : doorAddress(raw.trim().toLowerCase());
  if (address === null) return row("no_address");
  const fp = ownerFingerprint(address);
  if ((await deps.store.putIfAbsent(OWNER_KEY, enc({ v: 1, fingerprint: fp }))) === "exists") {
    const held = await deps.store.get(OWNER_KEY);
    let heldFp: unknown = null;
    try {
      heldFp =
        held === null ? null : (JSON.parse(new TextDecoder().decode(held)) as { fingerprint?: unknown }).fingerprint;
    } catch {
      heldFp = null;
    }
    if (heldFp !== fp) return row("mismatch");
  }
  const blocked = await ownerRefusal(deps);
  const user = await deps.cognito.adminGetUser(deps.poolId, OWNER_DOOR, address).catch((error) => {
    if (blocked) return null;
    throw error;
  });
  if (blocked && !(user?.enabled && user.status === "CONFIRMED" && user.matchesAddress))
    return { ...row(blocked.state), refusals: blocked.refusals };
  try {
    if (user !== null) {
      if (user.matchesAddress === false) {
        return { ...row("address_taken"), refusals: (await ownerRefusal(deps, "OwnerAddressMismatch")).refusals };
      }
      if (user.matchesAddress === undefined)
        return {
          ...row("unread"),
          refusals: [{ code: "GATE_EXECUTE_PENDING", detail: "The pool did not verify the setup user's email." }],
        };
      const issue = signInIssue(user);
      if (issue) return { ...row("unread"), refusals: [{ code: "GATE_EXECUTE_PENDING", detail: issue }] };
      if (user.status === "CONFIRMED") return row("open");
      const first = await ownerInvitationConfirmed(deps.store);
      const pendingCreate = !first && (await newest(deps.store, inviteAttempts(OWNER_INVITED_KEY, true)));
      const pendingResend = !first && (await newest(deps.store, inviteAttempts(OWNER_INVITED_KEY)));
      if (pendingCreate && pendingResend) return row("created_unconfirmed");
      if (first || (!pendingCreate && !pendingResend)) return row(await keepDoor(deps, user, null));
    }
    if (deps.ownerConsoleReady && !(await deps.ownerConsoleReady().catch(() => false))) return row("held");
    return row(await sendDoor(deps, OWNER_DOOR, user ? { resend: true } : { address }, OWNER_INVITED_KEY, "invited"));
  } catch (error) {
    const failed = refusedSend(error);
    const refusal =
      failed?.state === "create_refused"
        ? await ownerRefusal(deps, failed.aws, failed.state)
        : await ownerRefusal(deps);
    if (!refusal) return row("attempt_unrecorded");
    return { ...row(refusal.state), refusals: refusal.refusals };
  }
}

/**
 * Drives the edge pool's `wd-` users to the doors the fold wants. Each door is judged on its own: one that cannot be
 * read is `unread` and the rest go on. Removal runs only over a whole listing of the pool's `wd-` users.
 */
export async function reconcileDoors(state: FoldState, deps: DoorDeps): Promise<DoorOutcome> {
  if (state.status === "awaiting_genesis") return await preGenesisDoor(deps);
  if (state.status !== "folded" || state.degraded !== null) return { rows: [], records: [], refusals: [] };
  const wanted = wantedDoors(state, deps.now());
  const rows: DoorRow[] = [];
  const records: JournalRecord[] = [];
  const refusals: DoorOutcome["refusals"][number][] = [];
  let key: Uint8Array | null = null;

  // Retire obsolete usernames before a new invitation can claim their email alias.
  // An incomplete listing never permits deletion or a new alias claim.
  const unresolved: string[] = [];
  const removed: DoorRow[] = [];
  let listed: DoorUser[] | null = [];
  let token: string | null = null;
  try {
    for (let page = 0; ; page++) {
      if (page >= LIST_PAGES) {
        listed = null;
        break;
      }
      const p = await deps.cognito.listDoorUsers(deps.poolId, token);
      listed.push(...p.items);
      if (p.next === null) break;
      token = p.next;
    }
  } catch {
    listed = null;
  }
  for (const u of listed ?? []) {
    const username = u.username.toLowerCase();
    if (!username.startsWith("wd-") || wanted.has(username)) continue;
    try {
      await deps.cognito.adminDeleteUser(deps.poolId, u.username);
      removed.push({ username, record_sha256: null, state: "removed" });
    } catch {
      unresolved.push(u.username);
      removed.push({ username, record_sha256: null, state: "unread" });
    }
  }

  for (const w of [...wanted.values()].sort((a, b) => (a.username < b.username ? -1 : 1))) {
    const at = (s: DoorState) => rows.push({ username: w.username, record_sha256: w.record_sha256, state: s });
    try {
      const sha = w.record_sha256;
      let prior = sha === null ? null : await recordDecision(deps.store, sha);
      if (sha && prior?.outcome !== "refused" && (await deps.store.get(mailCleanupKey(sha))))
        prior = await refuseRecord(deps.store, sha, "GATE_DOOR_MAIL_FAILED", false, gateDecision);
      const display =
        state.people.find((p) => p.email_hmac === w.email_hmac)?.display ??
        state.roster.invites.find((i) => i.body_sha256 === sha)?.display ??
        state.decisions.find((x) => x.body_sha256 === sha)?.reader?.display;
      if (sha !== null && prior?.outcome === "refused") {
        const status = (prior.refusal && refusalStates[prior.refusal]) || "create_refused";
        if (status === "mail_failed") await cleanFailedCreate(deps, sha, w.username);
        at(status);
        if (w.waiting !== true) records.push(prior);
        if (display !== undefined && status !== "mismatch") await tellNoSignIn(deps, sha, display, status);
        continue;
      }
      const applied = async () => {
        if (sha !== null && w.waiting !== true)
          records.push(await finishRecord(deps.store, { record_sha256: sha, outcome: "applied" }));
      };
      const attempt = sha === null ? null : attemptKey(sha, "door-create");
      const started = prior === null && attempt !== null && (await deps.store.get(attempt)) !== null;
      const legacyAccepted =
        prior?.outcome === "applied" || (attempt !== null && (await deps.store.get(`${attempt}.accepted`)) !== null);
      const user = await deps.cognito.adminGetUser(deps.poolId, w.username);
      const d = sha === null ? null : viewerOnNotice(state, sha);
      const showRefusal = async (sha: string, no: NonNullable<ReturnType<typeof refusedSend>>) => {
        const refused = await recordDecision(deps.store, sha);
        if (refused?.outcome !== "refused") throw new Error("The recorded door refusal could not be read.");
        // A user made before the mail failed would read as invited with nothing sent.
        if (no.state === "mail_failed") await cleanFailedCreate(deps, sha, w.username);
        at(no.state);
        if (w.waiting !== true) records.push(refused);
        refusals.push({
          code: no.code,
          detail:
            no.state === "resend_failed"
              ? `Resend not delivered: ${no.aws}. Sign a fresh invitation.`
              : `The sign-in pool refused record ${sha} (${no.aws}). Resolve the refusal and sign a new invitation.`,
        });
        if (display !== undefined) await tellNoSignIn(deps, sha, display, no.state);
      };
      const existing = async (user: DoorUser) => {
        const owner = user.username.toLowerCase() === OWNER_DOOR && sha === null;
        if (owner && user.status !== "CONFIRMED") {
          const blocked = await ownerRefusal(deps);
          if (blocked) {
            at(blocked.state);
            refusals.push(...blocked.refusals);
            return;
          }
        }
        let s: DoorState;
        try {
          s = await keepDoor(deps, user, sha, legacyAccepted);
        } catch (e) {
          const no = refusedSend(e, true);
          if (owner && no) {
            const refusal =
              no.state === "create_refused" ? await ownerRefusal(deps, no.aws, no.state) : await ownerRefusal(deps);
            if (!refusal) throw e;
            at(refusal.state);
            refusals.push(...refusal.refusals);
            return;
          }
          if (sha === null || no === null) throw e;
          await showRefusal(sha, no);
          return;
        }
        at(s);
        if (s === "open" || s === "invited" || s === "resent") await applied();
        else
          refusals.push({
            code: "GATE_EXECUTE_PENDING",
            detail:
              signInIssue(user) ??
              (s === "created_unconfirmed"
                ? "The sign-in user exists. The invitation is unconfirmed and needs a resend."
                : s === "attempt_unknown"
                  ? UNKNOWN_ATTEMPT
                  : s === "unread"
                    ? "The pool did not accept the request. The install service will retry."
                    : "The temporary sign-in invitation has expired."),
          });
      };
      if (user !== null && d === null && !started) {
        await existing(user);
        continue;
      }
      if (w.record_sha256 === null || w.email_hmac === null) {
        at("no_address");
        continue;
      }
      const opening = await deps.store.get(doorKey(w.record_sha256));
      if (opening === null) {
        at("no_address");
        continue;
      }
      const owner =
        w.record_sha256 === state.install?.genesis_body_sha256 ? (state.genesis?.owner_channel ?? null) : undefined;
      const hmac = w.email_hmac;
      if (owner) key ??= await deps.peopleKey();
      const address = readDoorFile(opening, owner, (token) => key && doorSealer(key).open(token, hmac));
      if (address !== null) key ??= await deps.peopleKey();
      if (address === null || key === null || !sameHmac(emailHmac(key, address), w.email_hmac)) {
        at("mismatch");
        records.push(
          await refuseRecord(deps.store, w.record_sha256, "GATE_DOOR_ADDRESS_MISMATCH", false, gateDecision),
        );
        refusals.push(MISMATCH(w.record_sha256));
        continue;
      }
      const held = d === null ? null : await heldForNotice(deps, d, address);
      if (held !== null) {
        // A sign-in left from before (a viewer removed and re-added) is no door until the notice's hold has passed.
        if (user !== null) await deps.cognito.adminDeleteUser(deps.poolId, w.username);
        at(held);
        continue;
      }
      if (user !== null) {
        if (started) {
          const observed = await deps.cognito.adminGetUser(deps.poolId, w.username, address);
          if (!observed?.enabled || signInIssue(observed) || observed.matchesAddress === undefined) {
            at("attempt_unknown");
            refusals.push({ code: "GATE_EXECUTE_PENDING", detail: UNKNOWN_ATTEMPT });
            continue;
          }
          if (!observed.matchesAddress) {
            await refuseRecord(deps.store, w.record_sha256, "GATE_DOOR_USERNAME_TAKEN", false, gateDecision);
            await showRefusal(w.record_sha256, {
              state: "username_taken",
              code: "GATE_DOOR_USERNAME_TAKEN",
              aws: "UsernameExistsException",
            });
            continue;
          }
          await existing(observed);
          continue;
        }
        await existing(user);
        continue;
      }
      if (listed === null) {
        at("unread");
        continue;
      }
      // A failed removal holds only a potentially conflicting invitation. Do not
      // consume its signed create attempt until the old alias is known to be free.
      let busy = false;
      for (const name of unresolved) {
        const old = await deps.cognito.adminGetUser(deps.poolId, name, address);
        if (old && old.matchesAddress !== false) {
          busy = true;
          break;
        }
      }
      if (busy) {
        at("unread");
        continue;
      }
      try {
        const result = await sendDoor(
          deps,
          w.username,
          { address, inviteMarker: randomUUID() },
          `${DOOR_STATE_PREFIX}created/${w.record_sha256}.json`,
          "invited",
          w.record_sha256,
        );
        at(result);
        if (result !== "invited") {
          refusals.push({
            code: "GATE_EXECUTE_PENDING",
            detail:
              result === "unread"
                ? "The pool did not accept the request. The install service will retry."
                : UNKNOWN_ATTEMPT,
          });
          continue;
        }
      } catch (e) {
        const no = refusedSend(e);
        if (!no) throw e;
        await showRefusal(w.record_sha256, no);
        continue;
      }
      await applied();
    } catch {
      at("unread");
    }
  }

  rows.push(...removed);
  for (const r of await cancelledAfterNotice(state, deps)) rows.push(r);
  return { rows, records, refusals };
}

/** A sole approver's viewer on a row shorter than the access day, with no Witness to tell the owner. */
function viewerOnNotice(state: FoldState, record: string): DecisionView | null {
  const d = state.decisions.find((x) => x.body_sha256 === record && x.kind === "people.set");
  if (d === undefined || !d.solo || (state.witness ?? null) !== null) return null;
  return d.lock_s * 1000 < ACCESS_DAY_MS ? d : null;
}

const noticeKey = (record: string, part: "claim" | "sent" | "cancelled" | NoSignIn) =>
  `${NOTICE_PREFIX}${record}/${part}.json`;

function sentAt(bytes: Uint8Array | null): number | null {
  if (bytes === null) return null;
  try {
    const at = (JSON.parse(new TextDecoder().decode(bytes)) as { at_ms?: unknown }).at_ms;
    return typeof at === "number" && Number.isSafeInteger(at) ? at : null;
  } catch {
    return null;
  }
}

/**
 * Why a viewer's door waits, or null when it may be made now. The notice is claimed once, then sent, then its time
 * written once: a claim with no time is a refused send, never sent again, and the viewer waits the access day.
 */
async function heldForNotice(deps: DoorDeps, d: DecisionView, address: string): Promise<DoorState | null> {
  const now = deps.now();
  const hold = d.lock_s * 1000;
  const planned = d.apply_at ?? d.effective_at ?? now;
  let at = sentAt(await deps.store.get(noticeKey(d.body_sha256, "sent")));
  let claimed = at !== null || (await deps.store.get(noticeKey(d.body_sha256, "claim"))) !== null;
  const pager = deps.pager;
  if (!claimed && pager !== undefined && (await pager.confirmed().catch(() => null)) === true) {
    claimed = (await deps.store.putIfAbsent(noticeKey(d.body_sha256, "claim"), enc({ v: 1, at_ms: now }))) === "put";
    if (claimed) {
      try {
        const end = holdEnds(planned, now, hold);
        // A cancel counts until the record takes effect (authority/kernel/locks.ts), not until it applies.
        const effective = d.effective_at ?? (d.active_ms ?? d.lm) + hold;
        const lines = VIEWER_NOTICE.lines(d.reader?.display ?? "", address, end, end !== planned, effective, now);
        await pager.publish(VIEWER_NOTICE.subject, lines.join("\n"));
        await deps.store.putIfAbsent(noticeKey(d.body_sha256, "sent"), enc({ v: 1, at_ms: now }));
        at = now;
      } catch {
        at = null;
      }
    }
  }
  if (at === null) return now >= (d.active_ms ?? d.lm) + ACCESS_DAY_MS ? null : claimed ? "notice_refused" : "held_day";
  const end = holdEnds(planned, at, hold);
  return end === planned || now >= end ? null : "held";
}

const TRANSIENT_SERVER_REFUSALS = new Set([
  "InternalErrorException",
  "InternalError",
  "ServiceUnavailableException",
  "ServiceUnavailable",
]);

function sendRefused(e: unknown): boolean {
  return (
    (e instanceof AwsError &&
      e.kind !== "malformed" &&
      (e.kind !== "server" || TRANSIENT_SERVER_REFUSALS.has(e.code))) ||
    (e instanceof TransportError && e.beforeConnection) ||
    e instanceof ProxyRefusedError ||
    (e instanceof TransportError && e.failure === "bad_request")
  );
}

const refusalStates: Partial<Record<GateCode, NoSignIn | "mismatch">> = {
  GATE_DOOR_ADDRESS_MISMATCH: "mismatch",
  GATE_DOOR_ADDRESS_TAKEN: "address_taken",
  GATE_DOOR_USERNAME_TAKEN: "username_taken",
  GATE_DOOR_IDENTITY_CONFLICT: "identity_conflict",
  GATE_DOOR_MAIL_FAILED: "mail_failed",
  GATE_DOOR_RESEND_FAILED: "resend_failed",
};

const REFUSED: Readonly<Record<string, readonly [NoSignIn, GateCode]>> = {
  UsernameExistsException: ["username_taken", "GATE_DOOR_USERNAME_TAKEN"],
  AliasExistsException: ["address_taken", "GATE_DOOR_ADDRESS_TAKEN"],
  CodeDeliveryFailureException: ["mail_failed", "GATE_DOOR_MAIL_FAILED"],
};

/** The kinds of AWS error that are the pool's own answer to the create; any other leaves the door unread. */
const POOL_ANSWERS: ReadonlySet<string> = new Set(["client", "conflict", "precondition"]);

/** A create the pool refused, or null for one it did not answer (denied, throttled, failed, unreadable). */
function refusedSend(e: unknown, resend = false): { state: NoSignIn; code: GateCode; aws: string } | null {
  if (
    !(e instanceof AwsError) ||
    e.service !== "cognito-idp" ||
    e.operation !== "AdminCreateUser" ||
    THROTTLE_CODES.has(e.code) ||
    TRANSIENT_SERVER_REFUSALS.has(e.code) ||
    !POOL_ANSWERS.has(e.kind)
  )
    return null;
  const [state, code] = poolRefusal(e.code, resend, e.kind === "conflict");
  return { state, code, aws: e.code };
}

function poolRefusal(code: string, resend: boolean, conflict: boolean): readonly [NoSignIn, GateCode] {
  if (resend && code === "CodeDeliveryFailureException") return ["resend_failed", "GATE_DOOR_RESEND_FAILED"];
  return (
    REFUSED[code] ??
    (conflict || code === "ResourceConflictException"
      ? (["identity_conflict", "GATE_DOOR_IDENTITY_CONFLICT"] as const)
      : (["create_refused", "GATE_DOOR_CREATE_REFUSED"] as const))
  );
}

/** Tells the pager once per cause that a person has no sign-in; an unanswered publish keeps its write-once claim. */
async function tellNoSignIn(deps: DoorDeps, record: string, display: string, why: NoSignIn): Promise<void> {
  const key = noticeKey(record, why);
  try {
    if (deps.pager === undefined || (await deps.store.get(key)) !== null) return;
    if ((await deps.pager.confirmed()) !== true) return;
    if (await beginAttempt(deps.store, attemptKey(record, `door-notice-${why}`), record)) return;
    await deps.pager.publish(
      why === "resend_failed" ? "Warden: an invitation resend was not delivered" : VIEWER_REFUSED_NOTICE.subject,
      VIEWER_REFUSED_NOTICE.lines(display, why).join("\n"),
    );
    await deps.store.putIfAbsent(key, enc({ v: 1, at_ms: deps.now() }));
  } catch {
    return;
  }
}

/** One `cancelled` row for each noticed viewer record cancelled before its door, written once. */
async function cancelledAfterNotice(state: FoldState, deps: DoorDeps): Promise<DoorRow[]> {
  const out: DoorRow[] = [];
  for (const d of state.decisions) {
    if (d.kind !== "people.set" || d.reader === undefined || (d.status !== "vetoed" && d.status !== "withdrawn"))
      continue;
    try {
      if ((await deps.store.get(noticeKey(d.body_sha256, "sent"))) === null) continue;
      if ((await deps.store.putIfAbsent(noticeKey(d.body_sha256, "cancelled"), enc({ v: 1 }))) !== "put") continue;
      out.push({ username: personDoor(d.reader.email_hmac), record_sha256: d.body_sha256, state: "cancelled" });
    } catch {
      out.push({ username: personDoor(d.reader.email_hmac), record_sha256: d.body_sha256, state: "unread" });
    }
  }
  return out;
}
