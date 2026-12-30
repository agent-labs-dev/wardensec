import { randomBytes } from "node:crypto";
import {
  AUTHORITY_CLASSES,
  AUTHORITY_CTX,
  type AuthorityClass,
  type AuthorityKind,
  FLOATING_CLASSES,
  HEADER_FIELDS,
  isAuthorityKind,
  KIND_CLASSES,
  linkKindFor,
  MAX_NOTE_CHARS,
  MAX_SIGN_SPAN_MS,
  readBody,
} from "../../authority/kernel/body.js";
import { canon, hasHiddenChar } from "../../authority/kernel/canon.js";
import { recordFloorOf } from "../../authority/kernel/change-waits.js";
import { formatUtcSeconds, fromLastModified } from "../../authority/kernel/clock.js";
import type { WarrantFacts } from "../../authority/kernel/describe.js";
import { changeWaitRowFor } from "../../authority/kernel/draft-wait.js";
import { type FoldState, readRef } from "../../authority/kernel/fold.js";
import { frozenMaySign } from "../../authority/kernel/freeze.js";
import { readQuorums } from "../../authority/kernel/genesis.js";
import { applyConfirm, applyCredentialRevoke, applyRemove, censusFacts } from "../../authority/kernel/keepers.js";
import { type LockFacts, lockRowFor } from "../../authority/kernel/kinds/index.js";
import type { PolicyClass } from "../../authority/kernel/policykeys.js";
import { census, checkQuorumSet, quorumNeed } from "../../authority/kernel/quorum.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import type { KeyClass } from "../../authority/kernel/webauthn.js";
import { sha256Hex } from "../../model/primitives.js";
import { linkWithBody, type TooLargeDetail, tooLargeForDraft } from "./limits.js";

// (step 1): the console drafts an authority record. It folds, takes the last accepted record as `prev` for an
// exact-link class or as `anchor` for a floating one, builds the body from the kind's own form fields and nothing the
// person did not choose, stamps `created` and `sign_by` from the console's clock, and works out the facts the warrant
// shows. Every check here is courtesy: the signer refuses what it cannot render, the notary admits or refuses, and the
// kernel in each folder is the law. Nothing here signs, writes or decides.

/** The closed words a draft is refused with; each page sentence is keyed by one. */
export const DRAFT_REFUSALS = Object.freeze([
  "ledger_not_folded",
  "ledger_degraded",
  "unknown_kind",
  "enrolment_kind",
  "wrong_class",
  "not_a_keeper",
  "no_live_key",
  "no_keepers",
  "below_floor",
  "credential_frozen",
  "census_drop_unavailable",
  "bad_fields",
  "header_field",
  "hidden_character",
  "bad_note",
  "bad_body",
  "too_large",
  // the draft route's own: a form kind posted without its form, and a kind whose console form is owed.
  "form_required",
  "no_form",
] as const);
export type DraftRefusal = (typeof DRAFT_REFUSALS)[number];

// Kinds made by an enrolment ceremony or the bench, never drafted by the console.
const CEREMONY_KINDS: ReadonlySet<string> = new Set(["genesis", "regenesis", "keeper.accept"]);
/** A console intent token's length, held in the draft's link before one is issued (console/intent.ts: 66). */
const INTENT_PLACEHOLDER = "x".repeat(66);

export interface DraftInput {
  /** The kind, from the route. */
  readonly kind: string;
  /** The class the form chose among the kind's classes. */
  readonly cls: string;
  /** The kind's own fields as strict JSON text, never a header field. */
  readonly fields: string;
  readonly note: string;
  /** The keeper the signed-in person is, as the authority deps resolve it. */
  readonly actor: string | null;
  /** The lock facts the kind's lock row reads (a root.long policy change, or the away_end row when ending away mode early). */
  readonly lock_facts?: LockFacts;
  /**
   * a `policy.change`'s key value before it, carried in the warrant's facts so the signer says "On to Off". The kernel
   * and the signer refuse it unless its hash is the body's signed `effect.before_sha256`. For an `install.params`, one
   * clear value before per change (null when not known), each held to that change's `before_sha256`.
   */
  readonly before?: Json;
}

export interface SignerCredential {
  readonly id: string;
  readonly key_class: KeyClass;
}

export interface AuthorityDraft {
  readonly kind: AuthorityKind;
  readonly cls: AuthorityClass;
  readonly text: string;
  readonly bodySha256: string;
  /** A floating record goes to the next free key and never needs a re-sign. */
  readonly floating: boolean;
  readonly facts: WarrantFacts;
  readonly credentials: readonly SignerCredential[];
}

export type DraftOutcome =
  | { ok: true; draft: AuthorityDraft }
  | { ok: false; refusal: DraftRefusal; tooLarge?: TooLargeDetail };

/** The intent form id a decide reply must carry: the console refuses any returned body but the one it drafted. */
export function authorityFormId(bodySha256: string): string {
  return `authority:${bodySha256}`;
}

/** The form id the draft forms of every page are issued for. */
export const AUTHORITY_DRAFT_FORM = "authority-draft";

export function newNonce(): string {
  return randomBytes(16).toString("base64url");
}

function isClass(v: string): v is AuthorityClass {
  return (AUTHORITY_CLASSES as readonly string[]).includes(v);
}

function no(refusal: DraftRefusal): DraftOutcome {
  return { ok: false, refusal };
}

function decisionFloor(
  state: FoldState,
  kind: AuthorityKind,
  cls: AuthorityClass,
  policyKey?: string,
  lockFacts: LockFacts = {},
): KeyClass {
  return recordFloorOf(
    kind,
    cls,
    (key) => state.policy[key] ?? null,
    policyKey === undefined ? { kind } : { kind: "policy", key: policyKey },
    lockFacts,
    state.roster.keepers,
  );
}

export function decisionCensus(
  state: FoldState,
  kind: AuthorityKind,
  cls: AuthorityClass,
  policyKey?: string,
  lockFacts: LockFacts = {},
  subject: string | null = null,
): number {
  return census(state.roster.keepers, subject, decisionFloor(state, kind, cls, policyKey, lockFacts));
}

export function draftAuthority(
  state: FoldState,
  input: DraftInput,
  now: Date,
  nonce: string = newNonce(),
): DraftOutcome {
  if (!isAuthorityKind(input.kind)) return no("unknown_kind");
  const kind = input.kind;
  if (CEREMONY_KINDS.has(kind)) return no("enrolment_kind");
  if (state.degraded !== null) return no("ledger_degraded");
  const install = state.install;
  const head = state.head;
  if (state.status !== "folded" || install === null || head === null) return no("ledger_not_folded");
  if (!isClass(input.cls) || !(KIND_CLASSES[kind] as readonly string[]).includes(input.cls)) return no("wrong_class");
  const cls = input.cls;
  const linkKind = linkKindFor(kind, cls);
  if (linkKind !== "prev" && linkKind !== "anchor") return no("wrong_class");

  const keeper = state.roster.keepers.find((k) => k.keeper_id === input.actor);
  if (keeper === undefined || keeper.state !== "confirmed") return no("not_a_keeper");

  // Strict JSON (no duplicate key, no lone surrogate); canonical form is the console's to produce, not the form's.
  // Length alone is not refused here: a long list that the kernel reads is held to the signable bound below and
  // refused there by its field's name, while a body the signer can open and take back may be drafted.
  const parsed = parseStrict(input.fields);
  if (!parsed.ok || parsed.value === null || typeof parsed.value !== "object" || Array.isArray(parsed.value)) {
    return no("bad_fields");
  }
  const fields = parsed.value as Readonly<Record<string, Json>>;
  if (Object.keys(fields).some((k) => (HEADER_FIELDS as readonly string[]).includes(k))) return no("header_field");
  // Resolve targets against the folded ledger. Neither a posted class nor an embedded body proves its status.
  const targetRef = kind === "revoke" || kind === "veto" || kind === "withdraw" ? readRef(fields) : null;
  const targetDecision =
    targetRef === null
      ? undefined
      : state.decisions.find(
          (d) =>
            d.body_sha256 === targetRef.body_sha256 &&
            (d.seq === targetRef.seq || (kind !== "revoke" && d.seq === null)),
        );
  const pending = targetDecision?.status === "pending" || targetDecision?.status === "locked";
  const frozen = new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
  const keys = keeper.credentials.filter(
    (c) =>
      c.state === "live" &&
      (!frozen.has(c.credential_id) ||
        (cls === "restraint" &&
          (kind !== "withdraw" ||
            fields.all_waiting === true ||
            (pending && targetDecision?.author === keeper.keeper_id)) &&
          frozenMaySign({
            kind,
            own_credential: fields.credential_id === c.credential_id,
            target_quieting:
              (targetDecision?.cls === "quiet" || targetDecision?.cls === "quiet.narrow") &&
              (pending || targetDecision.status === "applied"),
            target_regenesis: targetDecision?.kind === "regenesis" && pending,
          }))),
  );
  if (keys.length === 0) return no("no_live_key");

  // Every record says why in its own words: one to 200 characters (the kernel's rule).
  const noteChars = typeof input.note === "string" ? [...input.note].length : 0;
  if (noteChars < 1 || noteChars > MAX_NOTE_CHARS) return no("bad_note");

  const created = Math.floor(now.getTime() / 1000) * 1000;
  const target = { seq: head.seq, hash: head.hash };
  const text = canon({
    ...fields,
    ctx: AUTHORITY_CTX,
    kind,
    instance_id: install.instance_id,
    hub_account_id: install.hub_account_id,
    generation: install.generation,
    epoch: state.epoch,
    epoch_root: state.epoch_root,
    link: linkKind === "prev" ? { prev: target } : { anchor: target },
    created: formatUtcSeconds(created),
    sign_by: formatUtcSeconds(created + MAX_SIGN_SPAN_MS),
    actor: keeper.keeper_id,
    nonce,
    note: input.note,
  });
  if (hasHiddenChar(text)) return no("hidden_character");
  if (!readBody(text).ok) return no("bad_body");

  const policyKey =
    kind === "policy.change" &&
    typeof fields.change === "object" &&
    fields.change !== null &&
    !Array.isArray(fields.change) &&
    typeof (fields.change as { readonly key?: unknown }).key === "string"
      ? (fields.change as { readonly key: string }).key
      : undefined;
  const policyRow =
    kind === "policy.change" && state.change_waits !== undefined
      ? state.change_waits.rows[changeWaitRowFor(cls as PolicyClass, input.lock_facts ?? {}, policyKey)]
      : undefined;
  if (policyRow !== undefined && !policyRow.available) return no(policyRow.reason);
  const rowSigner =
    policyRow?.available === true ? policyRow.signers.find((s) => s.keeper_id === keeper.keeper_id) : undefined;
  if (policyRow?.available === true && rowSigner === undefined) return no("below_floor");
  const eligible = rowSigner === undefined ? null : new Set(rowSigner.credential_ids);
  const signerKeys = eligible === null ? keys : keys.filter((c) => eligible.has(c.credential_id));
  const firstKey = signerKeys[0];
  if (!firstKey) return no("below_floor");

  let subject: string | null = null;
  let lockFacts = input.lock_facts ?? {};
  if (kind === "keeper.remove" || kind === "keeper.confirm" || kind === "credential.revoke") {
    // Run the same roster transition as the fold. Only credential ownership matters before a key is chosen.
    const rec = {
      seq: head.seq + 1,
      lm: fromLastModified(now.getTime()),
      body_c14n: text,
      signer: { keeper_id: keeper.keeper_id, credential_id: firstKey.credential_id },
    };
    const floor = decisionFloor(state, kind, "root");
    const guardFloor = state.trust.adopted?.fold_rules?.includes("last_credential") ? floor : undefined;
    const result =
      kind === "keeper.remove"
        ? applyRemove(state.roster, rec, guardFloor)
        : kind === "keeper.confirm"
          ? applyConfirm(state.roster, rec)
          : applyCredentialRevoke(state.roster, rec, guardFloor);
    if (!result.ok) return no("bad_fields");
    if (result.cls !== undefined && result.cls !== cls) return no("wrong_class");
    if (cls === "root") {
      subject = result.subject;
      lockFacts = censusFacts(state.roster, result.roster, floor);
      if (kind === "keeper.confirm" && state.roster.invites.some((i) => i.seq === 0 && i.keeper_id === subject))
        lockFacts = { ...lockFacts, census_raise: false };
    }
  } else if (kind === "credential.freeze" && cls !== "restraint") {
    subject =
      state.roster.keepers.find((k) => k.credentials.some((c) => c.credential_id === fields.credential_id))
        ?.keeper_id ?? null;
  } else if (kind === "quorum.set") {
    const proposed = readQuorums(fields.quorum);
    if (proposed === null) return no("bad_fields");
    const result = checkQuorumSet(proposed, state.quorums, census(state.roster.keepers));
    if (!result.ok) return no("bad_fields");
    lockFacts = { long: result.lowers };
  } else if (kind === "release.adopt") {
    lockFacts = { long: true };
  }
  const k = decisionCensus(state, kind, cls, policyKey, lockFacts, subject);
  const need = quorumNeed(kind, cls, k, state.quorums);
  if (policyRow === undefined && !need.available) return no("no_keepers");
  const classes = new Set(signerKeys.map((c) => c.key_class));
  const adoption = kind === "release.adopt" && !Object.hasOwn(fields, "seq") ? state.adoption_review : undefined;
  const policyNeed =
    policyRow?.available === true
      ? { keepers: policyRow.keepers, quorum: policyRow.quorum, solo: policyRow.solo }
      : undefined;
  const ref = fields.ref as { readonly body_sha256?: string } | undefined;
  const removalProjection =
    kind === "install.decommission"
      ? state.removal_review?.current
      : kind === "approve" && typeof ref?.body_sha256 === "string"
        ? state.removal_review?.approvals[ref.body_sha256]
        : undefined;
  const facts: WarrantFacts = {
    class: cls,
    quorum: need.available ? need.need : 1,
    keepers: k,
    lock_row: lockRowFor(kind, cls, lockFacts),
    solo: need.available ? need.solo : false,
    ...adoption,
    ...(removalProjection === undefined ? {} : { removal_projection: removalProjection }),
    ...policyNeed,
    signer_key_class: classes.size === 1 ? firstKey.key_class : null,
    license_blocks: false,
    install_sha256: install.genesis_hash,
    ...(input.before === undefined || (kind !== "policy.change" && kind !== "install.params")
      ? {}
      : { before: input.before }),
  };
  const draft: AuthorityDraft = {
    kind,
    cls,
    text,
    bodySha256: sha256Hex(text),
    floating: FLOATING_CLASSES.has(cls),
    facts,
    credentials: signerKeys.map((c) => ({ id: c.credential_id, key_class: c.key_class })),
  };
  // The drafter's bound is the signable bound: the finished link this draft will be handed over in (an enrolment
  // link for a spare passkey, a warrant link otherwise) must be one the signer opens, and the record must come
  // back whole. This is the one check every producer of a signed record passes through.
  const rest =
    kind === "credential.add"
      ? {
          facts,
          credentials: draft.credentials,
          exclude: seenCredentialIds(state),
          return: decidePath(kind),
          intent: INTENT_PLACEHOLDER,
        }
      : {
          facts,
          credentials: draft.credentials,
          return: decidePath(kind),
          intent: INTENT_PLACEHOLDER,
        };
  const tooLarge = tooLargeForDraft(text, rest, kind);
  if (tooLarge !== null) return { ok: false, refusal: "too_large", tooLarge };
  return { ok: true, draft };
}

/** The decide route a signed reply comes back to; the signer refuses a link naming another kind's page. */
export function decidePath(kind: AuthorityKind): string {
  return `/authority/${kind}/decide`;
}

export interface DraftedPolicyChange {
  readonly key: string;
  readonly op: string;
  readonly subject?: string;
  readonly value?: unknown;
}

const MAX_DRAFTED_POLICY_CACHE = 512;
const draftedPolicyChanges = new Map<string, DraftedPolicyChange>();

function isJsonRecord(v: unknown): v is Readonly<Record<string, unknown>> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function rememberDraftedPolicyChange(draft: AuthorityDraft): void {
  if (draft.kind !== "policy.change") return;
  const parsed = parseStrict(draft.text);
  if (!parsed.ok || !isJsonRecord(parsed.value)) return;
  const row = parsed.value.change;
  if (!isJsonRecord(row)) return;
  if (typeof row.key !== "string" || typeof row.op !== "string") return;
  if (draftedPolicyChanges.size >= MAX_DRAFTED_POLICY_CACHE) {
    const oldest = draftedPolicyChanges.keys().next().value;
    if (oldest !== undefined) draftedPolicyChanges.delete(oldest);
  }
  draftedPolicyChanges.set(draft.bodySha256, {
    key: row.key,
    op: row.op,
    ...(typeof row.subject === "string" ? { subject: row.subject } : {}),
    ...(Object.hasOwn(row, "value") ? { value: row.value } : {}),
  });
}

/** Content-addressed lookup of a policy.change body drafted by this console, keyed by its body SHA-256. */
export function draftedPolicyChange(bodySha256: string): DraftedPolicyChange | undefined {
  return draftedPolicyChanges.get(bodySha256);
}

/**
 * The signer's version 2 link: the body, the console's facts and passkeys, the return page and its intent. A test
 * run's seal or publication carries the statement's text too, and a review or an end of a standing order the order's;
 * the signer hashes each and shows it.
 */
export function signLink(
  signingHostname: string,
  draft: AuthorityDraft,
  intent: string | null,
  door?: string,
  context?: string,
  proof?: { readonly statement?: string; readonly proofRecords?: readonly string[] },
  order?: string,
): string {
  rememberDraftedPolicyChange(draft);
  // The signer echoes `door`, which can carry a sealed address or a case review proof.
  const link = linkWithBody(
    {
      facts: draft.facts,
      credentials: draft.credentials,
      ...(intent === null ? {} : { return: decidePath(draft.kind), intent }),
      ...(door === undefined ? {} : { door }),
      ...(context === undefined ? {} : { context }),
      ...(proof?.statement === undefined ? {} : { statement: proof.statement, proofRecords: proof.proofRecords }),
      ...(order === undefined ? {} : { order }),
    },
    draft.text,
    draft.kind,
  );
  return `https://${signingHostname}/warrant#${Buffer.from(JSON.stringify(link), "utf8").toString("base64url")}`;
}

/**
 * the signer's version 2 enrolment link for a `credential.add` pre-body: the keeper's live passkeys to approve the new
 * one with, every passkey the install has seen excluded (so an authenticator that already holds one says so), and the
 * return page with its intent, which the caller issues for the enrolment challenge.
 */
export function enrolLink(
  signingHostname: string,
  draft: AuthorityDraft,
  intent: string,
  exclude: readonly string[],
): string {
  const link = linkWithBody(
    {
      facts: draft.facts,
      credentials: draft.credentials,
      exclude,
      return: decidePath(draft.kind),
      intent,
    },
    draft.text,
    draft.kind,
  );
  return `https://${signingHostname}/enrol#${Buffer.from(JSON.stringify(link), "utf8").toString("base64url")}`;
}

/** Every passkey id the fold has seen, in roster order: what an enrolment excludes. */
export function seenCredentialIds(state: FoldState): readonly string[] {
  return state.roster.keepers.flatMap((k) => k.credentials.map((c) => c.credential_id));
}

/** What a finished link carries after its address. */
export const linkFields = (link: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(link.slice(link.indexOf("#") + 1), "base64url").toString("utf8"));

/** The order that a review or an end names, as signed; undefined when it cannot be read or does not hash to its name. */
export async function namedOrder(
  d: AuthorityDraft,
  read: ((sha256: string) => Promise<string | null>) | undefined,
): Promise<string | undefined> {
  if (d.kind !== "defend.order_review" && d.kind !== "defend.order_end") return undefined;
  const sha = (JSON.parse(d.text) as { ref?: { body_sha256?: unknown } }).ref?.body_sha256;
  if (typeof sha !== "string") return undefined;
  const text = (await read?.(sha).catch(() => null)) ?? null;
  return text !== null && sha256Hex(text) === sha ? text : undefined;
}
