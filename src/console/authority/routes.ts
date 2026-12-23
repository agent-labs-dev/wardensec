import { recordedBack } from "./recorded-back.js";

export { recordedBack } from "./recorded-back.js";

import { evidenceLine, evidenceOf } from "../../authority/evidence.js";
import { pairingCommitment } from "../../authority/genesis-pairing.js";
import { keyRank } from "../../authority/kernel/assurance.js";
import {
  type AuthorityKind,
  isAuthorityKind,
  readBody,
  readBody as readSignedRetainedBody,
} from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { describeWarrant, HYBRID_LICENCE_TEXT } from "../../authority/kernel/describe.js";
import { ENROLLING_KINDS, enrolChallenge } from "../../authority/kernel/enrol.js";
import { DEFEND_ENABLE_FIELDS, readDefendChoice as readRetainedChoice } from "../../authority/kernel/genesiscarry.js";
import { readCaseDecision } from "../../authority/kernel/kinds/case-close.js";
import { readDefendDeployment } from "../../authority/kernel/kinds/defend-deployment.js";
import { readInstallParams } from "../../authority/kernel/kinds/install-params.js";
import { alertTestRoute } from "../../authority/kernel/kinds/witness-test.js";
import { isModelTarget } from "../../authority/kernel/policykeys/model-target.js";
import { POLICY_DEFAULTS, policyRow } from "../../authority/kernel/policykeys.js";
import { parseEnvelope } from "../../authority/kernel/record.js";
import { seal } from "../../authority/kernel/seal.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import type { KeyClass } from "../../authority/kernel/webauthn.js";
import { sameHmac } from "../../authority/people-hmac.js";
import { currentChannelDecision } from "../../install/channel-deployment.js";
import { deploymentIntentSetSha256, deploymentIntentSha256 } from "../../install/deployment-intent.js";
import { WARDEN_ERROR_CODES } from "../../model/errors.js";
import { modelApprovalLines, modelLabel } from "../../model/model-choice.js";
import { RunId } from "../../model/primitives.js";
import { ulid } from "../../model/ulid.js";
import { DOOR_KINDS, doorAddress } from "../../notary/door-address.js";
import { genesisOpening, OPENING_KINDS } from "../../notary/opening.js";
import { closedMember, logId } from "../../obs/fields.js";
import { quietAsk } from "../../policy/measure.js";
import { PROOF_RECORD_NOTE } from "../../proof/wdp2/note.js";
import { deploymentOf, deploymentText } from "../defend-deployment.js";
import { backOf, messagePage, type TerminalCommand } from "../html.js";
import { formValue, redirect } from "../http.js";
import { readLive } from "../live-read.js";
import { readCauseOf } from "../model/read-model.js";
import { caseRefusalPage, caseReviewDetail } from "../pages/case-decide.js";
import { readFold } from "../pages/ledger.js";
import { vetoTooLate } from "../pages/pending.js";
import {
  type BatchRenewReviewItem,
  renderAuthorityReview,
  renderBatchRenewReview,
  renderRecorded,
  renderRenewQueueStep,
} from "../pages/review.js";
import { managedDetailOf } from "../pages/settings/defend-templates.js";
import { settingsInput } from "../pages/settings/index.js";
import { renderRow, rowId } from "../pages/settings/row.js";
import { readInRelease, rowState } from "../pages/settings/state.js";
import { findOnBoard } from "../review.js";
import { personOf } from "../roles.js";
import { readFootprint, verifiedParameterStacks } from "../routes/footprint.js";
import { checkRuleSign } from "../routes/rules.js";
import { inertAiSetting, installedAiLine, installedAiWords } from "../scanner-ai.js";
import { offeredAdoptFields, repairAdoptFields } from "../stocked-releases.js";
import type { AuthorityConsoleDeps, ConsoleResponse, RequestContext, Route } from "../types.js";
import { CHANNEL_FORM_WORDS, CHANNEL_NO_SEAL, CHANNEL_SEAL_REFUSED, channelWarrantWords } from "../words/alerts.js";
import { CASE_DECIDE_REFUSAL_WORDS, CASE_DECIDE_WORDS } from "../words/case-decide.js";
import { EXCEPTION_REFUSAL_WORDS, RENEW_BATCH_REFUSAL_WORDS, RENEW_BATCH_WORDS } from "../words/exceptions.js";
import { LEDGER_WORDS } from "../words/ledger.js";
import { notInReleaseWords } from "../words/not-in-release.js";
import { PARAMS_FORM_WORDS, switchCommands } from "../words/params.js";
import { PROOF_FORM_WORDS } from "../words/proof.js";
import { readFailures } from "../words/read-failures.js";
import { REVIEW_WORDS } from "../words/review.js";
import { RULE_SIGN_WORDS } from "../words/rules.js";
import {
  DEFEND_FORM_WORDS,
  EFFECT_REFUSAL_WORDS,
  PEOPLE_WORDS,
  SETTING_HEADLINES,
  settingValueWords,
  WAIT_WORDS,
} from "../words/settings.js";
import { UNINSTALL_WORDS } from "../words/uninstall.js";
import { dateTimeWords } from "../words/when.js";
import { baselineLine } from "./baseline-words.js";
import {
  CASE_FORM_FIELD,
  caseForm,
  caseHandoffProof,
  caseSignRefusal,
  TEACH_FORM_FIELD,
  teachForm,
} from "./case-forms.js";
import { type ChannelSeal, channelForm, isChannelForm, proveSeal, sealText } from "./channels.js";
import {
  AWS_ERROR_KINDS,
  type DecideAnswer,
  decideAuthority,
  type ReadRecord,
  readRecord,
  UNREACHED_CAUSE_NAMES,
  UNREACHED_ERROR_NAMES,
  type Unreached,
} from "./decide.js";
import { defendForm, isDefendForm } from "./defend-forms.js";
import {
  AUTHORITY_DRAFT_FORM,
  authorityFormId,
  type DraftRefusal,
  draftAuthority,
  enrolLink,
  seenCredentialIds,
  signLink,
} from "./draft.js";
import { draftPolicyChange, type EffectDraftRefusal } from "./effect-draft.js";
import { consoleEmberScan, EMBER_CONTROL_FORM, emberControlFields, isEmberControlForm } from "./ember-forms.js";
import {
  type BoardBasis,
  draftAcceptClass,
  draftEnd,
  draftNextRenewStep,
  draftPassExtend,
  draftRenew,
  draftRenewBatch,
  draftSuppress,
  type ExceptionDraftOutcome,
  type ExceptionDraftRefusal,
  passBodyAt,
  pendingRenewalsOn,
  type RenewBatchRefusal,
  reasonCodeOf,
} from "./exceptions.js";
import { enrolFormId, genesisDoorBinding } from "./genesis.js";
import { acceptEnrolLink, draftKeeperAccept } from "./keeper-accept.js";
import {
  draftFieldsCharsForKind,
  draftFormBytesForKind,
  returnFormBytesForKind,
  returnRecordCharsForKind,
  type TooLargeDetail,
  tooLargeForLink,
  tooLargeSentence,
} from "./limits.js";
import { releaseOf } from "./managed-order-form.js";
import { PARAMS_FORM_FIELD, paramsChangeWords, paramsForm, readParamsForm } from "./params-form.js";
import { isFloorPolicyKey, peoplePrecheckRefusal, precheckPeopleChange } from "./people-prechecks.js";
import { readPolicyForm } from "./policy-form.js";
import { isProofForm, PROOF_FORM_FIELD, proofForm } from "./proof-forms.js";
import {
  openRenewQueue,
  RENEW_QUEUE_TTL_MS,
  type RenewQueueState,
  renewQueueFormId,
  sealRenewQueue,
} from "./renew-queue.js";
import { signsInAs } from "./signs-in.js";

// the console drafts an authority record and hands its signed reply to the notary.
//   POST /authority/:kind/draft a console form: fold, draft, show the review with the seal and the signer link.
//   POST /authority/:kind/decide the signer's reply: the record, under the intent issued for the drafted body's hash.
// The request log names the route template, never the path (the server logs `console.request` with `template`).

const KIND = "(?<kind>[a-z][a-z_]*(?:\\.[a-z_]+)?)";

const DRAFT_WORDS: Readonly<Record<DraftRefusal, string>> = {
  ledger_not_folded:
    "The ledger has no first signature the console could read, so there is nothing to draft against yet.",
  ledger_degraded: "The console will not draft against an incomplete ledger. Check the ledger status in Health.",
  unknown_kind: "That is not a kind of decision Warden records.",
  enrolment_kind: "This kind is made at a passkey enrolment, at the bench or on the signer's enrolment page.",
  wrong_class: "That kind of decision does not take the class this form chose.",
  not_a_keeper: "You are not a confirmed approver of this install, so you cannot sign its decisions.",
  no_live_key: "None of your passkeys is live: each is frozen, revoked or distrusted.",
  no_keepers: "This install has no approver who can sign.",
  below_floor: EFFECT_REFUSAL_WORDS.below_floor,
  credential_frozen: EFFECT_REFUSAL_WORDS.credential_frozen,
  census_drop_unavailable: EFFECT_REFUSAL_WORDS.census_drop_unavailable,
  bad_fields: "The form's fields are not a decision the console can draft.",
  header_field: "The form tried to set a field the console sets itself.",
  hidden_character: "The decision holds a character a person cannot see, so it will not be offered for signing.",
  bad_note: "Say why in the note, in 1 to 200 characters.",
  bad_body: "The console could not build a body the kernel reads from this form.",
  too_large: "This record is longer than the signer can open on one page. Nothing was drafted.",
  form_required: "This decision is drafted from its own page, not from fields posted by hand.",
  no_form: "The console has no form for this decision, so it does not draft one.",
};

export { NOT_IN_RELEASE_WORDS } from "../words/not-in-release.js";

/** How the draft route takes each kind. */
export type DraftRouteClass = "ceremony" | "not_in_release" | "owed_form" | "form" | "page_fields";

export type DraftRoute =
  | { readonly route: "ceremony" | "not_in_release" | "owed_form" | "page_fields" }
  | {
      readonly route: "form";
      /** The field (or fields) the kind's own form posts and nothing else does. */
      readonly marker: string;
      readonly marked: (form: URLSearchParams) => boolean;
      /** Posted without the marker, the kind is a page's fields instead (people.set: a removal, role none). */
      readonly orPageFields?: true;
    };

const CEREMONY: DraftRoute = { route: "ceremony" };
const NOT_IN_RELEASE: DraftRoute = { route: "not_in_release" };
const PAGE_FIELDS: DraftRoute = { route: "page_fields" };
const byField = (marker: string, orPageFields?: true): DraftRoute => ({
  route: "form",
  marker,
  marked: (f) => f.has(marker),
  ...(orPageFields === undefined ? {} : { orPageFields }),
});
const CHANNEL: (kind: string) => DraftRoute = (kind) => ({
  route: "form",
  marker: "channel_form",
  marked: (f) => isChannelForm(kind, f),
});
const DEFEND: (kind: string) => DraftRoute = (kind) => ({
  route: "form",
  marker: "defend_form",
  marked: (f) => isDefendForm(kind, f),
});
const PROOF: (kind: string) => DraftRoute = (kind) => ({
  route: "form",
  marker: PROOF_FORM_FIELD,
  marked: (f) => isProofForm(kind, f),
});
const EXCEPTION: (kind: string, marker: string) => DraftRoute = (kind, marker) => ({
  route: "form",
  marker,
  marked: (f) => isExceptionForm(kind, f),
});

// Every kind the kernel reads, and the one way the draft route takes it. A ceremony kind is made at an enrolment; an
// kind nothing in this release acts on is refused with its sentence; a kind whose form is owed is not drafted at all; a form kind is
// drafted only through its own form, so a post without the form's marker never reaches the raw fields; a page-fields
// kind is the body a page built (Pending, Keepers, People, Release, Uninstall), held here only to what the kernel does
// not already enforce. The record is total over the kernel's kinds, so a new kind cannot fall through unrouted.
export const DRAFT_ROUTE_KINDS: Readonly<Record<AuthorityKind, DraftRoute>> = Object.freeze({
  genesis: CEREMONY,
  regenesis: CEREMONY,
  // The invited approver's own enrolment: the panel's form posts here, and the route derives the invitation from
  // the fold for the signed-in person, never from the posted fields (see the keeper.accept branch of draftRoute).
  "keeper.accept": PAGE_FIELDS,
  "cluster.enrol": NOT_IN_RELEASE,
  "cluster.rekey": NOT_IN_RELEASE,
  "cluster.unenrol": NOT_IN_RELEASE,
  "ember.except": byField(EMBER_CONTROL_FORM),
  "ember.drill": byField(EMBER_CONTROL_FORM),
  "witness.bind": NOT_IN_RELEASE,
  "witness.change": NOT_IN_RELEASE,
  "witness.ack": NOT_IN_RELEASE,
  "witness.test": byField("alert_test"),
  "chain.acknowledge": NOT_IN_RELEASE,
  "proof.order": PROOF("proof.order"),
  "proof.seal": PROOF("proof.seal"),
  "proof.publish": PROOF("proof.publish"),
  "proof.end": NOT_IN_RELEASE,
  "proof.withdraw": PROOF("proof.withdraw"),
  "case.close": byField(CASE_FORM_FIELD),
  "case.downgrade": byField(CASE_FORM_FIELD),
  "baseline.accept": byField(TEACH_FORM_FIELD),
  "policy.change": byField("key"),
  suppress: EXCEPTION("suppress", "finding"),
  accept_class: EXCEPTION("accept_class", "finding"),
  "pass.extend": EXCEPTION("pass.extend", "pass"),
  revoke: EXCEPTION("revoke", "end"),
  "witness.channels": CHANNEL("witness.channels"),
  "secret.stage": CHANNEL("secret.stage"),
  "defend.enable": DEFEND("defend.enable"),
  "defend.disable": DEFEND("defend.disable"),
  "defend.pause": DEFEND("defend.pause"),
  "defend.resume": DEFEND("defend.resume"),
  "defend.settings": DEFEND("defend.settings"),
  "defend.order": DEFEND("defend.order"),
  "defend.order_end": DEFEND("defend.order_end"),
  "defend.order_review": DEFEND("defend.order_review"),
  "install.params": byField(PARAMS_FORM_FIELD),
  "keeper.invite": byField("email"),
  "people.set": byField("email", true),
  "license.install": byField("license"),
  "quorum.set": byField("root"),
  "recovery.set": byField("lock_days"),
  "trust.restrict": byField("aaguid"),
  approve: PAGE_FIELDS,
  veto: PAGE_FIELDS,
  countermand: PAGE_FIELDS,
  withdraw: PAGE_FIELDS,
  "keeper.confirm": PAGE_FIELDS,
  "keeper.remove": PAGE_FIELDS,
  "credential.freeze": PAGE_FIELDS,
  "credential.revoke": PAGE_FIELDS,
  "credential.add": PAGE_FIELDS,
  "release.adopt": PAGE_FIELDS,
  "install.decommission": PAGE_FIELDS,
});

export function draftRouteClass(kind: AuthorityKind): DraftRouteClass {
  return DRAFT_ROUTE_KINDS[kind].route;
}

// a veto's body carries a `reason`. The Pending and Needs you forms fill in the target and ask the person one question,
// why; for a veto that answer is both the note and the reason. A fields object that already names a reason of its own
// is no page's form: it is refused before the draft (see pageFieldsWords).
//
// a freeze's reason is one of three closed words the Keepers form offers as a choice, and an invite names a person by
// the `email_hmac` of the address typed on the form, under the people key, with a new keeper id and an expiry six days
// out (the kernel allows seven after `created`). The address itself never reaches a body.
function fieldsOf(kind: string, form: URLSearchParams | null, authority: AuthorityConsoleDeps, now: Date): string {
  if (kind === "keeper.invite" && form?.has("email") === true) return inviteFields(form, authority, now);
  if (kind === "people.set" && form?.has("email") === true) return readerFields(form, authority);
  if (kind === "license.install" && form?.has("license") === true) return licenceFields(form);
  // Settings › People's own typed values, each read by shape; the kernel judges the body.
  if (kind === "quorum.set" && form?.has("root") === true) return quorumFields(form);
  if (kind === "recovery.set" && form?.has("lock_days") === true) return recoveryFields(form);
  if (kind === "trust.restrict" && form?.has("aaguid") === true) return restrictFields(form);
  const fields = formValue(form, "fields", draftFieldsCharsForKind(kind)) ?? "";
  if (!REASON_FILLED.has(kind)) return fields;
  const parsed = parseStrict(fields);
  if (!parsed.ok || !isPlainJsonObject(parsed.value) || Object.hasOwn(parsed.value, "reason")) return fields;
  // A revoke's reason, like a veto's, is the note the person typed; a freeze's and a removal's are closed words.
  const reason =
    kind === "veto" || kind === "credential.revoke"
      ? (formValue(form, "note", 1024) ?? "")
      : kind === "credential.freeze"
        ? (formValue(form, "freeze_reason", 16) ?? "")
        : (formValue(form, "remove_reason", 16) ?? "");
  if (kind === "credential.freeze" && !FREEZE_REASONS.has(reason)) return fields;
  if (kind === "keeper.remove" && !REMOVE_REASONS.has(reason)) return fields;
  return canon({ ...parsed.value, reason });
}

// the page-fields kinds whose reason the console fills in itself, from the person's note or a closed choice.
const REASON_FILLED: ReadonlySet<string> = new Set(["veto", "credential.freeze", "keeper.remove", "credential.revoke"]);
// release.adopt's authority form: the Release page names these and nothing else (the distribution form is the
// pipeline's, never a console page's).
const ADOPT_REQUIRED = ["kernel_sha256", "release_sha256", "trust", "version"] as const;
const ADOPT_KEYS: ReadonlySet<string> = new Set([...ADOPT_REQUIRED, "guards", "fold_rules"]);

/**
 * What a page's posted fields hold that the kernel does not refuse on its own, as the sentence the draft is refused
 * with; null when there is nothing. An approve of a decision of such a kind is refused with that decision's sentence.
 */
function pageFieldsWords(kind: AuthorityKind, form: URLSearchParams | null): string | null {
  const parsed = parseStrict(formValue(form, "fields", draftFieldsCharsForKind(kind)) ?? "");
  // Fields that are no object at all reach the draft, which refuses them in its own words.
  if (!parsed.ok || !isPlainJsonObject(parsed.value)) return null;
  const f = parsed.value;
  if (REASON_FILLED.has(kind) && Object.hasOwn(f, "reason")) return DRAFT_WORDS.bad_fields;
  // a removal is a page's fields; a reader is added only through the email form, which seals the address to the door.
  if (kind === "people.set" && f.role !== "none") return DRAFT_WORDS.form_required;
  if (kind === "release.adopt") {
    const keys = Object.keys(f);
    const authorityForm = ADOPT_REQUIRED.every((k) => Object.hasOwn(f, k)) && keys.every((k) => ADOPT_KEYS.has(k));
    if (!authorityForm) return DRAFT_WORDS.form_required;
  }
  if (kind === "approve") {
    const target = typeof f.ref_body_c14n === "string" ? parseStrict(f.ref_body_c14n) : null;
    const targetKind = target?.ok === true && isPlainJsonObject(target.value) ? target.value.kind : null;
    if (typeof targetKind === "string") return notInReleaseWords(targetKind);
  }
  return null;
}

/** Whether a signed veto's target is a waiting record whose lock has already ended; false when it cannot be read. */
async function signedVetoTooLate(authority: AuthorityConsoleDeps, record: string, nowMs: number): Promise<boolean> {
  const env = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
  if (!env.ok) return false;
  const body = parseStrict(env.record.body_c14n);
  const ref = body.ok && isPlainJsonObject(body.value) ? (body.value.ref ?? null) : null;
  const sha = isPlainJsonObject(ref) && typeof ref.body_sha256 === "string" ? ref.body_sha256 : null;
  if (sha === null) return false;
  try {
    const d = (await authority.fold()).decisions.find((x) => x.body_sha256 === sha);
    return d !== undefined && vetoTooLate(d, nowMs);
  } catch {
    return false;
  }
}

/** Whether a posted veto names a waiting record whose lock has already ended. */
function vetoTargetTooLate(
  state: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>,
  form: URLSearchParams | null,
  nowMs: number,
): boolean {
  const parsed = parseStrict(formValue(form, "fields", 16 * 1024) ?? "");
  if (!parsed.ok || !isPlainJsonObject(parsed.value)) return false;
  const ref = parsed.value.ref ?? null;
  const sha = isPlainJsonObject(ref) && typeof ref.body_sha256 === "string" ? ref.body_sha256 : null;
  const d = sha === null ? undefined : state.decisions.find((x) => x.body_sha256 === sha);
  return d !== undefined && vetoTooLate(d, nowMs);
}

/** Whether posted release.adopt fields are exactly a form Install › Version offers now, recomputed here. */
async function adoptOffered(
  authority: AuthorityConsoleDeps,
  state: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>,
  form: URLSearchParams | null,
): Promise<boolean> {
  // Fail closed: a console wired with neither offers no form, so it accepts none.
  if (authority.stocked === undefined && authority.release === undefined) return false;
  const parsed = parseStrict(formValue(form, "fields", 16 * 1024) ?? "");
  if (!parsed.ok) return false;
  let read = null;
  try {
    read = (await authority.stocked?.(state.trust.adopted?.release_sha256 ?? null)) ?? null;
  } catch {
    read = null;
  }
  if (form?.has("repair_commitment")) {
    const current = state.trust.adopted?.release_sha256;
    const repair = formValue(form, "repair_commitment", 64);
    if (current === undefined || repair === null || repairAdoptFields(state, read) !== canon(parsed.value))
      return false;
    const review = await authority.reviewReleaseDeployment?.(current).catch(() => null);
    return typeof review === "object" && review !== null && review.repair === true && review.commitment === repair;
  }
  return offeredAdoptFields(state, read?.running ?? authority.release ?? null, read).includes(canon(parsed.value));
}

const REMOVE_REASONS: ReadonlySet<string> = new Set(["left", "lost_keys", "compromised"]);
const SMALL_COUNT = /^[1-9]$/;
const DAYS = /^[0-9]{1,3}$/;
const AAGUID_TEXT = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// Approvals needed, one number per kind of change, 1 to 9 each. Anything else is no fields at all.
function quorumFields(form: URLSearchParams): string {
  const out: Record<string, number> = {};
  for (const k of ["quiet", "access", "root", "defend"]) {
    const v = (formValue(form, k, 4) ?? "").trim();
    if (!SMALL_COUNT.test(v)) return "";
    out[k] = Number(v);
  }
  return canon({ quorum: out });
}

// the recovery wait in whole days; the kernel holds it to its own bounds.
function recoveryFields(form: URLSearchParams): string {
  const v = (formValue(form, "lock_days", 8) ?? "").trim();
  return DAYS.test(v) ? canon({ lock_days: Number(v) }) : "";
}

// one authenticator model to refuse, by its AAGUID as the badge shows it (any case).
function restrictFields(form: URLSearchParams): string {
  const v = (formValue(form, "aaguid", 64) ?? "").trim().toLowerCase();
  return AAGUID_TEXT.test(v) ? canon({ deny_aaguids: [v] }) : "";
}

// Settings › Licence strips wrapping whitespace and leaves verification to the kernel.
const LICENCE_TEXT = /^WDL1\.[A-Za-z0-9_-]{1,16000}\.[A-Za-z0-9_-]{1,200}$/;
function licenceFields(form: URLSearchParams): string {
  const text = (formValue(form, "license", 16 * 1024 + 1024) ?? "").replace(/\s+/g, "");
  return LICENCE_TEXT.test(text) || HYBRID_LICENCE_TEXT.test(text) ? canon({ license: text }) : "";
}

const FREEZE_REASONS: ReadonlySet<string> = new Set(["lost", "stolen", "suspect"]);
const INVITE_DAYS_MS = 6 * 86_400_000;

// the address as the door will hold it, lower-cased and trimmed, or null when the gate could not hand it to Cognito. An
// address the form cannot hash or the door cannot hold is no person: the draft then refuses the empty fields as
// bad_fields.
function typedAddress(form: URLSearchParams): string | null {
  return doorAddress((formValue(form, "email", 320) ?? "").trim().toLowerCase());
}

function inviteFields(form: URLSearchParams, authority: AuthorityConsoleDeps, now: Date): string {
  const email = typedAddress(form);
  const display = (formValue(form, "display", 256) ?? "").trim();
  if (authority.emailHmac === undefined || email === null) return "";
  return canon({
    person: { keeper_id: `k_${ulid(now.getTime())}`, email_hmac: authority.emailHmac(email), display },
    expires: formatUtcSeconds(Math.floor((now.getTime() + INVITE_DAYS_MS) / 1000) * 1000),
  });
}

// a reader (`people.set {role: viewer}`) by the keyed hash of the typed address, as an invite names a keeper.
function readerFields(form: URLSearchParams, authority: AuthorityConsoleDeps): string {
  const email = typedAddress(form);
  const display = (formValue(form, "display", 256) ?? "").trim();
  if (authority.emailHmac === undefined || email === null) return "";
  return canon({ email_hmac: authority.emailHmac(email), display, role: "viewer" });
}

/** Why a typed person cannot be drafted: their address already signs in under another door; else null. */
function addressSignsIn(
  ctx: RequestContext,
  kind: AuthorityKind,
  state: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>,
  form: URLSearchParams | null,
  authority: AuthorityConsoleDeps,
): string | null {
  if (kind !== "people.set" && kind !== "keeper.invite") return null;
  const email = form?.has("email") === true ? typedAddress(form) : null;
  if (email === null || authority.emailHmac === undefined) return null;
  const founder = ctx.deps.people?.founderEmail ?? authority.genesis?.founderEmail;
  const role = signsInAs(state, kind, authority.emailHmac(email), email, founder, ctx.now.getTime());
  if (role === null) return null;
  return role === PEOPLE_WORDS.sign_in_roles.viewer || role === PEOPLE_WORDS.sign_in_roles.waiting
    ? PEOPLE_WORDS.viewer_to_approver(role)
    : PEOPLE_WORDS.address_signs_in(role);
}

/** the typed address sealed to the drafted body, for the signer link; undefined when there is none to carry. */
function doorToken(
  kind: string,
  form: URLSearchParams | null,
  authority: AuthorityConsoleDeps,
  body_sha256: string,
): string | undefined {
  if (!DOOR_KINDS.includes(kind) || form?.has("email") !== true || authority.sealDoor === undefined) return undefined;
  const email = typedAddress(form);
  return email === null ? undefined : authority.sealDoor(email, body_sha256);
}

/** The `email_hmac` a door may be made for: an invite's person, or a reader a `people.set` makes; else null. */
function doorHmacOf(record: string): string | null {
  const env = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
  if (!env.ok) return null;
  const p = parseStrict(env.record.body_c14n);
  if (!p.ok || !isPlainJsonObject(p.value)) return null;
  const b = p.value;
  if (b.kind === "keeper.invite" && isPlainJsonObject(b.person ?? null)) {
    const h = (b.person as { readonly email_hmac?: Json }).email_hmac;
    return typeof h === "string" ? h : null;
  }
  if (b.kind === "people.set" && b.role === "viewer" && typeof b.email_hmac === "string") return b.email_hmac;
  return null;
}

function isPlainJsonObject(v: Json): v is { readonly [key: string]: Json } {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** the signed-in person is the first operator the install named, and the console knows who that is. */
export function isFounder(ctx: RequestContext, authority: AuthorityConsoleDeps): boolean {
  const founder = authority.genesis?.founderEmail;
  return typeof founder === "string" && founder !== "" && founder.toLowerCase() === ctx.identity.email.toLowerCase();
}

export function notFounder(ctx: RequestContext): ConsoleResponse {
  return messagePage(
    ctx,
    403,
    "Only the person who installed Warden",
    "Only the person this install was set up for can make the first signature from the browser. Nothing was recorded. Ask them to sign in and do it, or use the terminal path.",
  );
}

function unavailable(ctx: RequestContext): ConsoleResponse {
  return messagePage(ctx, 503, "The ledger is not reachable", LEDGER_WORDS.draft_unavailable);
}

function refusalWords(
  r: EffectDraftRefusal | ExceptionDraftRefusal,
  state?: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>,
  tooLarge?: TooLargeDetail,
): string {
  if (r === "too_large" && tooLarge !== undefined) return tooLargeSentence(tooLarge);
  if (r === "census_drop_unavailable") {
    const drop = Object.values(state?.change_waits?.rows ?? {}).find(
      (row) => !row.available && row.reason === "census_drop_unavailable" && row.until_ms !== null,
    );
    if (drop !== undefined && !drop.available && drop.until_ms !== null) {
      return WAIT_WORDS.census_drop_refused(dateTimeWords(drop.until_ms));
    }
  }
  if (Object.hasOwn(EXCEPTION_REFUSAL_WORDS, r))
    return EXCEPTION_REFUSAL_WORDS[r as keyof typeof EXCEPTION_REFUSAL_WORDS];
  return Object.hasOwn(EFFECT_REFUSAL_WORDS, r)
    ? EFFECT_REFUSAL_WORDS[r as keyof typeof EFFECT_REFUSAL_WORDS]
    : DRAFT_WORDS[r as DraftRefusal];
}

// the newest board the console reads, hash-checked by its reader (state/s3.ts FindingsBoard), as an exception's basis.
// Null when there is none or it cannot be read: the draft is then refused (`basis_unavailable`).
async function boardBasis(ctx: RequestContext): Promise<BoardBasis | null> {
  try {
    const runId = RunId.safeParse((await ctx.deps.store.dashboard())?.run.run_id);
    if (!runId.success) return null;
    const board = await ctx.deps.store.state.getFindings(runId.data);
    return board === null ? null : { run_id: board.run_id, report_hash: board.report_hash, findings: board.findings };
  } catch {
    return null;
  }
}

const FINDING_FIELD = /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/;

// Not a problem, Accept all like this, Renew and End. The form names a finding or a record position, a reason and a
// number of days; everything the body binds is read here from the board and the fold.
async function exceptionDraft(
  ctx: RequestContext,
  authority: AuthorityConsoleDeps,
  state: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>,
  kind: string,
  form: URLSearchParams,
): Promise<ExceptionDraftOutcome> {
  const note = formValue(form, "note", 1024) ?? "";
  const days = Number(formValue(form, "days", 4) ?? "");
  const actor = authority.keeperOf(ctx.identity, state);
  const seqOf = (name: string): number => {
    const raw = formValue(form, name, 16) ?? "";
    return /^[1-9][0-9]{0,15}$/.test(raw) ? Number(raw) : -1;
  };
  if (kind === "revoke") {
    const seq = seqOf("end");
    const x = state.exceptions.find((e) => e.seq === seq);
    const body = x === undefined ? null : ((await authority.body?.(x.body_sha256)) ?? null);
    return draftEnd(state, { seq, body_c14n: body, note, actor }, ctx.now);
  }
  if (form.has("renew")) {
    return draftRenew(state, { seq: seqOf("renew"), basis: await boardBasis(ctx), days, note, actor }, ctx.now);
  }
  const fid = formValue(form, "finding", 16) ?? "";
  if (!FINDING_FIELD.test(fid)) return { ok: false, refusal: "not_on_board" };
  // a suppression signed from the Harden page names its proposal. The proposal is read again here, from the live
  // source, never from the form. Whatever page posted it, a suppression of a finding that a live contested proposal
  // covers is drafted only with the tick box, and the tick becomes the signed body's `read_counter_evidence`; on any
  // other suppression a posted tick records nothing, since there is no counter-evidence to have read.
  const ticked = form.get("read_counter_evidence") === "1";
  const proposal = kind === "suppress" ? formValue(form, "proposal", 64) : null;
  // the kernel's closed reason word, when the form names one (the vulnerability rules' form does).
  const reasonCode = kind === "suppress" ? reasonCodeOf(formValue(form, "reason_code", 32)) : null;
  let contested = false;
  if (kind === "suppress") {
    const live = await readLive(ctx);
    const rows = live.kind === "ok" ? (live.snap.harden ?? []).filter((r) => r.kind === "suppression") : [];
    if (proposal !== null) {
      const row = rows.find((r) => r.id === proposal);
      if (row === undefined) return { ok: false, refusal: "proposal_gone" };
      if (!row.findings.includes(fid as never) || days > (row.expires_days ?? 0)) {
        return { ok: false, refusal: "proposal_mismatch" };
      }
    } else if (live.kind === "unread") {
      // the proposals could not be read, so whether this finding is contested is not known: nothing is drafted.
      return { ok: false, refusal: "contest_unread" };
    }
    contested = rows.some((r) => r.requires_counter_ack && r.findings.includes(fid as never));
    if (contested && !ticked) return { ok: false, refusal: proposal === null ? "finding_contested" : "counter_unread" };
  }
  let on: Awaited<ReturnType<typeof findOnBoard>> = null;
  try {
    on = await findOnBoard(ctx.deps.store, fid);
  } catch {
    on = null;
  }
  if (on === null) return { ok: false, refusal: "not_on_board" };
  const basis: BoardBasis = {
    run_id: on.runId,
    report_hash: on.board.report_hash,
    findings: on.board.findings,
    ...(on.board.held === undefined ? {} : { held: on.board.held }),
  };
  if (kind === "pass.extend") {
    // Needs you's Let this one through: the form names the pass by position and the finding by id; the pass's body,
    // the finding's binding and whether the pass leaves it loud are read here, from the fold and the board.
    const seq = seqOf("pass");
    const sha = passBodyAt(state, seq);
    const body = sha === null ? null : ((await authority.body?.(sha)) ?? null);
    return draftPassExtend(
      state,
      { seq, body_c14n: body, finding: on.finding, ahash: on.ahash, basis, note, actor },
      ctx.now,
    );
  }
  return kind === "suppress"
    ? draftSuppress(
        state,
        {
          finding: on.finding,
          ahash: on.ahash,
          basis,
          days,
          note,
          actor,
          ...(ticked && contested ? { readCounterEvidence: true } : {}),
          ...(reasonCode === null ? {} : { reasonCode }),
        },
        ctx.now,
      )
    : draftAcceptClass(state, { finding: on.finding, basis, days, note, actor }, ctx.now);
}

function isExceptionForm(kind: string, form: URLSearchParams | null): form is URLSearchParams {
  if (form === null) return false;
  if (kind === "revoke") return form.has("end");
  if (kind === "pass.extend") return form.has("finding") && form.has("pass");
  return (kind === "suppress" || kind === "accept_class") && (form.has("finding") || form.has("renew"));
}

function sealWords(sha256: string): string {
  return seal(sha256)?.words.join(" ") ?? "";
}

// A refused draft says why and sends the reader back to the page the form was on, not to Now.
function notDraftedPage(ctx: RequestContext, status: number, words: string, next?: TerminalCommand): ConsoleResponse {
  return messagePage(ctx, status, "Not drafted", words, backOf(ctx), next);
}

const ACCEPT_NOT_OPEN =
  "This invitation is not open for you: it names someone else, it has ended, or you have already enrolled. Nothing was drafted.";

/**
 * The invited approver's enrolment draft. The invitation is the fold's, found by the signed-in person's own
 * address; the form contributes only the note. The reply's intent is bound to this person and this enrolment
 * challenge for thirty minutes, as a spare passkey's is, and the link opens the signer's enrolment page.
 */
async function acceptDraftPage(
  ctx: RequestContext,
  authority: AuthorityConsoleDeps,
  state: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>,
): Promise<ConsoleResponse> {
  const person =
    authority.emailHmac === undefined
      ? null
      : personOf(state, authority.emailHmac(ctx.identity.email), ctx.now.getTime());
  if (person?.as !== "invited") return notDraftedPage(ctx, 422, ACCEPT_NOT_OPEN);
  let inviteBody: string | null = null;
  try {
    inviteBody = (await authority.body?.(person.invite.body_sha256)) ?? null;
  } catch {
    inviteBody = null;
  }
  if (inviteBody === null) {
    return notDraftedPage(ctx, 422, LEDGER_WORDS.invitation_unread);
  }
  const outcome = draftKeeperAccept(
    state,
    person.invite,
    inviteBody,
    formValue(ctx.req.form, "note", 1024) ?? "",
    ctx.now,
  );
  if (!outcome.ok) {
    return notDraftedPage(
      ctx,
      422,
      outcome.why ?? (outcome.refusal === "invite_gone" ? ACCEPT_NOT_OPEN : DRAFT_WORDS[outcome.refusal]),
    );
  }
  const d = outcome.draft;
  const signing = ctx.deps.config.config.console.signing_hostname;
  if (typeof signing !== "string" || signing === "") {
    return messagePage(ctx, 503, "No signing page", "This console has no signing hostname, so nothing can be signed.");
  }
  const intent = ctx.deps.intents.issue(ctx.identity.key, enrolFormId(d.challenge), ctx.now.getTime(), 1_800_000);
  const link = acceptEnrolLink(signing, d, intent, seenCredentialIds(state));
  const finished = JSON.parse(Buffer.from(link.slice(link.indexOf("#") + 1), "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;
  const finishedTooLarge = tooLargeForLink(d.text, finished);
  if (finishedTooLarge !== null) return notDraftedPage(ctx, 422, tooLargeSentence(finishedTooLarge));
  const described = describeWarrant(d.text, d.facts, { enrolling: true });
  const kernel = described.ok ? described.warrant : null;
  return renderAuthorityReview(ctx, {
    lede: kernel?.sentence ?? null,
    fromTo: null,
    effect: kernel === null ? [] : [kernel.class_words, kernel.lock_line].filter((x) => x !== ""),
    quorum: d.facts.quorum,
    note: noteOf(d.text),
    link,
    text: d.text,
    decisionWords: sealWords(d.bodySha256),
    installWords: sealWords(state.install?.genesis_hash ?? ""),
    floating: false,
  });
}

async function draftRoute(ctx: RequestContext, authority: AuthorityConsoleDeps): Promise<ConsoleResponse> {
  // withAuthority answered 404 for anything that is not a kernel kind.
  const kind = ctx.params.kind as AuthorityKind;
  const form = ctx.req.form;
  const route = DRAFT_ROUTE_KINDS[kind];
  const notDrafted = (words: string): ConsoleResponse => notDraftedPage(ctx, 422, words);
  switch (route.route) {
    case "not_in_release":
      return notDrafted(notInReleaseWords(kind) ?? DRAFT_WORDS.no_form);
    case "ceremony":
      return notDrafted(DRAFT_WORDS.enrolment_kind);
    case "owed_form":
      return notDrafted(DRAFT_WORDS.no_form);
    case "form":
      if (form === null || !route.marked(form)) {
        if (route.orPageFields !== true) return notDrafted(DRAFT_WORDS.form_required);
        const words = pageFieldsWords(kind, form);
        if (words !== null) return notDrafted(words);
      }
      break;
    case "page_fields": {
      const words = pageFieldsWords(kind, form);
      if (words !== null) return notDrafted(words);
      break;
    }
  }
  let state: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>;
  try {
    state = await authority.fold();
  } catch {
    return unavailable(ctx);
  }
  const gaps = evidenceOf(state);
  if (gaps.length) return notDrafted(gaps.map(evidenceLine).join(" "));
  if (kind === "release.adopt" && !(await adoptOffered(authority, state, form))) {
    return notDrafted(DRAFT_WORDS.form_required);
  }
  const repairDraft = kind === "release.adopt" && form?.has("repair_commitment") === true;
  const repairCommitment = repairDraft ? formValue(form, "repair_commitment", 64) : null;
  const taken = addressSignsIn(ctx, kind, state, form, authority);
  if (taken !== null) return notDrafted(taken);
  // A veto written from the end of its target's lock is ignored by the kernel: refused here in a sentence instead.
  if (kind === "veto" && vetoTargetTooLate(state, form, ctx.now.getTime()))
    return notDrafted(LEDGER_WORDS.veto_too_late);
  if (kind === "keeper.accept") return await acceptDraftPage(ctx, authority, state);
  // a Settings row's generated form. The class, the effect and the end are the console's to compute from the fold,
  // never the form's to choose; the warrant line is recomputed from the drafted body.
  let warrant: string | null = null;
  let change: { readonly key: string; readonly before: Json; readonly after: Json } | null = null;
  // what a channel or stage form typed, sealed to the drafted body for the signer link; never in the body.
  let channelSeal: ChannelSeal | null = null;
  // an Install › Parameters change: the review says each change in the warrant's own rows.
  let paramsChange = false;
  let caseReview: { detail: string; proof: string } | undefined;
  // a test run's statement, handed to the signer beside a seal or a publication.
  let proof: { readonly statement?: string; readonly proofRecords?: readonly string[] } | undefined;
  let modelReview: string[] = [];
  let outcome: ReturnType<typeof draftAuthority>;
  if (kind === "policy.change" && form?.has("key") === true) {
    const registersEmbers = form.get("key") === "assets.embers" && form.get("ember_action") === "activate";
    const scan = registersEmbers ? await consoleEmberScan(ctx, state) : null;
    let reason: string = registersEmbers
      ? "This decoy proposal could not be verified against the latest scan. Open Settings › Watching to review the current proposal."
      : EFFECT_REFUSAL_WORDS.bad_form;
    const policy = readPolicyForm(form, state, {
      homeRegion: ctx.deps.homeRegion,
      scan,
      refused(why) {
        reason = why;
      },
    });
    if (policy === null) return notDraftedPage(ctx, 422, reason);
    const target = policy.change.value;
    if (policy.change.key === "agents.model_target" && isModelTarget(target)) {
      modelReview = modelApprovalLines(target);
      if (target.target.kind !== "off") modelReview.unshift(modelLabel(target.ref.lane, target.target));
      if (state.policy["llm.enabled"] === false)
        modelReview.push("Model access is paused for this installation. Enable it in Settings after signing.");
    }
    if (
      policy.change.op === "set" &&
      isFloorPolicyKey(policy.change.key) &&
      typeof policy.change.value === "string" &&
      keyRank(policy.change.value) >= 0
    ) {
      const precheck = precheckPeopleChange(
        state,
        { kind: "policy.change", key: policy.change.key, value: policy.change.value as KeyClass },
        ctx.now.getTime(),
      );
      if (!precheck.allowed) return notDraftedPage(ctx, 422, precheck.whatToAddFirst);
    }
    if (ctx.deps.config.installedScanner && inertAiSetting(state, policy.change.key)) {
      return notDraftedPage(ctx, 422, installedAiWords(state));
    }
    // A customer rule is drafted only with a preview on its exact conditions.
    const rule = await checkRuleSign(ctx, policy.change);
    if (!rule.ok) return notDraftedPage(ctx, 422, RULE_SIGN_WORDS[rule.refusal]);
    let basis = null;
    try {
      basis = (await authority.quietBasis?.(policy.change, state)) ?? null;
    } catch {
      basis = null;
    }
    const actor = authority.keeperOf(ctx.identity, state);
    const draftOptions = authority.packBodies === undefined ? {} : { bodies: authority.packBodies };
    let p = draftPolicyChange(
      state,
      { ...policy, basis, note: formValue(form, "note", 1024) ?? "", actor },
      ctx.now,
      draftOptions,
    );
    // An allowlist or asset change the newest run has not measured: the next run measures it, and the keeper signs it
    // against what that run lists.
    if (!p.ok && p.refusal === "basis_unavailable" && quietAsk(state, policy.change) !== null) {
      let asked = false;
      try {
        asked = (await authority.measureLater?.(policy.change, actor)) === true;
      } catch {
        asked = false;
      }
      return notDraftedPage(ctx, 422, refusalWords(asked ? "measure_queued" : "measure_unavailable"));
    }
    if (!p.ok) return notDraftedPage(ctx, 422, refusalWords(p.refusal, state, p.tooLarge));
    if (policy.change.key === "scope.accounts" && authority.reviewMemberDeployment !== undefined) {
      try {
        const ref = await authority.reviewMemberDeployment(state, {
          kind: "policy.change",
          fields: p.policy.effect.fields,
          afterWatch: p.policy.effect.after,
        });
        if (ref !== null) {
          p = draftPolicyChange(
            state,
            { ...policy, basis, note: formValue(form, "note", 1024) ?? "", actor },
            ctx.now,
            { ...draftOptions, memberDeployment: { ...ref } },
          );
          if (!p.ok) return notDraftedPage(ctx, 422, refusalWords(p.refusal, state, p.tooLarge));
        }
      } catch {
        return notDraftedPage(ctx, 409, "The enrolled member deployments could not be verified for this scope change.");
      }
    }
    if (
      (policy.change.key === "sensors.flowlogs" || policy.change.key === "scope.regions") &&
      authority.reviewStackPolicy !== undefined
    ) {
      const deployment = await authority.reviewStackPolicy(state, p.policy.effect).catch(() => null);
      if (deployment === null)
        return notDraftedPage(
          ctx,
          409,
          policy.change.key === "sensors.flowlogs" ? LEDGER_WORDS.sensor_unread : LEDGER_WORDS.regions_unread,
        );
      if (deployment !== "legacy") {
        p = draftPolicyChange(state, { ...policy, basis, note: formValue(form, "note", 1024) ?? "", actor }, ctx.now, {
          ...draftOptions,
          stackDeployment: deployment,
        });
        if (!p.ok) return notDraftedPage(ctx, 422, refusalWords(p.refusal, state, p.tooLarge));
      }
    }
    warrant = p.policy.words;
    change = { key: p.policy.effect.key, before: p.policy.effect.before, after: p.policy.effect.after };
    outcome = { ok: true, draft: p.policy.draft };
  } else if (isExceptionForm(kind, form)) {
    const x = await exceptionDraft(ctx, authority, state, kind, form);
    if (!x.ok) return notDraftedPage(ctx, 422, refusalWords(x.refusal, undefined, x.tooLarge));
    warrant = x.exception.words;
    outcome = { ok: true, draft: x.exception.draft };
  } else if (kind === "witness.test") {
    const route = alertTestRoute(formValue(form, "alert_test", 8));
    if (route === null) return notDraftedPage(ctx, 422, CHANNEL_FORM_WORDS.bad_form);
    outcome = draftAuthority(
      state,
      {
        kind,
        cls: "loud",
        fields: canon({ route }),
        note: "Send an alert test",
        actor: authority.keeperOf(ctx.identity, state),
      },
      ctx.now,
    );
  } else if (isChannelForm(kind, form)) {
    // Settings › Alerts. The class is the kernel's for the new set (or `access` for a stage), never the form's.
    const note = formValue(form, "note", 1024) ?? "";
    const c = channelForm(state, form);
    if (!c.ok) return notDraftedPage(ctx, 422, CHANNEL_FORM_WORDS[c.refusal]);
    if (c.draft.kind !== kind) return notDraftedPage(ctx, 422, CHANNEL_FORM_WORDS.bad_form);
    if (c.draft.seal !== null && authority.sealDoor === undefined) return notDraftedPage(ctx, 503, CHANNEL_NO_SEAL);
    let fields = c.draft.fields;
    if (kind === "witness.channels" && authority.reviewChannelDeployment !== undefined) {
      const current = currentChannelDecision(state);
      const previous =
        current === undefined ? null : ((await authority.body?.(current.body_sha256).catch(() => null)) ?? null);
      const openings = c.draft.seal && "openings" in c.draft.seal ? c.draft.seal.openings : [];
      const deployment = await authority.reviewChannelDeployment(state, fields, openings, previous).catch(() => null);
      if (deployment === null)
        return notDraftedPage(ctx, 409, "Warden could not verify the current alert routes for this change.");
      if (deployment !== "legacy") fields = JSON.stringify({ ...JSON.parse(fields), channel_deployment: deployment });
    }
    channelSeal = c.draft.seal;
    warrant = channelWarrantWords(c.draft);
    outcome = draftAuthority(
      state,
      {
        kind: c.draft.kind,
        cls: c.draft.cls,
        fields,
        note,
        actor: authority.keeperOf(ctx.identity, state),
      },
      ctx.now,
    );
  } else if (isDefendForm(kind, form)) {
    if (kind === "defend.order" || kind === "defend.order_review" || kind === "defend.resume") {
      const deployment = await deploymentOf(ctx, state);
      if (deployment !== null && deployment.kind !== "active")
        return notDraftedPage(ctx, 409, `DEFEND_DEPLOYMENT_UNVERIFIED. ${deploymentText(deployment)}`, deployment.next);
    }
    // Settings › Defend. The body is built from what the person chose and what the ledger holds; the class is the
    // kernel's for the kind.
    const note = formValue(form, "note", 1024) ?? "";
    const staged =
      kind === "defend.enable" &&
      ctx.deps.config.installedScanner &&
      state.decisions.some((row) => row.status === "applied" && row.defend_preparation_expires_ms !== undefined);
    const bytes = staged ? await authority.retainedDefendDraft?.(state).catch(() => null) : null;
    let planned: Record<string, import("../../authority/kernel/strictjson.js").Json> | null = null;
    try {
      if (bytes) planned = JSON.parse(bytes);
    } catch {
      return notDraftedPage(ctx, 409, "The retained deployment review could not be verified. Reload Settings.");
    }
    const retained = planned && readDefendDeployment(planned.defend_deployment);
    if (
      staged &&
      (!retained?.retained_stack_id ||
        retained.release_sha256 !== state.trust.adopted?.release_sha256 ||
        retained.expires_ms <= ctx.now.getTime() ||
        state.decisions.some(
          (row) => row.kind === "defend.enable" && (row.status === "locked" || row.status === "pending"),
        ))
    )
      return notDraftedPage(
        ctx,
        409,
        "Could not verify the next deployment review. Reload Defend settings and check the current deployment state before continuing.",
      );
    const d = defendForm(
      kind,
      form,
      state,
      note,
      ctx.now.getTime(),
      releaseOf(authority.release, state),
      Boolean(retained),
      ctx.deps.homeRegion,
    );
    if (!d.ok) return notDraftedPage(ctx, 422, DEFEND_FORM_WORDS[d.refusal] ?? DRAFT_WORDS.bad_fields);
    let fields = d.fields;
    if (retained && planned) {
      if (retained.stage === "activate") {
        const source = readSignedRetainedBody((await authority.body?.(retained.preparation_sha256)) ?? "");
        const parent = source.ok ? readDefendDeployment(source.body.defend_deployment) : null;
        const choice = source.ok
          ? Object.fromEntries(
              DEFEND_ENABLE_FIELDS.flatMap((k) => (source.body[k] === undefined ? [] : [[k, source.body[k]]])),
            )
          : null;
        if (
          parent?.stage !== "prepare" ||
          parent.plan_id !== retained.plan_id ||
          parent.expires !== retained.expires ||
          parent.retained_stack_id !== retained.retained_stack_id ||
          !choice ||
          !readRetainedChoice(choice) ||
          !state.decisions.some((row) => row.body_sha256 === retained.preparation_sha256 && row.status === "applied")
        )
          return notDraftedPage(ctx, 409, "The signed preparation for this activation could not be verified.");
        fields = canon({ ...choice, defend_deployment: planned.defend_deployment });
      } else fields = canon({ ...JSON.parse(fields), defend_deployment: planned.defend_deployment });
    } else if (
      d.kind === "defend.enable" &&
      ctx.deps.config.installedScanner &&
      state.defend?.on == null &&
      ctx.deps.defendDeployment !== undefined &&
      (await deploymentOf(ctx, state))?.kind === "absent"
    ) {
      return notDraftedPage(ctx, 409, "First-time Defend takes two passkey approvals.", ["defend", "on"]);
    }
    if (
      (d.kind === "defend.enable" || d.kind === "defend.disable") &&
      authority.reviewMemberDeployment !== undefined &&
      retained?.stage !== "activate"
    ) {
      try {
        const body = JSON.parse(fields);
        const review = await authority.reviewMemberDeployment(state, { kind: d.kind, fields: body });
        if (review !== null)
          fields =
            retained && review.apply
              ? canon({
                  ...body,
                  defend_deployment: { ...body.defend_deployment, retained_member_review: review.apply },
                })
              : canon({ ...body, member_deployment: review });
      } catch {
        return notDraftedPage(ctx, 409, "The enrolled member deployments could not be verified for this scope change.");
      }
    }
    if (d.kind === "defend.disable" && authority.reviewDefendStandDown !== undefined) {
      const local = await authority.reviewDefendStandDown(state).catch(() => null);
      if (local === null)
        return notDraftedPage(ctx, 409, "Warden could not verify the running Defend stacks for this change.");
      if (local !== "legacy" && local.length > 0)
        fields = JSON.stringify({ ...JSON.parse(fields), local_deployment: local });
    }
    outcome = draftAuthority(
      state,
      { kind: d.kind, cls: d.cls, fields, note, actor: authority.keeperOf(ctx.identity, state) },
      ctx.now,
    );
  } else if (kind === "ember.except" || kind === "ember.drill") {
    const fields =
      form !== null && isEmberControlForm(kind, form) ? emberControlFields(kind, form, state, ctx.now) : null;
    if (fields === null) return notDrafted("Check the principal ARN, registered decoys and the UTC window.");
    outcome = draftAuthority(
      state,
      {
        kind,
        cls: "quiet",
        fields,
        note: formValue(form, "note", 200) ?? "",
        actor: authority.keeperOf(ctx.identity, state),
      },
      ctx.now,
    );
  } else if (isProofForm(kind, form)) {
    // A test run's order, statement, publication or taking one back. The body is built from what the run's plan and
    // the person chose and what the ledger holds; the class is the kernel's for the kind, and the note is the one fixed
    // sentence, whatever the form posts.
    const note = PROOF_RECORD_NOTE;
    const p = await proofForm(
      kind,
      form,
      state,
      ctx.now.getTime(),
      async (sha) => (await authority.body?.(sha)) ?? null,
    );
    if (!p.ok) return notDraftedPage(ctx, 422, PROOF_FORM_WORDS[p.refusal]);
    proof = p;
    outcome = draftAuthority(
      state,
      { kind: p.kind, cls: p.cls, fields: p.fields, note, actor: authority.keeperOf(ctx.identity, state) },
      ctx.now,
    );
  } else if (kind === "install.params") {
    // Install › Parameters. The value before is the fold's, the effect and class the adopted release's params.json's;
    // the form carries only the parameter, the typed value and the hash the page showed.
    const note = formValue(ctx.req.form, "note", 1024) ?? "";
    const input = formValue(form, PARAMS_FORM_FIELD, 1) === "1" ? readParamsForm(form) : null;
    if (input === null) return notDraftedPage(ctx, 422, PARAMS_FORM_WORDS.bad_form);
    const release = state.trust.adopted?.release_sha256 ?? null;
    let manifest: Awaited<ReturnType<NonNullable<AuthorityConsoleDeps["paramsManifest"]>>> = null;
    if (release !== null) {
      try {
        manifest = (await authority.paramsManifest?.(release)) ?? null;
      } catch {
        manifest = null;
      }
    }
    const p = paramsForm(
      state,
      release ?? "",
      manifest,
      input,
      (await verifiedParameterStacks(ctx, await readFootprint(ctx))).stacks,
      ctx.deps.config.hosting,
      input.refusedRecord ? await ctx.deps.gateJournal?.().catch(() => null) : null,
      input.refusedRecord ? await authority.body?.(input.refusedRecord).catch(() => null) : null,
    );
    if (!p.ok && p.refusal === "param_admin_switch") {
      const controls = switchCommands(state, PARAMS_FORM_WORDS[p.refusal]);
      const reason = controls.description.split("\n")[0] ?? "";
      return messagePage(ctx, 422, "Not drafted", reason, backOf(ctx), controls);
    }
    if (!p.ok) return notDraftedPage(ctx, 422, PARAMS_FORM_WORDS[p.refusal]);
    let fields = p.fields;
    if (authority.reviewDeploymentSetting !== undefined) {
      const body = JSON.parse(fields);
      const settings = readInstallParams(body);
      const intent =
        settings === null ? null : await authority.reviewDeploymentSetting(settings, state).catch(() => null);
      if (intent === null)
        return notDraftedPage(ctx, 409, "The running stack could not be verified for this deployment plan.");
      if (intent !== "legacy") {
        const intents = "target" in intent ? [intent] : intent;
        if (
          input.trailLocation &&
          intents[0]?.parameters.TrailLogGroupInAccount !== String(input.trailLocation === "local")
        )
          return notDraftedPage(ctx, 409, PARAMS_FORM_WORDS.param_stale);
        fields = JSON.stringify({
          ...body,
          ...(intents.length === 1 ? { deployment_intent: intents[0] } : { deployment_intents: intents }),
          deployment_intents_sha256: deploymentIntentSetSha256(intents.map(deploymentIntentSha256)),
        });
      }
    }
    paramsChange = true;
    outcome = draftAuthority(
      state,
      {
        kind: "install.params",
        cls: p.cls,
        fields,
        note,
        actor: authority.keeperOf(ctx.identity, state),
        lock_facts: { long: p.long },
        before: p.before,
      },
      ctx.now,
      p.retryNonce,
    );
  } else if (form !== null && (kind === "case.close" || kind === "case.downgrade")) {
    const c = await caseForm(ctx, kind, form);
    if (!c.ok) return caseRefusalPage(ctx, "Not drafted", c);
    caseReview = { detail: caseReviewDetail(c.view, c.through), proof: c.proof };
    const note = formValue(form, "note", 1024) ?? "";
    outcome = draftAuthority(
      state,
      { kind, cls: "quiet", fields: c.fields, note, actor: authority.keeperOf(ctx.identity, state) },
      ctx.now,
    );
  } else if (form !== null && kind === "baseline.accept") {
    // a baseline finding's Teach this value: the principal, the dimension and the value are the finding's own, as the
    // last run's board holds it; the keeper's note is the reason.
    const fid = formValue(form, "finding", 16) ?? "";
    const basis = FINDING_FIELD.test(fid) ? await boardBasis(ctx) : null;
    const finding = basis?.findings.find((f) => f.finding_id === fid);
    if (finding === undefined) return notDrafted(EXCEPTION_REFUSAL_WORDS.not_on_board);
    const note = formValue(form, "note", 1024) ?? "";
    const t = teachForm(form, finding, note);
    if (!t.ok) return notDrafted(CASE_DECIDE_REFUSAL_WORDS[t.refusal]);
    outcome = draftAuthority(
      state,
      { kind, cls: "quiet", fields: t.fields, note, actor: authority.keeperOf(ctx.identity, state) },
      ctx.now,
    );
  } else {
    // a typed Settings › People form (its marker checked above), or a page's own fields.
    let fields = fieldsOf(kind, form, authority, ctx.now);
    const blocked = peoplePrecheckRefusal(state, kind, fields, ctx.now.getTime());
    if (blocked !== null) return notDraftedPage(ctx, 422, blocked);
    if (kind === "release.adopt" && authority.reviewReleaseDeployment !== undefined) {
      const body = JSON.parse(fields);
      const review =
        typeof body.release_sha256 === "string"
          ? await authority.reviewReleaseDeployment(body.release_sha256).catch(() => null)
          : null;
      if (
        review === null ||
        (repairDraft && (review === "legacy" || review.repair !== true || review.commitment !== repairCommitment))
      )
        return notDraftedPage(
          ctx,
          409,
          "No deployment plan matches this release and request. Run the approved upgrade stocking step first.",
        );
      if (review !== "legacy") fields = JSON.stringify({ ...body, deployment_intents_sha256: review.commitment });
    }
    outcome = draftAuthority(
      state,
      {
        kind,
        cls: formValue(form, "class", 32) ?? "",
        fields,
        note: formValue(form, "note", 1024) ?? "",
        actor: authority.keeperOf(ctx.identity, state),
      },
      ctx.now,
    );
  }
  if (!outcome.ok) return notDraftedPage(ctx, 422, refusalWords(outcome.refusal, state, outcome.tooLarge));
  const d = outcome.draft;
  const signing = ctx.deps.config.config.console.signing_hostname;
  if (typeof signing !== "string" || signing === "") {
    return messagePage(ctx, 503, "No signing page", "This console has no signing hostname, so nothing can be signed.");
  }
  // Thirty minutes to reach the signer and come back: the intent is bound to this person and this body alone. A spare
  // comes back with a claim the console never saw, so its intent is bound to the enrolment challenge instead, and the
  // link opens the signer's enrolment page.
  let link: string;
  if (d.kind === "credential.add") {
    const challenge = enrolChallenge(JSON.parse(d.text) as Json);
    if (challenge === null) return notDraftedPage(ctx, 422, DRAFT_WORDS.bad_body);
    const intent = ctx.deps.intents.issue(ctx.identity.key, enrolFormId(challenge), ctx.now.getTime(), 1_800_000);
    link = enrolLink(signing, d, intent, seenCredentialIds(state));
  } else {
    const intent = ctx.deps.intents.issue(
      ctx.identity.key,
      caseReview === undefined ? authorityFormId(d.bodySha256) : caseSignFormId(d.bodySha256, caseReview.proof),
      ctx.now.getTime(),
      1_800_000,
    );
    const sealed = channelSeal === null ? undefined : authority.sealDoor?.(sealText(channelSeal), d.bodySha256);
    link = signLink(
      signing,
      d,
      intent,
      caseReview?.proof ?? sealed ?? doorToken(d.kind, form, authority, d.bodySha256),
      caseReview === undefined ? undefined : CASE_DECIDE_WORDS.help,
      proof,
    );
  }
  // The draft passed the signable bound on its own; what this route adds beside the body (a sealed door, a case
  // proof, a test run's statement and records) is held to the same bound on the finished link, here, not at the signer.
  const finished = JSON.parse(Buffer.from(link.slice(link.indexOf("#") + 1), "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;
  const finishedTooLarge = tooLargeForLink(d.text, finished);
  if (finishedTooLarge !== null) return notDraftedPage(ctx, 422, tooLargeSentence(finishedTooLarge));
  const install = state.install?.genesis_hash ?? "";
  // the lead is worked out from the drafted body (the kernel's describe path) and, for a setting, from the effect the
  // console computed and the kernel re-checks; never from the form's own words.
  const enrolling = (ENROLLING_KINDS as readonly string[]).includes(d.kind);
  const described = describeWarrant(d.text, d.facts, { enrolling });
  const kernel = described.ok ? described.warrant : null;
  // a quiet drafted while the first-week window is open names it; the kernel decides whether it passes.
  const firstWeek = d.cls === "quiet" ? baselineLine(state.baseline) : null;
  const effect = [
    ...modelReview,
    ...(warrant !== null
      ? [warrant]
      : kernel === null
        ? []
        : [kernel.class_words, kernel.lock_line].filter((x) => x !== "")),
    ...(firstWeek === null ? [] : [firstWeek]),
    ...(d.kind === "install.decommission" ? [UNINSTALL_WORDS.irreversible] : []),
  ];
  return renderAuthorityReview(ctx, {
    lede: change !== null ? (SETTING_HEADLINES[change.key] ?? change.key) : (kernel?.sentence ?? null),
    fromTo:
      change !== null
        ? changeFromTo(state.policy, change)
        : paramsChange && kernel !== null
          ? paramsChangeWords(kernel)
          : null,
    effect,
    quorum: d.facts.quorum,
    note: noteOf(d.text),
    link,
    text: d.text,
    decisionWords: sealWords(d.bodySha256),
    installWords: sealWords(install),
    floating: d.floating,
    // a managed order is read again from the record the signer link carries, so the page shows what the passkey signs.
    ...(d.kind === "defend.order" ? { detail: managedDetailOf(d.text) ?? "" } : {}),
    ...(caseReview === undefined ? {} : { detail: caseReview.detail }),
  });
}

function noteOf(text: string): string {
  const p = parseStrict(text);
  if (!p.ok || !isPlainJsonObject(p.value)) return "";
  const note = p.value.note;
  return typeof note === "string" ? note : "";
}

async function recordedRow(ctx: RequestContext, key: string): Promise<string | null> {
  const row = policyRow(key);
  if (row === null || !readInRelease(row)) return null;
  try {
    const input = await settingsInput(ctx);
    if (input.state === null) return null;
    const s = rowState(row, {
      state: input.state,
      pendingKeys: input.pendingKeys,
      journal: input.journal,
      ...(input.readers === undefined ? {} : { readers: input.readers }),
      now_ms: input.now_ms,
    });
    return renderRow(row, s, { kind: "read" });
  } catch {
    return null;
  }
}

async function recordedPage(
  ctx: RequestContext,
  read: ReadRecord,
  answer: { readonly seq: number; readonly record_hash: string },
): Promise<ConsoleResponse> {
  const words = sealWords(answer.record_hash);
  if (read.kind === "genesis") {
    const state = await readFold(ctx);
    const founder =
      state?.status === "folded" && state.degraded === null && state.install?.genesis_hash === answer.record_hash
        ? state.roster.keepers.find((keeper) => keeper.accept === null)
        : undefined;
    const firstPasskeys =
      founder?.credentials
        .filter((credential) => credential.enrolled_seq === 0)
        .map((credential) => ({
          fingerprint: credential.spki_sha256,
          model: credential.attestation.status === "verified" ? credential.attestation.model : null,
        })) ?? [];
    return renderRecorded(ctx, {
      seq: answer.seq,
      words,
      firstSignature: true,
      firstPasskeys,
      back: { href: "/genesis", label: REVIEW_WORDS.read_back },
      row: null,
    });
  }
  if (read.policyKey !== null && policyRow(read.policyKey) !== null) {
    const key = read.policyKey;
    const unavailable = ctx.deps.config.installedScanner && inertAiSetting(await readFold(ctx), key);
    return renderRecorded(ctx, {
      seq: answer.seq,
      words,
      back: unavailable
        ? { href: "/settings?tab=agents", label: REVIEW_WORDS.back_settings }
        : { href: `/settings#${rowId(key)}`, label: REVIEW_WORDS.back_to_row(SETTING_HEADLINES[key] ?? key) },
      row: unavailable ? installedAiLine(await readFold(ctx)) : await recordedRow(ctx, key),
    });
  }
  return renderRecorded(ctx, { seq: answer.seq, words, back: recordedBack(read.kind, read), row: null });
}

/** For a refusal over a header field, the words naming that field and the value the record carries; else null. */
export function mismatchWords(record: string, what: string, reason: string): string | null {
  const field = REVIEW_WORDS.mismatch_field[reason as keyof typeof REVIEW_WORDS.mismatch_field];
  if (field === undefined) return null;
  const env = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
  const body = env.ok ? readBody(env.record.body_c14n) : null;
  if (body === null || !body.ok) return null;
  const h = body.header;
  const value =
    reason === "foreign_instance"
      ? h.instance_id
      : reason === "foreign_account"
        ? h.hub_account_id
        : String(h.generation);
  return REVIEW_WORDS.mismatch(what, field(value));
}

interface ActiveRenewQueue {
  readonly queue: RenewQueueState;
  readonly note: string;
}

function refusalDetailText(
  kind: string,
  answer: Extract<DecideAnswer, { outcome: "refused" }>,
  record: string,
): string {
  const what = isAuthorityKind(kind) ? kind : "decision";
  return answer.evidence?.length
    ? answer.evidence.map(evidenceLine).join(" ")
    : answer.reach === "not_reached"
      ? `The ledger writer was not reached, so this ${what} was not recorded. Nothing of it was written. The console's log names the cause; sign again once it is cleared.`
      : answer.reach === "no_answer"
        ? `The ledger writer did not answer, so it is not known whether this ${what} was recorded. Open Ledger again to check. The console's log names the cause.`
        : answer.store_put !== undefined
          ? REVIEW_WORDS.store_put(what, answer.store_put)
          : (mismatchWords(record, what, answer.reason) ??
            `The ledger writer did not record this ${what}: ${answer.reason}. Nothing of it was written.`);
}

async function renewQueueLandedPage(
  ctx: RequestContext,
  authority: AuthorityConsoleDeps,
  answer: Extract<DecideAnswer, { outcome: "landed" }>,
  active: ActiveRenewQueue,
): Promise<ConsoleResponse> {
  const { queue, note } = active;
  const done = queue.done + 1;
  const landedWords = sealWords(answer.record_hash);
  const back = { href: "/findings", label: RENEW_BATCH_WORDS.back };
  if (queue.remaining.length === 0) {
    return renderRenewQueueStep(ctx, {
      landedSeq: answer.seq,
      landedWords,
      done,
      total: queue.total,
      skipped: queue.skipped,
      next: null,
      remainingAfterNext: [],
    });
  }
  let nextState: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>;
  try {
    nextState = await authority.fold();
  } catch (e) {
    return messagePage(
      ctx,
      200,
      "Recorded",
      readFailures.renewals(readCauseOf(e), answer.seq, done, queue.total),
      back,
    );
  }
  if (nextState.degraded !== null || nextState.head === null || nextState.head.seq < answer.seq) {
    return messagePage(ctx, 200, "Recorded", RENEW_BATCH_WORDS.fold_failed_next(answer.seq, done, queue.total), back);
  }
  const pending = await pendingRenewalsOn(nextState, authority.body);
  const basis = await boardBasis(ctx);
  const actor = authority.keeperOf(ctx.identity, nextState);
  const step = draftNextRenewStep(
    nextState,
    { remainingSeqs: queue.remaining, basis, days: queue.days, note, actor, pending },
    ctx.now,
  );
  const allSkipped = [...queue.skipped, ...step.skipped];
  if (!step.ok) {
    return messagePage(
      ctx,
      422,
      "Not drafted",
      RENEW_BATCH_WORDS.refused_queue(
        step.failedSeq ?? queue.remaining[0] ?? 0,
        done,
        queue.total,
        refusalWords(step.refusal, nextState, step.tooLarge),
      ),
      back,
    );
  }
  if (step.next === null) {
    return renderRenewQueueStep(ctx, {
      landedSeq: answer.seq,
      landedWords,
      done,
      total: queue.total,
      skipped: allSkipped,
      next: null,
      remainingAfterNext: [],
    });
  }
  const signing = ctx.deps.config.config.console.signing_hostname;
  if (typeof signing !== "string" || signing === "") {
    return messagePage(
      ctx,
      503,
      "No signing page",
      "This console has no signing hostname, so nothing can be signed.",
      back,
    );
  }
  const d = step.next.exception.draft;
  const nextDoor = sealRenewQueue(ctx.deps.intents, ctx.identity.key, d.bodySha256, note, {
    total: queue.total,
    done,
    currentSeq: step.next.seq,
    remaining: step.remainingSeqs,
    skipped: allSkipped,
    days: queue.days,
    exp: ctx.now.getTime() + RENEW_QUEUE_TTL_MS,
  });
  if (nextDoor === null) {
    return messagePage(ctx, 422, "Not drafted", RENEW_BATCH_REFUSAL_WORDS.too_many_selected, back);
  }
  const nextIntent = ctx.deps.intents.issue(
    ctx.identity.key,
    renewQueueFormId(d.bodySha256, nextDoor),
    ctx.now.getTime(),
    RENEW_QUEUE_TTL_MS,
  );
  const nextLink = signLink(signing, d, nextIntent, nextDoor);
  const finished = JSON.parse(
    Buffer.from(nextLink.slice(nextLink.indexOf("#") + 1), "base64url").toString("utf8"),
  ) as Record<string, unknown>;
  const finishedTooLarge = tooLargeForLink(d.text, finished);
  if (finishedTooLarge !== null) return notDraftedPage(ctx, 422, tooLargeSentence(finishedTooLarge));
  const install = nextState.install?.genesis_hash ?? "";
  const firstWeek = d.cls === "quiet" ? baselineLine(nextState.baseline) : null;
  return renderRenewQueueStep(ctx, {
    landedSeq: answer.seq,
    landedWords,
    done,
    total: queue.total,
    skipped: allSkipped,
    next: {
      step: done + allSkipped.length + 1,
      seq: step.next.seq,
      label: step.next.label,
      currentExpiresMs: step.next.currentExpiresMs,
      newExpiresIso: step.next.newExpiresIso,
      effect: [step.next.exception.words, ...(firstWeek === null ? [] : [firstWeek])],
      quorum: d.facts.quorum,
      note: noteOf(d.text),
      drafted: {
        link: nextLink,
        text: d.text,
        decisionWords: sealWords(d.bodySha256),
        installWords: sealWords(install),
        floating: d.floating,
      },
    },
    remainingAfterNext: step.remainingSeqs,
  });
}

async function answerPage(
  ctx: RequestContext,
  read: ReadRecord,
  answer: DecideAnswer,
  record: string,
  authority?: AuthorityConsoleDeps,
  renewQueue?: ActiveRenewQueue,
): Promise<ConsoleResponse> {
  const kind = read.kind;
  switch (answer.outcome) {
    case "landed":
      if (renewQueue !== undefined && authority !== undefined) {
        return await renewQueueLandedPage(ctx, authority, answer, renewQueue);
      }
      return await recordedPage(ctx, read, answer);
    case "re_sign":
      if (renewQueue !== undefined) {
        return messagePage(
          ctx,
          409,
          "Someone signed first",
          RENEW_BATCH_WORDS.resign_queue(renewQueue.queue.done, renewQueue.queue.total),
          { href: "/findings", label: RENEW_BATCH_WORDS.back },
        );
      }
      return messagePage(
        ctx,
        409,
        "Someone signed first",
        "Someone signed first. Look again and sign again: nothing of yours was recorded.",
        { href: "/", label: "Back to Needs you" },
      );
    case "refused": {
      const detail = refusalDetailText(kind, answer, record);
      if (renewQueue !== undefined) {
        return messagePage(
          ctx,
          answer.reason === "unavailable" ? 503 : 422,
          "Not recorded",
          RENEW_BATCH_WORDS.refused_queue(
            renewQueue.queue.currentSeq,
            renewQueue.queue.done,
            renewQueue.queue.total,
            detail,
          ),
          { href: "/findings", label: RENEW_BATCH_WORDS.back },
        );
      }
      return messagePage(ctx, answer.reason === "unavailable" ? 503 : 422, "Not recorded", detail);
    }
  }
}

async function decideRoute(ctx: RequestContext, authority: AuthorityConsoleDeps): Promise<ConsoleResponse> {
  const record = formValue(ctx.req.form, "record", returnRecordCharsForKind(ctx.params.kind ?? "")) ?? "";
  // The intent already verified for this body's hash, so `read` is the body the console drafted.
  const read = readRecord(record);
  if (read === null || read.kind !== ctx.params.kind) {
    return messagePage(
      ctx,
      400,
      "Not recorded",
      "The signer's reply is not a record of this kind. Nothing was written.",
    );
  }
  // position 0 is founded from the browser by the founder alone; the intent already binds the person who drafted.
  if (read.kind === "genesis" && !isFounder(ctx, authority)) return notFounder(ctx);
  // A veto drafted in time but signed after its target's lock ended would be written and ignored: refused unwritten.
  if (read.kind === "veto" && (await signedVetoTooLate(authority, record, ctx.now.getTime()))) {
    return messagePage(ctx, 422, "Not recorded", LEDGER_WORDS.veto_too_late);
  }
  // a door comes back only beside the body it was sealed to, and only for an address that hashes to the person that
  // body names. Anything else is refused whole: nothing reaches the notary.
  const token = formValue(ctx.req.form, "door", 800);
  let door: string | undefined;
  let renewQueue: ActiveRenewQueue | undefined;
  if (read.kind === "genesis") {
    // the body holds the setup code and the console the owner address the launcher bound, so position 0 comes
    // with its owner channel's opening, proved against the fingerprint it seals; one that does not prove is not sent,
    // and the install service then says the channel is unproved.
    const body = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
    if (!body.ok || read.enrolChallenge === null) return doorRefused(ctx);
    const signed = readBody(body.record.body_c14n);
    if (!signed.ok) return doorRefused(ctx);
    const invite = signed.body.invite;
    const commitment = pairingCommitment(body.record);
    let address: string | undefined;
    let candidate = record;
    if (invite !== undefined) {
      if (!isPlainJsonObject(invite) || typeof invite.email_hmac !== "string" || token === null)
        return doorRefused(ctx);
      const opened = doorAddress(authority.openDoor?.(token, genesisDoorBinding(read.enrolChallenge)));
      if (opened === null || !authority.emailHmac || !sameHmac(authority.emailHmac(opened), invite.email_hmac))
        return doorRefused(ctx);
      address = opened;
      if (commitment !== null) {
        // The terminal holds the setup words but never the people key. Only the gate can open this handoff.
        const sealed = authority.sealDoor?.(opened, invite.email_hmac);
        if (!sealed) return doorRefused(ctx);
        candidate = canon({ record: JSON.parse(record), door: sealed });
      }
    } else if (ctx.req.form?.has("door")) return doorRefused(ctx);
    if (commitment !== null) {
      const pairing = authority.genesis?.pairing;
      if (
        pairing === undefined ||
        (await authority.genesisCommitment?.().catch(() => null)) !== commitment ||
        !(await pairing.stage(commitment, candidate).catch(() => false))
      )
        return messagePage(ctx, 409, "Not recorded", "The setup terminal could not receive this first signature.", {
          href: "/genesis",
          label: "Return to the first signature",
        });
      const state = await authority.fold().catch(() => null);
      if (state?.status === "folded" && state.degraded === null) return redirect("/genesis");
      // A 204 form response keeps the signer's comparison visible while the terminal is waiting.
      return { status: 204, body: "" };
    }
    door =
      genesisOpening(
        body.record.body_c14n,
        authority.genesis?.founderEmail,
        address === undefined ? undefined : { address },
      ) ?? undefined;
    if (address !== undefined && door === undefined) return doorRefused(ctx);
  } else if (read.kind === "case.close" || read.kind === "case.downgrade") {
    const env = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
    const body = env.ok ? readBody(env.record.body_c14n) : null;
    const decision = body?.ok === true ? readCaseDecision(read.kind, body.body, Date.parse(body.header.created)) : null;
    if (decision === null || token === null) return caseRefusalPage(ctx, "Not recorded", { refusal: "bad_form" });
    const refusal = await caseSignRefusal(ctx, read.kind, decision, token);
    if (refusal !== null) return caseRefusalPage(ctx, "Not recorded", refusal);
  } else if (token !== null && token !== "" && (read.kind === "suppress" || read.kind === "accept_class")) {
    // MAC-authenticated renewal queue token: verified against session, drafted body hash, and signed note; never sent
    // to the notary. Any tampered, expired, or mismatched queue token refuses before writing.
    const env = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
    const parsed = env.ok ? readBody(env.record.body_c14n) : null;
    const note = parsed?.ok === true ? parsed.header.note : null;
    const opened =
      note === null
        ? null
        : openRenewQueue(ctx.deps.intents, token, ctx.identity.key, read.bodySha256, note, ctx.now.getTime());
    if (opened === null || note === null) {
      return messagePage(ctx, 400, "Not recorded", RENEW_BATCH_WORDS.tampered_queue, {
        href: "/findings",
        label: RENEW_BATCH_WORDS.back,
      });
    }
    renewQueue = { queue: opened, note };
  } else if (token !== null && OPENING_KINDS.includes(read.kind)) {
    // an opening comes back only beside the body it was sealed to, and only when it proves that body's own
    // fingerprints; the notary proves it again before it stores it.
    const opened = authority.openDoor?.(token, read.bodySha256) ?? null;
    const body = parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" });
    if (opened === null || !body.ok || proveSeal(read.kind, body.record.body_c14n, opened) === null) {
      return messagePage(ctx, 400, "Not recorded", CHANNEL_SEAL_REFUSED);
    }
    door = opened;
  } else if (token !== null) {
    const opened = DOOR_KINDS.includes(read.kind) ? (authority.openDoor?.(token, read.bodySha256) ?? null) : null;
    const want = doorHmacOf(record);
    if (opened === null || want === null || authority.emailHmac === undefined) return doorRefused(ctx);
    if (!sameHmac(authority.emailHmac(opened), want)) return doorRefused(ctx);
    door = opened;
  }
  const unreached = (u: Unreached): void =>
    ctx.deps.log.warn("authority.decide.unreached", {
      host: u.host === null ? null : logId("aws_host", u.host),
      error_class: u.errorClass,
      failure: u.failure,
      proxy_status: u.proxyStatus,
      ms: u.ms,
      error_name: u.errorName === null ? null : closedMember(UNREACHED_ERROR_NAMES, u.errorName),
      error_message: u.errorMessageDigest === null ? null : logId("keyed_hash", u.errorMessageDigest),
      cause_name: u.causeName === null ? null : closedMember(UNREACHED_CAUSE_NAMES, u.causeName),
      aws_kind: u.awsKind === null ? null : closedMember(AWS_ERROR_KINDS, u.awsKind),
      aws_status: u.awsStatus,
      aws_code: u.awsCode === null ? null : logId("aws_error_code", u.awsCode),
      aws_request_id: u.awsRequestId === null ? null : logId("aws_request_id", u.awsRequestId),
      warden_code: u.wardenCode === null ? null : closedMember(WARDEN_ERROR_CODES, u.wardenCode),
    });
  return await answerPage(
    ctx,
    read,
    await decideAuthority(record, read, { invoke: authority.invoke, outcomes: authority.outcomes, unreached }, door),
    record,
    authority,
    renewQueue,
  );
}

function doorRefused(ctx: RequestContext): ConsoleResponse {
  return messagePage(
    ctx,
    400,
    "Not recorded",
    "The address that came back with this signature is not the one this decision names. Nothing was written: draft the invitation again.",
  );
}

// The intent binds the case review proof to the body. The writer receives the signed record alone.
function caseSignFormId(bodySha: string, proof: string): string {
  return `${authorityFormId(bodySha)}:${proof}`;
}

function decideFormId(form: URLSearchParams | null, kind: string): string {
  const read = readRecord(formValue(form, "record", returnRecordCharsForKind(kind)) ?? "");
  // A token is never issued for this id, so a reply that carries no readable record fails its intent check.
  if (read === null) return "authority:unreadable";
  if (read.kind === "case.close" || read.kind === "case.downgrade") {
    const proof = caseHandoffProof(form);
    return proof === null ? "authority:unreadable" : caseSignFormId(read.bodySha256, proof);
  }
  if (read.kind === "suppress" || read.kind === "accept_class") {
    const door = formValue(form, "door", 800);
    if (door !== null && door !== "") return renewQueueFormId(read.bodySha256, door);
  }
  // a kind that introduces keys comes back with claims the console never saw, so its token is bound to the enrolment
  // challenge, which the claims do not change. An enrolling body with no challenge is no record at all.
  if ((ENROLLING_KINDS as readonly string[]).includes(read.kind)) {
    return read.enrolChallenge === null ? "authority:unreadable" : enrolFormId(read.enrolChallenge);
  }
  return authorityFormId(read.bodySha256);
}

function withAuthority(
  fn: (ctx: RequestContext, a: AuthorityConsoleDeps) => Promise<ConsoleResponse>,
): (ctx: RequestContext) => Promise<ConsoleResponse> {
  return async (ctx) => {
    const a = ctx.deps.authority;
    if (a === undefined || !isAuthorityKind(ctx.params.kind)) {
      return a === undefined ? unavailable(ctx) : messagePage(ctx, 404, "Not found", DRAFT_WORDS.unknown_kind);
    }
    return await fn(ctx, a);
  };
}

function renewBatchRefusalWords(
  r: RenewBatchRefusal,
  state?: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>,
  tooLarge?: TooLargeDetail,
): string {
  if (r in RENEW_BATCH_REFUSAL_WORDS) {
    return RENEW_BATCH_REFUSAL_WORDS[r as keyof typeof RENEW_BATCH_REFUSAL_WORDS];
  }
  return refusalWords(r as ExceptionDraftRefusal, state, tooLarge);
}

async function renewSelectedRoute(ctx: RequestContext, authority: AuthorityConsoleDeps): Promise<ConsoleResponse> {
  const form = ctx.req.form;
  let state: Awaited<ReturnType<AuthorityConsoleDeps["fold"]>>;
  try {
    state = await authority.fold();
  } catch {
    return notDraftedPage(ctx, 503, DRAFT_WORDS.ledger_not_folded);
  }
  if (state.degraded !== null) return notDraftedPage(ctx, 503, DRAFT_WORDS.ledger_degraded);
  if (state.genesis === null) return notDraftedPage(ctx, 422, DRAFT_WORDS.ledger_not_folded);
  const rawSeqs =
    form === null
      ? []
      : form
          .getAll("renew_seq")
          .map((v) => v.trim())
          .filter((v) => v !== "");
  const seqs: number[] = [];
  for (const raw of rawSeqs) {
    if (!/^[1-9][0-9]{0,15}$/.test(raw)) return notDraftedPage(ctx, 422, DRAFT_WORDS.bad_fields);
    seqs.push(Number(raw));
  }
  const note = formValue(form, "note", 1024) ?? "";
  const days = Number(formValue(form, "days", 4) ?? "");
  const actor = authority.keeperOf(ctx.identity, state);
  const pending = await pendingRenewalsOn(state, authority.body);
  const batch = draftRenewBatch(state, { seqs, basis: await boardBasis(ctx), days, note, actor, pending }, ctx.now);
  if (!batch.ok) return notDraftedPage(ctx, 422, renewBatchRefusalWords(batch.refusal, state, batch.tooLarge));
  const signing = ctx.deps.config.config.console.signing_hostname;
  if (typeof signing !== "string" || signing === "") {
    return messagePage(ctx, 503, "No signing page", "This console has no signing hostname, so nothing can be signed.");
  }
  const d = batch.first.exception.draft;
  const firstNote = noteOf(d.text);
  const door = sealRenewQueue(ctx.deps.intents, ctx.identity.key, d.bodySha256, firstNote, {
    total: batch.plan.length,
    done: 0,
    currentSeq: batch.first.seq,
    remaining: batch.remainingSeqs,
    skipped: [],
    days: batch.days,
    exp: ctx.now.getTime() + RENEW_QUEUE_TTL_MS,
  });
  if (door === null) return notDraftedPage(ctx, 422, RENEW_BATCH_REFUSAL_WORDS.too_many_selected);
  const stepIntent = ctx.deps.intents.issue(
    ctx.identity.key,
    renewQueueFormId(d.bodySha256, door),
    ctx.now.getTime(),
    RENEW_QUEUE_TTL_MS,
  );
  const link = signLink(signing, d, stepIntent, door);
  const finished = JSON.parse(Buffer.from(link.slice(link.indexOf("#") + 1), "base64url").toString("utf8")) as Record<
    string,
    unknown
  >;
  const finishedTooLarge = tooLargeForLink(d.text, finished);
  if (finishedTooLarge !== null) return notDraftedPage(ctx, 422, tooLargeSentence(finishedTooLarge));
  const install = state.install?.genesis_hash ?? "";
  const installWords = sealWords(install);
  const firstWeek = d.cls === "quiet" ? baselineLine(state.baseline) : null;
  const reviewItems: BatchRenewReviewItem[] = batch.plan.map((item, idx) => ({
    seq: item.seq,
    label: item.label,
    currentExpiresMs: item.currentExpiresMs,
    newExpiresIso: idx === 0 ? batch.first.newExpiresIso : null,
    effect: idx === 0 ? [item.words, ...(firstWeek === null ? [] : [firstWeek])] : [item.words],
    quorum: item.quorum,
    note: firstNote,
    ...(idx === 0
      ? {
          drafted: {
            link,
            text: d.text,
            decisionWords: sealWords(d.bodySha256),
            installWords,
            floating: d.floating,
          },
        }
      : {}),
  }));
  return renderBatchRenewReview(ctx, reviewItems);
}

export const AUTHORITY_ROUTES: Route[] = [
  // Multi-select bulk renewal workflow: drafts one ordered queue of independent per-record kernel renewals.
  {
    method: "POST",
    pattern: /^\/authority\/exceptions\/renew-selected$/,
    template: "/authority/exceptions/renew-selected",
    role: "keeper",
    form: AUTHORITY_DRAFT_FORM,
    handle: async (ctx) => {
      const a = ctx.deps.authority;
      if (a === undefined) return unavailable(ctx);
      return await renewSelectedRoute(ctx, a);
    },
  },
  // The invited approver enrols before they are an approver, so these two routes answer a reader's session; the
  // draft handler itself admits only the person the fold's open invitation names, and the decide reply still
  // needs the intent that draft issued to that same person. They carry their own templates, and the generic
  // routes below do not match this kind at all, so every authority path has exactly one route.
  {
    method: "POST",
    pattern: /^\/authority\/(?<kind>keeper\.accept)\/draft$/,
    template: "/authority/keeper.accept/draft",
    role: "viewer",
    form: AUTHORITY_DRAFT_FORM,
    handle: withAuthority(draftRoute),
  },
  {
    method: "POST",
    pattern: /^\/authority\/(?<kind>keeper\.accept)\/decide$/,
    template: "/authority/keeper.accept/decide",
    role: "viewer",
    origin: "signer",
    form: (params, form) => decideFormId(form, params.kind ?? ""),
    maxFormBytes: (params) => returnFormBytesForKind(params.kind ?? ""),
    handle: withAuthority(decideRoute),
  },
  {
    method: "POST",
    pattern: new RegExp(`^/authority/(?!keeper\\.accept(?:/|$))${KIND}/draft$`),
    template: "/authority/:kind/draft",
    maxFormBytes: (params) => draftFormBytesForKind(params.kind ?? ""),
    role: "keeper",
    form: AUTHORITY_DRAFT_FORM,
    handle: withAuthority(draftRoute),
  },
  {
    method: "POST",
    pattern: new RegExp(`^/authority/(?!keeper\\.accept(?:/|$))${KIND}/decide$`),
    template: "/authority/:kind/decide",
    role: "keeper",
    origin: "signer",
    form: (params, form) => decideFormId(form, params.kind ?? ""),
    maxFormBytes: (params) => returnFormBytesForKind(params.kind ?? ""),
    handle: withAuthority(decideRoute),
  },
];

/**
 * The review's "From X to Y" line, formatted as Settings formats the row (money in dollars, durations in words), so
 * the values a keeper reads at signing are the ones Settings shows.
 */
function changeFromTo(
  stored: Readonly<Record<string, Json>>,
  change: { readonly key: string; readonly before: Json; readonly after: Json },
): string {
  const policy: Readonly<Record<string, Json>> = { ...POLICY_DEFAULTS, ...stored };
  const row = policyRow(change.key) ?? { key: change.key };
  return REVIEW_WORDS.from_to(
    settingValueWords(row, change.before, policy),
    settingValueWords(row, change.after, policy),
  );
}
