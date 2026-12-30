import type { AuthorityKind } from "../../authority/kernel/body.js";
import { authorityDraftForm } from "../authority/draft-form.js";
// (3.9, 2.2, 2.4, 4.3, 9): the Keepers page.

import { canon } from "../../authority/kernel/canon.js";
import type { DecisionView, FoldState } from "../../authority/kernel/fold.js";
import { freezeClass } from "../../authority/kernel/freeze.js";
import {
  KEEPER_REFUSALS,
  type Keeper,
  type KeeperCredential,
  type KeeperRefusal,
} from "../../authority/kernel/keepers.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { KEY_CLASSES, type KeyClass } from "../../authority/kernel/webauthn.js";
import {
  credentialNotes,
  KEY_CLASS_LABELS,
  KEY_CLASS_NEEDS,
  keyClassAnchor,
  keyClassLabel,
  NEVER_USED,
  SPARE_BUTTON,
  SPARE_TRAP,
} from "../../authority/words/keyclass.js";
import { sha256Hex } from "../../model/primitives.js";
import { ADD_SPARE_PASSKEY, ALL_KEEPER_KEYS_LOST } from "../../model/recovery-words.js";
import { DOOR_ADDRESS_MAX_CHARS } from "../../notary/door-address.js";
import { escHtml } from "../../render/escape.js";
import { afterChangeLine, type PeoplePrecheckResult, precheckPeopleChange } from "../authority/people-prechecks.js";
import type { LedgerPerson } from "../roles.js";
import { INVITE_EMAIL_WORDS } from "../words/invite-email.js";
import { KEEPER_WORDS } from "../words/keepers.js";
import { sealWords, whenInWords } from "./ledger.js";
import { countermandButton, type Signing } from "./pending.js";

/** 2.4: one sentence per key class, beside its badge (the words table's). */
export const KEY_CLASS_SENTENCES: Readonly<Record<KeyClass, string>> = KEY_CLASS_NEEDS;

/** 2.2: the spare offer's one trap, word for word (the words table's). */
export const SPARE_OFFER = SPARE_TRAP;

/**
 * An invite's email limit, checked in the browser beside the field. A pattern and not maxlength: maxlength cuts a paste
 * without a word, and a cut address can be somebody else's.
 */
export const INVITE_EMAIL_LIMIT = `pattern=".{1,${DOOR_ADDRESS_MAX_CHARS}}" title="${INVITE_EMAIL_WORDS.limit}"`;

export function passkeyFingerprint(fingerprint: string): string {
  return `<span class="mono" title="${escHtml(fingerprint)}">${escHtml(fingerprint.slice(0, 16))}…</span>`;
}

export function keyClassBadge(cls: KeyClass, model: string | null = null): string {
  return `<a class="badge" href="#${keyClassAnchor(cls)}" title="${escHtml(KEY_CLASS_NEEDS[cls])}">${escHtml(keyClassLabel(cls, model))}</a>`;
}

export function keyClassSentences(): string {
  return `<details class="fold key-classes-fold"><summary>What each kind of passkey means</summary><dl class="key-classes">${KEY_CLASSES.map(
    (c) => `<dt id="${keyClassAnchor(c)}">${escHtml(KEY_CLASS_LABELS[c])}</dt><dd>${escHtml(KEY_CLASS_NEEDS[c])}</dd>`,
  ).join("")}</dl></details>`;
}

/** 9 (the Keepers row): what one keeper means, and what a second keeper buys. */
export const ONE_KEEPER =
  "One approver. Dangerous changes wait instead of needing a second person. You are told at once and can cancel.";
export const SECOND_KEEPER_BUYS =
  "Add a second approver: dangerous changes then need you both instead of waiting, and someone who copies one passkey cannot make a dangerous change alone. A second approver takes effect 1 hour after you confirm them, unless you invited them at setup.";

/** The words for each refusal of a keeper record (the keeper refusal codes). */
export const KEEPER_REFUSAL_WORDS: Readonly<Record<KeeperRefusal, string>> = {
  bad_body: "The record was not a body this kind takes.",
  wrong_kind: "The record was of another kind.",
  keeper_id_in_use: "The invitation named an approver id that is already in use.",
  bad_expiry: "The invitation's expiry was not within seven days.",
  unknown_invite: "The acceptance named no invitation the signed record holds.",
  invite_used: "The invitation had already been accepted.",
  invite_expired: "The invitation had expired.",
  not_invitee: "The acceptance was not made by the person invited.",
  unknown_accept: "The confirmation named no acceptance the signed record holds.",
  not_pending: "The approver was not waiting for confirmation.",
  confirm_late: "The confirmation came too long after the acceptance.",
  fingerprint_mismatch: "The confirmation's fingerprints did not match the passkeys that were enrolled.",
  unknown_keeper: "The record named no approver the signed record holds.",
  keeper_removed: "The approver had already been removed.",
  signer_not_owner: "A passkey can be added only by its own approver.",
  credential_cap: "The approver already holds as many passkeys as an approver may.",
  unknown_credential: "The record named no passkey the signed record holds.",
  credential_revoked: "The passkey had already been revoked.",
  last_credential: KEEPER_WORDS.last_credential,
  restrict_no_change: "The restriction changed nothing.",
};

const KEEPER_KINDS: ReadonlySet<string> = new Set([
  "keeper.invite",
  "keeper.accept",
  "keeper.confirm",
  "keeper.remove",
  "credential.add",
  "credential.revoke",
  "credential.freeze",
]);

const STATE_WORDS: Readonly<Record<Keeper["state"], string>> = {
  confirmed: "Approver",
  pending_confirm: "Waiting for an approver to confirm their fingerprints",
  removed: "Removed",
};

/** A credential's state now: frozen when a freeze of it is in force, otherwise its stored state. */
export function credentialState(state: FoldState, c: KeeperCredential): "live" | "frozen" | "revoked" | "distrusted" {
  if (c.state !== "live") return c.state;
  return state.freezes.some((f) => f.credential_id === c.credential_id && f.in_force) ? "frozen" : "live";
}

/** Confirmed keepers holding at least one live passkey: the census the quorum counts. */
export function census(state: FoldState): number {
  return state.roster.keepers.filter(
    (k) =>
      k.state === "confirmed" &&
      k.credentials.some((c) => {
        const s = credentialState(state, c);
        return s === "live" || s === "frozen";
      }),
  ).length;
}

export function hidden(name: string, value: string): string {
  return `<input type="hidden" name="${name}" value="${escHtml(value)}">`;
}

export interface DraftFormOpts {
  readonly danger?: boolean;
  readonly precheck?: PeoplePrecheckResult;
}

export function draftForm(
  kind: AuthorityKind,
  cls: string,
  fields: Json,
  intent: string,
  label: string,
  prompt: string,
  extra = "",
  opts?: DraftFormOpts,
): string {
  const text = canon(fields);
  const id = `${kind.replace(".", "-")}-${sha256Hex(text).slice(0, 12)}`;
  const danger = opts?.danger === true;
  const pre = opts?.precheck;
  const blocked = pre !== undefined && !pre.allowed;
  const notes =
    pre === undefined
      ? ""
      : `<p class="hint precheck-after">${escHtml(afterChangeLine(pre.remainingApprovers))}</p>${
          pre.allowed
            ? pre.warning === undefined
              ? ""
              : `<p class="warn precheck-warning">${escHtml(pre.warning)}</p>`
            : `<p class="warn precheck-blocked">${escHtml(pre.whatToAddFirst)}</p>`
        }`;
  const btnAttrs = `${danger ? ' class="danger"' : ""}${blocked ? " disabled" : ""}`;
  // One button per action; its form opens beneath it, so a long page of people is not a long page of empty fields.
  return `<details class="setting-change draft-action${danger ? " danger" : ""}"><summary class="button${danger ? " danger" : ""}">${escHtml(label)}</summary>${authorityDraftForm(kind, `${hidden("intent", intent)}${hidden("class", cls)}${hidden("fields", text)}${notes}${extra}<label for="${id}">${escHtml(prompt)}</label><input type="text" id="${id}" name="note" maxlength="200" required><button type="submit"${btnAttrs}>${escHtml(label)}</button>`)}</details>`;
}

export function credentialItem(
  state: FoldState,
  keeper: Keeper,
  c: KeeperCredential,
  signing: Signing | null,
  extra = "",
  nowMs?: number,
): string {
  const now = credentialState(state, c);
  const model = c.attestation.status === "verified" ? c.attestation.model : null;
  // A spare only beside another live passkey of the same keeper.
  const notes = credentialNotes(
    c,
    keeper.credentials.some((o) => o.credential_id !== c.credential_id && credentialState(state, o) === "live"),
  );
  const parts = [
    keyClassBadge(c.key_class, model),
    c.label === null ? "" : ` ${escHtml(c.label)}`,
    // The fingerprint's head, the whole of it on hover: a confirmation reads every character from its own list.
    ` ${passkeyFingerprint(c.spki_sha256)}`,
    ` ${escHtml(now)}`,
    // "Has signed nothing" counts the ledger's records after the first signature, which sets Warden up and is credited to
    // no passkey: said so, so it does not read against "Signed at the first signature" on Install.
    notes.length === 0
      ? ""
      : `. ${escHtml(
          notes
            .map((n) => (n === NEVER_USED ? KEEPER_WORDS.never_used : n))
            .map((n) => `${n.charAt(0).toUpperCase()}${n.slice(1)}`)
            .join(". "),
        )}`,
    // What this kind of passkey needs is one hover away on its badge, and said once under "What each kind means".
  ];
  let freeze = "";
  if (signing !== null && now === "live" && keeper.state !== "removed") {
    const fc = freezeClass({ signer_keeper: signing.keeper, owner_keeper: keeper.keeper_id });
    const precheck = precheckPeopleChange(state, { kind: "credential.freeze", credential_id: c.credential_id }, nowMs);
    freeze = draftForm(
      "credential.freeze",
      fc,
      { credential_id: c.credential_id },
      signing.intent,
      "Freeze this passkey",
      "Why you freeze it",
      `<select name="freeze_reason" aria-label="What happened to the passkey"><option value="suspect">Suspect</option><option value="lost">Lost</option><option value="stolen">Stolen</option></select>`,
      { danger: true, precheck },
    );
  }
  return `<li>${parts.join("")}${freeze}${extra}</li>`;
}

export function keeperItem(
  state: FoldState,
  k: Keeper,
  signing: Signing | null,
  extra = "",
  heading = "h3",
  nowMs?: number,
): string {
  const creds = k.credentials.map((c) => credentialItem(state, k, c, signing, "", nowMs)).join("");
  let confirm = "";
  if (k.state === "pending_confirm" && k.accept !== null) {
    const fps = k.accept.fingerprints.map((f) => `<li class="mono">${escHtml(f)}</li>`).join("");
    confirm = `<p>Call ${escHtml(k.display)} and have them read these fingerprints from their own device or bench output. Confirm only if every one matches.</p><ol>${fps}</ol>`;
    const body = signing?.bodies.get(k.accept.body_sha256);
    if (signing !== null && signing.keeper !== k.keeper_id && body !== undefined) {
      confirm += draftForm(
        "keeper.confirm",
        "root",
        {
          ref: { seq: k.accept.seq, body_sha256: k.accept.body_sha256 },
          ref_body_c14n: body,
          spki_sha256: [...k.accept.fingerprints],
        },
        signing.intent,
        "Confirm this approver",
        "Why you confirm them",
      );
    }
  }
  return `<li class="keeper"><${heading}>${escHtml(k.display)} <span class="muted">· ${escHtml(STATE_WORDS[k.state])}</span></${heading}><ul>${creds}</ul>${confirm}${extra}</li>`;
}

export function invitedPanel(person: LedgerPerson, enrolIntent?: string): string {
  if (person.as === "invited") {
    const i = person.invite;
    // The one action: it drafts this person's acceptance for the signer's enrolment page. Shown only on the
    // invited person's own panel, and only with an intent issued to them; the draft route finds the invitation
    // from the fold again, so a form in another person's hands drafts nothing.
    const enrol =
      enrolIntent === undefined
        ? ""
        : draftForm("keeper.accept", "special", {}, enrolIntent, "Enroll your passkeys", "Why you join as an approver");
    return `<div class="card"><h2>You are invited</h2><p>${escHtml(`You are invited to be an approver of this install as ${i.display}, until ${whenInWords(i.expires_ms)}. The invitation's check words are ${sealWords(i.body_sha256)}.`)}</p><p>Enroll one to three passkeys for this invitation; a spare on another device is recommended. An approver then calls you, you read your passkeys' fingerprints to them, and they confirm you. Until then you hold no power.</p>${enrol}</div>`;
  }
  if (person.as === "pending_confirm") {
    const fps = person.keeper.credentials
      .filter((c) => c.state === "live")
      .map((c) => `<li class="mono">${escHtml(c.spki_sha256)}</li>`)
      .join("");
    return `<div class="card"><h2>Waiting for confirmation</h2><p>Your passkeys are enrolled. An approver will call you; read these fingerprints to them from here, and they confirm you only if every one matches what they hold. Until they confirm you, you hold no power.</p><ol>${fps}</ol></div>`;
  }
  return "";
}

export function yourWaiting(state: FoldState, signing: Signing): string {
  const mine = state.decisions.filter(
    (d: DecisionView) => d.author === signing.keeper && (d.status === "pending" || d.status === "locked"),
  );
  if (mine.length === 0) return "";
  const rows = mine.map((d) => {
    const body = signing.bodies.get(d.body_sha256);
    const cancel =
      body === undefined
        ? ""
        : draftForm(
            "withdraw",
            "restraint",
            { ref: { seq: d.seq ?? 0, body_sha256: d.body_sha256 }, ref_body_c14n: body },
            signing.intent,
            "Cancel",
            "Why you cancel it",
          );
    return `<li><span class="mono">${escHtml(d.kind)}</span>, check words <span class="mono">${escHtml(sealWords(d.body_sha256))}</span>. Not yet effective.${cancel}</li>`;
  });
  const all = draftForm(
    "withdraw",
    "restraint",
    { all_waiting: true },
    signing.intent,
    "Cancel all waiting",
    "Why you cancel them all",
  );
  return `<h2>Your decisions not yet effective</h2><p>You can cancel any of them with any of your passkeys until it takes effect.</p><ul>${rows.join("")}</ul>${all}`;
}

export function refusedRows(state: FoldState): string {
  const rows = state.refused.filter(
    (r) => r.kind !== null && KEEPER_KINDS.has(r.kind) && (KEEPER_REFUSALS as readonly string[]).includes(r.reason),
  );
  if (rows.length === 0) return "";
  return `<h2>Refused</h2><ul>${rows
    .map(
      (r) =>
        `<li><span class="mono">${escHtml(r.kind ?? "")}</span>: ${escHtml(KEEPER_REFUSAL_WORDS[r.reason as KeeperRefusal])}</li>`,
    )
    .join("")}</ul>`;
}

export interface KeepersInput {
  readonly state: FoldState;
  readonly person: LedgerPerson | null;
  readonly signing: Signing | null;
  readonly canInvite: boolean;
  /** The invited person's own draft intent, issued to them alone; absent, their panel offers no action. */
  readonly enrolIntent?: string;
}

export function keepersBody(input: KeepersInput): string {
  const { state, person, signing } = input;
  const parts: string[] = ["<h1>Approvers</h1>"];
  if (person !== null) parts.push(invitedPanel(person, input.enrolIntent));
  if (state.degraded !== null) {
    parts.push(`<p class="banner warn" role="status">${escHtml(KEEPER_WORDS.incomplete(state.degraded))}</p>`);
  }
  const k = census(state);
  if (k <= 1) parts.push(`<div class="card"><p>${escHtml(ONE_KEEPER)}</p><p>${escHtml(SECOND_KEEPER_BUYS)}</p></div>`);
  else parts.push(`<p>${escHtml(`${k} approvers can sign.`)}</p>`);
  if (signing !== null) {
    const me = state.roster.keepers.find((x) => x.keeper_id === signing.keeper);
    const live = me?.credentials.filter((c) => credentialState(state, c) === "live").length ?? 0;
    if (live === 1) {
      // the spare is a credential.add, drafted for the signer's enrollment page.
      parts.push(
        `<div class="card"><h2>${escHtml(SPARE_BUTTON)}</h2><p>You hold one passkey. Warden cannot restore a lost passkey. ${escHtml(ALL_KEEPER_KEYS_LOST)} ${escHtml(ADD_SPARE_PASSKEY)}</p><p>${escHtml(SPARE_OFFER)}</p>${draftForm("credential.add", "root", {}, signing.intent, SPARE_BUTTON, "Where the spare will live")}</div>`,
      );
    }
  }
  parts.push(`<ul class="keepers">${state.roster.keepers.map((x) => keeperItem(state, x, signing)).join("")}</ul>`);
  parts.push(keyClassSentences());
  const open = state.standdowns.filter((s) => s.countermandable && s.countermanded_at === null);
  if (open.length > 0) {
    parts.push(
      `<h2>Stand-downs you can countermand</h2><ul>${open
        .map(
          (s) =>
            `<li><span class="mono">${escHtml(s.kind)}</span> on ${escHtml(whenInWords(s.lm))}.${countermandButton(state, s, signing)}</li>`,
        )
        .join("")}</ul>`,
    );
  }
  if (signing !== null) {
    parts.push(yourWaiting(state, signing));
    if (input.canInvite) {
      parts.push(
        `<h2>Invite an approver</h2>${authorityDraftForm("keeper.invite", `${hidden("intent", signing.intent)}${hidden("class", "root")}<label for="invite-email">Their e-mail address</label><input type="email" id="invite-email" name="email" ${INVITE_EMAIL_LIMIT} required><label for="invite-display">How Warden names them (initials are enough)</label><input type="text" id="invite-display" name="display" maxlength="64" required><label for="invite-note">Why</label><input type="text" id="invite-note" name="note" maxlength="200" required><button type="submit">Invite</button>`)}<p class="quiet">${escHtml(KEEPER_WORDS.invite_fingerprint)}</p>`,
      );
    }
  }
  parts.push(refusedRows(state));
  return parts.join("");
}

// GET /keepers answers with a redirect to Settings › People (settings/index.ts), which shows all of this through the
// helpers above; keepersBody stays as the whole of it in one body, for the tests that read it so.
