import type { AuthorityKind } from "../../../authority/kernel/body.js";
import { lockRow, lockSeconds } from "../../../authority/kernel/classes.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { lockRowFor } from "../../../authority/kernel/kinds/index.js";
import { CONFIGURED_CLASSES, DEFAULT_QUORUMS, quorumNeed } from "../../../authority/kernel/quorum.js";
import { soloLockSeconds } from "../../../authority/kernel/solo.js";
import { type ViewerWaiting, viewersWaiting } from "../../../authority/viewers-waiting.js";
import { SPARE_BUTTON } from "../../../authority/words/keyclass.js";
import { viewerReadsFrom } from "../../../authority/words/viewer-notice.js";
import { type DoorRow, personDoor } from "../../../gate/door.js";
import { escHtml } from "../../../render/escape.js";
import { AUTHORITY_DRAFT_FORM, decisionCensus } from "../../authority/draft.js";
import { authorityDraftForm } from "../../authority/draft-form.js";
import { precheckPeopleChange } from "../../authority/people-prechecks.js";
import { sessionHoursOf, sessionHoursSentence } from "../../door-names.js";
import { type LedgerPerson, personOf } from "../../roles.js";
import { type SignInPasskeyOffer, signInPasskeyOffer } from "../../sign-in-passkey.js";
import type { RequestContext } from "../../types.js";
import { DOOR_WORDS } from "../../words/install.js";
import { passkeyRecoveryWords } from "../../words/passkeys.js";
import { durationWords, PEOPLE_WORDS } from "../../words/settings.js";
import { dateTimeWords } from "../../words/when.js";
import {
  census,
  credentialItem,
  credentialState,
  draftForm,
  hidden,
  INVITE_EMAIL_LIMIT,
  invitedPanel,
  keeperItem,
  keyClassSentences,
  refusedRows,
  yourWaiting,
} from "../keepers.js";
import { cancelDeadline, whenInWords } from "../ledger.js";
import { countermandButton, type Signing, signingFor } from "../pending.js";

// (item 4, 4.1): Settings › People, the one place a person sees and changes who may approve and who may read.

/** item 4: the sentence for an install with one keeper. */
export const ONLY_KEEPER = PEOPLE_WORDS.only_keeper;

const QUORUM_WORDS: readonly (readonly [keyof typeof DEFAULT_QUORUMS, string])[] = [
  ["quiet", "To quiet a finding or a check"],
  ["access", "To widen access or reach"],
  ["root", "To change who decides"],
  ["defend", "For Defend"],
];

export interface PeopleInput {
  readonly state: FoldState;
  readonly person: LedgerPerson | null;
  /** The keeper signing, with a draft intent and the target bodies; null for a viewer or an unreadable ledger. */
  readonly signing: Signing | null;
  readonly canInvite: boolean;
  readonly now_ms: number;
  /** The install service's door rows, when read: a viewer whose sign-in it holds says why. */
  readonly doors?: readonly DoorRow[] | null;
  /** Whether console sign-in passkey enrollment is on, off, or unavailable. */
  readonly signInPasskey?: SignInPasskeyOffer;
  /** Configured console session length in hours (from edge.SessionHours). */
  readonly sessionHours?: number;
  /** The invited person's own draft intent, issued to them alone; absent, their panel offers no action. */
  readonly enrolIntent?: string;
}

const h3 = (s: string): string => s.replace(/<(\/?)h2>/g, "<$1h3>");

// A form behind its one button: the page lists people and values; a form opens only when asked for.
const behind = (label: string, form: string): string =>
  `<details class="setting-change draft-action"><summary class="button">${escHtml(label)}</summary>${form}</details>`;

function typedForm(
  kind: AuthorityKind,
  cls: string,
  intent: string,
  inputs: string,
  label: string,
  prompt: string,
  hidden_ = true,
  opts?: { readonly precheckNote?: string; readonly disabled?: boolean },
): string {
  const id = `${kind.replace(".", "-")}-note`;
  const precheckNote = opts?.precheckNote ?? "";
  const disabled = opts?.disabled === true ? " disabled" : "";
  const form = authorityDraftForm(
    kind,
    `${hidden("intent", intent)}${hidden("class", cls)}${precheckNote}${inputs}<label for="${id}">${escHtml(prompt)}</label><input type="text" id="${id}" name="note" maxlength="200" required><button type="submit"${disabled}>${escHtml(label)}</button>`,
  );
  // Inside Security, which is one disclosure already, the forms stand open.
  return hidden_ ? behind(label, form) : form;
}

function inviteSteps(state: FoldState, viewer: boolean, nowMs: number): string {
  const kind = viewer ? "people.set" : "keeper.invite";
  const cls = viewer ? "access" : "root";
  const n = decisionCensus(state, kind, cls);
  const need = quorumNeed(kind, cls, n, state.quorums);
  if (!need.available) return "";
  const row = lockRowFor(kind, cls);
  const signed = state.policy["assurance.solo_locks"] ?? null;
  const wait = need.solo ? soloLockSeconds(row, signed) : lockSeconds(row, false);
  const confirmRow = lockRowFor("keeper.confirm", "root", { census_raise: n === 1 });
  const confirmWait = need.solo ? soloLockSeconds(confirmRow, signed) : lockSeconds(confirmRow, false);
  const steps = viewer
    ? PEOPLE_WORDS.invite_viewer(need.need, durationWords(wait), durationWords(lockRow("access").solo_lock_s))
    : PEOPLE_WORDS.invite_approver(need.need, wait, confirmWait);
  const earliest =
    viewer || n !== 1 || !Number.isFinite(nowMs)
      ? ""
      : `<p class="hint" data-invite-earliest>${escHtml(PEOPLE_WORDS.invite_earliest(dateTimeWords(nowMs + (wait + confirmWait) * 1000), PEOPLE_WORDS.invite_wait_list))}</p>`;
  return `${earliest}<ol>${steps.map((step) => `<li>${escHtml(step)}</li>`).join("")}</ol>`;
}

function keepersBlock(input: PeopleInput): string {
  const { state, signing } = input;
  const parts = ["<h3>Approvers</h3>"];
  const n = census(state);
  parts.push(`<p>${escHtml(n === 1 ? ONLY_KEEPER : `${n} approvers can sign.`)}</p>`);
  const items = state.roster.keepers.map((k) => {
    const removable = signing !== null && k.state !== "removed" && k.keeper_id !== signing.keeper;
    const remove = removable
      ? draftForm(
          "keeper.remove",
          "root",
          { keeper_id: k.keeper_id },
          signing.intent,
          `Remove ${k.display}`,
          "Why remove this approver?",
          `<select name="remove_reason" aria-label="Why they are removed"><option value="left">They left</option><option value="lost_keys">They lost their keys</option><option value="compromised">Compromised</option></select>`,
          {
            danger: true,
            precheck: precheckPeopleChange(state, { kind: "keeper.remove", keeper_id: k.keeper_id }, input.now_ms),
          },
        )
      : "";
    // Your own passkeys, with their buttons, are under Your passkeys.
    const own = signing !== null && k.keeper_id === signing.keeper;
    return keeperItem(state, k, own ? null : signing, remove, "h4", input.now_ms);
  });
  parts.push(`<ul class="keepers">${items.join("")}</ul>`);
  if (signing !== null && input.canInvite) {
    parts.push(
      behind(
        "Invite an approver",
        `${authorityDraftForm("keeper.invite", `${hidden("intent", signing.intent)}${hidden("class", "root")}${inviteSteps(state, false, input.now_ms)}<label for="invite-email">${PEOPLE_WORDS.email_at_door}</label><input type="email" id="invite-email" name="email" ${INVITE_EMAIL_LIMIT} required><label for="invite-display">${PEOPLE_WORDS.display_initials}</label><input type="text" id="invite-display" name="display" maxlength="64" required><label for="invite-note">Why</label><input type="text" id="invite-note" name="note" maxlength="200" placeholder="Why invite this approver?" required><button type="submit">${escHtml(PEOPLE_WORDS.invite_button)}</button>`)}<p class="quiet">${PEOPLE_WORDS.fingerprint_only}</p>`,
      ),
    );
  }
  return parts.join("");
}

const HELD_WORDS: Readonly<Partial<Record<DoorRow["state"], string>>> = {
  held: PEOPLE_WORDS.viewer_held,
  held_day: PEOPLE_WORDS.viewer_held_day,
  created_unconfirmed: PEOPLE_WORDS.created_unconfirmed,
  attempt_unknown: PEOPLE_WORDS.attempt_unknown,
  attempt_unrecorded: PEOPLE_WORDS.attempt_unrecorded,
  notice_refused: PEOPLE_WORDS.viewer_notice_refused,
  not_accepted: PEOPLE_WORDS.viewer_not_accepted,
  ...PEOPLE_WORDS.viewer_no_sign_in,
};
/** The door states in which a person has a sign-in. */
const SIGNS_IN: ReadonlySet<DoorRow["state"]> = new Set(["open", "invited", "resent"]);

const quiet = (words: string): string => ` <span class="quiet">${escHtml(words)}</span>`;
function doorOf(input: PeopleInput, email_hmac: string): DoorRow | undefined {
  const username = personDoor(email_hmac);
  return input.doors?.find((r) => r.username.toLowerCase() === username);
}

/** Why the install service holds or could not make this person's sign-in, or "" when neither. */
function heldWords(input: PeopleInput, email_hmac: string): string {
  const row = doorOf(input, email_hmac);
  const words = row === undefined ? undefined : HELD_WORDS[row.state];
  return words === undefined ? "" : quiet(words);
}

/** A reader is in only once the install service reports their sign-in; otherwise why not, or "". */
function notInWords(input: PeopleInput, email_hmac: string): string {
  if (input.doors === null || input.doors === undefined) return quiet(PEOPLE_WORDS.viewer_door_unknown);
  const row = doorOf(input, email_hmac);
  if (row === undefined) return quiet(PEOPLE_WORDS.viewer_not_in_yet);
  if (SIGNS_IN.has(row.state)) return "";
  return heldWords(input, email_hmac) || quiet(PEOPLE_WORDS.viewer_not_in(DOOR_WORDS.states[row.state]));
}

/** The one cancel deadline of a waiting viewer, the end of the lock; null once it has passed. */
function cancelWords(w: ViewerWaiting, nowMs: number): string | null {
  const cancel = cancelDeadline(w.effective_at);
  return cancel === null || nowMs >= cancel ? null : whenInWords(cancel);
}

function viewersBlock(input: PeopleInput): string {
  const { state, signing } = input;
  const parts = [`<h3>Viewers</h3><p>${PEOPLE_WORDS.viewers_lede}</p>`];
  // A rename of someone who already reads is on the Ledger; only a newcomer is listed here.
  const reading = new Set(state.people.map((p) => p.email_hmac));
  const waiting = viewersWaiting(state).filter((w) => !reading.has(w.email_hmac));
  if (state.people.length === 0 && waiting.length === 0) parts.push(`<p>${PEOPLE_WORDS.viewers_none}</p>`);
  else {
    const rows = state.people.map((p) => {
      const remove =
        signing === null
          ? ""
          : draftForm(
              "people.set",
              "restraint",
              { email_hmac: p.email_hmac, display: p.display, role: "none" },
              signing.intent,
              `Remove ${p.display}`,
              "Why they no longer read it",
            );
      return `<li>${escHtml(p.display)}${notInWords(input, p.email_hmac)}${remove}</li>`;
    });
    for (const w of waiting) {
      const when =
        w.apply_at === null
          ? PEOPLE_WORDS.viewer_waiting_pending(w.counted, w.need)
          : PEOPLE_WORDS.viewer_waiting_locked(whenInWords(viewerReadsFrom(w.apply_at)), cancelWords(w, input.now_ms));
      const held = heldWords(input, w.email_hmac);
      // The cancel is the Veto on Needs you: its name in the sentence is the link there.
      const linked = escHtml(when).replace("Needs you", '<a href="/needs">Needs you</a>');
      rows.push(`<li>${escHtml(w.display)}${held === "" ? ` <span class="quiet">${linked}</span>` : held}</li>`);
    }
    parts.push(`<ul class="viewers">${rows.join("")}</ul>`);
  }
  if (signing !== null && input.canInvite) {
    parts.push(
      behind(
        "Invite a viewer",
        `${authorityDraftForm("people.set", `${hidden("intent", signing.intent)}${hidden("class", "access")}${inviteSteps(state, true, input.now_ms)}<label for="viewer-email">${PEOPLE_WORDS.email_at_door}</label><input type="email" id="viewer-email" name="email" ${INVITE_EMAIL_LIMIT} required><label for="viewer-display">How Warden names them</label><input type="text" id="viewer-display" name="display" maxlength="64" required><label for="viewer-note">Why</label><input type="text" id="viewer-note" name="note" maxlength="200" placeholder="Why grant read access?" required><button type="submit">Invite</button>`)}`,
      ),
    );
  }
  return parts.join("");
}

function passkeysBlock(input: PeopleInput): string {
  const signIn =
    input.signInPasskey === "on"
      ? `<p><a href="/sign-in/passkey">${escHtml(PEOPLE_WORDS.sign_in_passkey_action)}</a> <span class="quiet">${escHtml(PEOPLE_WORDS.sign_in_passkey_note)}</span></p>`
      : input.signInPasskey === "off"
        ? `<p class="quiet">${escHtml(PEOPLE_WORDS.sign_in_passkey_off)}</p>`
        : "";
  const { state, signing } = input;
  if (signing === null) {
    return signIn === "" ? "" : `<h3 id="your-passkeys">${escHtml(PEOPLE_WORDS.sign_in_passkey_heading)}</h3>${signIn}`;
  }
  const me = state.roster.keepers.find((k) => k.keeper_id === signing.keeper);
  if (me === undefined) {
    return signIn === "" ? "" : `<h3 id="your-passkeys">${escHtml(PEOPLE_WORDS.sign_in_passkey_heading)}</h3>${signIn}`;
  }
  const items = me.credentials.map((c) => {
    const live = credentialState(state, c);
    const remove =
      live === "live" || live === "frozen"
        ? draftForm(
            "credential.revoke",
            "restraint",
            { credential_id: c.credential_id, spki_sha256: c.spki_sha256 },
            signing.intent,
            "Remove this passkey",
            "Why you remove it",
            "",
            {
              danger: true,
              precheck: precheckPeopleChange(
                state,
                { kind: "credential.revoke", credential_id: c.credential_id },
                input.now_ms,
              ),
            },
          )
        : "";
    return credentialItem(state, me, c, signing, remove, input.now_ms);
  });
  const add = draftForm("credential.add", "root", {}, signing.intent, SPARE_BUTTON, "Where the new passkey will live");
  // One live passkey: the warning stays until a spare is added, and names where a loss is recovered.
  const liveCreds = me.credentials.filter((c) => credentialState(state, c) === "live");
  const oneCopy = liveCreds[0]?.key_class === "synced" ? PEOPLE_WORDS.one_passkey_synced : PEOPLE_WORDS.one_passkey;
  const one =
    liveCreds.length === 1
      ? `<p class="banner warn" role="status" id="one-passkey">${escHtml(oneCopy)} <a href="/recover">${escHtml(PEOPLE_WORDS.one_passkey_link)}</a>.</p>`
      : "";
  return `<h3 id="your-passkeys">Your passkeys</h3>${one}<ul class="passkeys">${items.join("")}</ul>${add}${signIn}${keyClassSentences()}`;
}

function approvalsBlock(input: PeopleInput): string {
  const { state, signing } = input;
  const q = { ...DEFAULT_QUORUMS, ...state.quorums };
  const now = QUORUM_WORDS.map(([k, words]) => `<tr><th scope="row">${escHtml(words)}</th><td>${q[k]}</td></tr>`).join(
    "",
  );
  const parts = [
    `<h3>Approvals needed</h3><p>${PEOPLE_WORDS.approvals_lede}</p><table class="setting-rows approvals"><thead class="sr-only"><tr><th scope="col">Change kind</th><th scope="col">Approvals</th></tr></thead><tbody>${now}</tbody></table>`,
  ];
  if (signing !== null) {
    const k = census(state);
    const raiseCheck = precheckPeopleChange(
      state,
      { kind: "quorum.set", quorums: { ...q, root: Math.max(1, k) + 1 } },
      input.now_ms,
    );
    const allOne = CONFIGURED_CLASSES.every((c) => q[c] <= 1);
    const blocked = !raiseCheck.allowed && k <= 1 && allOne;
    const precheckNote = raiseCheck.allowed
      ? ""
      : `<p class="${blocked ? "warn precheck-blocked" : "hint precheck-cap"}">${escHtml(raiseCheck.whatToAddFirst)}</p>`;
    const inputs = QUORUM_WORDS.map(
      ([c, words]) =>
        `<label for="quorum-${c}">${escHtml(words)}</label><input type="number" id="quorum-${c}" min="1" max="9" name="${c}" value="${q[c]}" required>`,
    ).join("");
    parts.push(
      typedForm("quorum.set", "root", signing.intent, inputs, "Set approvals needed", "Why", true, {
        precheckNote,
        disabled: blocked,
      }),
    );
  }
  return parts.join("");
}

function securityBlock(input: PeopleInput): string {
  const { state, signing } = input;
  const deny = state.roster.deny_aaguids;
  const parts = [
    ...passkeyRecoveryWords(state.degraded === null ? state.recovery_lock_days : null).map(
      (paragraph) => `<p>${escHtml(paragraph)}</p>`,
    ),
    deny.length === 0
      ? "<p>No authenticator model is refused.</p>"
      : `<p>Refused authenticator models:</p><ul>${deny.map((a) => `<li class="mono">${escHtml(a)}</li>`).join("")}</ul>`,
  ];
  if (signing !== null && state.recovery_commitment !== null) {
    parts.push(
      typedForm(
        "recovery.set",
        "root",
        signing.intent,
        `<label for="recovery-days">Days to judge a recorded claim</label><input type="number" id="recovery-days" min="7" max="30" name="lock_days" value="${state.recovery_lock_days}" required>`,
        "Change the claim deadline",
        "Why",
        false,
      ),
    );
  }
  if (signing !== null) {
    parts.push(
      typedForm(
        "trust.restrict",
        "root",
        signing.intent,
        `<label for="restrict-aaguid">${PEOPLE_WORDS.aaguid}</label><input type="text" id="restrict-aaguid" name="aaguid" maxlength="36" required>`,
        "Refuse this model",
        "Why",
        false,
      ),
    );
  }
  return `<details class="security"><summary>Security</summary>${parts.join("")}</details>`;
}

export function peopleSection(input: PeopleInput): string {
  const { state, signing } = input;
  const parts: string[] = [];
  if (input.person !== null) parts.push(h3(invitedPanel(input.person, input.enrolIntent)));
  if (state.degraded !== null) {
    parts.push(`<p class="banner warn" role="status">${escHtml(PEOPLE_WORDS.degraded(String(state.degraded)))}</p>`);
  }
  parts.push(keepersBlock(input), viewersBlock(input), passkeysBlock(input));
  if (input.sessionHours !== undefined) parts.push(`<p>${escHtml(sessionHoursSentence(input.sessionHours))}</p>`);
  parts.push(approvalsBlock(input));
  const open = state.standdowns.filter((s) => s.countermandable && s.countermanded_at === null);
  if (open.length > 0) {
    parts.push(
      `<h3>Stand-downs you can reverse</h3><ul>${open
        .map(
          (s) =>
            `<li><span class="mono">${escHtml(s.kind)}</span> on ${escHtml(whenInWords(s.lm))}.${countermandButton(state, s, signing)}</li>`,
        )
        .join("")}</ul>`,
    );
  }
  if (signing !== null) parts.push(h3(yourWaiting(state, signing)));
  parts.push(h3(refusedRows(state)), securityBlock(input));
  return parts.join("");
}

/** What People reads beyond the fold: who the person is, and the keeper signing with the bodies its buttons name. */
export async function peopleInput(ctx: RequestContext, state: FoldState): Promise<PeopleInput> {
  const a = ctx.deps.authority;
  let person: LedgerPerson | null = null;
  if (a?.emailHmac !== undefined) {
    try {
      person = personOf(state, a.emailHmac(ctx.identity.email), ctx.now.getTime());
    } catch {
      person = null;
    }
  }
  const targets = [
    ...state.roster.keepers.flatMap((k) =>
      k.state === "pending_confirm" && k.accept !== null ? [k.accept.body_sha256] : [],
    ),
    ...state.decisions.filter((d) => d.status === "pending" || d.status === "locked").map((d) => d.body_sha256),
    ...state.standdowns.filter((s) => s.countermandable && s.countermanded_at === null).map((s) => s.body_sha256),
  ];
  const signInPasskey = await signInPasskeyOffer(ctx, state);
  return {
    state,
    person,
    // Only the person an open invitation names gets a draft intent of their own, for their enrolment alone.
    ...(person?.as === "invited" && a !== undefined
      ? { enrolIntent: ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime()) }
      : {}),
    signing: await signingFor(ctx, state, targets),
    canInvite: a?.emailHmac !== undefined,
    now_ms: ctx.now.getTime(),
    doors: (await ctx.deps.gateDoors?.().catch(() => null))?.rows ?? null,
    signInPasskey,
    sessionHours: sessionHoursOf(state, ctx.deps.config.config.console.session_hours),
  };
}
