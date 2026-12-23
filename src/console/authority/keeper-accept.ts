import { AUTHORITY_CTX, MAX_NOTE_CHARS, MAX_SIGN_SPAN_MS } from "../../authority/kernel/body.js";
import { canon, hasHiddenChar } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { type DescribeRefusal, describeWarrant, type WarrantFacts } from "../../authority/kernel/describe.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { Invite } from "../../authority/kernel/keepers.js";
import { census } from "../../authority/kernel/quorum.js";
import { sha256Hex } from "../../model/primitives.js";
import { decidePath, newNonce } from "./draft.js";
import { linkWithBody, type TooLargeDetail, tooLargeForDraft, tooLargeSentence } from "./limits.js";

// The invited approver's enrolment pre-body, drafted the way genesis drafts its own: the console builds the
// keeper.accept pre-body from the invitation the fold holds for the signed-in person and nothing a form posted,
// and the signer's enrolment page makes one to three passkeys against enrolChallenge(pre-body). The finished
// record returns to the keeper.accept decide route under an intent bound to that challenge and that person, so
// the claims are the only thing the signer adds. Every check here is courtesy: the kernel folds an acceptance
// only for the invitee, before the invite expires, once.

/** The closed words an acceptance draft is refused with. */
export const ACCEPT_DRAFT_REFUSALS = Object.freeze([
  "ledger_not_folded",
  "ledger_degraded",
  "invite_gone",
  "bad_note",
  "bad_body",
  "too_large",
] as const);
export type AcceptDraftRefusal = (typeof ACCEPT_DRAFT_REFUSALS)[number];

export interface AcceptDraft {
  readonly text: string;
  readonly bodySha256: string;
  readonly challenge: string;
  readonly facts: WarrantFacts;
}

export type AcceptDraftOutcome =
  | { readonly ok: true; readonly draft: AcceptDraft }
  | {
      readonly ok: false;
      readonly refusal: AcceptDraftRefusal;
      readonly why?: string;
      readonly kernel?: { readonly reason: DescribeRefusal; readonly path?: string };
      readonly tooLarge?: TooLargeDetail;
    };

/** A console intent token's length, held in the draft's link before one is issued (console/intent.ts: 66). */
const INTENT_PLACEHOLDER = "x".repeat(66);

function enrolRest(facts: WarrantFacts, intent: string, exclude: readonly string[]): Record<string, unknown> {
  return { facts, exclude, return: decidePath("keeper.accept"), intent };
}

export function draftKeeperAccept(
  state: FoldState,
  invite: Invite,
  inviteBody: string,
  note: string,
  now: Date,
  nonce: string = newNonce(),
): AcceptDraftOutcome {
  if (state.degraded !== null) return { ok: false, refusal: "ledger_degraded" };
  const install = state.install;
  const head = state.head;
  if (state.status !== "folded" || install === null || head === null) {
    return { ok: false, refusal: "ledger_not_folded" };
  }
  const created = Math.floor(now.getTime() / 1000) * 1000;
  // The invite the route found for this person is re-judged here: still unused, still in force at this draft,
  // its keeper id not already held, and the body handed over is the invite's own, byte for byte by hash.
  if (
    invite.used ||
    invite.expires_ms <= created ||
    state.roster.keepers.some((k) => k.keeper_id === invite.keeper_id) ||
    sha256Hex(inviteBody) !== invite.body_sha256
  ) {
    return { ok: false, refusal: "invite_gone" };
  }
  const noteChars = typeof note === "string" ? [...note].length : 0;
  if (noteChars < 1 || noteChars > MAX_NOTE_CHARS) return { ok: false, refusal: "bad_note" };
  const text = canon({
    ref: { seq: invite.seq, body_sha256: invite.body_sha256 },
    ref_body_c14n: inviteBody,
    ctx: AUTHORITY_CTX,
    kind: "keeper.accept",
    instance_id: install.instance_id,
    hub_account_id: install.hub_account_id,
    generation: install.generation,
    epoch: state.epoch,
    epoch_root: state.epoch_root,
    link: { prev: { seq: head.seq, hash: head.hash } },
    created: formatUtcSeconds(created),
    sign_by: formatUtcSeconds(created + MAX_SIGN_SPAN_MS),
    actor: invite.keeper_id,
    nonce,
    note,
  });
  if (hasHiddenChar(text)) return { ok: false, refusal: "bad_body", kernel: { reason: "hidden_character" } };
  const challenge = enrolChallenge(JSON.parse(text));
  if (challenge === null) return { ok: false, refusal: "bad_body", kernel: { reason: "bad_body" } };
  const facts: WarrantFacts = {
    class: "special",
    quorum: 0,
    keepers: census(state.roster.keepers),
    lock_row: "none",
    solo: false,
    signer_key_class: null,
    license_blocks: false,
    install_sha256: install.genesis_hash,
  };
  const exclude = state.roster.keepers.flatMap((k) => k.credentials.map((c) => c.credential_id));
  const tooLarge = tooLargeForDraft(text, enrolRest(facts, INTENT_PLACEHOLDER, exclude), "keeper.accept");
  if (tooLarge !== null) {
    return { ok: false, refusal: "too_large", why: tooLargeSentence(tooLarge), tooLarge };
  }
  const described = describeWarrant(text, facts, { enrolling: true });
  if (!described.ok) {
    const kernel =
      described.path === undefined ? { reason: described.reason } : { reason: described.reason, path: described.path };
    return { ok: false, refusal: "bad_body", kernel };
  }
  return { ok: true, draft: { text, bodySha256: sha256Hex(text), challenge, facts } };
}

/** The signer's enrolment link for an acceptance pre-body, compressed when the plain link would not fit. */
export function acceptEnrolLink(
  signingHostname: string,
  draft: AcceptDraft,
  intent: string,
  exclude: readonly string[],
): string {
  const request = JSON.stringify(linkWithBody(enrolRest(draft.facts, intent, exclude), draft.text, "keeper.accept"));
  return `https://${signingHostname}/enrol#${Buffer.from(request, "utf8").toString("base64url")}`;
}
