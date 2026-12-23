import type { GenesisInstall } from "../../authority/genesis-install.js";
import { AUTHORITY_CTX, MAX_SIGN_SPAN_MS } from "../../authority/kernel/body.js";
import { canon, hasHiddenChar } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { type DescribeRefusal, describeWarrant, type WarrantFacts } from "../../authority/kernel/describe.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import {
  BASELINE,
  type InstallParam,
  ownerCommitment,
  ownerFingerprint,
  RECOVERY_LOCK_DAYS,
  setupCommitment,
} from "../../authority/kernel/genesis.js";
import { readGenesisDeployment } from "../../authority/kernel/genesis-deployment.js";
import { MAX_DISPLAY_CHARS } from "../../authority/kernel/keepers.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { codeFromWords } from "../../authority/setup-words.js";
import { sha256Hex } from "../../model/primitives.js";
import { ulid } from "../../model/ulid.js";
import { newNonce } from "./draft.js";
import { genesisRecordFits, linkWithBody, type TooLargeDetail, tooLargeForDraft, tooLargeSentence } from "./limits.js";

// (flow G step 5, 3.15 "Before genesis"; 2.2, 5): the browser genesis pre-body.
//
// The bench is the stricter path; the browser is the default. Here the console builds the genesis pre-body from what the
// founder typed (the setup words and the name Warden shows) and what the console was installed with (its release,
// the authority bucket, the hub account, the signing and console origins, the keeper-parameter snapshot), and nothing
// else. The signer's enrolment page renders it, makes one to three passkeys against enrolChallenge(pre-body), and posts
// the finished record back to `/authority/genesis/decide`, whose intent is bound to that challenge: the claims are the
// only thing the signer adds, so the finished body's challenge is the one the console issued its token for.
//
// The draft carries `setup.owner_fp` as the launcher binds it into the hub tag, and no `channels`.
//
// Every check here is courtesy. The notary admits position 0 only if the code hashes to the tag it reads itself and
// every ceremony verifies, and each folder verifies position 0 again on every fold. Nothing here signs or writes.

/** The closed words a genesis draft is refused with. */
export const GENESIS_DRAFT_REFUSALS = Object.freeze([
  "bad_words",
  "bad_display",
  "bad_owner",
  "bad_body",
  "too_large",
] as const);
export type GenesisDraftRefusal = (typeof GENESIS_DRAFT_REFUSALS)[number];

/** The note every browser genesis carries: one fixed sentence, never the founder's text. */
export const GENESIS_NOTE = "Set up who approves changes, from the browser.";

type GenesisOpening =
  | { readonly words: string; readonly owner?: string }
  | { readonly pairedCommitment: string; readonly deadline?: number };

export type GenesisDraftInput = GenesisOpening & {
  readonly display: string;
  /** The founder's `email_hmac` under the install's people key. */
  readonly emailHmac: string;
  readonly instanceId: string;
  readonly signingHostname: string;
  readonly consoleOrigin: string;
  readonly install: GenesisInstall;
  /**
   * what onboarding chose, as the kernel fields genesis carries (`policy`, `invite`, `defend`) and the licence.
   * Absent, the body carries no choice and no licence, as before onboarding.
   */
  readonly carry?: {
    readonly policy?: readonly Json[];
    readonly invite?: Json;
    readonly defend?: Json;
    readonly defendDeployment?: Json;
    readonly license: string | null;
  };
};

export interface GenesisDraft {
  readonly text: string;
  readonly challenge: string;
  readonly facts: WarrantFacts;
  readonly keeperId: string;
  /** The name as the body carries it. */
  readonly display: string;
  /** The commitment this body hashes to, to compare with the hub role's tag before any passkey is made. */
  readonly commitment: string;
}

export type GenesisDraftOutcome =
  | { readonly ok: true; readonly draft: GenesisDraft }
  | {
      readonly ok: false;
      readonly refusal: GenesisDraftRefusal;
      readonly why?: string;
      /** `bad_body` only: the kernel's word and path. */
      readonly kernel?: { readonly reason: DescribeRefusal; readonly path?: string };
      /** `too_large` only: the list that does not fit, its count and the largest count that does. */
      readonly tooLarge?: TooLargeDetail;
    };

/** The words a draft whose snapshot predates the live stacks is refused with. */
export const STALE_SNAPSHOT = "The console's install facts are older than the install: re-run setup A11.";

/**
 * The snapshot with the hub's GenesisCommitment stamped from `commitment`, or null when a seal the console knows
 * itself (the authority generation, the first operator's address) is not what the snapshot carries.
 */
export function sealSnapshot(g: GenesisInstall, commitment: string): GenesisInstall["params"] | null {
  const generation = String(g.generation).padStart(2, "0");
  const out: InstallParam[] = [];
  for (const p of g.params) {
    const is = (stack: string, name: string) => p.stack === stack && p.name === name;
    if (is("hub", "GenesisCommitment")) {
      out.push({ ...p, value_sha256: sha256Hex(commitment), shown: p.shown === "" ? "" : commitment });
      continue;
    }
    if (is("hub", "AuthorityGeneration") && p.value_sha256 !== sha256Hex(generation)) return null;
    if (is("edge", "FirstOperatorEmail") && p.shown !== "" && p.shown.toLowerCase() !== g.founderEmail) return null;
    out.push({ ...p });
  }
  return out;
}

/** The intent form id an enrolment decide carries: bound to the enrolment challenge, never to a finished body. */
export function enrolFormId(challenge: string): string {
  return `authority:enrol:${challenge}`;
}

/** Use the same challenge as the form intent. The signer adds credentials after this seal is made. */
export function genesisDoorBinding(challenge: string): string {
  return Buffer.from(challenge, "base64url").toString("hex");
}

export const GENESIS_DRAFT_FORM = "genesis-draft";

export function draftGenesis(input: GenesisDraftInput, now: Date, nonce: string = newNonce()): GenesisDraftOutcome {
  let setup: Json;
  let commitment: string | null;
  if ("pairedCommitment" in input) {
    if (!/^[0-9a-f]{64}$/.test(input.pairedCommitment)) return { ok: false, refusal: "bad_words" };
    commitment = input.pairedCommitment;
    setup = { commitment };
  } else {
    const words = codeFromWords(input.words);
    if (!words.ok) return { ok: false, refusal: "bad_words", why: words.why };
    const ownerFp = input.owner === undefined ? null : ownerFingerprint(words.code, input.owner);
    if (input.owner !== undefined && ownerFp === null) return { ok: false, refusal: "bad_owner" };
    commitment = ownerFp === null ? setupCommitment(words.code) : ownerCommitment(words.code, ownerFp);
    if (commitment === null) return { ok: false, refusal: "bad_words" };
    setup = ownerFp === null ? { code: words.code } : { code: words.code, owner_fp: ownerFp };
  }
  const display = input.display.trim();
  const chars = [...display].length;
  if (chars < 1 || chars > MAX_DISPLAY_CHARS || hasHiddenChar(display)) return { ok: false, refusal: "bad_display" };

  // the GenesisCommitment entry is this draft's own commitment (the live tag the page checks), never the chart
  // env's; any other seal the console knows that the env disagrees with means the render is stale.
  const sealed = sealSnapshot(input.install, commitment);
  if (sealed === null) return { ok: false, refusal: "bad_body", why: STALE_SNAPSHOT };
  const created = Math.floor(now.getTime() / 1000) * 1000;
  const deadline = "pairedCommitment" in input ? input.deadline : undefined;
  if (deadline !== undefined && (!Number.isSafeInteger(deadline) || deadline <= now.getTime()))
    return { ok: false, refusal: "bad_body" };
  const signBy = Math.min(created + MAX_SIGN_SPAN_MS, Math.floor((deadline ?? Infinity) / 1000) * 1000);
  const keeperId = `k_${ulid(created)}`;
  const g = input.install;
  const deployment =
    input.carry?.defendDeployment === undefined ? null : readGenesisDeployment(input.carry.defendDeployment);
  const chosen = input.carry?.defend;
  if (
    input.carry?.defendDeployment !== undefined &&
    (deployment === null || chosen === null || typeof chosen !== "object" || Array.isArray(chosen))
  )
    return { ok: false, refusal: "bad_body" };
  const defend =
    deployment === null
      ? chosen
      : {
          ...(chosen as Record<string, Json>),
          settings: {
            ...((chosen as Record<string, Json>).settings as Record<string, Json>),
            deploy_assumers: deployment.facts.deploy_assumers,
          },
        };
  const pre = {
    ctx: AUTHORITY_CTX,
    kind: "genesis",
    instance_id: input.instanceId,
    hub_account_id: g.hubAccountId,
    generation: g.generation,
    epoch: 1,
    epoch_root: null,
    link: null,
    created: formatUtcSeconds(created),
    sign_by: formatUtcSeconds(signBy),
    actor: keeperId,
    nonce,
    note: "pairedCommitment" in input ? "Enrol the first approver with approval from setup." : GENESIS_NOTE,
    setup,
    install: {
      signing_rp_id: input.signingHostname,
      signing_origin: `https://${input.signingHostname}`,
      console_origin: input.consoleOrigin,
      authority_bucket: g.authorityBucket,
      release: { ...g.release },
      params: sealed,
      accepted_gaps: [...g.acceptedGaps],
      ...(g.hub === undefined ? {} : { hub: g.hub }),
    },
    keeper: { keeper_id: keeperId, email_hmac: input.emailHmac, display },
    people: [],
    quorum: { quiet: 1, access: 1, root: 1, defend: 1 },
    recovery: { lock_days: RECOVERY_LOCK_DAYS.min },
    signing: { notice_hold: false },
    license: input.carry?.license ?? null,
    baseline: BASELINE,
    ...(input.carry?.policy === undefined ? {} : { policy: input.carry.policy }),
    ...(input.carry?.invite === undefined ? {} : { invite: input.carry.invite }),
    ...(defend === undefined ? {} : { defend }),
    ...(input.carry?.defendDeployment === undefined ? {} : { defend_deployment: input.carry.defendDeployment }),
  };
  const text = canon(pre);
  const challenge = enrolChallenge(JSON.parse(text));
  if (challenge === null) return { ok: false, refusal: "bad_body", kernel: { reason: "bad_body" } };
  if (hasHiddenChar(text)) return { ok: false, refusal: "bad_body", kernel: { reason: "hidden_character" } };
  // Genesis has no install yet: the seal the signer shows for it is the pre-body's own, and the signer names it so.
  const facts: WarrantFacts = {
    class: "special",
    quorum: 0,
    keepers: 1,
    lock_row: "none",
    solo: false,
    signer_key_class: null,
    license_blocks: false,
    install_sha256: sha256Hex(text),
  };
  // A body past the signable bound is refused before anyone makes passkeys, naming the list that makes it too
  // large; this comes first, since the warrant's own size caps would otherwise refuse it without the counts.
  // The setup-side and paired genesis drafters pass through here too.
  const tooLarge = tooLargeForDraft(
    text,
    enrolRest(facts, "x".repeat(66), input.carry?.invite === undefined ? undefined : "x".repeat(376)),
    "genesis",
    genesisRecordFits,
  );
  if (tooLarge !== null) return { ok: false, refusal: "too_large", why: tooLargeSentence(tooLarge), tooLarge };
  // The signer renders exactly this; a pre-body its warrant refuses is never handed to it.
  const described = describeWarrant(text, facts, { enrolling: true });
  if (!described.ok) {
    const kernel =
      described.path === undefined ? { reason: described.reason } : { reason: described.reason, path: described.path };
    return { ok: false, refusal: "bad_body", kernel };
  }
  return { ok: true, draft: { text, challenge, facts, keeperId, display, commitment } };
}

/** What the signer's enrolment link carries beside the body: nothing to exclude, since the install has seen no key. */
function enrolRest(facts: WarrantFacts, intent: string, door?: string): Record<string, unknown> {
  return { facts, exclude: [], return: "/authority/genesis/decide", intent, door };
}

/** The signer's enrolment link for a genesis pre-body, compressed when the plain link would not fit. */
export function genesisEnrolLink(signingHostname: string, draft: GenesisDraft, intent: string, door?: string): string {
  const request = JSON.stringify(linkWithBody(enrolRest(draft.facts, intent, door), draft.text, "genesis"));
  return `https://${signingHostname}/enrol#${Buffer.from(request, "utf8").toString("base64url")}`;
}
