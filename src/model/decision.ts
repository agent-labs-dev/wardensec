import { z } from "zod";
import { PolicyOverlay, REVIEW_DAY_AHEAD_MS } from "./config.js";
import { Facts, RuleId } from "./finding.js";
import {
  addIssue,
  DecisionId,
  Email,
  FindingId,
  InstanceId,
  IsoDateTime,
  Sev,
  Sha256Hex,
  sha256Hex,
} from "./primitives.js";
import { SuppressionReason } from "./suppression.js";

// The console's decision ledger: one object per decision under console/decisions/, chained by sha256,
// each body signed on the deciding operator's own authenticator, on the signer's origin — a page the console process
// cannot serve or alter.

export const DECISION_MAX_DAYS = 90;
export const OVERLAY_MAX_DAYS = 365;
const DAY_MS = 24 * 3600 * 1000;

const b64url = (min: number, max: number) =>
  z
    .string()
    .min(min)
    .max(max)
    .regex(/^[A-Za-z0-9_-]+$/, "expected base64url");

export const DecisionKind = z.enum([
  "suppress",
  "accept_class",
  "overlay",
  "setting",
  "secret_stage",
  "approve",
  "revoke",
]);
export type DecisionKind = z.infer<typeof DecisionKind>;

// The kinds that silence or change something; approve and revoke carry one of these in full.
export const DECIDING_KINDS: ReadonlySet<DecisionKind> = new Set([
  "suppress",
  "accept_class",
  "overlay",
  "setting",
  "secret_stage",
]);

// ---- administering Warden itself ----

// The settings an admin may change from the console, as a closed enum, each read over git by the next run.
export const SETTING_KEYS = ["digest.min_severity", "llm.enabled", "llm.chat.spend_cap_day_usd"] as const;
export const SettingKey = z.enum(SETTING_KEYS);
export type SettingKey = z.infer<typeof SettingKey>;

export const MAX_SPEND_CAP_USD = 1000;

export const SettingChange = z
  .strictObject({
    key: SettingKey,
    // Typed per key, checked below: the signer's page renders a value it can state in words, and a number where a
    // severity belongs would render as neither.
    value: z.union([z.boolean(), z.number(), z.enum(["medium", "high", "critical"])]),
  })
  .check((ctx) => {
    const { key, value } = ctx.value;
    if (key === "llm.enabled") {
      if (typeof value !== "boolean") addIssue(ctx, ["value"], "llm.enabled is on or off");
      else if (value) addIssue(ctx, ["value"], "the console turns the model off; turning it on is a change in git");
      return;
    }
    if (key === "digest.min_severity") {
      if (typeof value !== "string") addIssue(ctx, ["value"], "digest.min_severity is medium, high or critical");
      return;
    }
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > MAX_SPEND_CAP_USD) {
      addIssue(ctx, ["value"], `a spend cap is 0 to ${MAX_SPEND_CAP_USD} US dollars`);
    }
  });
export type SettingChange = z.infer<typeof SettingChange>;

// The secret value the console may set and may never read.
export const CONSOLE_SECRETS = ["model_key"] as const;
export const ConsoleSecret = z.enum(CONSOLE_SECRETS);
export type ConsoleSecret = z.infer<typeof ConsoleSecret>;

// The secrets a console can still stage: none.
export const SETTABLE_SECRETS = [] as const satisfies readonly ConsoleSecret[];
export type SettableSecret = (typeof SETTABLE_SECRETS)[number];

// The first 8 hex characters of sha256 over a secret value.
export function fingerprintOf(value: string): string {
  return sha256Hex(value).slice(0, 8);
}

export const SecretStage = z.strictObject({
  secret: ConsoleSecret,
  // 32 random bytes, base64url: this draft's own nonce, minted at the draft.
  value_id: b64url(43, 43),
  // The first 8 hex characters of sha256 over the value.
  fingerprint: z.string().regex(/^[0-9a-f]{8}$/, "expected 8 hex characters"),
});
export type SecretStage = z.infer<typeof SecretStage>;

// One finding, bound exactly as a git suppression binds (I8): fingerprint and the material hash of the cited fields,
// capped at a severity.
export const DecisionTarget = z.strictObject({
  rule_id: RuleId,
  fingerprint: Sha256Hex,
  ahash: Sha256Hex,
  max_severity: Sev,
  finding_id: FindingId,
});
export type DecisionTarget = z.infer<typeof DecisionTarget>;

// A class of findings: one rule, and the exact facts a finding must carry to be accepted.
export const DecisionClass = z.strictObject({
  rule_id: RuleId,
  facts: Facts.check((ctx) => {
    const n = Object.keys(ctx.value).length;
    if (n < 1 || n > 24) addIssue(ctx, [], "a class names 1 to 24 facts");
  }),
  max_severity: Sev,
});
export type DecisionClass = z.infer<typeof DecisionClass>;

const Note = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u, "one line, no control characters");

const fields = {
  v: z.literal(1),
  // Binds the signature to one instance: a body signed for staging does not apply in production.
  instance_id: InstanceId,
  created: IsoDateTime,
  actor: Email,
  // 16+ random bytes: two identical decisions are two different bodies, and a copied body is a replay.
  nonce: b64url(22, 64),
  note: Note,
  reason: SuppressionReason.optional(),
  expires: IsoDateTime.optional(),
  target: DecisionTarget.optional(),
  class: DecisionClass.optional(),
  overlay: PolicyOverlay.optional(),
  setting: SettingChange.optional(),
  secret: SecretStage.optional(),
  proposed_by_model: z.boolean().optional(),
  model_confidence: z.enum(["low", "medium", "high"]).optional(),
};

interface BodyShape {
  kind: DecisionKind;
  created: string;
  instance_id: string;
  reason?: unknown;
  expires?: string | undefined;
  target?: unknown;
  class?: unknown;
  overlay?: PolicyOverlay | undefined;
  setting?: unknown;
  secret?: unknown;
  ref?: unknown;
  target_body?: { instance_id: string } | undefined;
  proposed_by_model?: unknown;
  model_confidence?: unknown;
}

type Field =
  | "reason"
  | "expires"
  | "target"
  | "class"
  | "overlay"
  | "setting"
  | "secret"
  | "model"
  | "ref"
  | "target_body";

// A secret_stage carries no expiry: it is the receipt of a value that was written, and a value does not lapse.
const WANT: Readonly<Record<DecisionKind, readonly Field[]>> = {
  suppress: ["reason", "expires", "target"],
  accept_class: ["reason", "expires", "class"],
  overlay: ["overlay", "expires"],
  setting: ["setting", "expires"],
  secret_stage: ["secret"],
  approve: ["ref", "target_body"],
  revoke: ["ref", "target_body"],
};
const ALLOW: Readonly<Record<DecisionKind, readonly Field[]>> = {
  suppress: ["reason", "expires", "target", "model"],
  accept_class: ["reason", "expires", "class", "model"],
  overlay: ["overlay", "expires"],
  setting: ["setting", "expires"],
  secret_stage: ["secret"],
  approve: ["ref", "target_body"],
  revoke: ["ref", "target_body"],
};

function checkBody(ctx: z.core.ParsePayload<unknown>, b: BodyShape): void {
  const has: Record<Field, boolean> = {
    reason: b.reason !== undefined,
    expires: b.expires !== undefined,
    target: b.target !== undefined,
    class: b.class !== undefined,
    overlay: b.overlay !== undefined,
    setting: b.setting !== undefined,
    secret: b.secret !== undefined,
    model: b.proposed_by_model !== undefined || b.model_confidence !== undefined,
    ref: b.ref !== undefined,
    target_body: b.target_body !== undefined,
  };
  for (const k of WANT[b.kind]) if (!has[k]) addIssue(ctx, [k], `${b.kind} needs ${k}`);
  for (const k of Object.keys(has) as Field[]) {
    if (has[k] && !ALLOW[b.kind].includes(k)) addIssue(ctx, [k], `${b.kind} carries no ${k}`);
  }
  if (b.expires !== undefined) {
    const created = Date.parse(b.created);
    const expires = Date.parse(b.expires);
    const cap = b.kind === "overlay" ? OVERLAY_MAX_DAYS : DECISION_MAX_DAYS;
    if (expires <= created) addIssue(ctx, ["expires"], "expires must follow created");
    if (expires - created > cap * DAY_MS) addIssue(ctx, ["expires"], `expires at most ${cap} days after created`);
    // An allowlist entry cannot outlive the decision that added it.
    const dated: [string, readonly { expires: string }[]][] = [
      ["known_external_accounts", b.overlay?.known_external_accounts ?? []],
      ["dormant_by_design", b.overlay?.dormant_by_design ?? []],
      ["cluster_admins", b.overlay?.cluster_admins ?? []],
    ];
    for (const [key, entries] of dated) {
      for (const [i, entry] of entries.entries()) {
        if (Date.parse(entry.expires) > expires) {
          addIssue(ctx, ["overlay", key, i, "expires"], "an entry expires after its overlay");
        }
      }
    }
  }
  // A review is the owner's word as of a day that has come: an entry reviewed after its decision was made would lower a
  // severity, and silence V-041's use alert, on a review nobody had given (policy/allowlists.ts dormantByDesign).
  const reviewed: [string, readonly { reviewed: string }[]][] = [
    ["dormant_by_design", b.overlay?.dormant_by_design ?? []],
    ["cluster_admins", b.overlay?.cluster_admins ?? []],
  ];
  for (const [key, entries] of reviewed) {
    for (const [i, entry] of entries.entries()) {
      if (Date.parse(entry.reviewed) > Date.parse(b.created) + REVIEW_DAY_AHEAD_MS) {
        addIssue(ctx, ["overlay", key, i, "reviewed"], "an entry is reviewed after its overlay was created");
      }
    }
  }
  if (b.target_body !== undefined && b.target_body.instance_id !== b.instance_id) {
    addIssue(ctx, ["target_body", "instance_id"], "approve and revoke act within their own instance");
  }
}

// A body that decides something: what approve and revoke carry in full.
export const DecidingBody = z
  .strictObject({ ...fields, kind: z.enum(["suppress", "accept_class", "overlay", "setting", "secret_stage"]) })
  .check((ctx) => checkBody(ctx, ctx.value));
export type DecidingBody = z.infer<typeof DecidingBody>;

// What the operator's authenticator signs: the challenge is sha256(RFC 8785 canonical JSON of this object).
export const DecisionBody = z
  .strictObject({
    ...fields,
    kind: DecisionKind,
    // approve / revoke: the body_hash of the decision acted on, and that decision's body in full, so the signer's page
    // shows a person what they are approving instead of a hash nobody can read.
    ref: Sha256Hex.optional(),
    target_body: DecidingBody.optional(),
  })
  .check((ctx) => checkBody(ctx, ctx.value));
export type DecisionBody = z.infer<typeof DecisionBody>;

// A WebAuthn assertion over the body hash (src/policy/webauthn.ts).
export const DecisionSignature = z.strictObject({
  credential_id: b64url(16, 1024),
  authenticator_data: b64url(48, 1024),
  client_data_json: b64url(40, 4096),
  signature: b64url(40, 1024),
});
export type DecisionSignature = z.infer<typeof DecisionSignature>;

export const DecisionRecord = z
  .strictObject({
    id: DecisionId,
    prev: DecisionId.nullable(),
    // The previous record's `hash`.
    prev_hash: Sha256Hex.nullable(),
    body: DecisionBody,
    body_hash: Sha256Hex,
    sig: DecisionSignature,
    // sha256 of the canonical JSON of every other field.
    hash: Sha256Hex,
  })
  .check((ctx) => {
    if ((ctx.value.prev === null) !== (ctx.value.prev_hash === null)) {
      addIssue(ctx, ["prev_hash"], "prev and prev_hash are both null or both set");
    }
  });
export type DecisionRecord = z.infer<typeof DecisionRecord>;

// console/head.json: overwritten on every append (a new object version; Object Lock keeps the old ones).
export const DecisionHead = z.strictObject({
  v: z.literal(1),
  head: DecisionId,
  hash: Sha256Hex,
  count: z.number().int().min(1),
  // How many times this object has been written. appendDecision moves `seq` and `count` by exactly one on every
  // successful append, so between two runs the head gains as many writes as it gains records.
  seq: z.number().int().min(1).optional(),
});
export type DecisionHead = z.infer<typeof DecisionHead>;

// Why a whole ledger was not applied: the run proceeds on git policy alone and V-025 says so (critical).
export const DecisionBrokenReason = z.enum([
  "unreadable",
  "schema",
  "hash",
  "link",
  "count",
  "rollback",
  "too_long",
  "no_signing_hostname",
]);
export type DecisionBrokenReason = z.infer<typeof DecisionBrokenReason>;

// Why one record was not applied: the rest of the ledger stands. A refusal is remembered by body hash in the manifest
// and repeated on every later read, so nothing refused once — a body dated in the future, a signer not yet listed —
// becomes valid by waiting.
export const DecisionRefusalReason = z.enum([
  "foreign_instance",
  "future",
  // Dated more than MAX_DECISION_AGE_MS before the read.
  "stale",
  // Dated before the record it follows in the chain.
  "out_of_order",
  "not_operator",
  "unknown_credential",
  "no_rp_id",
  "signature",
  "replay",
  "bad_ref",
  "bad_target",
  "self_approval",
  "refused_before",
]);
export type DecisionRefusalReason = z.infer<typeof DecisionRefusalReason>;

export const DecisionRefusal = z.strictObject({ id: DecisionId, why: DecisionRefusalReason, body_hash: Sha256Hex });
export type DecisionRefusal = z.infer<typeof DecisionRefusal>;

// An applied class decision, as the rule engine consumes it (src/policy/bind.ts applyClassAcceptances).
export const ClassAcceptance = z.strictObject({
  id: z.union([DecisionId, z.string().regex(/^K-[1-9][0-9]{0,15}$/, "expected K-<seq>")]),
  rule_id: RuleId,
  facts: Facts,
  max_severity: Sev,
  expires: IsoDateTime,
  // The bare finding ids it may quiet, when it quiets only what its keepers named; absent, every match. A kernel pass
  // that matched a finding it does not name carries it, so that match stays loud while the named ones are quieted.
  only: z.array(z.string().min(1).max(128)).max(100_000).optional(),
});
export type ClassAcceptance = z.infer<typeof ClassAcceptance>;
