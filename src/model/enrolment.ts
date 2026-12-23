import { z } from "zod";
import { OperatorCredential } from "./config.js";
import { addIssue, Email, EnrolmentId, InstanceId, IsoDateTime, Sha256Hex } from "./primitives.js";

// The console's credential ledger: one object per enrolment or revocation under console/operators/,
// chained by sha256 exactly as the decision ledger is, and read by the scanner the same way.

export { EnrolmentId } from "./primitives.js";

const b64url = (min: number, max: number) =>
  z
    .string()
    .min(min)
    .max(max)
    .regex(/^[A-Za-z0-9_-]+$/, "expected base64url");

// A WebAuthn assertion, the same shape the decision ledger records (src/model/decision.ts DecisionSignature).
export const CredentialAssertion = z.strictObject({
  credential_id: b64url(16, 1024),
  authenticator_data: b64url(48, 1024),
  client_data_json: b64url(40, 4096),
  signature: b64url(40, 1024),
});
export type CredentialAssertion = z.infer<typeof CredentialAssertion>;

// The create ceremony as the browser reported it.
export const CredentialAttestation = z.strictObject({
  client_data_json: b64url(40, 4096),
  attestation_object: b64url(64, 8192),
});
export type CredentialAttestation = z.infer<typeof CredentialAttestation>;

// The load balancer's signed claims for the person enrolling their first key, kept verbatim, with the PEM the console
// verified them against.
export const EdgeIdentity = z.strictObject({
  provider: z.literal("alb-cognito"),
  token: z
    .string()
    .min(40)
    .max(8192)
    .regex(/^[A-Za-z0-9_-]+={0,2}\.[A-Za-z0-9_-]+={0,2}\.[A-Za-z0-9_-]+={0,2}$/, "expected a JWT"),
  kid: z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, "expected a UUID key id"),
  key_pem: z.string().min(120).max(2048).startsWith("-----BEGIN PUBLIC KEY-----"),
});
export type EdgeIdentity = z.infer<typeof EdgeIdentity>;

// What the registration ceremony says about the key, read from its authenticator data by src/policy/webauthn.ts and
// kept by the fold beside the key; never a body field, because the ceremony is already in the body and a field could
// only repeat it or contradict it.
export const CredentialKeyClass = z.enum(["synced", "device_bound", "attested_hardware"]);
export type CredentialKeyClass = z.infer<typeof CredentialKeyClass>;

export const CredentialKeyFacts = z.strictObject({
  key_class: CredentialKeyClass,
  backup_eligible: z.boolean(),
  backed_up: z.boolean(),
});
export type CredentialKeyFacts = z.infer<typeof CredentialKeyFacts>;

export const EnrolmentKind = z.enum(["enroll_credential", "revoke_credential"]);
export type EnrolmentKind = z.infer<typeof EnrolmentKind>;

const Note = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[^\p{Cc}\p{Cf}]+$/u, "one line, no control characters");

const fields = {
  v: z.literal(1),
  instance_id: InstanceId,
  created: IsoDateTime,
  // The person the console's own sign-in says is here; the console refuses a body naming anyone else, and the scanner
  // re-derives the same person from the signature or the edge token rather than believing this field.
  actor: Email,
  // "cognito:" + the user pool's sub (src/console/alb.ts): stable when an e-mail changes, so a later address change
  // does not orphan the keys a person holds.
  actor_sub: z.string().min(8).max(128),
  nonce: b64url(22, 64),
  note: Note,
};

interface BodyShape {
  kind: EnrolmentKind;
  first?: boolean | undefined;
  credential?: unknown;
  attestation?: unknown;
  credential_id?: string | undefined;
  spki_fingerprint?: string | undefined;
  scope?: string | undefined;
}

type Field = "first" | "credential" | "attestation" | "credential_id" | "spki_fingerprint" | "scope";

// Every kind names the fields it carries and the ones it may carry, and a field outside both lists is a refusal rather
// than a value nobody reads: the signer's page renders a body field by field, and a field it cannot render must stop
// the ceremony instead of travelling unseen (src/model/decision.ts checkBody, same discipline).
const WANT: Readonly<Record<EnrolmentKind, readonly Field[]>> = {
  enroll_credential: ["first", "credential", "attestation"],
  revoke_credential: ["credential_id", "spki_fingerprint", "scope"],
};
const ALLOW: Readonly<Record<EnrolmentKind, readonly Field[]>> = {
  enroll_credential: ["first", "credential", "attestation"],
  revoke_credential: ["credential_id", "spki_fingerprint", "scope"],
};

function checkBody(ctx: z.core.ParsePayload<unknown>, b: BodyShape): void {
  const has: Record<Field, boolean> = {
    first: b.first !== undefined,
    credential: b.credential !== undefined,
    attestation: b.attestation !== undefined,
    credential_id: b.credential_id !== undefined,
    spki_fingerprint: b.spki_fingerprint !== undefined,
    scope: b.scope !== undefined,
  };
  for (const k of WANT[b.kind]) if (!has[k]) addIssue(ctx, [k], `${b.kind} needs ${k}`);
  for (const k of Object.keys(has) as Field[]) {
    if (has[k] && !ALLOW[b.kind].includes(k)) addIssue(ctx, [k], `${b.kind} carries no ${k}`);
  }
}

// What the authenticator signs: the challenge is sha256(RFC 8785 canonical JSON of this object), exactly as a decision
// body's is, so one verifier serves both ledgers.
export const EnrolmentBody = z
  .strictObject({
    ...fields,
    kind: EnrolmentKind,
    // enroll_credential: true when the actor held no credential at all, in git or in this ledger, when the record was
    // written. The scanner recomputes it and refuses a record that claims it wrongly.
    first: z.boolean().optional(),
    credential: OperatorCredential.optional(),
    attestation: CredentialAttestation.optional(),
    // revoke_credential: the key withdrawn, named twice — by the id the ledger and the file index it under, and by the
    // fingerprint a person reads off the Passkeys page before signing.
    credential_id: b64url(16, 1024).optional(),
    spki_fingerprint: Sha256Hex.optional(),
    // Only "credential" today: one key, withdrawn for good.
    scope: z.literal("credential").optional(),
  })
  .check((ctx) => checkBody(ctx, ctx.value));
export type EnrolmentBody = z.infer<typeof EnrolmentBody>;

// The signatures over the record's own body hash.
export const EnrolmentSignatures = z.strictObject({
  credential: CredentialAssertion.optional(),
  existing: CredentialAssertion.optional(),
});
export type EnrolmentSignatures = z.infer<typeof EnrolmentSignatures>;

export const EnrolmentRecord = z
  .strictObject({
    id: EnrolmentId,
    prev: EnrolmentId.nullable(),
    prev_hash: Sha256Hex.nullable(),
    body: EnrolmentBody,
    body_hash: Sha256Hex,
    sig: EnrolmentSignatures,
    // First enrolments only: the token the console itself was handed on the request that carried this ceremony.
    edge_identity: EdgeIdentity.optional(),
    hash: Sha256Hex,
  })
  .check((ctx) => {
    if ((ctx.value.prev === null) !== (ctx.value.prev_hash === null)) {
      addIssue(ctx, ["prev_hash"], "prev and prev_hash are both null or both set");
    }
  });
export type EnrolmentRecord = z.infer<typeof EnrolmentRecord>;

// console/operators/head.json: overwritten on every append, as the decision head is.
export const EnrolmentHead = z.strictObject({
  v: z.literal(1),
  head: EnrolmentId,
  hash: Sha256Hex,
  count: z.number().int().min(1),
});
export type EnrolmentHead = z.infer<typeof EnrolmentHead>;

// Why the whole ledger was not applied: the run falls back to the credentials the roster lists, which is
// normally none, and a critical self finding says so. It never fails open.
export const EnrolmentBrokenReason = z.enum([
  "unreadable",
  "schema",
  "hash",
  "link",
  "count",
  "rollback",
  "too_long",
  "no_signing_hostname",
]);
export type EnrolmentBrokenReason = z.infer<typeof EnrolmentBrokenReason>;

// Why one record was not applied. As with decisions, a refusal is final: nothing refused once becomes valid by waiting,
// so a key the scanner would not accept today is not accepted tomorrow either.
export const EnrolmentRefusalReason = z.enum([
  "foreign_instance",
  "future",
  "out_of_order",
  "replay",
  "challenge_reused",
  "not_operator",
  "no_rp_id",
  // The create ceremony did not verify, or the key it made is not the key the body names.
  "attestation",
  // The key being enrolled did not sign the record, so nothing proves its private half was there.
  "possession",
  // No assertion by a key the operator already holds, where one was required.
  "no_existing_credential",
  // An assertion that did not verify under the credential it names.
  "signature",
  // A first enrolment whose edge token did not verify, named another person, or was not the token the body binds.
  "edge_identity",
  // A first enrolment for somebody who has held a credential before: trust on first use happens once.
  "not_first",
  // A credential id already enrolled, a key the ledger has withdrawn before, or an operator at the passkey limit.
  "duplicate_credential",
  "revoked_credential",
  "too_many_credentials",
  // A revocation naming a credential that is not the actor's own, or signed by the very key it withdraws.
  "not_own_credential",
  "self_revocation_signature",
  // A revocation that would leave too few operators holding a usable passkey for the quorum git sets.
  "floor_breach",
  "refused_before",
]);
export type EnrolmentRefusalReason = z.infer<typeof EnrolmentRefusalReason>;

export const EnrolmentRefusal = z.strictObject({
  id: EnrolmentId,
  why: EnrolmentRefusalReason,
  body_hash: Sha256Hex,
});
export type EnrolmentRefusal = z.infer<typeof EnrolmentRefusal>;
