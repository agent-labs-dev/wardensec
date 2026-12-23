import { utf8Strict } from "../authority/kernel/intrinsics.js";
import { decodeBase64url } from "../authority/kernel/license.js";
import { parseStrict } from "../authority/kernel/strictjson.js";
import { type AlbKeySource, type AlbPins, verifyAlbToken } from "../console/alb.js";
import {
  APPROVAL_KINDS,
  type ApprovalQuorum,
  type ConsoleConfig,
  consoleProvider,
  OPERATOR_LIMITS,
  type OperatorCredential,
  type OperatorsFile,
  publicKeyFor,
  signerCount,
} from "../model/config.js";
import type {
  CredentialAssertion,
  CredentialKeyFacts,
  EnrolmentBody,
  EnrolmentBrokenReason,
  EnrolmentHead,
  EnrolmentId,
  EnrolmentRecord,
  EnrolmentRefusal,
  EnrolmentRefusalReason,
  EnrolmentSignatures,
} from "../model/enrolment.js";
import type { SnapshotManifest } from "../model/manifest.js";
import { type InstanceId, type Sha256Hex, sha256Hex } from "../model/primitives.js";
import { isStateError } from "../state/errors.js";
import type { RunListing, StateStore } from "../state/s3.js";
import { storedCondition } from "../state/stored-merge.js";
import { canonical } from "./canonical.js";
import { assertionSignCount, challengeFor, keyFactsOf, verifyAssertion, verifyAttestation } from "./webauthn.js";

// The credential ledger, read and written. The operators file (`OperatorsFile`) says who may sign; this ledger says
// which keys each of them holds, and it may only be read the way the decision ledger is read: walk the chain from
// console/operators/head.json, verify every hash and link against the previous run's anchor, verify every signature
// offline, remember every refusal by body hash, and believe nothing a record says about itself. The console's pages
// call the same functions, so a page and the next run never disagree about which passkey can sign.
//
// The one asymmetry with decisions is deliberate and is the whole security argument: the ledger may ADD a key only
// where the addition was authorised by something the console cannot produce — an assertion by a key the operator
// already holds, or the load balancer's signature over that person's own Cognito identity — and it may SUBTRACT a
// key on nothing more than that person's own signature. Adding a PERSON is not here at all; that stays a reviewed
// change to the operators file, so no console action can raise anyone's authority.

export const MAX_ENROLMENTS = 2000;
// A body dated further ahead than this is refused, and the refusal is remembered: waiting does not make it valid.
const FUTURE_SKEW_MS = 5 * 60_000;
export const MAX_ENROLMENT_LEDGER_BYTES = 8 * 1024 * 1024;

const ENROLMENT_ID = /^E-[0-9A-HJKMNP-TV-Z]{26}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

// SHA-256 over the SubjectPublicKeyInfo bytes, lower-case hex: what the signer's registration page prints, what the
// Passkeys page shows, and what a revocation names, so the value a person compares on two screens is one value.
export function spkiFingerprint(publicKey: string): string {
  return sha256Hex(Buffer.from(publicKey, "base64"));
}

export function enrolmentBodyHash(body: EnrolmentBody): Sha256Hex {
  return sha256Hex(canonical(body));
}

export function enrolmentRecordHash(r: Omit<EnrolmentRecord, "hash"> & { hash?: string }): Sha256Hex {
  return sha256Hex(
    canonical({
      id: r.id,
      prev: r.prev,
      prev_hash: r.prev_hash,
      body: r.body,
      body_hash: r.body_hash,
      sig: r.sig,
      ...(r.edge_identity === undefined ? {} : { edge_identity: r.edge_identity }),
    }),
  );
}

// The challenge the console issued for a create ceremony, read back out of the ceremony's own clientDataJSON. It is
// what makes an enrolment single-use: the same challenge appearing twice in the chain is a replayed ceremony, and
// the ledger is the only durable place two console replicas can agree about that. Requires strict unpadded base64url
// clientDataJSON and a strict unpadded base64url challenge of at least 32 bytes (matching newEnrolChallenge).
export function attestationChallenge(clientDataJson: string): string | null {
  const bytes = decodeBase64url(clientDataJson);
  if (bytes === null || bytes.length > 2048) return null;
  let text: string;
  try {
    text = utf8Strict(bytes);
  } catch {
    return null;
  }
  const parsed = parseStrict(text);
  if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null || Array.isArray(parsed.value)) {
    return null;
  }
  const challenge = (parsed.value as { challenge?: unknown }).challenge;
  if (typeof challenge !== "string") return null;
  const challengeBytes = decodeBase64url(challenge);
  if (challengeBytes === null || challengeBytes.length < 32 || challengeBytes.length > 128) return null;
  return challenge;
}

// console.edge as a first enrolment's verifier needs it: the load balancer, its client and its user pool, in the
// pool's own region (a Cognito pool id is `<region>_<id>`; the balancer and the pool share it). Null under any
// provider but alb-cognito, and when the edge is not yet pinned. The console's store and the run's reader and the
// tick gate all take their pins from here, so the three verify a first enrolment the same way.
export function albPinsOf(cfg: Partial<ConsoleConfig> | null | undefined): AlbPins | null {
  if (!cfg?.edge || consoleProvider(cfg) !== "alb-cognito") return null;
  const { alb_arn: albArn, client_id: clientId, user_pool_id: userPoolId } = cfg.edge;
  if (typeof albArn !== "string" || typeof clientId !== "string" || typeof userPoolId !== "string") return null;
  const region = userPoolId.slice(0, userPoolId.indexOf("_"));
  if (region === "") return null;
  return { albArn, clientId, userPoolId, region };
}

export interface EnrolmentContext {
  instanceId: InstanceId;
  // The operators file: who may hold a key at all, the keys git itself lists, and the quorum a revocation may
  // not take the install below.
  operators: OperatorsFile;
  // console.signing_hostname: the origin every ceremony and every signature binds to. Absent = nothing verifies,
  // exactly as for a decision.
  rpId: string | undefined;
  now: Date;
  // console.edge, for a first enrolment's load balancer token. Null under cloudflare-access, where no first
  // enrolment can verify and the first passkey stays a pull request.
  edge: AlbPins | null;
  // Trusted ALB public-key resolver (the regional AWS ALB public-key endpoint in production, or an explicit test key
  // map in offline tests). Absent or null fails closed: an embedded key_pem in S3 is never trusted.
  edgeKeys?: AlbKeySource | null;
  // Only for callers that hold the issued challenge independently of the attestation.
  expectedChallenge?: string;
}

// A credential as the resolver holds it while it walks the chain.
interface Held {
  credential: OperatorCredential;
  fingerprint: string;
  lastSignCount: number;
  keyClass?: CredentialKeyFacts["key_class"];
  backupEligible?: boolean;
}

// What is judged: a record, or the record the console is about to write. The console checks a body before it
// appends so an honest operator hears about a problem at once, and at that point the record has no place in the
// chain yet — the fields that decide whether it counts are the same either way.
export type EnrolmentCandidate = Pick<EnrolmentRecord, "body" | "body_hash" | "sig"> & {
  edge_identity?: EnrolmentRecord["edge_identity"];
};

// The state the walk carries. Everything a record is judged against is here, and it only ever moves forward: an
// enrolment is never time-travelled, so a decision signed by a key enrolled later is refused when it is first read
// and stays refused, exactly as src/model/decision.ts already promises for a signer not yet listed.
export class Resolution {
  readonly live = new Map<string, Held[]>();
  readonly everHeld = new Set<string>();
  readonly byCredentialId = new Map<string, string>();
  readonly tombstones = new Set<string>();
  readonly bodyHashes = new Set<string>();
  readonly challenges = new Set<string>();
  lastCreated = Number.NEGATIVE_INFINITY;

  constructor(file: OperatorsFile) {
    for (const operator of file.operators) {
      const held = operator.credentials.map((c) => ({
        credential: c,
        fingerprint: spkiFingerprint(c.public_key),
        lastSignCount: 0,
      }));
      this.live.set(operator.email, held);
      if (held.length > 0) this.everHeld.add(operator.email);
      for (const h of held) this.byCredentialId.set(h.credential.id, operator.email);
    }
  }

  heldBy(email: string): Held[] {
    return this.live.get(email) ?? [];
  }

  add(
    email: string,
    credential: OperatorCredential,
    meta?: { lastSignCount?: number; keyClass?: CredentialKeyFacts["key_class"]; backupEligible?: boolean },
  ): void {
    const held = this.live.get(email) ?? [];
    held.push({
      credential,
      fingerprint: spkiFingerprint(credential.public_key),
      lastSignCount: meta?.lastSignCount ?? 0,
      ...(meta?.keyClass === undefined ? {} : { keyClass: meta.keyClass }),
      ...(meta?.backupEligible === undefined ? {} : { backupEligible: meta.backupEligible }),
    });
    this.live.set(email, held);
    this.everHeld.add(email);
    this.byCredentialId.set(credential.id, email);
  }

  advanceCounter(email: string, credentialId: string, signCount: number | null): void {
    if (signCount === null) return;
    const match = this.heldBy(email).find((h) => h.credential.id === credentialId);
    if (match !== undefined && signCount > match.lastSignCount) match.lastSignCount = signCount;
  }

  // A revocation subtracts by fingerprint, not by credential id: the ledger is permanent, so a key the team
  // withdrew must stay withdrawn even if a later pull request pastes the same line back into
  // the operators file. Re-adding a DIFFERENT key under the same id is a reviewed change and still works.
  revoke(fingerprint: string): void {
    this.tombstones.add(fingerprint);
    for (const [email, held] of this.live) {
      this.live.set(
        email,
        held.filter((h) => h.fingerprint !== fingerprint),
      );
    }
  }
}

function assertionFor(sig: CredentialAssertion, held: readonly Held[], bodyHash: Sha256Hex, rpId: string): Held | null {
  const match = held.find((h) => h.credential.id === sig.credential_id);
  if (match === undefined) return null;
  const result = verifyAssertion(
    sig,
    {
      ...match.credential,
      sign_count: match.lastSignCount,
      ...(match.keyClass === undefined ? {} : { key_class: match.keyClass }),
      ...(match.backupEligible === undefined ? {} : { backup_eligible: match.backupEligible }),
    },
    {
      challenge: challengeFor(bodyHash),
      rpId,
      origin: `https://${rpId}`,
      lastSignCount: match.lastSignCount,
      ...(match.keyClass === undefined ? {} : { keyClass: match.keyClass }),
    },
  );
  return result.ok ? match : null;
}

// The quorum a revocation may not take the install below: the largest number of distinct operators any approval
// asks for. Exported and tested on its own because, as the rules stand, no accepted revocation can reach it — an
// operator may only withdraw their own key and must sign with another of their own, so the count of operators
// holding a usable passkey cannot fall. It is here so that widening revocation later (an admin withdrawing
// somebody else's key) cannot silently remove the floor with it.
export function floorBreached(before: OperatorsFile, after: OperatorsFile, approvals: ApprovalQuorum): boolean {
  const need = Math.max(...APPROVAL_KINDS.map((k) => approvals[k]));
  return signerCount(after) < need && signerCount(after) < signerCount(before);
}

async function edgeRefusal(record: EnrolmentCandidate, c: EnrolmentContext): Promise<boolean> {
  const proof = record.edge_identity;
  const body = record.body;
  if (c.edge === null || c.edgeKeys == null || proof === undefined) return true;
  // Never trust proof.key_pem embedded inside the untrusted S3 enrolment object: resolve proof.kid strictly through
  // the injected trusted ALB key source (AWS public-keys.auth.elb.<region>.amazonaws.com in production, or explicit
  // test keys offline), failing closed when no trusted key matches.
  const trustedKeys = c.edgeKeys;
  const scopedKeys: AlbKeySource = {
    key: (asked) => (asked === proof.kid ? trustedKeys.key(asked) : Promise.resolve(null)),
  };
  // The token's own expiry is read as evidence of presence when the record was written, not as a live session: a
  // scan happens hours later and the load balancer's tokens are short-lived, so demanding a token still valid now
  // would refuse every first enrolment that ever verified.
  const verdict = await verifyAlbToken(proof.token, c.edge, scopedKeys, Date.parse(body.created));
  if (!verdict.ok) return true;
  // The scanner derives the person from the load balancer's claims rather than from what the body says it is.
  return verdict.identity.email !== body.actor || verdict.identity.key !== body.actor_sub;
}

function enrolRefusal(
  record: EnrolmentCandidate,
  state: Resolution,
  rpId: string,
  expectedChallenge?: string,
): EnrolmentRefusalReason | null {
  const body = record.body;
  const credential = body.credential;
  const attestation = body.attestation;
  if (credential === undefined || attestation === undefined) return "attestation";
  // The console checks the registration intent before admission. Replay checks the challenge shape,
  // chain-wide uniqueness and the possession assertion over this record's body hash.
  const challenge = expectedChallenge ?? attestationChallenge(attestation.client_data_json);
  if (challenge === null) return "attestation";
  const made = verifyAttestation(attestation, { challenge, rpId, origin: `https://${rpId}` });
  if (!made.ok) return "attestation";
  // The key the body carries is the key the authenticator made, taken from the ceremony's own authenticator data
  // rather than from the browser's getPublicKey(): a page handed a public key by a compromised console would
  // otherwise enrol it, and only the id would give it away.
  if (
    made.credential.id !== credential.id ||
    made.credential.alg !== credential.alg ||
    made.credential.public_key !== credential.public_key
  ) {
    return "attestation";
  }
  // A key that verifies nothing counts toward no quorum (model/config.ts publicKeyFor), so it is not enrolled here.
  if (publicKeyFor(credential) === null) return "attestation";
  if (state.challenges.has(challenge)) return "challenge_reused";
  const fingerprint = spkiFingerprint(credential.public_key);
  if (state.tombstones.has(fingerprint)) return "revoked_credential";
  if (state.byCredentialId.has(credential.id)) return "duplicate_credential";
  const possession = record.sig.credential;
  if (possession === undefined || possession.credential_id !== credential.id) return "possession";
  if (
    assertionFor(
      possession,
      [
        {
          credential,
          fingerprint,
          lastSignCount: made.credential.sign_count,
          keyClass: made.credential.key_class,
          backupEligible: made.credential.backup_eligible,
        },
      ],
      record.body_hash,
      rpId,
    ) === null
  ) {
    return "possession";
  }
  const held = state.heldBy(body.actor);
  if (state.everHeld.has(body.actor)) {
    // The steady state: device to device. A compromised console cannot enrol a key for anyone who already holds
    // one, because it would have to produce an assertion from a private key it does not hold and cannot reach —
    // the console's origin is a parent of the signer's, and WebAuthn will not let a parent challenge that key.
    if (body.first === true) return "not_first";
    const existing = record.sig.existing;
    if (existing === undefined) return "no_existing_credential";
    if (assertionFor(existing, held, record.body_hash, rpId) === null) return "signature";
  } else {
    // The bootstrap, once per person. The unforgeable thing is the load balancer's signature over this person's own
    // Cognito identity, in place of a git commit. Nobody signs anybody else's first key: an admin cannot obtain a
    // token for someone else, and the console holds no part of the load balancer's signing key.
    if (body.first !== true) return "no_existing_credential";
    if (record.sig.existing !== undefined) return "not_first";
  }
  if (held.length + 1 > OPERATOR_LIMITS.passkeys) return "too_many_credentials";
  return null;
}

function revokeRefusal(record: EnrolmentCandidate, state: Resolution, rpId: string): EnrolmentRefusalReason | null {
  const body = record.body;
  if (record.sig.credential !== undefined) return "signature";
  const held = state.heldBy(body.actor);
  const target = held.find((h) => h.credential.id === body.credential_id && h.fingerprint === body.spki_fingerprint);
  // A revocation takes away one of the signer's OWN keys and nothing else. This is the whole answer to "one admin
  // revokes every other admin's passkeys and owns the console": there is no console path to another person's key,
  // so the count of operators holding a usable passkey cannot fall, and locking a colleague out takes a merged
  // pull request that removes them from the operators file.
  if (target === undefined) return "not_own_credential";
  const existing = record.sig.existing;
  if (existing === undefined) return "no_existing_credential";
  // Signing a revocation with the key it withdraws would prove only that the device is present, which is exactly
  // what a stolen device has. Another of the operator's own keys is required, so a withdrawal is always an act by
  // a second device.
  if (existing.credential_id === body.credential_id) return "self_revocation_signature";
  if (assertionFor(existing, held, record.body_hash, rpId) === null) return "signature";
  return null;
}

// Why one record does not count, or null when it does. The console runs this before it appends, so an honest
// operator hears about a problem at once; the scanner runs it again on every read, because the console may lie.
export async function refusalForEnrolment(
  record: EnrolmentCandidate,
  c: EnrolmentContext,
  state: Resolution,
): Promise<EnrolmentRefusalReason | null> {
  const body = record.body;
  if (body.instance_id !== c.instanceId) return "foreign_instance";
  if (Date.parse(body.created) > c.now.getTime() + FUTURE_SKEW_MS) return "future";
  // A ledger whose records walk backwards in time is one whose order somebody chose. The decision ledger has no
  // lower time bound at all today; this one is new, so it gets the bound from the start.
  if (Date.parse(body.created) < state.lastCreated) return "out_of_order";
  if (state.bodyHashes.has(record.body_hash)) return "replay";
  // Adding a PERSON stays a reviewed change to the operators file. Nothing in this ledger creates an operator.
  if (!c.operators.operators.some((o) => o.email === body.actor)) return "not_operator";
  if (c.rpId === undefined) return "no_rp_id";
  if (body.kind === "revoke_credential") return revokeRefusal(record, state, c.rpId);
  const why = enrolRefusal(record, state, c.rpId, c.expectedChallenge);
  if (why !== null) return why;
  // The edge proof is checked last, and only where the record claims to be a first enrolment, because it is the one
  // check that costs a key parse and the one the other branch must never reach.
  if (body.first === true && (await edgeRefusal(record, c))) return "edge_identity";
  return null;
}

export interface EnrolledCredential {
  id: EnrolmentId;
  actor: string;
  credential: OperatorCredential;
  first: boolean;
  created: string;
  // The class and backup flags read from this record's own ceremony.
  key: CredentialKeyFacts | null;
}

export interface RevokedCredential {
  id: EnrolmentId;
  actor: string;
  credential_id: string;
  spki_fingerprint: string;
  note: string;
  created: string;
}

export interface EnrolmentSet {
  head: EnrolmentId | null;
  count: number;
  hash: Sha256Hex | null;
  broken: { why: EnrolmentBrokenReason; at: EnrolmentId | null } | null;
  enrolled: EnrolledCredential[];
  revoked: RevokedCredential[];
  refused: EnrolmentRefusal[];
  // The walk's end state, in memory only and never written anywhere: what the console judges its next record
  // against, so a page and the run apply exactly the same rules to it.
  state: Resolution;
}

// Walks the chain and applies what verifies, in order. A record is judged against the estate as it stood when it
// was written, not as it stands now: that is what makes "the first enrolment is the only one the edge authorises"
// a rule about a moment rather than a rule a later revocation could re-open.
export async function evaluateEnrolments(
  chain: readonly EnrolmentRecord[],
  c: EnrolmentContext,
  refusedBefore: ReadonlySet<string> = new Set(),
): Promise<Pick<EnrolmentSet, "enrolled" | "revoked" | "refused" | "state">> {
  const state = new Resolution(c.operators);
  const enrolled: EnrolledCredential[] = [];
  const revoked: RevokedCredential[] = [];
  const refused: EnrolmentRefusal[] = [];
  for (const record of chain) {
    const body = record.body;
    let why: EnrolmentRefusalReason | null = refusedBefore.has(record.body_hash) ? "refused_before" : null;
    why ??= await refusalForEnrolment(record, c, state);
    if (why === null && body.kind === "revoke_credential" && body.spki_fingerprint !== undefined) {
      const before = resolvedFrom(c.operators, state);
      const after = withoutFingerprint(before, body.spki_fingerprint);
      if (floorBreached(before, after, c.operators.approvals)) why = "floor_breach";
    }
    state.bodyHashes.add(record.body_hash);
    if (why !== null) {
      refused.push({ id: record.id, why, body_hash: record.body_hash });
      continue;
    }
    // Only a record that counts moves the clock forward: a refused one must not be able to date the ledger past
    // records that would otherwise verify.
    state.lastCreated = Date.parse(body.created);
    if (record.sig.existing !== undefined) {
      state.advanceCounter(body.actor, record.sig.existing.credential_id, assertionSignCount(record.sig.existing));
    }
    if (body.kind === "enroll_credential" && body.credential !== undefined && body.attestation !== undefined) {
      const challenge = attestationChallenge(body.attestation.client_data_json);
      if (challenge !== null) state.challenges.add(challenge);
      const facts = keyFactsOf(body.attestation);
      const attested =
        challenge !== null && c.rpId !== undefined
          ? verifyAttestation(body.attestation, { challenge, rpId: c.rpId, origin: `https://${c.rpId}` })
          : null;
      const attestedCount = attested?.ok ? attested.credential.sign_count : 0;
      const possessionCount =
        record.sig.credential === undefined ? 0 : (assertionSignCount(record.sig.credential) ?? 0);
      state.add(body.actor, body.credential, {
        lastSignCount: Math.max(attestedCount, possessionCount),
        ...(facts === null ? {} : { keyClass: facts.key_class, backupEligible: facts.backup_eligible }),
      });
      enrolled.push({
        id: record.id,
        actor: body.actor,
        credential: body.credential,
        first: body.first === true,
        created: body.created,
        key: facts,
      });
    } else if (
      body.kind === "revoke_credential" &&
      body.credential_id !== undefined &&
      body.spki_fingerprint !== undefined
    ) {
      state.revoke(body.spki_fingerprint);
      revoked.push({
        id: record.id,
        actor: body.actor,
        credential_id: body.credential_id,
        spki_fingerprint: body.spki_fingerprint,
        note: body.note,
        created: body.created,
      });
    }
  }
  return { enrolled, revoked, refused, state };
}

// The walk's state as an operators file: what every later reader — refusalFor, the Passkeys page, the quorum
// count — asks about a passkey.
function resolvedFrom(file: OperatorsFile, state: Resolution): OperatorsFile {
  return {
    ...file,
    operators: file.operators.map((o) => ({
      email: o.email,
      credentials: state.heldBy(o.email).map((h) => h.credential),
    })),
  };
}

function withoutFingerprint(file: OperatorsFile, fingerprint: string): OperatorsFile {
  return {
    ...file,
    operators: file.operators.map((o) => ({
      email: o.email,
      credentials: o.credentials.filter((cred) => spkiFingerprint(cred.public_key) !== fingerprint),
    })),
  };
}

// The operators file plus what the ledger added, minus what it withdrew, capped at the passkeys one operator may
// hold. `viewers` and `approvals` are the file's, untouched: this function moves keys, never people or quorums.
export function resolveOperators(file: OperatorsFile, set: EnrolmentSet | null): OperatorsFile {
  if (set === null || set.broken !== null) return file;
  const state = new Resolution(file);
  for (const e of set.enrolled) state.add(e.actor, e.credential);
  for (const r of set.revoked) state.revoke(r.spki_fingerprint);
  return {
    ...file,
    operators: file.operators.map((o) => ({
      email: o.email,
      credentials: state
        .heldBy(o.email)
        .map((h) => h.credential)
        .slice(0, OPERATOR_LIMITS.passkeys),
    })),
  };
}

// ---- the anchor and the chain ---------------------------------------------------------------------------------------

export interface EnrolmentAnchor {
  head: EnrolmentId | null;
  count: number;
  hash: Sha256Hex | null;
  refused: readonly { id: string; why: string; body_hash: string }[];
}

export const NO_ENROLMENT_ANCHOR: EnrolmentAnchor = { head: null, count: 0, hash: null, refused: [] };

// The anchor is taken from the newest manifest that recorded this ledger, reading at most `maxManifests` of them.
export async function latestEnrolmentAnchor(
  store: StateStore,
  listing: readonly RunListing[],
  maxManifests = 30,
): Promise<EnrolmentAnchor> {
  let read = 0;
  for (const run of listing) {
    if (!run.manifest) continue;
    if (read >= maxManifests) break;
    read++;
    let manifest: SnapshotManifest | null;
    try {
      manifest = await store.getManifest(run.run_id);
    } catch (e) {
      if (isStateError(e, "STATE_OBJECT_INVALID")) continue;
      throw e;
    }
    if (manifest === null || manifest.enrolments_head === undefined) continue;
    return {
      head: manifest.enrolments_head ?? null,
      count: manifest.enrolments_count ?? 0,
      hash: manifest.enrolments_head_hash ?? null,
      refused: manifest.enrolments_refused ?? [],
    };
  }
  return NO_ENROLMENT_ANCHOR;
}

export type EnrolmentChainLoad =
  | { ok: true; head: EnrolmentHead | null; etag: string | null; chain: EnrolmentRecord[] }
  | { ok: false; why: EnrolmentBrokenReason; at: EnrolmentId | null };

function unreadable(e: unknown, at: EnrolmentId | null): EnrolmentChainLoad {
  return { ok: false, why: isStateError(e, "STATE_OBJECT_INVALID") ? "schema" : "unreadable", at };
}

// console/operators/head.json back to the first record, oldest first on return. Identical in shape to
// loadDecisionChain, including the anchor pin: a head that was there yesterday and is gone today is a rollback, and
// a walk whose record at the anchor's position is not the anchor's id and hash is a rewritten prefix.
export async function loadEnrolmentChain(store: StateStore, anchor: EnrolmentAnchor): Promise<EnrolmentChainLoad> {
  let current: { head: EnrolmentHead; etag: string } | null;
  try {
    current = await store.getEnrolmentHead();
  } catch (e) {
    return unreadable(e, null);
  }
  if (current === null) {
    return anchor.head === null
      ? { ok: true, head: null, etag: null, chain: [] }
      : { ok: false, why: "rollback", at: null };
  }
  const head = current.head;
  if (head.count > MAX_ENROLMENTS) return { ok: false, why: "too_long", at: head.head };
  const chain: EnrolmentRecord[] = [];
  const ids = new Set<string>();
  let bytes = 0;
  let cursor: EnrolmentId | null = head.head;
  let expected: Sha256Hex | null = head.hash;
  while (cursor !== null) {
    if (chain.length >= head.count || ids.has(cursor)) return { ok: false, why: "link", at: cursor };
    let record: EnrolmentRecord | null;
    try {
      record = await store.getEnrolment(cursor);
    } catch (e) {
      return unreadable(e, cursor);
    }
    if (record === null || record.id !== cursor) return { ok: false, why: "link", at: cursor };
    if (enrolmentBodyHash(record.body) !== record.body_hash || enrolmentRecordHash(record) !== record.hash) {
      return { ok: false, why: "hash", at: cursor };
    }
    if (record.hash !== expected) return { ok: false, why: "link", at: cursor };
    bytes += canonical(record).length;
    if (bytes > MAX_ENROLMENT_LEDGER_BYTES) return { ok: false, why: "too_long", at: cursor };
    ids.add(cursor);
    chain.push(record);
    expected = record.prev_hash;
    cursor = record.prev;
  }
  if (chain.length !== head.count) return { ok: false, why: "count", at: head.head };
  chain.reverse();
  if (anchor.head !== null) {
    const pinned = anchor.count >= 1 ? chain[anchor.count - 1] : undefined;
    if (pinned === undefined || pinned.id !== anchor.head || pinned.hash !== anchor.hash) {
      return { ok: false, why: "rollback", at: head.head };
    }
  }
  return { ok: true, head, etag: current.etag, chain };
}

export interface ReadEnrolmentsInput extends EnrolmentContext {
  anchor: EnrolmentAnchor;
}

function brokenSet(
  file: OperatorsFile,
  anchor: EnrolmentAnchor,
  why: EnrolmentBrokenReason,
  at: EnrolmentId | null,
): EnrolmentSet {
  // The anchor and its refusals are carried forward for the reason the decision ledger carries them forward: a run
  // that found the ledger broken must not hand the next run an empty anchor, and a body refused once must not
  // become valid by waiting.
  return {
    head: anchor.head,
    count: anchor.count,
    hash: anchor.hash,
    broken: { why, at },
    enrolled: [],
    revoked: [],
    state: new Resolution(file),
    refused: anchor.refused.flatMap((r) =>
      ENROLMENT_ID.test(r.id) && SHA256_HEX.test(r.body_hash)
        ? [{ id: r.id as EnrolmentId, why: r.why as EnrolmentRefusalReason, body_hash: r.body_hash }]
        : [],
    ),
  };
}

export async function readEnrolments(store: StateStore, input: ReadEnrolmentsInput): Promise<EnrolmentSet> {
  const load = await loadEnrolmentChain(store, input.anchor);
  if (!load.ok) return brokenSet(input.operators, input.anchor, load.why, load.at);
  // Without a signing hostname nothing here can be told apart from a forgery, and a refusal is remembered for good:
  // refusing every record would cancel every passkey the day someone nulled the hostname. The ledger is held
  // instead, as a broken one is — git's credentials stand, the run says why, and restoring the hostname restores
  // every key.
  if (input.rpId === undefined && load.chain.length > 0)
    return brokenSet(input.operators, input.anchor, "no_signing_hostname", null);
  return {
    head: load.head?.head ?? null,
    count: load.head?.count ?? 0,
    hash: load.head?.hash ?? null,
    broken: null,
    // A replay is refused for where it sits, not for what it says. Remembering its body hash would refuse the record
    // it copied on every later run, so one duplicate append would take a live passkey away.
    ...(await evaluateEnrolments(
      load.chain,
      input,
      new Set(input.anchor.refused.filter((r) => r.why !== "replay").map((r) => r.body_hash)),
    )),
  };
}

// The refusals no earlier run reported, newest first: what a self finding should name.
export function newEnrolmentRefusals(set: EnrolmentSet): EnrolmentRefusal[] {
  if (set.broken !== null) return [];
  return set.refused.filter((r) => r.why !== "refused_before").reverse();
}

// ---- the writer -----------------------------------------------------------------------------------------------------

export class EnrolmentConflictError extends Error {
  constructor() {
    super("the credential ledger moved twice while appending; nothing was recorded, try again");
    this.name = "EnrolmentConflictError";
  }
}

export interface EnrolmentEntry {
  body: EnrolmentBody;
  sig: EnrolmentSignatures;
  edge_identity?: EnrolmentRecord["edge_identity"];
}

// Appends one signed body: the record with If-None-Match, then the head with If-Match on the ETag read (or
// If-None-Match for the first), exactly as appendDecision does. A lost race retries once from a fresh head; the
// record it wrote first stays under the prefix as an orphan the reader never walks. The caller has already run
// refusalForEnrolment: this function does not decide whether a body is valid, only where it goes.
export async function appendEnrolment(
  store: StateStore,
  entry: EnrolmentEntry,
  newId: () => EnrolmentId,
  attempts = 2,
): Promise<EnrolmentRecord> {
  const bodyHash = enrolmentBodyHash(entry.body);
  for (let i = 0; i < attempts; i++) {
    const current = await store.getEnrolmentHead();
    const previous = current === null ? null : await store.getEnrolment(current.head.head);
    if (current !== null && previous === null)
      throw new Error("the credential head names a record that does not exist");
    const unhashed = {
      id: newId(),
      prev: current?.head.head ?? null,
      prev_hash: previous?.hash ?? null,
      body: entry.body,
      body_hash: bodyHash,
      sig: entry.sig,
      ...(entry.edge_identity === undefined ? {} : { edge_identity: entry.edge_identity }),
    };
    const record: EnrolmentRecord = { ...unhashed, hash: enrolmentRecordHash(unhashed) };
    await store.putEnrolment(record);
    const head: EnrolmentHead = { v: 1, head: record.id, hash: record.hash, count: (current?.head.count ?? 0) + 1 };
    try {
      await store.putEnrolmentHead(head, storedCondition(current?.etag ?? null));
      return record;
    } catch (e) {
      if (!isStateError(e, "STATE_PRECONDITION_FAILED")) throw e;
    }
  }
  throw new EnrolmentConflictError();
}

// The passkeys the older decision ledger counts for one person: what a resolved operators set lists for them. The
// console's door does not use this (roles come from the authority roster); the decision and run-request ledgers still
// verify their older records with it until they are frozen.
export function credentialsOf(email: string, operators: OperatorsFile): readonly OperatorCredential[] {
  return operators.operators.find((o) => o.email === email)?.credentials ?? [];
}
