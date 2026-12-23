// The derived enrolment challenge and the credential claims.
//
// Four kinds introduce keys: genesis and regenesis (`keeper.credentials`), `keeper.accept` (`credentials`) and
// `credential.add` (`credential`). Each new key is made by one creation ceremony, and the body claims what that
// ceremony made: a `CredentialClaim` naming the credential id, the algorithm, the public key and the AAGUID the key
// reported, with an optional label for people.
//
// The challenge. A key does not exist until its ceremony, so the body cannot hold its claim when the key is made.
// Every ceremony of a body therefore answers one challenge derived from the body with its claims taken out:
//
//   enrolChallenge(body) = sha256("wardensec.enrol.v2\n" ‖ canon(body with every CredentialClaim removed))
//
// "Removed" means the field that carries the claims is dropped, so the pre-body the signer or the bench renders
// before any key exists, and the finished body with one to three claims, give the same challenge. Every other field
// is inside it, so a creation touch is bound to one install, one keeper, one quorum table and one window. The domain
// line means the preimage starts with "wardensec.", never with "{", so no enrolment challenge can equal the
// assertion challenge of any body (bodyChallenge), and a creation touch can never be replayed as a signature.
//
// Claims carry no class. The kernel derives a key's class once, from the creation ceremony's flags and verified
// attestation; a claim that names a class, or any other field outside the closed list, is refused. RS256 (-257) joins
// ES256 (-7) and Ed25519 (-8), with a modulus of at least 2048 bits. Every claimed key must be exactly its algorithm's
// key in its one canonical SPKI spelling, so a key is never read under another algorithm and a fingerprint names one
// key.
//
// The input is attacker-controlled. Nothing here throws for any of it, and no result carries input text: a refusal
// is one word from ENROL_REFUSALS.
//
// This file imports only sibling kernel files, and takes createPublicKey and hashing from intrinsics.ts.

import { MAX_CREDENTIAL_ID_BYTES } from "./attest.js";
import { AUTHORITY_CTX, type AuthorityKind, isBase64Url } from "./body.js";
import { hasHiddenChar, tryCanon } from "./canon.js";
import { isKeeperAlg, KEEPER_ALGS } from "./cose-algs.js";
import { sha256 } from "./intrinsics.js";
import { decodeBase64url } from "./license.js";
import type { Ceremony } from "./record.js";
import type { Json } from "./strictjson.js";
import { bodyChallenge, keeperKeyFromSpki } from "./webauthn.js";

export const ENROL_CTX = "wardensec.enrol.v2";

// The algorithms a claim may name: ES256, Ed25519 and RS256.
export const CLAIM_ALGS = KEEPER_ALGS;
export type ClaimAlg = (typeof CLAIM_ALGS)[number];

// The kinds whose bodies introduce keys.
export const ENROLLING_KINDS = Object.freeze([
  "genesis",
  "regenesis",
  "keeper.accept",
  "credential.add",
] as const satisfies readonly AuthorityKind[]);
export type EnrollingKind = (typeof ENROLLING_KINDS)[number];

// One to three keys per keeper.
export const MAX_CLAIMS = 3;
export const MAX_LABEL_CHARS = 64;
// An RSA SPKI of 2048 bits is 294 bytes. The cap bounds the parse; it admits moduli to about 7,900 bits.
export const MAX_SPKI_BYTES = 1024;

// The closed list of a claim's fields. There is no class among them, and there must never be one.
export const CLAIM_FIELDS = Object.freeze(["credential_id", "alg", "spki", "aaguid", "label"] as const);
const REQUIRED_CLAIM_FIELDS: ReadonlySet<string> = new Set(["credential_id", "alg", "spki", "aaguid"]);
const CLAIM_FIELD_SET: ReadonlySet<string> = new Set(CLAIM_FIELDS);

// `credential_id` and `spki` are unpadded base64url; `aaguid` the lower-case 8-4-4-4-12 form.
export interface CredentialClaim {
  readonly credential_id: string;
  readonly alg: ClaimAlg;
  readonly spki: string;
  readonly aaguid: string;
  readonly label?: string;
}

export const ENROL_REFUSALS = Object.freeze([
  // The body's kind introduces no key.
  "not_enrolling_kind",
  // The field that must carry the claims is missing or of the wrong shape.
  "bad_claims",
  // Fewer than one or more than three claims.
  "claim_count",
  // One claim is not a CredentialClaim.
  "bad_claim",
  // Two claims name the same credential or the same key.
  "duplicate_claim",
] as const);
export type EnrolRefusal = (typeof ENROL_REFUSALS)[number];

export type ClaimsResult =
  | { readonly ok: true; readonly kind: EnrollingKind; readonly claims: readonly CredentialClaim[] }
  | { readonly ok: false; readonly reason: EnrolRefusal };

type JsonObject = { readonly [key: string]: Json };

const AAGUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isEnrollingKind(v: unknown): v is EnrollingKind {
  return v === "genesis" || v === "regenesis" || v === "keeper.accept" || v === "credential.add";
}

// ---------------------------------------------------------------------------------------------------------------
// Keys.

// Every claim algorithm is read by the reader an assertion uses (webauthn.ts readKeeperKey): one rule for each key, so
// a claim the fold counts is a key that can sign. For RS256 that is 2048 to MAX_RSA_BITS bits, e = 65537, one spelling.
function claimedKeyIsCanonical(alg: ClaimAlg, spki: Uint8Array): boolean {
  return keeperKeyFromSpki(alg, spki) !== null;
}

function isLabel(v: unknown): v is string {
  if (typeof v !== "string" || hasHiddenChar(v)) return false;
  let chars = 0;
  for (const _ of v) {
    chars += 1;
    if (chars > MAX_LABEL_CHARS) return false;
  }
  return chars >= 1;
}

// ---------------------------------------------------------------------------------------------------------------
// Claims.

// Reads one claim: an object holding exactly the claim's fields (label optional), each in shape, its key exactly
// the named algorithm's key. Returns it frozen and with no prototype, or null.
export function readCredentialClaim(v: Json | undefined): CredentialClaim | null {
  if (!isObject(v)) return null;
  const keys = Object.keys(v);
  for (const k of keys) if (!CLAIM_FIELD_SET.has(k)) return null;
  for (const k of REQUIRED_CLAIM_FIELDS) if (!Object.hasOwn(v, k)) return null;
  const { credential_id, alg, spki, aaguid, label } = v;
  if (!isBase64Url(credential_id)) return null;
  const id = decodeBase64url(credential_id);
  if (id === null || id.length < 1 || id.length > MAX_CREDENTIAL_ID_BYTES) return null;
  if (!isKeeperAlg(alg)) return null;
  if (!isBase64Url(spki)) return null;
  const spkiBytes = decodeBase64url(spki);
  if (spkiBytes === null || spkiBytes.length < 1 || spkiBytes.length > MAX_SPKI_BYTES) return null;
  if (!claimedKeyIsCanonical(alg, spkiBytes)) return null;
  if (typeof aaguid !== "string" || !AAGUID.test(aaguid)) return null;
  const out = Object.create(null) as { -readonly [K in keyof CredentialClaim]: CredentialClaim[K] };
  out.credential_id = credential_id;
  out.alg = alg;
  out.spki = spki;
  out.aaguid = aaguid;
  if (Object.hasOwn(v, "label")) {
    if (!isLabel(label)) return null;
    out.label = label;
  }
  return Object.freeze(out);
}

// Where each kind carries its claims: the object holding the field, and the field's name.
function claimSite(kind: EnrollingKind, body: JsonObject): { holder: JsonObject; field: string } | null {
  if (kind === "genesis" || kind === "regenesis") {
    const keeper = body.keeper;
    return isObject(keeper) ? { holder: keeper, field: "credentials" } : null;
  }
  return { holder: body, field: kind === "keeper.accept" ? "credentials" : "credential" };
}

// The claims a body introduces, in the order it lists them: one to three under `credentials` (genesis, regenesis,
// keeper.accept), or exactly one under `credential` (credential.add). No two may name the same credential id or the
// same key. The kind is read from the body itself.
export function readClaims(body: Json): ClaimsResult {
  const refuse = (reason: EnrolRefusal): ClaimsResult => Object.freeze({ ok: false, reason });
  if (!isObject(body)) return refuse("bad_claims");
  const kind = body.kind;
  if (!isEnrollingKind(kind)) return refuse("not_enrolling_kind");
  const site = claimSite(kind, body);
  if (site === null || !Object.hasOwn(site.holder, site.field)) return refuse("bad_claims");
  const raw = site.holder[site.field];
  let items: readonly Json[];
  if (kind === "credential.add") {
    items = [raw as Json];
  } else {
    if (!Array.isArray(raw)) return refuse("bad_claims");
    items = raw as readonly Json[];
    if (items.length < 1 || items.length > MAX_CLAIMS) return refuse("claim_count");
  }
  const claims: CredentialClaim[] = [];
  const ids = new Set<string>();
  const keys = new Set<string>();
  for (const item of items) {
    const c = readCredentialClaim(item);
    if (c === null) return refuse("bad_claim");
    if (ids.has(c.credential_id) || keys.has(c.spki)) return refuse("duplicate_claim");
    ids.add(c.credential_id);
    keys.add(c.spki);
    claims.push(c);
  }
  return Object.freeze({ ok: true, kind, claims: Object.freeze(claims) });
}

// ---------------------------------------------------------------------------------------------------------------
// The challenge.

// The body with the field that carries its claims dropped, or null when the body is not an authority body of an
// enrolling kind, or genesis or regenesis has no `keeper` object. The input is not changed.
function withoutClaims(body: Json): JsonObject | null {
  if (!isObject(body) || body.ctx !== AUTHORITY_CTX) return null;
  const kind = body.kind;
  if (!isEnrollingKind(kind)) return null;
  const site = claimSite(kind, body);
  if (site === null) return null;
  const drop = (o: JsonObject, field: string): JsonObject => {
    const copy: Record<string, Json> = Object.create(null);
    for (const k of Object.keys(o)) if (k !== field) copy[k] = o[k] as Json;
    return copy;
  };
  if (site.holder === body) return drop(body, site.field);
  const copy: Record<string, Json> = Object.create(null);
  for (const k of Object.keys(body)) copy[k] = k === "keeper" ? drop(site.holder, site.field) : (body[k] as Json);
  // Paired genesis signs the commitment. The terminal supplies its opening after the ceremony.
  const setup = copy.setup;
  if (kind === "genesis" && isObject(setup) && typeof setup.commitment === "string") {
    copy.setup = { commitment: setup.commitment };
  }
  return copy;
}

// The challenge every creation ceremony of this body answers, as unpadded base64url exactly as client data carries
// it back; null when the body cannot introduce a key (see withoutClaims) or is outside the canonical subset.
export function enrolChallenge(body: Json): string | null {
  const stripped = withoutClaims(body);
  if (stripped === null) return null;
  const c = tryCanon(stripped);
  if (!c.ok) return null;
  return bodyChallenge(`${ENROL_CTX}\n${c.text}`);
}

// ---------------------------------------------------------------------------------------------------------------
// Ceremonies and fingerprints.

export interface ClaimCeremony {
  readonly claim: CredentialClaim;
  readonly ceremony: Ceremony;
}

// Pairs each claim with its ceremony: exactly one ceremony per claim, in the same order, naming the same credential
// id. Whether each ceremony made the key it is paired with is the attestation check's question.
export function pairCeremonies(
  claims: readonly CredentialClaim[],
  ceremonies: readonly Ceremony[] | undefined,
): readonly ClaimCeremony[] | "ceremony_mismatch" {
  if (ceremonies === undefined || claims.length < 1 || ceremonies.length !== claims.length) {
    return "ceremony_mismatch";
  }
  const out: ClaimCeremony[] = [];
  for (let i = 0; i < claims.length; i += 1) {
    const claim = claims[i] as CredentialClaim;
    const ceremony = ceremonies[i] as Ceremony;
    if (ceremony.credential_id !== claim.credential_id) return "ceremony_mismatch";
    out.push(Object.freeze({ claim, ceremony }));
  }
  return Object.freeze(out);
}

const HEX = "0123456789abcdef";

// The key's fingerprint as people compare it (keeper.confirm's `spki_sha256`, the bench's printout): lower-case hex
// sha256 of the claimed SPKI bytes. The claim must have been read by readCredentialClaim.
export function claimFingerprint(claim: CredentialClaim): string {
  const spki = decodeBase64url(claim.spki);
  if (spki === null) throw new TypeError("claimFingerprint needs a claim read by readCredentialClaim");
  let out = "";
  for (const b of sha256(spki)) out += HEX.charAt(b >> 4) + HEX.charAt(b & 15);
  return out;
}
