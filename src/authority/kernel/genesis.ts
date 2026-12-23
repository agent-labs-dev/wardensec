// Genesis.
//
// Position 0 founds an install. Every folder verifies it on every fold, before anything else is walked:
//   - the body is exactly GenesisBody: the revealed setup code; the install facts (signing relying party and origin,
//     console origin, authority bucket, the release with its sequence number, the keeper-parameter snapshot and the
//     accepted gaps); the founder and one to three credentials; people; configured quorums; the recovery lock and
//     an optional signed recovery commitment; the notice hold; an optional license; the baseline. There is no
//     `notify` field: the alarm-mail addresses `AlertEmail` and `NoticeEmail` are keeper parameters in
//     `install.params` (ALARM_MAIL_PARAMS), and every other address is a sealed `witness.channels` entry.
//   - the setup code hashes, under its own domain, to the genesis commitment the reader took from the hub role's tag;
//   - `hub_account_id` is the account STS names for the reader, when it asked;
//   - `install.authority_bucket` is the bucket the reader listed, and `generation` its g<NN>;
//   - position 0 has one version and no delete marker (walk.ts lists tampering; the fold passes it here).
// A genesis that does not verify degrades the fold (`AUTHORITY_GENESIS_MISMATCH`). The founder's credentials are
// enrolled by keepers.ts `foundRoster`, which the fold calls after this check.
//
// genesis takes one to three credentials (keepers.ts) and proposes no quorum table: the configured
// quorums it signs are those of its census of one, so every value is 1 (a higher value is a table the wizard would
// have proposed, and `quorum.set` refuses a value above the census the same way). Two optional fields:
//   - `witness`: the Witness in the hub account, deployed before genesis; position 0 binds it with no `witness.bind`.
//     A Witness in another account is never carried: its holder sets `GenesisHash` and the first keeper signs
//     `witness.bind`, and what genesis carries that needs the Witness waits for that Witness's checkpoint naming this
//     genesis (witness.ts `genesisWitness`), so a separate holder keeps genesis a two-person act.
//   - `clusters`: `cluster.enrol` bodies for readers whose keys exist before genesis (cluster.enrol).
// `witness_required` is gone: no genesis or signing field carries it.
//
// genesis also carries the install-day choices (channels, assurance rows, Defend with its settings, egress hosts, the
// model choice, one co-founder's invite), read by genesiscarry.ts.
//
// a new generation's genesis may carry the old generation's effective policy by its head hash, `carry: {generation,
// head_sha256}` (generation.ts); the fold verifies it against the old bucket.
//
// The input is attacker-controlled. Nothing here throws for any body, and a refusal is one word from
// GENESIS_REFUSALS. This file imports only sibling kernel files.

import { type BodyHeader, HEADER_FIELDS, KEEPER_ID, readBody } from "./body.js";
import { canon, hasHiddenChar } from "./canon.js";
import { type GenerationCarry, readGenerationCarry } from "./generation.js";
import { type GenesisDeployment, readGenesisDeployment } from "./genesis-deployment.js";
import {
  CARRY_FIELDS,
  type CarriedDefend,
  type CarriedInvite,
  type CarriedModel,
  type Channel,
  readCarry,
} from "./genesiscarry.js";
import { sha256, utf8 } from "./intrinsics.js";
import { EMPTY_VALUE_SHA256, OWNER_PARAMS } from "./kinds/install-params.js";
import { decodeBase64url } from "./license.js";
import type { PolicyChange } from "./policykeys.js";
import { CONFIGURED_CLASSES, type ConfiguredQuorums } from "./quorum.js";
import { companionKey } from "./record.js";
import type { Json } from "./strictjson.js";
import { NO_FOLD_RULES, readFoldRules } from "./trust.js";
import { keeperKeyFromSpki } from "./webauthn.js";
import { readWitnessBinding, type WitnessBinding } from "./witness.js";

/** The domain the setup code is hashed under: sha256("wardensec.genesis.v1\0" ‖ code). */
export const GENESIS_DOMAIN = "wardensec.genesis.v1\u0000";
/** Unpadded base32. A 32-byte v2 code has only one data bit in the final character. */
export const SETUP_CODE = /^(?:[A-Z2-7]{24}|v2_[A-Z2-7]{51}[AQ])$/;
export const MAX_PEOPLE = 200;
export const MAX_PARAMS = 200;
export const MAX_GAPS = 64;
export const MAX_QUORUM = 16;
export const RECOVERY_LOCK_DAYS = Object.freeze({ min: 7, max: 30 });
export const BASELINE = "defaults-v1";
/** Genesis founds one keeper, so the configured quorums it signs are those of a census of one. */
export const GENESIS_CENSUS = 1;
export const MAX_GENESIS_CLUSTERS = 32;
export const CLUSTER_MAX_AGE_MINUTES = Object.freeze({ min: 60, max: 2_880 });
export const MAX_FIELD_POLICIES = 16;

export const GENESIS_REFUSALS = Object.freeze([
  "not_genesis",
  "bad_genesis",
  "commitment_mismatch",
  "foreign_sts_account",
  "foreign_bucket",
  "wrong_generation",
  "genesis_tampered",
  // The first keeper's confirmation channel is not the owner address the launcher bound into the commitment.
  "genesis_confirm_mismatch",
  // A genesis snapshot that signs the owner address empty: no record could then restore its subscription by a wait.
  "param_owner_required",
  // The snapshot's sealed hub GenesisCommitment is not this genesis's own commitment.
  "seal_commitment_mismatch",
] as const);
export type GenesisRefusal = (typeof GENESIS_REFUSALS)[number];
/** The refusals of a well-formed body's own contents, which the fold names on position 0 itself. */
export const BODY_WORDS = ["genesis_confirm_mismatch", "param_owner_required", "seal_commitment_mismatch"] as const;
type BodyRefusal = (typeof BODY_WORDS)[number];

/** What the reader took from the hub role's tags: each a lower-case sha256 hex, null when absent, or "unread". */
export interface Commitments {
  readonly genesis: string | null | "unread";
  readonly recovery: string | null | "unread";
  /**
   * The A17 readback record (genesiscarry.ts `A17_READBACK_TAG`), written after the founder's terminal yes; absent or
   * null when there is none. Only a value equal to `a17ReadbackRecord(genesis hash)` makes genesis's Defend effective.
   */
  readonly a17_readback?: string | null | "unread";
}

/** The bucket the reader listed: its name and the generation its `-g<NN>` suffix names. */
export interface BucketFacts {
  readonly name: string;
  readonly generation: number;
}

export interface ReleaseFacts {
  readonly version: string;
  readonly release_sha256: string;
  readonly kernel_sha256: string;
  readonly seq: number;
  /** The fold rules the founding release declared (trust.ts); empty when genesis carries none. */
  readonly fold_rules: readonly string[];
}

/**
 * One entry of genesis's parameter snapshot. Setup snapshots every parameter of every Warden stack it created,
 * keeper and derived alike, so the keeper's signature covers the values the gate carries forward after genesis.
 * `shown` is the clear value where the snapshot carries one, "" where it does not; a non-empty `shown` must hash to
 * `value_sha256`, or the body is refused (the warrant shows the clear form, the signature covers the hash).
 */
export interface InstallParam {
  readonly stack: string;
  readonly name: string;
  readonly value_sha256: string;
  readonly shown: string;
}

/** A snapshot value as CloudFormation takes one: at most 4,096 characters (was 200 before derived values). */
export const MAX_SHOWN = 4096;

export interface Person {
  readonly email_hmac: string;
  readonly display: string;
  readonly role: "viewer";
}

/**
 * The hub's install facts: read by the gate at A13 and signed here, so the organisation hand-off derives every hub
 * value from signed facts. The account is the header's, the cluster an EKS cluster in that account and home region,
 * and the install id the one the authority bucket is named with.
 */
export interface HubFacts {
  readonly account_id: string;
  readonly home_region: string;
  /** Explicitly null on ECS. A missing hub means the hosting facts are unknown. */
  readonly cluster_arn: string | null;
  readonly install_id: string;
}

export type ScopeInstall = Pick<GenesisFacts, "params"> & Partial<Pick<GenesisFacts, "hub">>;

/** The same signed install facts govern drafting and replay, including older snapshots without a hub block. */
export function installScope(g: ScopeInstall | null, account: string | null, holds: null | readonly string[]) {
  const param = (name: string) => g?.params?.find((p) => p.stack === "hub" && p.name === name)?.shown || null;
  const home_region = g?.hub?.home_region ?? param("HomeRegion");
  const on_ecs = g?.hub ? g.hub.cluster_arn === null : param("Hosting") === "ecs";
  const name = param("ClusterName");
  const own =
    home_region && account && name && CLUSTER_NAME.test(name)
      ? `arn:aws:eks:${home_region}:${account}:cluster/${name}`
      : null;
  return {
    hub_account_id: account,
    home_region,
    on_ecs,
    own_cluster_arn: on_ecs ? null : (g?.hub?.cluster_arn ?? own),
    held_accounts: holds,
    held_clusters: holds,
  };
}

export interface GenesisFacts {
  readonly companion?: CompanionPolicy;
  readonly signing_rp_id: string;
  readonly signing_origin: string;
  readonly console_origin: string;
  readonly authority_bucket: string;
  readonly release: ReleaseFacts;
  /** The hub's install facts, or null on a genesis founded without them. */
  readonly hub: HubFacts | null;
  readonly params: readonly InstallParam[];
  readonly accepted_gaps: readonly string[];
  readonly people: readonly Person[];
  readonly quorums: ConfiguredQuorums;
  readonly recovery_lock_days: number;
  /**
   * The signed recovery commitment (sha256 of a recovery code under RECOVERY_DOMAIN), or null when genesis signed
   * none. A regenesis claim is judged against the signed commitment at its position on every fold (regenesis.ts).
   */
  readonly recovery_commitment: string | null;
  readonly notice_hold: boolean;
  readonly license: string | null;
  /** The Witness in the hub account genesis binds at position 0, or null when genesis carries none. */
  readonly witness: WitnessBinding | null;
  /** The readers genesis enrols (`cluster.enrol` bodies), in signed order. */
  readonly clusters: readonly ClusterEnrol[];
  /** The full `witness.channels` set genesis seals, or null when it carries none (genesiscarry.ts). */
  readonly channels: readonly Channel[] | null;
  /** `assurance.*` policy changes, effective at position 0 once the fold judged each against its row. */
  readonly assurance: readonly PolicyChange[];
  /** "Turn on Defend now": effective once the A17 readback is recorded or a Witness read genesis back (fold.ts). */
  readonly defend: CarriedDefend | null;
  readonly defend_deployment?: GenesisDeployment;
  readonly egress: readonly string[];
  readonly model: CarriedModel | null;
  /** One co-founder, invited at position 0. */
  readonly invite: CarriedInvite | null;
  /** A new generation's carry of the old effective policy by its head hash (generation.ts), or null. */
  readonly carry: GenerationCarry | null;
  /**
   * The owner address's channel fingerprint the launcher bound into the commitment, or null for a genesis whose
   * commitment binds the setup code alone (built before the owner address existed).
   */
  readonly owner_fp: string | null;
  /**
   * The first keeper's confirmation channel `owner_fp` names: an e-mail notice channel whose id comes from the setup
   * code (`ownerChannel`). Null without an owner address. It is the effective channel set while genesis carries none
   * (`genesisChannels`), so the owner address is a sealed channel like any other, opened only from the gate's store.
   */
  readonly owner_channel?: Channel | null;
  /**
   * Every carried `policy.change`, in signed order: the `policy` field, or for a genesis built before it, the
   * `assurance` field. Each is judged by its row at position 0 (fold.ts).
   */
  readonly policy: readonly PolicyChange[];
  /** sha256 of the setup code under GENESIS_DOMAIN, or with the owner fingerprint under OWNER_DOMAIN. */
  readonly commitment: string;
}

/** A `cluster.enrol` body: the trusted key and role of one cluster's reader. */
export interface ClusterEnrol {
  readonly account: string;
  readonly region: string;
  readonly name: string;
  readonly arn: string;
  /** The kube-system namespace UID. */
  readonly uid: string;
  readonly role_arn: string;
  readonly sign_key_arn: string;
  /** DER SubjectPublicKeyInfo of the reader's P-256 signing key, base64url. */
  readonly spki: string;
  readonly mac_key_arn: string;
  readonly max_age_minutes: number;
  /** sha256 of each field policy the hub accepts from this reader. */
  readonly field_policy_accept: readonly string[];
}

export type ReadGenesisResult =
  | { readonly ok: true; readonly header: BodyHeader; readonly facts: GenesisFacts }
  | {
      readonly ok: false;
      readonly reason: "not_genesis" | "bad_genesis" | BodyRefusal;
    };

type JsonObject = { readonly [key: string]: Json };

const HEX = "0123456789abcdef";
const SHA256_HEX = /^[0-9a-f]{64}$/;
const RP_ID = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,6}(-[a-z0-9.]{1,32})?$/;
const IDENT = /^[A-Za-z][A-Za-z0-9-]{0,127}$/;
const GAP = /^[A-Z][A-Z0-9_]{1,63}$/;
const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const GENESIS_FIELDS = [
  "setup",
  "install",
  "keeper",
  "people",
  "quorum",
  "recovery",
  "signing",
  "license",
  "baseline",
] as const;
const OPTIONAL_FIELDS: ReadonlySet<string> = new Set([
  "witness",
  "clusters",
  "carry",
  "defend_deployment",
  ...CARRY_FIELDS,
]);
const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const CLUSTER_NAME = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const UID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ROLE_PATH = /^(\/[A-Za-z0-9+=,.@_-]{1,64})*\/[A-Za-z0-9+=,.@_-]{1,64}$/;
const CLUSTER_FIELDS = [
  "account",
  "region",
  "name",
  "arn",
  "uid",
  "role_arn",
  "sign_key_arn",
  "spki",
  "mac_key_arn",
  "max_age_minutes",
  "field_policy_accept",
] as const;
const HEADER: ReadonlySet<string> = new Set(HEADER_FIELDS);

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function exactly(o: JsonObject, fields: readonly string[]): boolean {
  const keys = Object.keys(o);
  return keys.length === fields.length && fields.every((f) => Object.hasOwn(o, f));
}

function isText(v: unknown, max: number): v is string {
  if (typeof v !== "string" || hasHiddenChar(v)) return false;
  let chars = 0;
  for (const _ of v) {
    chars += 1;
    if (chars > max) return false;
  }
  return chars >= 1;
}

function isInt(v: unknown, lo: number, hi: number): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= lo && v <= hi;
}

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += HEX.charAt(b >> 4) + HEX.charAt(b & 15);
  return out;
}

export interface CompanionPolicy {
  readonly from_epoch: number;
  readonly keys: Readonly<Record<string, string>>;
}

export function readCompanion(value: Json | undefined): CompanionPolicy | null {
  if (
    !isObject(value) ||
    !exactly(value, ["from_epoch", "keys"]) ||
    !isInt(value.from_epoch, 1, Number.MAX_SAFE_INTEGER) ||
    !isObject(value.keys)
  )
    return null;
  const pins = Object.entries(value.keys);
  if (!pins.length || pins.length > MAX_QUORUM || new Set(Object.values(value.keys)).size !== pins.length) return null;
  for (const [keeper, key] of pins) if (!KEEPER_ID.test(keeper) || !companionKey(key)) return null;
  return Object.freeze({ from_epoch: value.from_epoch, keys: value.keys as Readonly<Record<string, string>> });
}

// The external founding commitment pins the adoption epoch and every key. Removing the policy
// or substituting another key must invalidate position zero even with an unattested passkey.
export function companionCommitment(base: string, policy: CompanionPolicy): string {
  return hexOf(sha256(utf8(`wardensec.companion.v1\0${base}\0${canon(policy)}`)));
}

/** The commitment a code makes under a domain, or null when the code is not a setup code. */
export function codeCommitment(domain: string, code: unknown): string | null {
  if (typeof code !== "string" || !SETUP_CODE.test(code)) return null;
  return hexOf(sha256(utf8(`${domain}${code}`)));
}

export function setupCommitment(code: unknown): string | null {
  return codeCommitment(GENESIS_DOMAIN, code);
}

// ---------------------------------------------------------------------------------------------------------------
// The owner address.
//
// The launcher, with the installer's credentials, knows the address typed at setup. It binds that address into the
// commitment the hub role carries: sha256("wardensec.genesis.v2\0" ‖ code ‖ "\0" ‖ owner_fp), where owner_fp is the
// channel fingerprint of the first keeper's confirmation channel, with a channel id and nonce both derived from the
// setup code. Whoever holds the words and types the same address at onboarding computes the same fingerprint, so the
// page needs nothing from the launcher but the words; a page that names another address for the first keeper fails the
// commitment or this check, never silently.

/** The domain a commitment that binds the owner address is hashed under. */
export const OWNER_DOMAIN = "wardensec.genesis.v2\u0000";
/** The channel fingerprint's domain. */
export const CHANNEL_DOMAIN = "wardensec.channel.v1\u0000";
const OWNER_CHANNEL_DOMAIN = "wardensec.owner-channel.v1\u0000";
const ADDRESS =
  /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** An e-mail address as both ends fingerprint it: trimmed, lower-case, one plain address; null otherwise. */
export function normaliseAddress(address: unknown): string | null {
  if (typeof address !== "string") return null;
  const a = address.trim().toLowerCase();
  return a.length <= 254 && ADDRESS.test(a) ? a : null;
}

/** `fp = sha256(CHANNEL_DOMAIN ‖ channel_id ‖ "\0" ‖ nonce ‖ "\0" ‖ address)`, lower-case hex. */
export function channelFingerprint(channelId: string, nonce: string, address: string): string {
  return hexOf(sha256(utf8(`${CHANNEL_DOMAIN}${channelId}\u0000${nonce}\u0000${address}`)));
}

/** The first keeper's confirmation channel id and its 16-byte nonce (hex), derived from the setup code. */
export function ownerChannel(code: unknown): { readonly channel_id: string; readonly nonce: string } | null {
  if (typeof code !== "string" || !SETUP_CODE.test(code)) return null;
  const h = hexOf(sha256(utf8(`${OWNER_CHANNEL_DOMAIN}${code}`)));
  return Object.freeze({ channel_id: `C-${h.slice(0, 8)}`, nonce: h.slice(8, 40) });
}

/** The owner address's fingerprint for a setup code, or null when either is malformed. */
export function ownerFingerprint(code: unknown, address: unknown): string | null {
  const ch = ownerChannel(code);
  const a = normaliseAddress(address);
  return ch === null || a === null ? null : channelFingerprint(ch.channel_id, ch.nonce, a);
}

function ownerNotice(code: unknown, ownerFp: unknown, founder: string | null): Channel | null {
  const ch = ownerChannel(code);
  if (ch === null || founder === null || typeof ownerFp !== "string" || !SHA256_HEX.test(ownerFp)) return null;
  return Object.freeze({
    channel_id: ch.channel_id,
    role: "notice" as const,
    kind: "email" as const,
    fp: ownerFp,
    format: null,
    events: null,
    keeper_id: founder,
  });
}

/**
 * The channel set position 0 makes effective: the one genesis carries, else the first keeper's owner channel alone,
 * else none. Every folder reads it the same way (fold.ts), so the gate subscribes and the Witness checks one set.
 */
export function genesisChannels(facts: Pick<GenesisFacts, "channels" | "owner_channel">): readonly Channel[] | null {
  if (facts.channels !== null) return facts.channels;
  const owner = facts.owner_channel ?? null;
  return owner === null ? null : Object.freeze([owner]);
}

/** The commitment that binds the setup code and the owner fingerprint, or null when either is malformed. */
export function ownerCommitment(code: unknown, ownerFp: unknown): string | null {
  if (typeof code !== "string" || !SETUP_CODE.test(code)) return null;
  if (typeof ownerFp !== "string" || !SHA256_HEX.test(ownerFp)) return null;
  return hexOf(sha256(utf8(`${OWNER_DOMAIN}${code}\u0000${ownerFp}`)));
}

/** An origin the signer serves from: `https://` and a host name, nothing after. */
function isOrigin(v: unknown): v is string {
  if (typeof v !== "string" || !v.startsWith("https://")) return false;
  const host = v.slice("https://".length);
  return host.length <= 253 && RP_ID.test(host);
}

/** The quorum object a genesis or a `quorum.set` carries, or null. */
export function readQuorums(v: Json | undefined): ConfiguredQuorums | null {
  if (!isObject(v) || !exactly(v, CONFIGURED_CLASSES)) return null;
  const out: Record<string, number> = {};
  for (const c of CONFIGURED_CLASSES) {
    const n = v[c];
    if (!isInt(n, 1, MAX_QUORUM)) return null;
    out[c] = n;
  }
  return Object.freeze(out) as ConfiguredQuorums;
}

function readRelease(v: Json | undefined): ReleaseFacts | null {
  // `fold_rules` is optional: a genesis founded before it carries none and declares no rule.
  const declared = isObject(v) && Object.hasOwn(v, "fold_rules");
  const fields = declared
    ? ["version", "release_sha256", "kernel_sha256", "seq", "fold_rules"]
    : ["version", "release_sha256", "kernel_sha256", "seq"];
  if (!isObject(v) || !exactly(v, fields)) return null;
  const { version, release_sha256, kernel_sha256, seq } = v;
  if (typeof version !== "string" || !VERSION.test(version)) return null;
  if (typeof release_sha256 !== "string" || !SHA256_HEX.test(release_sha256)) return null;
  if (typeof kernel_sha256 !== "string" || !SHA256_HEX.test(kernel_sha256)) return null;
  if (!isInt(seq, 1, Number.MAX_SAFE_INTEGER)) return null;
  const fold_rules = declared ? readFoldRules(v.fold_rules) : NO_FOLD_RULES;
  if (fold_rules === null) return null;
  return Object.freeze({ version, release_sha256, kernel_sha256, seq, fold_rules });
}

const INSTALL_ID = /^[a-z2-7]{8}$/;
const HUB_FIELDS = ["account_id", "home_region", "cluster_arn", "install_id"] as const;

/** `install.hub`, bound to the header's account and the authority bucket's name, or null. */
function readHub(v: Json | undefined, account: string, bucket: string): HubFacts | null {
  if (!isObject(v) || !exactly(v, HUB_FIELDS)) return null;
  const { account_id, home_region, cluster_arn, install_id } = v;
  if (typeof account_id !== "string" || account_id !== account || !ACCOUNT.test(account_id)) return null;
  if (typeof home_region !== "string" || !REGION.test(home_region)) return null;
  if (typeof install_id !== "string" || !INSTALL_ID.test(install_id)) return null;
  if (!bucket.startsWith(`wardensec-authority-${account_id}-${install_id}-g`)) return null;
  if (cluster_arn === null) return Object.freeze({ account_id, home_region, cluster_arn, install_id });
  if (typeof cluster_arn !== "string") return null;
  const prefix = `arn:aws:eks:${home_region}:${account_id}:cluster/`;
  if (!cluster_arn.startsWith(prefix) || !CLUSTER_NAME.test(cluster_arn.slice(prefix.length))) return null;
  return Object.freeze({ account_id, home_region, cluster_arn, install_id });
}

function readParams(v: Json | undefined): readonly InstallParam[] | null {
  if (!Array.isArray(v) || v.length > MAX_PARAMS) return null;
  const out: InstallParam[] = [];
  const seen = new Set<string>();
  for (const p of v as readonly Json[]) {
    if (!isObject(p) || !exactly(p, ["stack", "name", "value_sha256", "shown"])) return null;
    const { stack, name, value_sha256, shown } = p;
    if (typeof stack !== "string" || !IDENT.test(stack) || typeof name !== "string" || !IDENT.test(name)) return null;
    // `shown` may be "": an empty value's clear form, or a value the snapshot does not show (the hash tells which).
    if (typeof value_sha256 !== "string" || !SHA256_HEX.test(value_sha256)) return null;
    // A clear form is signed only where it is the value: the warrant shows it, the hash is what the signature covers.
    if (shown !== "" && (!isText(shown, MAX_SHOWN) || hexOf(sha256(utf8(shown))) !== value_sha256)) return null;
    const id = `${stack}\n${name}`;
    if (seen.has(id)) return null;
    seen.add(id);
    out.push(Object.freeze({ stack, name, value_sha256, shown }));
  }
  return Object.freeze(out);
}

function readGaps(v: Json | undefined): readonly string[] | null {
  if (!Array.isArray(v) || v.length > MAX_GAPS) return null;
  const out: string[] = [];
  for (const g of v as readonly Json[]) {
    if (typeof g !== "string" || !GAP.test(g) || out.includes(g)) return null;
    out.push(g);
  }
  return Object.freeze(out);
}

function readPeople(v: Json | undefined): readonly Person[] | null {
  if (!Array.isArray(v) || v.length > MAX_PEOPLE) return null;
  const out: Person[] = [];
  const seen = new Set<string>();
  for (const p of v as readonly Json[]) {
    if (!isObject(p) || !exactly(p, ["email_hmac", "display", "role"])) return null;
    const { email_hmac, display, role } = p;
    if (typeof email_hmac !== "string" || !SHA256_HEX.test(email_hmac) || seen.has(email_hmac)) return null;
    if (!isText(display, 64) || role !== "viewer") return null;
    seen.add(email_hmac);
    out.push(Object.freeze({ email_hmac, display, role }));
  }
  return Object.freeze(out);
}

/**
 * The alarm-mail addresses: keeper parameters of the hub stack, signed at genesis in `install.params` and
 * changed only by an `install.params` record of class `access`. `AlertEmail` subscribes the pager topic and
 * `NoticeEmail` the notice topic; both are alarm mail. Every other address is a sealed `witness.channels` entry, so
 * genesis carries no notification block.
 */
export const ALARM_MAIL_PARAMS = Object.freeze([
  Object.freeze({ stack: "hub", name: "AlertEmail" }),
  Object.freeze({ stack: "hub", name: "NoticeEmail" }),
] as const);

export interface AlarmMailParams {
  readonly AlertEmail: InstallParam | null;
  readonly NoticeEmail: InstallParam | null;
}

/** The two alarm-mail parameters from a genesis snapshot, null where it signs none. Same names on another stack do
 * not count. */
export function alarmMailParams(facts: Pick<GenesisFacts, "params">): AlarmMailParams {
  const find = (name: string) => facts.params.find((p) => p.stack === "hub" && p.name === name) ?? null;
  return Object.freeze({ AlertEmail: find("AlertEmail"), NoticeEmail: find("NoticeEmail") });
}

/** A KMS key ARN in the cluster's own account and region: `arn:aws:kms:<region>:<account>:key/<uuid>`. */
function isKeyArn(v: unknown, region: string, account: string): v is string {
  const prefix = `arn:aws:kms:${region}:${account}:key/`;
  return typeof v === "string" && v.startsWith(prefix) && UID.test(v.slice(prefix.length));
}

/**
 * A `cluster.enrol` body's fields, or null. The ARNs must name the cluster's own account, region and name, so one
 * field cannot point the hub at another cluster's reader.
 */
export function readClusterEnrol(v: Json | undefined): ClusterEnrol | null {
  if (!isObject(v) || !exactly(v, CLUSTER_FIELDS)) return null;
  const { account, region, name, arn, uid, role_arn, sign_key_arn, spki, mac_key_arn, max_age_minutes } = v;
  if (typeof account !== "string" || !ACCOUNT.test(account)) return null;
  if (typeof region !== "string" || region.length > 32 || !REGION.test(region)) return null;
  if (typeof name !== "string" || !CLUSTER_NAME.test(name)) return null;
  if (arn !== `arn:aws:eks:${region}:${account}:cluster/${name}`) return null;
  if (typeof uid !== "string" || !UID.test(uid)) return null;
  const rolePrefix = `arn:aws:iam::${account}:role`;
  if (typeof role_arn !== "string" || role_arn.length > 2048 || !role_arn.startsWith(rolePrefix)) return null;
  if (!ROLE_PATH.test(role_arn.slice(rolePrefix.length))) return null;
  if (!isKeyArn(sign_key_arn, region, account) || !isKeyArn(mac_key_arn, region, account)) return null;
  if (sign_key_arn === mac_key_arn) return null;
  const der = typeof spki === "string" ? decodeBase64url(spki) : null;
  if (der === null || keeperKeyFromSpki(-7, der) === null) return null;
  if (!isInt(max_age_minutes, CLUSTER_MAX_AGE_MINUTES.min, CLUSTER_MAX_AGE_MINUTES.max)) return null;
  const accept = v.field_policy_accept;
  if (!Array.isArray(accept) || accept.length < 1 || accept.length > MAX_FIELD_POLICIES) return null;
  const policies: string[] = [];
  for (const p of accept as readonly Json[]) {
    if (typeof p !== "string" || !SHA256_HEX.test(p) || policies.includes(p)) return null;
    policies.push(p);
  }
  return Object.freeze({
    account,
    region,
    name,
    arn,
    uid,
    role_arn,
    sign_key_arn,
    spki: spki as string,
    mac_key_arn,
    max_age_minutes,
    field_policy_accept: Object.freeze(policies),
  });
}

function readClusters(v: Json | undefined): readonly ClusterEnrol[] | null {
  if (v === undefined) return Object.freeze([]);
  if (!Array.isArray(v) || v.length < 1 || v.length > MAX_GENESIS_CLUSTERS) return null;
  const out: ClusterEnrol[] = [];
  for (const c of v as readonly Json[]) {
    const read = readClusterEnrol(c);
    if (read === null) return null;
    if (out.some((o) => o.arn === read.arn || o.uid === read.uid || o.spki === read.spki)) return null;
    out.push(read);
  }
  return Object.freeze(out);
}

/** Reads a genesis body's own fields in shape. The founder and credentials are keepers.ts's to read. */
export function readGenesis(bodyC14n: string): ReadGenesisResult {
  const r = readBody(bodyC14n);
  if (!r.ok || r.header.kind !== "genesis") return { ok: false, reason: "not_genesis" };
  const { header, body } = r;
  const bad = { ok: false, reason: "bad_genesis" } as const;
  if (header.link !== null || header.epoch !== 1 || header.epoch_root !== null) return bad;
  let own = 0;
  for (const k of Object.keys(body)) if (!HEADER.has(k) && !OPTIONAL_FIELDS.has(k)) own += 1;
  if (own !== GENESIS_FIELDS.length || !GENESIS_FIELDS.every((f) => Object.hasOwn(body, f))) return bad;
  const { setup, install, quorum, recovery, signing, license, baseline, people } = body;
  if (!isObject(setup)) return bad;
  const paired = exactly(setup, ["code", "owner_fp", "commitment", "confirmed"]);
  if (!paired && !exactly(setup, ["code"]) && !exactly(setup, ["code", "owner_fp"])) return bad;
  const ownerFp = Object.hasOwn(setup, "owner_fp") ? setup.owner_fp : null;
  if (!isObject(signing) || typeof signing.notice_hold !== "boolean") return bad;
  const hybrid = Object.hasOwn(signing, "ml_dsa_87_v1");
  if (!exactly(signing, hybrid ? ["notice_hold", "ml_dsa_87_v1"] : ["notice_hold"])) return bad;
  const companion = readCompanion(signing.ml_dsa_87_v1);
  if (hybrid && (!companion || !Object.hasOwn(companion.keys, header.actor))) return bad;
  const base = ownerFp === null ? setupCommitment(setup.code) : ownerCommitment(setup.code, ownerFp);
  const commitment = base && companion ? companionCommitment(base, companion) : base;
  if (
    commitment === null ||
    (paired &&
      (ownerFp === null ||
        setup.commitment !== commitment ||
        typeof setup.confirmed !== "string" ||
        !SHA256_HEX.test(setup.confirmed)))
  )
    return bad;
  const installFields = [
    "signing_rp_id",
    "signing_origin",
    "console_origin",
    "authority_bucket",
    "release",
    "params",
    "accepted_gaps",
  ];
  // `hub` is optional: a genesis founded before it carries none.
  const hasHub = isObject(install) && Object.hasOwn(install, "hub");
  if (!isObject(install) || !exactly(install, hasHub ? [...installFields, "hub"] : installFields)) return bad;
  const { signing_rp_id, signing_origin, console_origin, authority_bucket } = install;
  if (typeof signing_rp_id !== "string" || signing_rp_id.length > 253 || !RP_ID.test(signing_rp_id)) return bad;
  if (signing_origin !== `https://${signing_rp_id}` || !isOrigin(console_origin)) return bad;
  if (typeof authority_bucket !== "string" || !BUCKET.test(authority_bucket)) return bad;
  const release = readRelease(install.release);
  const hub = hasHub ? readHub(install.hub, header.hub_account_id, authority_bucket) : null;
  if (hasHub && hub === null) return bad;
  const params = readParams(install.params);
  const gaps = readGaps(install.accepted_gaps);
  const quorums = readQuorums(quorum);
  const ppl = readPeople(people);
  if (release === null || params === null || gaps === null || quorums === null || ppl === null) return bad;
  if (params.some((p) => OWNER_PARAMS.includes(p.name) && p.value_sha256 === EMPTY_VALUE_SHA256)) {
    return { ok: false, reason: "param_owner_required" };
  }
  const sh = params.find((p) => p.stack === "hub" && p.name === "GenesisCommitment")?.value_sha256 ?? null;
  if (sh !== null && sh !== hexOf(sha256(utf8(commitment)))) return { ok: false, reason: "seal_commitment_mismatch" };
  // No proposed quorum table: a value above the census of one is refused, as `quorum.set` refuses it.
  if (CONFIGURED_CLASSES.some((c) => quorums[c] > GENESIS_CENSUS)) return bad;
  const witness = Object.hasOwn(body, "witness") ? readWitnessBinding(body.witness) : null;
  if (Object.hasOwn(body, "witness") && (witness === null || witness.account_id !== header.hub_account_id)) return bad;
  const clusters = readClusters(body.clusters);
  if (clusters === null) return bad;
  const founder = isObject(body.keeper) && typeof body.keeper.keeper_id === "string" ? body.keeper.keeper_id : null;
  const carry = readCarry(body, founder);
  if (carry === null) return bad;
  const deployment = Object.hasOwn(body, "defend_deployment") ? readGenesisDeployment(body.defend_deployment) : null;
  if (Object.hasOwn(body, "defend_deployment") && (!paired || carry.defend === null || deployment === null)) return bad;
  if (paired && carry.defend !== null && deployment === null) return bad;
  if (deployment !== null) {
    const assumers = carry.defend?.settings.other.deploy_assumers;
    if (assumers === undefined || canon(assumers) !== canon(deployment.facts.deploy_assumers)) return bad;
  }
  // Every notice channel genesis gives the first keeper is the owner address.
  if (ownerFp !== null && carry.channels !== null) {
    const founders = carry.channels.filter((c) => c.role === "notice" && c.keeper_id === founder);
    if (founders.some((c) => c.fp !== ownerFp)) return { ok: false, reason: "genesis_confirm_mismatch" };
  }
  const generationCarry = Object.hasOwn(body, "carry") ? readGenerationCarry(body.carry, header.generation) : null;
  if (Object.hasOwn(body, "carry") && generationCarry === null) return bad;
  if (!isObject(recovery)) return bad;
  if (!exactly(recovery, ["lock_days"]) && !exactly(recovery, ["lock_days", "commitment"])) return bad;
  if (!isInt(recovery.lock_days, RECOVERY_LOCK_DAYS.min, RECOVERY_LOCK_DAYS.max)) return bad;
  const recoveryCommitment = recovery.commitment ?? null;
  if (recoveryCommitment !== null && (typeof recoveryCommitment !== "string" || !SHA256_HEX.test(recoveryCommitment))) {
    return bad;
  }
  if (license !== null && typeof license !== "string") return bad;
  if (baseline !== BASELINE) return bad;
  const facts: GenesisFacts = Object.freeze({
    signing_rp_id,
    signing_origin,
    console_origin: console_origin as string,
    authority_bucket,
    release,
    hub,
    params,
    accepted_gaps: gaps,
    people: ppl,
    quorums,
    recovery_lock_days: recovery.lock_days,
    recovery_commitment: recoveryCommitment,
    ...(companion ? { companion } : {}),
    notice_hold: signing.notice_hold,
    license,
    witness,
    clusters,
    ...carry,
    ...(deployment === null ? {} : { defend_deployment: deployment }),
    carry: generationCarry,
    owner_fp: ownerFp as string | null,
    owner_channel: ownerNotice(setup.code, ownerFp, founder),
    commitment,
  });
  return { ok: true, header, facts };
}

export interface GenesisCheck {
  readonly body_c14n: string;
  readonly commitments: Commitments;
  readonly bucket: BucketFacts;
  /** The account STS names for the reader, or null when it did not ask. */
  readonly sts_account_id: string | null;
  /** Position 0 has an extra version or a delete marker. */
  readonly tampered: boolean;
}

export type VerifyGenesisResult =
  | { readonly ok: true; readonly header: BodyHeader; readonly facts: GenesisFacts }
  | { readonly ok: false; readonly reason: GenesisRefusal | "commitment_unread" };

/**
 * Verifies position 0 against what the reader saw. `commitment_unread` is not a refusal of the genesis: the reader
 * could not take the tag, and the fold is degraded as unread.
 */
export function verifyGenesis(c: GenesisCheck): VerifyGenesisResult {
  const g = readGenesis(c.body_c14n);
  if (!g.ok) return g;
  if (c.tampered) return { ok: false, reason: "genesis_tampered" };
  if (c.commitments.genesis === "unread") return { ok: false, reason: "commitment_unread" };
  if (c.commitments.genesis !== g.facts.commitment) return { ok: false, reason: "commitment_mismatch" };
  if (c.sts_account_id !== null && c.sts_account_id !== g.header.hub_account_id) {
    return { ok: false, reason: "foreign_sts_account" };
  }
  if (c.bucket.name !== g.facts.authority_bucket) return { ok: false, reason: "foreign_bucket" };
  if (c.bucket.generation !== g.header.generation) return { ok: false, reason: "wrong_generation" };
  return g;
}
