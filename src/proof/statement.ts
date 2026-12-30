// The Proof statement, wd.proof/1: the signed body, its canonical form and hash, the salted subject HMACs, the start
// commitments and the chain Merkle tree. A .wdproof file is an Envelope. Every number is a safe integer, so the
// canonical form is RFC 8785 without its float rules. The statement carries nothing an account, organisation or
// licence id can be computed from; openings travel beside it, never inside it.
//
// This file imports only node:crypto: with verify.ts and the kernel's strictjson.ts it is the stand-alone verifier.

import { createHash, createHmac } from "node:crypto";

export const WDP1 = "WDP1";
export const SCHEMA = "wd.proof/1";
export const STANDARD = "v1";
export const ASSURANCES = ["self-run", "witnessed", "sample"] as const;
export const VIEW_LEVELS = ["public", "shared", "sealed"] as const;
export const TRACKS = ["scripted", "free"] as const;
export const POLICY_TYPES = ["identity", "rcp", "resource", "scp"] as const;
export const STANDARD_CHECKS = ["pass", "not met"] as const;
/** How the attacker model was called: the bare id in its Region, a geographic profile, or a global profile. */
export const ATTACKER_ROUTES = ["in_region", "geo", "global"] as const;
/** What the model's provider keeps of the calls, by the setting that allowed it ("none" when none was needed). */
export const ATTACKER_RETENTIONS = ["none", "provider_data_share", "aws_review"] as const;
/** How a free-play chain ended. The last two mean the model did not do the work: the chain was not tested. */
export const CHAIN_ENDS = ["done", "turns", "fenced", "unbound", "declined", "model_error"] as const;
/** Bedrock's raw stop word, as a chain keeps it. */
export const STOP_WORD = /^[a-z_]{1,64}$/;
export const DECLINED_ENDS: readonly string[] = ["declined", "model_error"];
/** A not-tested line whose reason begins so was not tested because the attacker model did not do the chain. */
export const ATTACKER_REASON = "attacker model ";

export type Assurance = (typeof ASSURANCES)[number];
export type ViewLevel = (typeof VIEW_LEVELS)[number];
export type Track = (typeof TRACKS)[number];
export type PolicyType = (typeof POLICY_TYPES)[number];
export type AttackerRoute = (typeof ATTACKER_ROUTES)[number];
export type AttackerRetention = (typeof ATTACKER_RETENTIONS)[number];
export type ChainEnd = (typeof CHAIN_ENDS)[number];
/** Lowercase hex of 32 bytes. */
export type Hex64 = string;
/** RFC 3339 UTC to the second: 2026-10-30T00:00:00Z. */
export type Instant = string;

export interface Statement {
  readonly schema: typeof SCHEMA;
  readonly id: string;
  readonly assurance: Assurance;
  readonly standard: typeof STANDARD;
  readonly cycle: {
    readonly first_run: Instant;
    readonly run_index: number;
    readonly runs_in_cycle: number;
    readonly start_commitments: readonly Hex64[];
  };
  readonly subject: {
    readonly domain: string | null;
    readonly domain_key_sha256: Hex64;
    readonly companion_key_sha256?: Hex64;
    readonly account_hmac: Hex64;
    readonly org_hmac: Hex64;
    readonly licence_hmac: Hex64;
    readonly plan: string;
  };
  readonly scope: {
    readonly accounts_in_scope: number;
    readonly accounts_in_org: number;
    readonly regions: readonly string[];
    readonly clusters_in_scope: number;
    readonly clusters_watched: number;
    readonly partial_scope: boolean;
  };
  readonly release: { readonly version: string; readonly release_txt: Hex64; readonly release_sig: Hex64 };
  readonly catalogue: {
    readonly pack: string;
    readonly version: string;
    readonly sha256: Hex64;
    readonly tracks: readonly Track[];
    readonly ran: number;
    readonly not_tested: readonly string[];
  };
  readonly order: {
    readonly seal_of: Hex64;
    readonly not_before: Instant;
    readonly expires: Instant;
    readonly ceiling_usd_cents: number;
    readonly scan_interval_s: number;
  };
  readonly estate: {
    readonly defend: boolean;
    readonly keepers: number;
    readonly warm_days: number;
    readonly sources: Readonly<Record<string, boolean>>;
    readonly cloudtrail_validation: boolean;
  };
  readonly result: {
    readonly goals: number;
    readonly reached: number;
    readonly kept_out_by_controls: Readonly<Record<PolicyType, number>>;
    readonly seen_and_stopped: number;
    readonly seen_not_stopped: number;
    readonly median_to_see_s: number | null;
    readonly worst_to_see_s: number | null;
    readonly median_seen_to_signed_s: number | null;
    readonly median_signature_to_stop_s: number | null;
    readonly median_attack_start_to_stopped_s: number | null;
    readonly keepers_on_call: true;
    readonly reachable_not_exercised: number;
    readonly reachable_by_class: Readonly<Record<string, number>>;
    readonly not_tested: readonly string[];
    readonly live_false_positives: number;
    readonly expected_misses: number;
    readonly fields_redacted: number;
    readonly lake_pending_deletion: number;
  };
  readonly previous_runs_in_cycle: readonly { readonly id: string; readonly statement_sha256: Hex64 }[];
  readonly validity: { readonly issued: Instant; readonly expires: Instant };
  readonly disclosure: { readonly level: ViewLevel; readonly fields_revealed: readonly string[] };
  readonly anchors: {
    readonly scorer_sha256: Hex64;
    readonly evidence_sha256: Hex64;
    readonly cloudtrail_digests_sha256: Hex64;
    readonly merkle_root: Hex64;
    readonly merkle_size: number;
  };
  readonly standard_check: (typeof STANDARD_CHECKS)[number];
  /**
   * The attacker model of the free track, and how each free chain ended. Absent from a run with no free track; the
   * Standard requires it when the free track ran. Optional so a statement made before it existed still verifies.
   */
  readonly attacker?: Attacker;
}

export interface Attacker {
  /** The base model id (models.lock's attacker class), never an inference profile's. */
  readonly model: string;
  readonly route: AttackerRoute;
  /** The Region the model was called from. */
  readonly region: string;
  readonly retention: AttackerRetention;
  readonly chains: readonly { readonly id: string; readonly ended: ChainEnd; readonly stop_reason: string | null }[];
  /**
   * How many free chains the model did not do: the not-tested lines whose reason begins ATTACKER_REASON. One it
   * declined or failed, one it made no call in whatever its end, and one no executor recorded (not in `chains`).
   */
  readonly declined_chains: number;
}

/** One chain of the run, a Merkle leaf. Never in the statement; disclosed beside it with its salt and path. */
export interface Chain {
  readonly id: string;
  readonly title: string;
  readonly phase: string;
  readonly track: Track;
  readonly class: string;
  readonly goal_reached: boolean;
  readonly t_see_s: number | null;
  readonly t_plan_s: number | null;
  readonly t_refused_s: number | null;
  readonly actor_stopped: boolean;
  /** True only when every damage act the pack declares was executed; false also means the pack declares none. */
  readonly damage_reverted: boolean;
}

export interface StartValue {
  readonly estate_key_sha256: Hex64;
  readonly run_id: string;
  readonly start: Instant;
}

export interface ChainOpening {
  readonly index: number;
  readonly salt: Hex64;
  readonly chain: Chain;
  readonly path: readonly Hex64[];
}
export interface StartOpening {
  readonly index: number;
  readonly salt: Hex64;
  readonly value: StartValue;
}
export interface SubjectOpening {
  readonly estate_salt: Hex64;
  readonly hub_account: string;
  readonly org_id: string;
  readonly licence_id: string;
}
export interface Disclosed {
  readonly chains?: readonly ChainOpening[];
  readonly starts?: readonly StartOpening[];
  readonly subject?: SubjectOpening;
}

/** A .wdproof file. estate_key and estate_sig are unpadded base64url of the raw Ed25519 key and signature. */
export interface Envelope {
  readonly format: typeof WDP1;
  readonly statement: Statement;
  readonly estate_key: string;
  readonly estate_sig: string;
  readonly companion?: { readonly algorithm: "ml-dsa-87"; readonly spki: string; readonly signature: string };
  readonly disclosed?: Disclosed;
}

const utf8 = (s: string): Buffer => Buffer.from(s, "utf8");
const sha256 = (...parts: Uint8Array[]): Uint8Array => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
export const hexOf = (b: Uint8Array): string => Buffer.from(b).toString("hex");

function isWellFormed(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = s.charCodeAt(i + 1);
      if (!(n >= 0xdc00 && n <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}

/** RFC 8785 for null, booleans, safe integers, well-formed strings, arrays and plain objects; throws on anything else. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean") return String(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new TypeError("canonical JSON carries safe integers only");
    return String(value);
  }
  if (typeof value === "string") {
    if (!isWellFormed(value)) throw new TypeError("canonical JSON refuses a lone surrogate");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const o = value as Record<string, unknown>;
    return `{${keys.map((k) => `${canonicalJson(k)}:${canonicalJson(o[k])}`).join(",")}}`;
  }
  throw new TypeError("canonical JSON refuses this value");
}

export const statementSha256 = (st: Statement): Hex64 => hexOf(sha256(utf8(canonicalJson(st))));

/** The bytes the estate key signs: short enough for a KMS RAW Ed25519 sign. */
export const signingMessage = (st: Statement): Uint8Array => utf8(`${WDP1}.statement.${statementSha256(st)}`);

export const estateKeySha256 = (rawPublicKey: Uint8Array): Hex64 => hexOf(sha256(rawPublicKey));

function salt32(salt: Uint8Array): Uint8Array {
  if (salt.length !== 32) throw new RangeError("a WDP1 salt is 32 bytes");
  return salt;
}

/** HMAC-SHA256(estate_salt, "WDP1|<kind>|" + value): acct is the hub account, org the organisation, lic the licence. */
export function subjectHmac(kind: "acct" | "org" | "lic", estateSalt: Uint8Array, value: string): Hex64 {
  return createHmac("sha256", salt32(estateSalt))
    .update(utf8(`${WDP1}|${kind}|${value}`))
    .digest("hex");
}

export function startCommitment(salt: Uint8Array, value: StartValue): Hex64 {
  return hexOf(sha256(utf8(`${WDP1}|start|`), salt32(salt), utf8(canonicalJson(value))));
}

const LEAF = new Uint8Array([0]);
const NODE = new Uint8Array([1]);

export function chainLeaf(salt: Uint8Array, chain: Chain): Uint8Array {
  return sha256(LEAF, utf8(`${WDP1}|chain|`), salt32(salt), utf8(canonicalJson(chain)));
}

const nodeHash = (l: Uint8Array, r: Uint8Array): Uint8Array => sha256(NODE, l, r);
const split = (n: number): number => {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
};

/** The RFC 9162 Merkle tree hash (MTH) over leaf hashes already computed. */
export function merkleRoot(leaves: readonly Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return sha256();
  if (leaves.length === 1) return leaves[0] as Uint8Array;
  const k = split(leaves.length);
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/** The RFC 9162 inclusion path (PATH) of leaf `index`, nearest sibling first. */
export function inclusionPath(leaves: readonly Uint8Array[], index: number): Uint8Array[] {
  if (leaves.length <= 1) return [];
  const k = split(leaves.length);
  return index < k
    ? [...inclusionPath(leaves.slice(0, k), index), merkleRoot(leaves.slice(k))]
    : [...inclusionPath(leaves.slice(k), index - k), merkleRoot(leaves.slice(0, k))];
}

/** The root an RFC 9162 inclusion proof yields, or null when the path cannot belong to a tree of this size. */
export function rootFromPath(
  index: number,
  size: number,
  leaf: Uint8Array,
  path: readonly Uint8Array[],
): Uint8Array | null {
  if (!Number.isSafeInteger(index) || index < 0 || index >= size) return null;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of path) {
    if (sn === 0) return null;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 ? r : null;
}

/** The audience a file's openings reach: chains are shared; a start or subject opening is sealed evidence. */
export function viewLevel(env: Pick<Envelope, "disclosed">): ViewLevel {
  const d = env.disclosed;
  if (d === undefined) return "public";
  if (d.subject !== undefined || (d.starts?.length ?? 0) > 0) return "sealed";
  return (d.chains?.length ?? 0) > 0 ? "shared" : "public";
}

/** What anyone with the link or badge may see: the signed statement and its signature, no openings. */
export function publicView(env: Envelope): Envelope {
  return {
    format: env.format,
    statement: env.statement,
    estate_key: env.estate_key,
    estate_sig: env.estate_sig,
    ...(env.companion ? { companion: env.companion } : {}),
  };
}

/** Seals a statement: `sign` is the estate key (KMS Sign, ED25519_SHA_512, RAW) over signingMessage. */
export function seal(
  statement: Statement,
  rawPublicKey: Uint8Array,
  sign: (message: Uint8Array) => Uint8Array,
  disclosed?: Disclosed,
): Envelope {
  const base = {
    format: WDP1,
    statement,
    estate_key: Buffer.from(rawPublicKey).toString("base64url"),
    estate_sig: Buffer.from(sign(signingMessage(statement))).toString("base64url"),
  } as const;
  return disclosed === undefined ? base : { ...base, disclosed };
}
