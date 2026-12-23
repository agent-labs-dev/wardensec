import { z } from "zod";
import { UaClass } from "./event.js";
import {
  type AccountId,
  FingerprintKeyId,
  IsoDate,
  IsoDateTime,
  KeyedHash,
  NonNegInt,
  type Region,
  RunId,
  Tid,
} from "./primitives.js";

export const AGGREGATE_WINDOW_DAYS = 30;

// Composite counter keys: "<keyed hash>|<token>" and "<keyed hash>|<type>|<region>".
const HashToken = z.string().regex(/^[0-9a-f]{32}\|[A-Za-z0-9_.:-]{1,128}$/, "expected <hash>|<token>");
const HashTypeRegion = z
  .string()
  .regex(/^[0-9a-f]{32}\|[A-Za-z0-9_.:-]{1,128}\|[a-z]{2}(-[a-z]+)+-[0-9]$/, "expected <hash>|<type>|<region>");
// "<account>|<region>": a scope, not a principal, so the parts are plain and a key rotation never rewrites them. The
// store already holds raw account ids in every receipt and in reached_from_by_scope; the never-post gate guards the
// rendered digest, and aggregates are never rendered.
const AccountRegion = z.string().regex(/^[0-9]{12}\|[a-z]{2}(-[a-z]+)+-[0-9]$/, "expected <account>|<region>");

// "<account>|<region>|<family>": one event family read in one scope (`days_complete`).
const AccountRegionFamily = z
  .string()
  .regex(/^[0-9]{12}\|[a-z]{2}(-[a-z]+)+-[0-9]\|[a-z_]{1,32}$/, "expected <account>|<region>|<family>");

// The most event ids one day keeps per scope for the next day's read to count each once.
export const EDGE_IDS_MAX = 2_000;
// How far back from a day's read end its edge ids reach: past the next read's overlap (the 25 h window less a day,
// with the start delay).
export const EDGE_MINUTES = 120;

// What a principal's behaviour baselines learn. Closed vocabularies: a counter key is a keyed principal hash and one of
// these tokens, never text from the event.
export const VERB_CLASSES = ["read", "write", "delete", "assume", "mint", "admin"] as const;
export type VerbClass = (typeof VERB_CLASSES)[number];
export const USE_TIERS = ["admin", "privesc", "data", "funds"] as const;
export type UseTier = (typeof USE_TIERS)[number];
export const K8S_VERB_CLASSES = ["read", "write", "delete", "escalate", "other"] as const;
export type K8sVerbClass = (typeof K8S_VERB_CLASSES)[number];

// The dimensions a signed `baseline.accept` can release one value of: each names the learned counter that value is
// taught to.
export const BASELINE_DIMENSIONS = ["region", "network", "api_family", "ua_class", "hour", "tier"] as const;
export type BaselineDimension = (typeof BASELINE_DIMENSIONS)[number];

const H = "[0-9a-f]{32}";
const alt = (xs: readonly string[]): string => `(${xs.join("|")})`;
// principal_h|<source stem>:<verb class>, the stem being the event source less ".amazonaws.com".
const HashFamily = z
  .string()
  .regex(new RegExp(`^${H}\\|[a-z0-9][a-z0-9.-]{0,63}:${alt(VERB_CLASSES)}$`), "expected <hash>|<stem>:<verb class>");
const HashUa = z.string().regex(new RegExp(`^${H}\\|${alt(UaClass.options)}$`), "expected <hash>|<ua class>");
// Hour of week, Monday 00:00 UTC = 000 to Sunday 23:00 UTC = 167.
const HashHour = z
  .string()
  .regex(new RegExp(`^${H}\\|(0[0-9]{2}|1[0-5][0-9]|16[0-7])$`), "expected <hash>|<hour of week 000-167>");
const HashTier = z.string().regex(new RegExp(`^${H}\\|${alt(USE_TIERS)}$`), "expected <hash>|<tier>");
const HashK8sVerb = z
  .string()
  .regex(new RegExp(`^${H}\\|${alt(K8S_VERB_CLASSES)}$`), "expected <hash>|<k8s verb class>");

export function accountRegionKey(account: AccountId, region: Region): string {
  return `${account}|${region}`;
}

export const DailyAggregate = z.strictObject({
  // principal_h|event_name
  principal_event: z.record(HashToken, NonNegInt),
  // key_arn_h|principal_h:account:region; older counters omit the scope.
  key_signer: z.record(HashToken, NonNegInt),
  // principal_h|region
  principal_regions: z.record(HashToken, NonNegInt),
  // principal_h|secret_arn_h
  principal_secret_pairs: z.record(HashToken, NonNegInt),
  ecr_puller: z.record(KeyedHash, NonNegInt),
  // principal_h|event_name with an errorCode
  denied: z.record(HashToken, NonNegInt),
  first_seen: z.record(KeyedHash, IsoDateTime),
  bedrock_principals: z.record(KeyedHash, NonNegInt),
  // principal_h|instance_type|region
  instance_types: z.record(HashTypeRegion, NonNegInt),
  // account|region → ReadOnly=false events counted that day; the C1b baseline.
  write_scope: z.record(AccountRegion, NonNegInt).default({}),
  // principal_h|net_h: which networks a principal has been seen from (V-017a's baseline).
  principal_net: z.record(HashToken, NonNegInt).default({}),
  // ip_h|account: failed console sign-ins per source address and account.
  login_failures: z.record(HashToken, NonNegInt).default({}),
  // Completeness (`days_complete`), all defaulted so days stored before them parse.
  read_to: z.record(AccountRegion, IsoDateTime).default({}),
  edge: z.record(AccountRegion, z.array(Tid).max(EDGE_IDS_MAX)).default({}),
  drained: z.record(AccountRegionFamily, z.literal(1)).default({}),
  days_complete: z.record(AccountRegionFamily, z.literal(1)).default({}),
  // Learned behaviour, rolled only from authenticated calls that succeeded; each defaulted so days stored before them
  // parse.
  principal_family: z.record(HashFamily, NonNegInt).default({}),
  principal_ua: z.record(HashUa, NonNegInt).default({}),
  principal_how: z.record(HashHour, NonNegInt).default({}),
  principal_tier_use: z.record(HashTier, NonNegInt).default({}),
  k8s_principal_verb: z.record(HashK8sVerb, NonNegInt).default({}),
  // session_issuer_h|secret_arn_h (legacy), or immutable role id hash|secret_arn_h.
  // Reserved <cohort hash>|sync:<profile digest> entries hold the timestamp of a full scan's observation.
  role_secret_pairs: z.record(HashToken, NonNegInt).default({}),
});
export type DailyAggregate = z.infer<typeof DailyAggregate>;

// Rolling 30 d per account; written only from receipts with next_token_exhausted=true (BP-).
export const BehavioralAggregates = z.strictObject({
  fingerprint_key_id: FingerprintKeyId,
  warm_days: NonNegInt,
  daily: z.record(IsoDate, DailyAggregate),
});
export type BehavioralAggregates = z.infer<typeof BehavioralAggregates>;

export function emptyDailyAggregate(): DailyAggregate {
  return {
    principal_event: {},
    key_signer: {},
    principal_regions: {},
    principal_secret_pairs: {},
    role_secret_pairs: {},
    ecr_puller: {},
    denied: {},
    first_seen: {},
    bedrock_principals: {},
    instance_types: {},
    write_scope: {},
    principal_net: {},
    login_failures: {},
    read_to: {},
    edge: {},
    drained: {},
    days_complete: {},
    principal_family: {},
    principal_ua: {},
    principal_how: {},
    principal_tier_use: {},
    k8s_principal_verb: {},
  };
}

// ---- what a run keeps from teaching ----
export const EXCLUSION_REASONS = ["finding_high", "lineage", "ember_touched", "revoked_then_used"] as const;
export const ExclusionReason = z.enum(EXCLUSION_REASONS);
export type ExclusionReason = z.infer<typeof ExclusionReason>;
// The most event ids and lineage keys one day's exclusions hold. Past it the day is `saturated`: the learn step teaches
// nothing of it (an exclusion that cannot be written whole must not be written short).
export const EXCLUDED_MAX = 50_000;

const sortedUnique = (xs: readonly string[]): boolean => xs.every((x, i) => i === 0 || (xs[i - 1] as string) < x);

// One run's exclusions, `aggregates/excluded/<date>/<run_id>.json`, written once: the keyed hashes of the event ids it
// kept from the baseline and of the credentials (lineage keys) whose every event it kept, and why.
export const ExcludedSet = z
  .strictObject({
    v: z.literal(1),
    date: IsoDate,
    tids_h: z.array(KeyedHash).max(EXCLUDED_MAX),
    lineage_h: z.array(KeyedHash).max(EXCLUDED_MAX),
    reasons: z.array(ExclusionReason).max(EXCLUSION_REASONS.length),
    // Too much to keep whole: the day teaches nothing, and the lists are empty.
    saturated: z.literal(true).optional(),
  })
  .refine((s) => sortedUnique(s.tids_h) && sortedUnique(s.lineage_h) && sortedUnique(s.reasons), {
    message: "expected sorted, unique lists",
  });
export type ExcludedSet = z.infer<typeof ExcludedSet>;

// The union of one day's exclusion files, bound in trusted_state as `excluded_index`: a same-day re-run teaches today
// minus this union, so it cannot launder an earlier run's exclusion.
export const ExcludedIndex = z
  .strictObject({
    v: z.literal(1),
    date: IsoDate,
    runs: z.array(RunId).min(1).max(256),
    tids_h: z.array(KeyedHash).max(EXCLUDED_MAX),
    lineage_h: z.array(KeyedHash).max(EXCLUDED_MAX),
    reasons: z.array(ExclusionReason).max(EXCLUSION_REASONS.length),
    // Too much to keep whole: the day teaches nothing, and the lists are empty.
    saturated: z.literal(true).optional(),
  })
  .refine((s) => sortedUnique(s.tids_h) && sortedUnique(s.lineage_h) && sortedUnique(s.reasons), {
    message: "expected sorted, unique lists",
  });
export type ExcludedIndex = z.infer<typeof ExcludedIndex>;
