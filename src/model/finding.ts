import bs58 from "bs58";
import { z } from "zod";
import { AssetClass } from "./evidence.js";
import {
  AccountId,
  addIssue,
  ClusterName,
  Eid,
  FieldPath,
  FindingId,
  Gid,
  IsoDateTime,
  JsonScalar,
  NonNegInt,
  Pack,
  RegionOrGlobal,
  ResHandle,
  Sev,
  Sha256Hex,
  SuppressionId,
  sevRank,
  sha256Hex,
  Tid,
  Token,
  UserHandle,
} from "./primitives.js";

// Customer rules' `CR-nnn` and pack rules' `P-nnn` beside the vendor `V-nnn`.
export const RuleId = z.string().regex(/^(?:V-[0-9]{3}[a-z]?|CR-[0-9]{3}|P-[0-9]{3})$/, "expected a rule id");
export type RuleId = z.infer<typeof RuleId>;

// A vendor rule's id only.
export const VendorRuleId = z.string().regex(/^V-[0-9]{3}[a-z]?$/, "expected V-nnn or V-nnna");

export const RuleVersion = z.string().regex(/^[0-9]+\.[0-9]+(\.[0-9]+)?$/, "expected major.minor[.patch]");
export type RuleVersion = z.infer<typeof RuleVersion>;

export const FindingMode = z.enum(["state", "diff", "log", "behavioral", "meta"]);
export type FindingMode = z.infer<typeof FindingMode>;

// state table. The differ's Lifecycle (change.ts) is the subset it computes; the rest come from policy and calibration.
export const FindingState = z.enum([
  "NEW",
  "CHANGED",
  "RESOLVED",
  "REOPENED",
  "PERSISTING",
  "UNOBSERVED",
  "SUPPRESSED",
  "LEARNING",
  "BASELINE",
  "OPEN",
  // A rule in shadow (policy/shadow.ts): the row is stored and shown as "would have fired", never an item.
  "SHADOW",
]);
export type FindingState = z.infer<typeof FindingState>;

// Static remediation templates (table); each step is read-only or reversible.
export const TemplateId = z.enum([
  "R-01",
  "R-02",
  "R-03",
  "R-04",
  "R-05",
  "R-06",
  "R-07",
  "R-08",
  "R-09",
  "R-10",
  "R-11",
  "R-12",
  "R-13",
  "R-14",
  "R-15",
  // V-041: back up, then remove through infrastructure code — roles, providers and profiles (R-16), IAM user
  // credentials (R-17).
  "R-16",
  "R-17",
  // V-017a: read the events, decide whether the caller is a person or a machine of the estate, then act on the
  // credential (deactivate, not delete) through the R-17 path if it was stolen.
  "R-18",
  "R-19",
  // V-020a: the customer identity pool — accounts minted by hand, the pool walked, sign-ups at volume, the pool's
  // configuration changed outside the pipeline.
  "R-20",
  // V-019a: GuardDuty parity — read the finding and the sensor it names; nothing in your accounts to change.
  "R-21",
  // V-044: text planted to steer an AI reviewer — find the writer, read what it wrote, act on the writer's credential,
  // never on the record that carries the text.
  "R-22",
  // V-045: an ember (decoy) touched — the caller has a credential it should not hold; contain the caller, keep the
  // ember as it is.
  "R-23",
  // V-046: known vulnerability in running software — read the match and its fix unit, then move the image, package or
  // engine to the fixed version through the code that owns it.
  "R-24",
  // V-047: a vulnerability with a path to harm — contain first if your accounts show an attack, then fix; a proven
  // malicious package is an incident.
  "R-25",
  // V-048: end of support and out-of-date platforms — read the lifecycle fact, then plan the upgrade through the code
  // that owns the version.
  "R-26",
  // V-049: an AWS security update waiting — apply it in a window, or let AWS's scheduled one run.
  "R-27",
  // V-050: where the scanner cannot see — turn the reading on, or fix what stops it; the finding gives the count and the
  // price.
  "R-28",
  // V-051: a baseline setting below what both public AWS baselines rate high — close the world-open rule, empty the
  // default group, rotate or keep the key, record and encrypt, through the code that owns the resource.
  "R-29",
]);
export type TemplateId = z.infer<typeof TemplateId>;

export const AttckId = z.string().regex(/^T[0-9]{4}(\.[0-9]{3})?$/, "expected an ATT&CK technique id");
export type AttckId = z.infer<typeof AttckId>;

// "aws ID-05", "CIS 1.12", "attck T1098.001", "H4", "". Reference-intrusion refs (INC-nn) live in runbooks, never here.
export const SourceRef = z
  .string()
  .regex(
    /^(aws [A-Z][A-Z0-9]-[0-9]{2}|CIS [0-9]+(\.[0-9]+)*|attck T[0-9]{4}(\.[0-9]{3})?|H[0-9]+|G[0-9]+)$/,
    "expected a catalog source reference",
  );
export type SourceRef = z.infer<typeof SourceRef>;

// Static rule title: no markup, no mentions, single line.
const Title = z
  .string()
  .min(1)
  .max(120)
  .regex(/^[^<>@`\r\n]+$/, "a title carries no markup, mention or line break");

export const SeverityAssessment = z
  .strictObject({
    floor: Sev,
    ceiling: Sev,
    assigned: Sev,
    // Static modifier tokens (calibration): "internet", "asset_class:audit_log", "deployer:-1".
    reasons: z.array(Token),
  })
  .check((ctx) => {
    const s = ctx.value;
    if (sevRank(s.floor) > sevRank(s.ceiling)) addIssue(ctx, ["ceiling"], "ceiling is below floor");
    if (sevRank(s.assigned) < sevRank(s.floor) || sevRank(s.assigned) > sevRank(s.ceiling)) {
      addIssue(ctx, ["assigned"], "assigned severity must lie inside [floor, ceiling]");
    }
  });
export type SeverityAssessment = z.infer<typeof SeverityAssessment>;

export const FindingResource = z.strictObject({
  handle: z.union([ResHandle, UserHandle]),
  type: Token,
  asset_class: AssetClass,
});
export type FindingResource = z.infer<typeof FindingResource>;

// Every finding cites the API page or CloudTrail eventID it came from.
export const EvidenceCitation = z.strictObject({
  ref: z.union([Eid, Tid]),
  fields: z.array(FieldPath),
  ahash_at_eval: Sha256Hex,
});
export type EvidenceCitation = z.infer<typeof EvidenceCitation>;

const FactKey = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/, "expected a snake_case fact key");
export const FactValue = z.union([z.number(), z.boolean(), Token]);
export type FactValue = z.infer<typeof FactValue>;

// Numbers, booleans and enum tokens only. `freshness_sensitive` gates the +1 freshness modifier.
export const Facts = z.record(FactKey, FactValue).check((ctx) => {
  const f = ctx.value.freshness_sensitive;
  if (f !== undefined && typeof f !== "boolean") addIssue(ctx, ["freshness_sensitive"], "expected a boolean");
});
export type Facts = z.infer<typeof Facts>;

// CHANGED only; cited fields only. `from`/`to` carry trusted scalars, never untrusted strings.
export const FindingChange = z.strictObject({
  path: FieldPath,
  from_hash: Sha256Hex,
  to_hash: Sha256Hex,
  from: JsonScalar.optional(),
  to: JsonScalar.optional(),
});
export type FindingChange = z.infer<typeof FindingChange>;

export const Attack = z.strictObject({
  attck: z.array(AttckId),
  sources: z.array(SourceRef),
});
export type Attack = z.infer<typeof Attack>;

export const Exposure = z.strictObject({
  internet: z.boolean(),
  external_principal: z.boolean(),
});
export type Exposure = z.infer<typeof Exposure>;

// I2: "unused" only when every consumer probe is false and the scope is complete.
export const StructuralNonuse = z.strictObject({
  instance_profile: z.boolean(),
  nodegroup_role: z.boolean(),
  workload_env_ref: z.boolean(),
  identity_ref: z.boolean(),
  resource_policy_ref: z.boolean(),
  off_estate_consumers: z.literal("unknown"),
  scope_complete: z.boolean(),
});
export type StructuralNonuse = z.infer<typeof StructuralNonuse>;

export const SuppressionRef = z.strictObject({
  id: SuppressionId,
  expires: IsoDateTime,
});
export type SuppressionRef = z.infer<typeof SuppressionRef>;

// Static coverage phrases ("lag 14 min", "consumer status unknown"); no markup.
const CoverageNote = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9 ,.;:()/%=+-]+$/, "a coverage note is plain text");

export const Finding = z
  .strictObject({
    // Always printed in full.
    finding_id: FindingId,
    // sha256(rule_id | rule_major | sorted(condition_keys)); eids for state rules, (principal_h, stable_id_h) for log rules.
    fingerprint: Sha256Hex,
    rule_id: RuleId,
    rule_version: RuleVersion,
    title: Title,
    mode: FindingMode,
    pack: Pack,
    severity: SeverityAssessment,
    state: FindingState,
    first_seen: IsoDateTime,
    last_seen: IsoDateTime,
    age_days: NonNegInt,
    resolved_at: IsoDateTime.optional(),
    account: AccountId,
    region: RegionOrGlobal.optional(),
    cluster: ClusterName.optional(),
    resources: z.array(FindingResource),
    evidence: z.array(EvidenceCitation),
    facts: Facts,
    change: z.array(FindingChange).optional(),
    // Cited changes past the bound the lifecycle keeps (model/severity-rise.ts MAX_CITED_CHANGES): counted, not listed.
    change_elided: NonNegInt.optional(),
    attack: Attack,
    exposure: Exposure,
    remediation_template: TemplateId,
    group_id: Gid.optional(),
    suppression: SuppressionRef.optional(),
    coverage_note: CoverageNote.optional(),
    structural_nonuse: StructuralNonuse.optional(),
  })
  .check((ctx) => {
    const f = ctx.value;
    if (f.finding_id !== findingIdFor(f.fingerprint))
      addIssue(ctx, ["finding_id"], "finding_id must derive from fingerprint");
    if (f.mode !== "meta" && f.evidence.length === 0) addIssue(ctx, ["evidence"], "a non-meta finding cites evidence");
    if (f.state === "CHANGED" && (f.change === undefined || f.change.length === 0)) {
      addIssue(ctx, ["change"], "CHANGED carries the cited changes");
    }
    if (f.state !== "CHANGED" && f.change !== undefined) addIssue(ctx, ["change"], "change is CHANGED-only");
    if (f.change_elided !== undefined && (f.change === undefined || f.change.length === 0)) {
      addIssue(ctx, ["change_elided"], "change_elided counts past a listed change");
    }
    if (f.state === "RESOLVED" && f.resolved_at === undefined)
      addIssue(ctx, ["resolved_at"], "RESOLVED carries resolved_at");
    if (f.state === "SUPPRESSED" && f.suppression === undefined)
      addIssue(ctx, ["suppression"], "SUPPRESSED names its suppression");
    if (f.last_seen < f.first_seen) addIssue(ctx, ["last_seen"], "last_seen precedes first_seen");
  });
export type Finding = z.infer<typeof Finding>;

// The cited changes and their overflow count belong to CHANGED alone (the checks above). A finding that takes another
// state leaves both behind: a board holding either one would be refused, and the run that made it could not be stored.
export function withoutChange<T extends Pick<Finding, "change" | "change_elided">>(
  f: T,
): Omit<T, "change" | "change_elided"> {
  const { change: _change, change_elided: _elided, ...rest } = f;
  return rest;
}

export function ruleMajor(version: RuleVersion): number {
  return Number(version.split(".")[0]);
}

// fingerprint = sha256(rule_id | rule_major | sorted(condition_keys)); keys joined with "|".
export function fingerprintFor(ruleId: RuleId, major: number, conditionKeys: readonly string[]): Sha256Hex {
  return sha256Hex(`${ruleId}|${major}|${[...conditionKeys].sort().join("|")}`);
}

// finding_id = "f/" + base58(fingerprint)[0:10] over the digest bytes.
export function findingIdFor(fingerprint: Sha256Hex): FindingId {
  return `f/${bs58.encode(Buffer.from(fingerprint, "hex")).slice(0, 10)}`;
}
