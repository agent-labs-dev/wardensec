import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, Finding } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { listOf } from "../iam/privilege.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import { STALE_DAYS as SECRET_STALE_DAYS } from "./V-040.js";

// V-100 LOW hygiene pack (row V-100; aws ID-25, DT-06). State. Nothing here reads a name: resources are display handles
// (I5).
const RULE_ID = "V-100";
const VERSION = "1.0";
const SOURCES = ["aws ID-25", "aws DT-06"] as const;
export const MIN_PASSWORD_LENGTH = 14;
export const MIN_PASSWORD_REUSE = 24;
const CLOUDSHELL_ARN = /^arn:[a-z-]+:iam::aws:policy\/AWSCloudShellFullAccess$/;

export const TITLES = {
  NO_PASSWORD_POLICY: "Account has no password policy",
  WEAK_PASSWORD_POLICY: "Account password policy is weaker than the usual baseline",
  DB_NOT_ENCRYPTED: "Database instance is not encrypted at rest",
  DB_SINGLE_ZONE: "Database instance runs in a single zone",
  BUCKET_UNVERSIONED: "Bucket does not keep object versions",
  CLOUDSHELL_ACCESS: "Identity holds full CloudShell access",
  NO_SECURITY_CONTACT: "Account has no security contact registered",
  SECRETS_UNROTATED: "Secrets Manager secrets not rotated or changed within the year",
} as const;
type Code = keyof typeof TITLES;

const CHECK = {
  password_policy: "password_policy",
  db_encryption: "db_encryption",
  db_zones: "db_zones",
  bucket_versioning: "bucket_versioning",
  cloudshell: "cloudshell",
  security_contact: "security_contact",
  secret_rotation: "secret_rotation",
} as const;

const CHECKS: readonly CheckDecl[] = [
  {
    id: CHECK.password_policy,
    mode: "state",
    needs: ["iam.password_policy"],
    titles: [TITLES.NO_PASSWORD_POLICY, TITLES.WEAK_PASSWORD_POLICY],
  },
  { id: CHECK.db_encryption, mode: "state", needs: ["rds.instance"], titles: [TITLES.DB_NOT_ENCRYPTED] },
  { id: CHECK.db_zones, mode: "state", needs: ["rds.instance"], titles: [TITLES.DB_SINGLE_ZONE] },
  { id: CHECK.bucket_versioning, mode: "state", needs: ["s3.bucket"], titles: [TITLES.BUCKET_UNVERSIONED] },
  {
    id: CHECK.cloudshell,
    mode: "state",
    needs: ["iam.user", "iam.role", "iam.group"],
    titles: [TITLES.CLOUDSHELL_ACCESS],
  },
  { id: CHECK.security_contact, mode: "state", needs: ["account.contact"], titles: [TITLES.NO_SECURITY_CONTACT] },
  {
    id: CHECK.secret_rotation,
    mode: "state",
    needs: ["secretsmanager.secret"],
    titles: [TITLES.SECRETS_UNROTATED],
  },
];

const CHECK_OF: Readonly<Record<Code, string>> = {
  NO_PASSWORD_POLICY: CHECK.password_policy,
  WEAK_PASSWORD_POLICY: CHECK.password_policy,
  DB_NOT_ENCRYPTED: CHECK.db_encryption,
  DB_SINGLE_ZONE: CHECK.db_zones,
  BUCKET_UNVERSIONED: CHECK.bucket_versioning,
  CLOUDSHELL_ACCESS: CHECK.cloudshell,
  NO_SECURITY_CONTACT: CHECK.security_contact,
  SECRETS_UNROTATED: CHECK.secret_rotation,
};

const PasswordMaterial = z.looseObject({
  MinimumPasswordLength: z.number().optional(),
  PasswordReusePrevention: z.number().optional(),
});
const DbMaterial = z.looseObject({
  DBInstanceStatus: z.string().optional(),
  StorageEncrypted: z.boolean().optional(),
  MultiAZ: z.boolean().optional(),
});
const BucketMaterial = z.looseObject({
  Versioning: z.looseObject({ Status: z.string().optional() }).optional(),
  Reads: z.looseObject({ versioning: z.boolean().optional() }).optional(),
});
const ContactMaterial = z.looseObject({ state: z.string().optional() });
const PrincipalMaterial = z.looseObject({
  AttachedManagedPolicies: listOf(z.looseObject({ PolicyArn: z.string().optional() }).catch({})),
});

const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);
const sorted = (ctx: RuleCtx, kind: Parameters<RuleCtx["snapshot"]["byKind"]>[0]) =>
  [...ctx.snapshot.byKind(kind)].sort(byEid);

function finding(rule: Rule, ctx: RuleCtx, code: Code, r: EvidenceRecord, fields: FieldPath[], facts: Facts): Finding {
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [CHECK_OF[code], r.eid],
    mode: "state",
    title: TITLES[code],
    account: r.source.account,
    region: r.source.region,
    resources: [resourceOf(r)],
    evidence: [cite(r, fields)],
    facts: { check: CHECK_OF[code], code, ...facts },
    floor: "low",
    attack: { attck: [], sources: [...SOURCES] },
    exposure: { internet: false, external_principal: false },
  });
}

function passwordPolicy(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const r of sorted(ctx, "iam.password_policy")) {
    const m = PasswordMaterial.safeParse(r.material);
    if (!m.success) continue;
    const length = m.data.MinimumPasswordLength;
    if (length === undefined) {
      out.push(finding(rule, ctx, "NO_PASSWORD_POLICY", r, ["material.MinimumPasswordLength"], {}));
      continue;
    }
    const reuse = m.data.PasswordReusePrevention ?? 0;
    if (length < MIN_PASSWORD_LENGTH || reuse < MIN_PASSWORD_REUSE)
      out.push(
        finding(
          rule,
          ctx,
          "WEAK_PASSWORD_POLICY",
          r,
          ["material.MinimumPasswordLength", "material.PasswordReusePrevention"],
          {
            short: length < MIN_PASSWORD_LENGTH,
            reuse_short: reuse < MIN_PASSWORD_REUSE,
            length,
            reuse,
          },
        ),
      );
  }
  return out;
}

function databases(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const r of sorted(ctx, "rds.instance")) {
    const m = DbMaterial.safeParse(r.material);
    if (!m.success || m.data.DBInstanceStatus === "deleting") continue;
    if (m.data.StorageEncrypted === false)
      out.push(finding(rule, ctx, "DB_NOT_ENCRYPTED", r, ["material.StorageEncrypted"], {}));
    // A cluster member's zones are its cluster's (the identifier travels as an untrusted handle only).
    const member = r.untrusted["material.DBClusterIdentifier"] !== undefined;
    if (m.data.MultiAZ === false && !member)
      out.push(finding(rule, ctx, "DB_SINGLE_ZONE", r, ["material.MultiAZ"], {}));
  }
  return out;
}

function buckets(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const r of sorted(ctx, "s3.bucket")) {
    const m = BucketMaterial.safeParse(r.material);
    if (!m.success || m.data.Reads?.versioning !== true) continue;
    if (m.data.Versioning?.Status !== "Enabled")
      out.push(finding(rule, ctx, "BUCKET_UNVERSIONED", r, ["material.Versioning.Status"], {}));
  }
  return out;
}

function cloudShell(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const kind of ["iam.user", "iam.role", "iam.group"] as const) {
    for (const r of sorted(ctx, kind)) {
      const m = PrincipalMaterial.safeParse(r.material);
      if (!m.success) continue;
      if (m.data.AttachedManagedPolicies?.some((a) => a.PolicyArn !== undefined && CLOUDSHELL_ARN.test(a.PolicyArn)))
        out.push(finding(rule, ctx, "CLOUDSHELL_ACCESS", r, ["material.AttachedManagedPolicies"], { kind }));
    }
  }
  return out;
}

function securityContact(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const r of sorted(ctx, "account.contact")) {
    const m = ContactMaterial.safeParse(r.material);
    // Only a read that answered "none registered" is a verdict.
    if (m.success && m.data.state === "unset")
      out.push(finding(rule, ctx, "NO_SECURITY_CONTACT", r, ["material.state"], {}));
  }
  return out;
}

// Secrets Manager secrets with rotation off and no change within the year, once per account with the count: the ones
// whose name reads as a token stay with V-040 at its own grade, so no secret is reported twice.
const SecretMaterial = z.looseObject({
  TokenNamed: z.boolean().optional(),
  RotationEnabled: z.boolean().optional(),
  ServiceManaged: z.boolean().optional(),
  Replica: z.boolean().optional(),
});
const SecretVolatile = z.looseObject({
  LastRotatedDate: z.string().optional(),
  LastChangedDate: z.string().optional(),
});
const SECRET_DATES = ["LastRotatedDate", "LastChangedDate"] as const;
const DAY_MS = 86_400_000;
const MAX_CITED_SECRETS = 25;

function secretRotation(rule: Rule, ctx: RuleCtx): Finding[] {
  const receipts = ctx.coverage.receiptsFor("secretsmanager");
  if (!receipts.some((r) => r.status === "OK" || r.status === "PARTIAL")) return [];
  // Secrets Manager is read per Region (run/scope.ts): an account's count is all of its secrets only when every Region
  // planned for it was read whole. One Region failed, partial or unread leaves the count what was observed.
  const whole = (account: string): boolean => {
    const own = receipts.filter((r) => r.account === account);
    const planned = ctx.coverage.regions_by_account[account as keyof typeof ctx.coverage.regions_by_account] ?? [];
    const regions = planned.length > 0 ? planned : [...new Set(own.flatMap((r) => r.region ?? []))];
    return (
      own.length > 0 &&
      own.every((r) => r.status === "OK") &&
      regions.every((region) => own.some((r) => r.region === region && r.status === "OK"))
    );
  };
  const now = Date.parse(ctx.clock.now);
  const byAccount = new Map<string, { r: EvidenceRecord; days: number; dated: FieldPath[] }[]>();
  for (const r of sorted(ctx, "secretsmanager.secret")) {
    const m = SecretMaterial.safeParse(r.material);
    if (!m.success || m.data.RotationEnabled !== false || m.data.TokenNamed === true) continue;
    if (m.data.ServiceManaged === true || m.data.Replica === true) continue;
    const v = SecretVolatile.safeParse(r.volatile);
    // The latest of the last rotation and the last change: a secret rotated recently is not untouched.
    const dates = SECRET_DATES.flatMap((k) => {
      const t = v.success && v.data[k] !== undefined ? Date.parse(v.data[k]) : Number.NaN;
      return Number.isNaN(t) ? [] : [{ field: `volatile.${k}` as FieldPath, t }];
    });
    // No proof of age is no finding.
    if (dates.length === 0 || Number.isNaN(now)) continue;
    const age = now - dates.reduce((n, { t }) => Math.max(n, t), -Infinity);
    // No rotation or change in more than 365 days.
    if (age <= SECRET_STALE_DAYS * DAY_MS) continue;
    const list = byAccount.get(r.source.account) ?? [];
    list.push({ r, days: Math.floor(age / DAY_MS), dated: dates.map(({ field }) => field) });
    byAccount.set(r.source.account, list);
  }
  return [...byAccount.entries()].map(([account, rows]) => {
    const cited = rows.slice(0, MAX_CITED_SECRETS);
    return makeFinding(rule, ctx.clock, {
      conditionKeys: [CHECK.secret_rotation, account],
      mode: "state",
      title: TITLES.SECRETS_UNROTATED,
      account: rows[0]?.r.source.account ?? (account as EvidenceRecord["source"]["account"]),
      region: "global",
      resources: cited.map(({ r }) => resourceOf(r)),
      evidence: cited.map(({ r, dated }) => cite(r, ["material.RotationEnabled", "material.TokenNamed", ...dated])),
      facts: {
        check: CHECK.secret_rotation,
        code: "SECRETS_UNROTATED",
        secrets: rows.length,
        oldest_days: rows.reduce((n, { days }) => Math.max(n, days), 0),
        complete: whole(account),
      },
      floor: "low",
      attack: { attck: [], sources: [...SOURCES] },
      exposure: { internet: false, external_principal: false },
    });
  });
}

export const V100: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Low-severity hygiene checks",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["low", "low"],
  sources: [...SOURCES],
  needs: [
    "iam.password_policy",
    "rds.instance",
    "s3.bucket",
    "iam.user",
    "iam.role",
    "iam.group",
    "account.contact",
    "secretsmanager.secret",
  ],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-13",
  fixtures: {
    positive: [
      "fixtures/rules/V-100/pos/password-and-cloudshell.json",
      "fixtures/rules/V-100/pos/databases-and-buckets.json",
      "fixtures/rules/V-100/pos/no-security-contact.json",
      "fixtures/rules/V-100/pos/secrets-unrotated.json",
    ],
    negative: ["fixtures/rules/V-100/neg/hardened-estate.json"],
    empty: ["fixtures/rules/V-100/empty/rds-and-s3-receipts-failed.json"],
  },
  evaluate(ctx) {
    return [
      ...passwordPolicy(V100, ctx),
      ...databases(V100, ctx),
      ...buckets(V100, ctx),
      ...cloudShell(V100, ctx),
      ...securityContact(V100, ctx),
      ...secretRotation(V100, ctx),
    ];
  },
  fingerprint(f) {
    // The account-wide secret count keys on its account: which secrets it lists moves, the finding does not.
    const key = f.facts.check === CHECK.secret_rotation ? f.account : (f.evidence[0]?.ref ?? "");
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), key]);
  },
};
