import { z } from "zod";
import type {
  AccountId,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  KeyedHash,
  Sev,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { gateChecks } from "../checks.js";
import { isVerified, verified } from "../facts/index.js";
import {
  allows,
  type Doc,
  isNotActionAdmin,
  isWildcardAdmin,
  type KeyPolicyStmt,
  keyPolicyStatementsOf,
  type Principal,
  permits,
} from "../iam/privilege.js";
import { FUNDS_SPEC, isSigningKey } from "../shared/keys.js";
import { type CheckDecl, type Rule, type RuleCtx, type RuleNeed, stateSnapshot } from "../types.js";

// V-007 Wildcard signing grants (row V-007; the crypto-signing pack; aws).
const RULE_ID = "V-007";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CS-01", "aws CS-02", "aws CS-08"];
const MAX_CITATIONS = 25;
const SIGN = "kms:Sign";
const ALIAS_WRITES = ["kms:CreateAlias", "kms:UpdateAlias"] as const;

export const TITLES = {
  SIGN_ANY_KEY: "Identity may sign with any key",
  KEY_POLICY_ANYONE: "Signing key lets anyone sign",
  SIGN_GRANT_UNEXPECTED: "Signing grant to a principal outside the inventory",
  ALIAS_WRITE_ANY: "Identity may create or move any key alias",
} as const;
export type Code = keyof typeof TITLES;
export const CODES = Object.keys(TITLES) as Code[];
const CHECK_SOURCES: Readonly<Record<Code, readonly SourceRef[]>> = {
  SIGN_ANY_KEY: ["aws CS-01"],
  KEY_POLICY_ANYONE: ["aws CS-02"],
  SIGN_GRANT_UNEXPECTED: ["aws CS-08"],
  ALIAS_WRITE_ANY: ["aws CS-02"],
};

const IDENTITIES: RuleNeed[] = ["iam.role", "iam.user", "kms.key"];
export const CHECKS: readonly CheckDecl[] = [
  { id: "SIGN_ANY_KEY", mode: "state", needs: IDENTITIES, titles: [TITLES.SIGN_ANY_KEY] },
  { id: "KEY_POLICY_ANYONE", mode: "state", needs: ["kms.key"], titles: [TITLES.KEY_POLICY_ANYONE] },
  {
    id: "SIGN_GRANT_UNEXPECTED",
    mode: "state",
    needs: ["kms.key", "kms.grant", "iam.role", "iam.user"],
    titles: [TITLES.SIGN_GRANT_UNEXPECTED],
  },
  { id: "ALIAS_WRITE_ANY", mode: "state", needs: IDENTITIES, titles: [TITLES.ALIAS_WRITE_ANY] },
];

const KeyMaterial = z.looseObject({
  Arn_h: z.string().optional(),
  KeySpec: z.string().optional(),
  Policy: z.unknown(),
});
const GrantMaterial = z.looseObject({
  KeyId_h: z.string().optional(),
  GranteePrincipal_h: z.string().optional(),
  Operations: z.array(z.string()).default([]),
});
const KEY_FIELDS: FieldPath[] = ["material.KeyUsage", "material.KeySpec", "material.Policy"];

// ---- signing keys ----

interface SigningKey {
  record: EvidenceRecord;
  account: AccountId;
  funds: boolean;
  arnH: string | undefined;
  policy: KeyPolicyStmt[] | null;
}

const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);

function signingKeys(ctx: RuleCtx): SigningKey[] {
  const out: SigningKey[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("kms.key")].sort(byEid)) {
    if (!isSigningKey(record.material)) continue;
    const m = KeyMaterial.safeParse(record.material);
    if (!m.success) continue;
    out.push({
      record,
      account: record.source.account,
      funds: m.data.KeySpec === FUNDS_SPEC,
      arnH: m.data.Arn_h,
      policy: m.data.Policy === undefined ? null : keyPolicyStatementsOf(m.data.Policy),
    });
  }
  return out;
}

// Whether the key's policy lets the identities of `account` decide: an Allow on Sign to the account root, a bare
// account id, or everyone.
function delegatesTo(key: SigningKey, account: AccountId): boolean {
  if (key.policy === null) return key.account === account;
  return key.policy.some(
    (s) =>
      s.stmt.allow &&
      allows(s.stmt, SIGN) &&
      ((s.any && key.account === account) ||
        s.aws.some((a) => (a.kind === "root" || a.kind === "account") && a.account === account)),
  );
}

// ---- findings ----

function finding(
  rule: Rule,
  ctx: RuleCtx,
  code: Code,
  subject: EvidenceRecord,
  evidence: ReturnType<typeof cite>[],
  facts: Facts,
  base: Sev,
): Finding {
  const prov = {
    source: subject.kind,
    kind: "evidence" as const,
    observed_at: subject.observed_at,
    refs: [subject.eid],
  };
  const fundsFact = verified("reach", "funds_key", facts.funds_key === true, prov);
  const internetFact = ctx.facts.reach.internet(code === "KEY_POLICY_ANYONE", subject.kind, subject.observed_at, [
    subject.eid,
  ]);
  const externalFact = ctx.facts.reach.externalPrincipal(
    code !== "SIGN_ANY_KEY" && code !== "ALIAS_WRITE_ANY",
    subject.kind,
    subject.observed_at,
    [subject.eid],
  );
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base,
    ceiling: rule.band[1],
    band: rule.band,
    escalate: code === "SIGN_ANY_KEY" || code === "SIGN_GRANT_UNEXPECTED" ? [{ when: fundsFact, to: "critical" }] : [],
    internet: internetFact,
    externalPrincipal: externalFact,
    basis: [fundsFact],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [code, subject.eid],
    mode: "state",
    title: TITLES[code],
    account: subject.source.account,
    region: subject.source.region,
    resources: [resourceOf(subject)],
    evidence: evidence.slice(0, MAX_CITATIONS),
    facts: { check: code, ...facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1098", "T1078.004"], sources: [...CHECK_SOURCES[code]] },
    exposure: graded.exposure,
  });
}

// The documents of a principal that grant `actions` on every resource, unconditioned and not an administrator's.
function wildcardDocs(p: Principal, actions: readonly string[]): Doc[] {
  return p.docs.filter(
    (d) =>
      d.origin !== "aws" &&
      d.statements.some(
        (s) =>
          s.allow &&
          !s.conditioned &&
          s.targetsAll &&
          !isWildcardAdmin(s) &&
          !isNotActionAdmin(s) &&
          actions.some((a) => allows(s, a)),
      ),
  );
}

// The citations of the documents that grant, the subject's own first (the fingerprint rests on it): the principal's
// record with the fields of the documents it holds itself, then the group or other record a document came through.
function grantCites(subject: EvidenceRecord, docs: readonly Doc[]): ReturnType<typeof cite>[] {
  const own = new Set<FieldPath>(["material.Arn_h"]);
  const others = new Map<string, ReturnType<typeof cite>>();
  for (const d of docs) {
    if (d.record.eid === subject.eid) for (const f of d.fields) own.add(f);
    else others.set(d.record.eid, cite(d.record, d.fields));
  }
  return [cite(subject, [...own]), ...others.values()];
}

// A permissions boundary the snapshot holds that does not permit the action ends the grant.
const boundaryStops = (p: Principal, action: string): boolean =>
  p.boundary === "resolved" && !permits(p.boundaryStatements, action);

function identityFindings(rule: Rule, ctx: RuleCtx, keys: readonly SigningKey[]): Finding[] {
  const out: Finding[] = [];
  const snapshot = stateSnapshot(ctx);
  const records = [...snapshot.byKind("iam.role"), ...snapshot.byKind("iam.user")].sort(byEid);
  for (const record of records) {
    const pFact = ctx.facts.reach.principal(record);
    if (!isVerified(pFact)) continue;
    const p = pFact.value;
    const reach = keys.filter((k) => delegatesTo(k, record.source.account));
    if (reach.length === 0) continue;
    const keyCites = reach.slice(0, 3).map((k) => cite(k.record, KEY_FIELDS));
    const funds = reach.some((k) => k.funds);

    const sign = boundaryStops(p, SIGN) ? [] : wildcardDocs(p, [SIGN]);
    if (sign.length > 0) {
      out.push(
        finding(
          rule,
          ctx,
          "SIGN_ANY_KEY",
          record,
          [...grantCites(record, sign), ...keyCites],
          {
            principal_kind: p.kind,
            keys_reached: reach.length,
            funds_key: funds,
            via_group: sign.some((d) => d.via !== undefined),
            via_inline: sign.some((d) => d.origin === "inline"),
          },
          "high",
        ),
      );
    }
    // Either alias write re-points a key's alias: the check ends only when the boundary stops both, and cites only the
    // documents that grant one it permits.
    const alias = wildcardDocs(
      p,
      ALIAS_WRITES.filter((a) => !boundaryStops(p, a)),
    );
    if (alias.length > 0) {
      out.push(
        finding(
          rule,
          ctx,
          "ALIAS_WRITE_ANY",
          record,
          [...grantCites(record, alias), ...keyCites],
          { principal_kind: p.kind, keys_reached: reach.length, funds_key: funds },
          "high",
        ),
      );
    }
  }
  return out;
}

function keyPolicyFindings(rule: Rule, ctx: RuleCtx, keys: readonly SigningKey[]): Finding[] {
  const out: Finding[] = [];
  for (const k of keys) {
    const open = (k.policy ?? []).filter((s) => s.stmt.allow && !s.stmt.conditioned && s.any && allows(s.stmt, SIGN));
    if (open.length === 0) continue;
    out.push(
      finding(
        rule,
        ctx,
        "KEY_POLICY_ANYONE",
        k.record,
        [cite(k.record, KEY_FIELDS)],
        { funds_key: k.funds, statements: open.length },
        "critical",
      ),
    );
  }
  return out;
}

function grantFindings(rule: Rule, ctx: RuleCtx, keys: readonly SigningKey[]): Finding[] {
  const snapshot = stateSnapshot(ctx);
  const known = new Set<string>();
  for (const r of [...snapshot.byKind("iam.role"), ...snapshot.byKind("iam.user")]) {
    const arn = (r.material as { Arn_h?: unknown }).Arn_h;
    if (typeof arn === "string") known.add(arn);
  }
  const byKey = new Map<KeyedHash, SigningKey>(keys.map((k) => [k.record.resource.stable_id_h, k]));
  const out: Finding[] = [];
  for (const record of [...snapshot.byKind("kms.grant")].sort(byEid)) {
    const m = GrantMaterial.safeParse(record.material);
    if (!m.success || !m.data.Operations.includes("Sign")) continue;
    const key = byKey.get((m.data.KeyId_h ?? "") as KeyedHash);
    if (key === undefined) continue;
    const grantee = m.data.GranteePrincipal_h;
    if (grantee !== undefined && known.has(grantee)) continue;
    out.push(
      finding(
        rule,
        ctx,
        "SIGN_GRANT_UNEXPECTED",
        record,
        [
          cite(record, ["material.KeyId_h", "material.GranteePrincipal_h", "material.Operations"]),
          cite(key.record, KEY_FIELDS),
        ],
        { funds_key: key.funds, grantee_known: false },
        "high",
      ),
    );
  }
  return out;
}

export const V007: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Wildcard signing grants",
  titles: Object.values(TITLES),
  pack: "crypto-signing",
  mode: ["state"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: [...new Set(CHECKS.flatMap((c) => c.needs))],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-08",
  fixtures: {
    positive: [
      "fixtures/rules/V-007/pos/wildcard-sign-and-open-key-policy.json",
      "fixtures/rules/V-007/pos/grant-to-stranger-and-alias-writer.json",
    ],
    negative: ["fixtures/rules/V-007/neg/scoped-conditioned-admin-and-known-grantee.json"],
    empty: ["fixtures/rules/V-007/empty/iam-and-kms-receipts-failed.json"],
  },
  evaluate(ctx) {
    const keys = signingKeys(ctx);
    if (keys.length === 0) return [];
    return gateChecks(V007, ctx, [
      ...identityFindings(V007, ctx, keys),
      ...keyPolicyFindings(V007, ctx, keys),
      ...grantFindings(V007, ctx, keys),
    ]);
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
