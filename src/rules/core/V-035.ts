import { z } from "zod";
import type { EvidenceRecord, Facts, Finding, KeyedHash, SourceRef } from "../../model/index.js";
import { fingerprintFor, IsoDateTime, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { verified } from "../facts/index.js";
import { administratorGrants, buildIamIndex, principalOf, profileOf } from "../iam/privilege.js";
import { type CheckDecl, type Rule, type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";

// V-035 Credential-consumer inventory (row V-035; aws SC-06).
const RULE_ID = "V-035";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws SC-06", "G2"];
const DAY_MS = 86_400_000;
export const RECENT_USE_DAYS = 30;
export const SHARED_APART_DAYS = 14;
export const SHARED_KEYS = 2;

export const TITLES = {
  KEY_UNMAPPED: "Active access key whose user has no owner or consumer tag",
  KEY_SHARED: "Two active access keys in use on one user",
} as const;
const ADMIN_KEY_TITLE = "Active access key with administrator permissions";
type Code = keyof typeof TITLES;

const CHECK: Readonly<Record<Code, string>> = {
  KEY_UNMAPPED: "key_unmapped",
  KEY_SHARED: "key_shared",
};

const NEEDS = ["iam.access_key", "iam.user"] as const;
const CHECKS: readonly CheckDecl[] = [
  { id: CHECK.KEY_UNMAPPED, mode: "state", needs: NEEDS, titles: [TITLES.KEY_UNMAPPED, ADMIN_KEY_TITLE] },
  { id: CHECK.KEY_SHARED, mode: "state", needs: NEEDS, titles: [TITLES.KEY_SHARED] },
];

const KeyMaterial = z.looseObject({
  Status: z.enum(["Active", "Inactive"]),
  CreateDate: IsoDateTime.optional(),
  UserId_h: KeyedHashSchema.optional(),
});
const KeyVolatile = z.looseObject({
  AccessKeyLastUsed: z.looseObject({ LastUsedDate: IsoDateTime.optional() }).optional(),
});
const UserVolatile = z.looseObject({ OwnerTagged: z.boolean().optional() });

interface Key {
  record: EvidenceRecord;
  user_h: KeyedHash;
  created: number | null;
  lastUsed: number | null;
}
interface User {
  record: EvidenceRecord;
  ownerTagged: boolean | undefined;
}

const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);
const ms = (iso: string | undefined): number | null => {
  if (iso === undefined) return null;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : t;
};

function usable(ctx: RuleCtx): boolean {
  const r = stateCoverage(ctx).receiptsFor("iam");
  return r.some((x) => x.status === "OK" || x.status === "PARTIAL");
}

function index(ctx: RuleCtx): { users: Map<KeyedHash, User>; keys: Key[] } {
  const snap = stateSnapshot(ctx);
  const users = new Map<KeyedHash, User>();
  for (const record of snap.byKind("iam.user")) {
    const v = UserVolatile.safeParse(record.volatile);
    users.set(record.resource.stable_id_h, { record, ownerTagged: v.success ? v.data.OwnerTagged : undefined });
  }
  const keys: Key[] = [];
  for (const record of [...snap.byKind("iam.access_key")].sort(byEid)) {
    const m = KeyMaterial.safeParse(record.material);
    if (!m.success || m.data.Status !== "Active" || m.data.UserId_h === undefined) continue;
    const v = KeyVolatile.safeParse(record.volatile);
    keys.push({
      record,
      user_h: m.data.UserId_h,
      created: ms(m.data.CreateDate),
      lastUsed: v.success ? ms(v.data.AccessKeyLastUsed?.LastUsedDate) : null,
    });
  }
  return { users, keys };
}

function finding(
  rule: Rule,
  ctx: RuleCtx,
  code: Code,
  primary: EvidenceRecord,
  cited: Array<{ record: EvidenceRecord; fields: string[] }>,
  facts: Facts,
  base: "medium" | "high",
): Finding {
  const prov = {
    source: primary.kind,
    kind: "evidence" as const,
    observed_at: primary.observed_at,
    refs: [primary.eid],
  };
  const adminOrNew = verified(
    "reach",
    "unmapped_key_elevated",
    facts.administrator_key === true || facts.new_key === true,
    prov,
  );
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base,
    ceiling: rule.band[1],
    band: rule.band,
    escalate: code === "KEY_UNMAPPED" ? [{ when: adminOrNew, to: "high" }] : [],
    basis: [verified("ownership", `credential_inventory_${CHECK[code]}`, true, prov)],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [CHECK[code], primary.eid],
    mode: "state",
    title: facts.administrator_key === true ? ADMIN_KEY_TITLE : TITLES[code],
    account: primary.source.account,
    region: primary.source.region,
    resources: [resourceOf(primary)],
    evidence: cited.map((c) => cite(c.record, c.fields)),
    facts: { check: CHECK[code], ...facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1078.004"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

export const V035: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Credential-consumer inventory",
  titles: [...Object.values(TITLES), ADMIN_KEY_TITLE],
  pack: "core",
  mode: ["state", "diff"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: [...NEEDS],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-04",
  fixtures: {
    positive: [
      "fixtures/rules/V-035/pos/unmapped-and-new-keys.json",
      "fixtures/rules/V-035/pos/two-keys-in-use-on-one-user.json",
    ],
    negative: ["fixtures/rules/V-035/neg/owned-rotating-inactive-and-unjoined.json"],
    empty: ["fixtures/rules/V-035/empty/iam-receipt-failed.json"],
  },
  evaluate(ctx) {
    if (!usable(ctx)) return [];
    const { users, keys } = index(ctx);
    const now = Date.parse(ctx.clock.now);
    const out: Finding[] = [];
    const held = { ...ctx, snapshot: stateSnapshot(ctx), coverage: stateCoverage(ctx) };
    const iam = buildIamIndex(held);
    const adminByUser = new Map<KeyedHash, { record: EvidenceRecord; fields: string[] }[]>();
    for (const key of keys) {
      const user = users.get(key.user_h);
      if (user === undefined) continue;
      const isNew = ctx.diff.byEid(key.record.eid)?.kind === "NEW";
      if (!adminByUser.has(key.user_h)) {
        const p = principalOf(held, iam, user.record);
        const profile = p === null || p.boundary === "unresolved" ? null : profileOf(p, "all");
        const docCites = new Map<string, { record: EvidenceRecord; fields: string[] }>();
        const add = (record: EvidenceRecord, fields: readonly string[]) => {
          const prior = docCites.get(record.eid);
          docCites.set(record.eid, { record, fields: [...new Set([...(prior?.fields ?? []), ...fields])].sort() });
        };
        for (const doc of profile === null ? [] : administratorGrants(profile)) {
          add(doc.record, doc.fields);
          if (doc.via !== undefined) add(doc.via.record, doc.via.fields);
        }
        adminByUser.set(
          key.user_h,
          [...docCites.values()].sort((a, b) => byEid(a.record, b.record)),
        );
      }
      const admin = adminByUser.get(key.user_h) ?? [];
      if (admin.length === 0 && user.ownerTagged !== false) continue;
      const userFields = admin.find((citation) => citation.record.eid === user.record.eid)?.fields ?? [];
      const fields = user.ownerTagged === false ? ["volatile.OwnerTagged", ...userFields] : userFields;
      out.push(
        finding(
          V035,
          ctx,
          "KEY_UNMAPPED",
          key.record,
          [
            { record: key.record, fields: ["material.Status", "material.UserId_h"] },
            { record: user.record, fields },
            ...admin.filter((citation) => citation.record.eid !== user.record.eid),
          ],
          {
            last_used: key.lastUsed === null ? "never" : "recorded",
            new_key: isNew,
            ...(admin.length > 0 ? { administrator_key: true } : {}),
          },
          "medium",
        ),
      );
    }
    const byUser = new Map<KeyedHash, Key[]>();
    for (const key of keys) {
      if (key.lastUsed === null || Number.isNaN(now) || now - key.lastUsed > RECENT_USE_DAYS * DAY_MS) continue;
      byUser.set(key.user_h, [...(byUser.get(key.user_h) ?? []), key]);
    }
    for (const [userH, inUse] of [...byUser.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      const user = users.get(userH);
      if (user === undefined || inUse.length < SHARED_KEYS) continue;
      const created = inUse.flatMap((k) => (k.created === null ? [] : [k.created]));
      if (created.length < SHARED_KEYS) continue;
      // Every rotation of an older key makes two keys far apart: the newer one must have outlived a rotation too.
      const newest = Math.max(...created);
      const apart = SHARED_APART_DAYS * DAY_MS;
      if (newest - Math.min(...created) < apart || now - newest < apart) continue;
      out.push(
        finding(
          V035,
          ctx,
          "KEY_SHARED",
          user.record,
          [
            { record: user.record, fields: ["resource.stable_id_h"] },
            ...inUse.slice(0, 5).map((k) => ({ record: k.record, fields: ["material.Status", "material.CreateDate"] })),
          ],
          { keys_in_use: inUse.length },
          "high",
        ),
      );
    }
    return out;
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
