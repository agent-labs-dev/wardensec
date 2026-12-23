import { describe, expect, it } from "vitest";
import { ACCOUNT } from "../../model/__fixtures__/samples.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { property } from "../../testing/rng.js";
import { keyed, NOW, randomEstate, rule, snapshotOf } from "./__fixtures__/estate.js";
import { type CompiledAssetRule, compileRule, evalAssetRecord } from "./eval.js";
import { FIELD_TABLE } from "./fields.js";
import { buildRelationIndex, relationOf } from "./relations.js";
import type { Wdc1Rule } from "./types.js";
import { isWdcRefusal, validateRule } from "./validate.js";

// the interpreter against hand-written TypeScript for twenty reference rules, over generated estates. The hand-written
// side reads the normalised records directly and joins by scanning, so it shares no code with the interpreter, its
// reader or the relation index.

type M = Record<string, unknown>;
const mat = (r: EvidenceRecord): M => r.material as M;
const get = (o: unknown, ...ks: string[]): unknown =>
  ks.reduce<unknown>((c, k) => (typeof c === "object" && c !== null ? (c as M)[k] : undefined), o);
const DAY = 86_400_000;
const age = (ts: unknown): number | undefined =>
  typeof ts === "string" ? Math.max(0, Math.floor((Date.parse(NOW) - Date.parse(ts)) / DAY)) : undefined;
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const sgId = (n: number) => `sg-${String(n).padStart(17, "0")}`;

interface Ref {
  name: string;
  match: Wdc1Rule["match"];
  hand: (r: EvidenceRecord, all: readonly EvidenceRecord[]) => boolean;
}

const roleOf = (inst: EvidenceRecord, all: readonly EvidenceRecord[]) => {
  const p = get(mat(inst), "IamInstanceProfile", "Arn_h");
  return all.filter(
    (x) =>
      x.kind === "iam.role" && p !== undefined && arr(mat(x).InstanceProfileList).some((e) => get(e, "Arn_h") === p),
  );
};
const userOf = (key: EvidenceRecord, all: readonly EvidenceRecord[]) =>
  all.filter((x) => x.kind === "iam.user" && x.resource.stable_id_h === mat(key).UserId_h);
const keyOf = (b: EvidenceRecord, all: readonly EvidenceRecord[]) => {
  const ids = arr(get(mat(b), "Encryption", "Rules")).map((r) =>
    get(r, "ApplyServerSideEncryptionByDefault", "KMSMasterKeyID_h"),
  );
  return all.filter((x) => x.kind === "kms.key" && ids.includes(mat(x).Arn_h));
};
const usersOfSg = (sg: EvidenceRecord, all: readonly EvidenceRecord[]) =>
  all.filter(
    (x) =>
      x.kind === "ec2.instance" && arr(mat(x).SecurityGroups).some((g) => get(g, "GroupId_h") === mat(sg).GroupId_h),
  );
const worldCidrs = (sg: EvidenceRecord) =>
  arr(mat(sg).IpPermissions).flatMap((p) => arr(get(p, "IpRanges")).map((r) => get(r, "CidrIp")));

const REFS: Ref[] = [
  {
    name: "IMDSv1 allowed",
    match: { over: "asset", kind: "ec2.instance", where: { eq: ["MetadataOptions.HttpTokens", "optional"] } },
    hand: (r) => get(mat(r), "MetadataOptions", "HttpTokens") === "optional",
  },
  {
    name: "not IMDSv2-required (missing counts)",
    match: { over: "asset", kind: "ec2.instance", where: { not: { eq: ["MetadataOptions.HttpTokens", "required"] } } },
    hand: (r) => get(mat(r), "MetadataOptions", "HttpTokens") !== "required",
  },
  {
    name: "tokens ne required (missing never matches)",
    match: { over: "asset", kind: "ec2.instance", where: { ne: ["MetadataOptions.HttpTokens", "required"] } },
    hand: (r) => {
      const v = get(mat(r), "MetadataOptions", "HttpTokens");
      return v !== undefined && v !== "required";
    },
  },
  {
    name: "has an instance profile",
    match: { over: "asset", kind: "ec2.instance", where: { exists: "IamInstanceProfile.Arn" } },
    hand: (r) => get(mat(r), "IamInstanceProfile", "Arn_h") !== undefined,
  },
  {
    name: "launched 200 or more days ago",
    match: { over: "asset", kind: "ec2.instance", where: { ge: ["LaunchTime", 200] } },
    hand: (r) => (age(mat(r).LaunchTime) ?? -1) >= 200,
  },
  {
    name: "hop limit at most 1 and in account",
    match: {
      over: "asset",
      kind: "ec2.instance",
      where: { all: [{ le: ["MetadataOptions.HttpPutResponseHopLimit", 1] }, { eq: ["account", ACCOUNT] }] },
    },
    hand: (r) =>
      (get(mat(r), "MetadataOptions", "HttpPutResponseHopLimit") as number) <= 1 && r.source.account === ACCOUNT,
  },
  {
    name: "role created in the last 30 days",
    match: { over: "asset", kind: "iam.role", where: { lt: ["CreateDate", 30] } },
    hand: (r) => (age(mat(r).CreateDate) ?? Number.POSITIVE_INFINITY) < 30,
  },
  {
    name: "customer role",
    match: { over: "asset", kind: "iam.role", where: { in: ["RoleClass", ["customer", "sso_reserved"]] } },
    hand: (r) => ["customer", "sso_reserved"].includes(mat(r).RoleClass as string),
  },
  {
    name: "role attached to an instance profile",
    match: { over: "asset", kind: "iam.role", where: { exists: "InstanceProfileList[].Arn" } },
    hand: (r) => arr(mat(r).InstanceProfileList).some((e) => get(e, "Arn_h") !== undefined),
  },
  {
    name: "active key",
    match: { over: "asset", kind: "iam.access_key", where: { eq: ["Status", "Active"] } },
    hand: (r) => mat(r).Status === "Active",
  },
  {
    name: "key whose user exists",
    match: {
      over: "asset",
      kind: "iam.access_key",
      where: { exists: "id" },
      join: { via: "access_key_user", where: { exists: "id" }, mode: "any" },
    },
    hand: (r, all) => userOf(r, all).length > 0,
  },
  {
    name: "orphaned active key",
    match: {
      over: "asset",
      kind: "iam.access_key",
      where: { eq: ["Status", "Active"] },
      join: { via: "access_key_user", where: { exists: "id" }, mode: "none" },
    },
    hand: (r, all) => mat(r).Status === "Active" && userOf(r, all).length === 0,
  },
  {
    name: "instance whose role is new",
    match: {
      over: "asset",
      kind: "ec2.instance",
      where: { exists: "id" },
      join: { via: "instance_role", where: { lt: ["CreateDate", 30] }, mode: "any" },
    },
    hand: (r, all) => roleOf(r, all).some((x) => (age(mat(x).CreateDate) ?? Number.POSITIVE_INFINITY) < 30),
  },
  {
    name: "instance with no role in inventory",
    match: {
      over: "asset",
      kind: "ec2.instance",
      where: { exists: "IamInstanceProfile.Arn" },
      join: { via: "instance_role", where: { exists: "id" }, mode: "none" },
    },
    hand: (r, all) => get(mat(r), "IamInstanceProfile", "Arn_h") !== undefined && roleOf(r, all).length === 0,
  },
  {
    name: "bucket not versioned",
    match: { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
    hand: (r) => {
      const v = get(mat(r), "Versioning", "Status");
      return v !== undefined && v !== "Enabled";
    },
  },
  {
    name: "bucket public or suspended",
    match: {
      over: "asset",
      kind: "s3.bucket",
      where: { any: [{ eq: ["PolicyStatus.IsPublic", true] }, { eq: ["Versioning.Status", "Suspended"] }] },
    },
    hand: (r) =>
      get(mat(r), "PolicyStatus", "IsPublic") === true || get(mat(r), "Versioning", "Status") === "Suspended",
  },
  {
    name: "bucket encrypted with an inventoried encryption key",
    match: {
      over: "asset",
      kind: "s3.bucket",
      where: { exists: "id" },
      join: { via: "bucket_kms_key", where: { eq: ["KeyUsage", "ENCRYPT_DECRYPT"] }, mode: "any" },
    },
    hand: (r, all) => keyOf(r, all).some((k) => mat(k).KeyUsage === "ENCRYPT_DECRYPT"),
  },
  {
    name: "security group used by an IMDSv1 instance",
    match: {
      over: "asset",
      kind: "ec2.security_group",
      where: { exists: "id" },
      join: { via: "security_group_instances", where: { eq: ["MetadataOptions.HttpTokens", "optional"] }, mode: "any" },
    },
    hand: (r, all) => usersOfSg(r, all).some((i) => get(mat(i), "MetadataOptions", "HttpTokens") === "optional"),
  },
  {
    name: "security group open to the world",
    match: {
      over: "asset",
      kind: "ec2.security_group",
      where: { cidr_in: ["IpPermissions[].IpRanges[].CidrIp", ["0.0.0.0/0", "10.0.0.0/8"]] },
    },
    hand: (r) => worldCidrs(r).includes("0.0.0.0/0"),
  },
  {
    name: "instance in security group 0, picked from the inventory",
    match: {
      over: "asset",
      kind: "ec2.instance",
      where: { is: ["SecurityGroups[].GroupId", [keyed(sgId(0))]] },
    },
    hand: (r) => arr(mat(r).SecurityGroups).some((g) => get(g, "GroupId_h") === keyed(sgId(0))),
  },
];

describe("WDC1 interpreter against hand-written rules", () => {
  it("has twenty reference rules, each one the validator accepts", () => {
    expect(REFS).toHaveLength(20);
    for (const ref of REFS) {
      const v = validateRule(rule(ref.match), { table: FIELD_TABLE, fields_sha256: rule(ref.match).fields_sha256 });
      expect(isWdcRefusal(v) ? v.code : "ok", ref.name).toBe("ok");
    }
  });

  it("matches exactly the records the hand-written rule matches", () => {
    let matched = 0;
    property({ seed: 4410, runs: 80 }, (rand) => {
      const records = randomEstate(rand);
      const snap = snapshotOf(records);
      for (const ref of REFS) {
        const compiled = compileRule(rule(ref.match), FIELD_TABLE, { keyed }) as CompiledAssetRule;
        const rel =
          ref.match.over === "asset" && ref.match.join !== undefined ? relationOf(ref.match.join.via) : undefined;
        const index = rel === undefined ? undefined : buildRelationIndex(rel, FIELD_TABLE, snap.byKind, NOW);
        for (const rec of snap.byKind(compiled.kind)) {
          const got = evalAssetRecord(compiled, rec, NOW, index, { visits: 0 });
          expect(got, `${ref.name} on ${rec.eid}`).toBe(ref.hand(rec, records));
          if (got) matched += 1;
        }
      }
    });
    expect(matched).toBeGreaterThan(200);
  });
});
