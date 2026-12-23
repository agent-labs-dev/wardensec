import { ACCOUNT, RUN_ID, T0 } from "../../../model/__fixtures__/samples.js";
import type { EvidenceKind, EvidenceRecord } from "../../../model/evidence.js";
import { sha256Hex } from "../../../model/index.js";
import { keyedHasher, seededRng } from "../../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../../normalise/evidence.js";
import { HandleTable } from "../../../normalise/handles.js";
import type { Rand } from "../../../testing/rng.js";
import { FIELDS_SHA256 } from "../fields.js";
import type { Wdc1Rule } from "../types.js";

// Real normalised records for WDC1 tests: raw API items through the normaliser, so the field table is exercised against
// the shapes a run actually stores.

export const keyed = keyedHasher();
export const NOW = "2026-10-22T06:00:00Z";

export function ctxFor(region = "us-east-1", handles = new HandleTable({ rng: seededRng(7) })): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region,
    observed_at: T0,
    source: { api: "test:Describe", page: 1, response_sha256: sha256Hex("page"), request: {} },
    keyed,
    handles,
  };
}

export function norm(kind: EvidenceKind, raw: Record<string, unknown>, region = "us-east-1"): EvidenceRecord {
  const r = normaliseEvidence(kind, raw, ctxFor(region));
  if (!r.ok) throw new Error(`fixture ${kind} did not normalise: ${r.reason} ${r.detail ?? ""}`);
  return r.record;
}

const roleArn = (n: number) => `arn:aws:iam::${ACCOUNT}:role/app-${n}`;
const profileArn = (n: number) => `arn:aws:iam::${ACCOUNT}:instance-profile/app-${n}`;
const keyArn = (n: number) => `arn:aws:kms:us-east-1:${ACCOUNT}:key/0000000${n}-aaaa-bbbb-cccc-000000000000`;

export function instance(n: number, o: { tokens?: "optional" | "required"; profile?: number; sgs?: number[] } = {}) {
  return norm("ec2.instance", {
    InstanceId: `i-${String(n).padStart(17, "0")}`,
    InstanceType: "t3.micro",
    State: { Name: "running" },
    MetadataOptions: { HttpTokens: o.tokens ?? "required", HttpPutResponseHopLimit: 1 },
    LaunchTime: "2026-01-01T00:00:00Z",
    ...(o.profile === undefined ? {} : { IamInstanceProfile: { Arn: profileArn(o.profile) } }),
    SecurityGroups: (o.sgs ?? []).map((g) => ({ GroupId: `sg-${String(g).padStart(17, "0")}` })),
  });
}

export function role(n: number, o: { profiles?: number[]; created?: string; name?: string } = {}) {
  return norm(
    "iam.role",
    {
      RoleId: `AROA${String(n).padStart(17, "0")}`,
      RoleName: o.name ?? `app-${n}`,
      Arn: roleArn(n),
      Path: "/",
      CreateDate: o.created ?? "2025-01-01T00:00:00Z",
      MaxSessionDuration: 3600,
      InstanceProfileList: (o.profiles ?? []).map((p) => ({ Arn: profileArn(p) })),
    },
    "global",
  );
}

export function user(n: number) {
  return norm(
    "iam.user",
    {
      UserId: `AIDA${String(n).padStart(17, "0")}`,
      UserName: `person-${n}`,
      Arn: `arn:aws:iam::${ACCOUNT}:user/person-${n}`,
      CreateDate: "2025-01-01T00:00:00Z",
    },
    "global",
  );
}

export function accessKey(n: number, o: { user: number; active?: boolean; created?: string }) {
  return norm(
    "iam.access_key",
    {
      AccessKeyId: `AKIA${String(n).padStart(16, "0")}`,
      Status: o.active === false ? "Inactive" : "Active",
      CreateDate: o.created ?? "2025-01-01T00:00:00Z",
      UserId: `AIDA${String(o.user).padStart(17, "0")}`,
      UserName: `person-${o.user}`,
    },
    "global",
  );
}

export function kmsKey(n: number) {
  return norm("kms.key", {
    KeyId: `0000000${n}-aaaa-bbbb-cccc-000000000000`,
    Arn: keyArn(n),
    KeyUsage: "ENCRYPT_DECRYPT",
  });
}

export function bucket(n: number, o: { versioning?: "Enabled" | "Suspended"; key?: number; public?: boolean } = {}) {
  return norm("s3.bucket", {
    Name: `bucket-${n}`,
    Arn: `arn:aws:s3:::bucket-${n}`,
    CreationDate: "2024-06-01T00:00:00Z",
    ...(o.versioning === undefined ? {} : { Versioning: { Status: o.versioning } }),
    PolicyStatus: { IsPublic: o.public ?? false },
    ...(o.key === undefined
      ? {}
      : {
          Encryption: {
            Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: "aws:kms", KMSMasterKeyID: keyArn(o.key) } }],
          },
        }),
  });
}

export function securityGroup(n: number, o: { world?: boolean } = {}) {
  return norm("ec2.security_group", {
    GroupId: `sg-${String(n).padStart(17, "0")}`,
    VpcId: "vpc-0000000000000000a",
    OwnerId: ACCOUNT,
    GroupName: `group-${n}`,
    IpPermissions:
      o.world === true ? [{ IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] : [],
  });
}

export function snapshotOf(records: readonly EvidenceRecord[]) {
  const byKind = new Map<EvidenceKind, EvidenceRecord[]>();
  for (const r of records) {
    const l = byKind.get(r.kind);
    if (l === undefined) byKind.set(r.kind, [r]);
    else l.push(r);
  }
  return {
    evidence: records,
    byKind: (k: EvidenceKind) => byKind.get(k) ?? [],
    byEid: (eid: string) => records.find((r) => r.eid === eid),
  };
}

/** A random estate of the kinds the relations join. */
export function randomEstate(rand: Rand): EvidenceRecord[] {
  const out: EvidenceRecord[] = [];
  const nRoles = rand.int(0, 6);
  const nUsers = rand.int(1, 4);
  for (let i = 0; i < nRoles; i += 1)
    out.push(
      role(i, {
        profiles: rand.chance(0.6) ? [rand.int(0, 5)] : [],
        created: rand.pick(["2020-01-01T00:00:00Z", "2026-10-01T00:00:00Z"]),
      }),
    );
  for (let i = 0; i < nUsers; i += 1) out.push(user(i));
  for (let i = 0; i < rand.int(0, 8); i += 1)
    out.push(
      instance(i, {
        tokens: rand.pick(["optional", "required"] as const),
        ...(rand.chance(0.7) ? { profile: rand.int(0, 5) } : {}),
        sgs: rand.chance(0.5) ? [rand.int(0, 3)] : [],
      }),
    );
  for (let i = 0; i < rand.int(0, 6); i += 1)
    out.push(accessKey(i, { user: rand.int(0, nUsers + 1), active: rand.chance(0.5) }));
  for (let i = 0; i < rand.int(0, 3); i += 1) out.push(kmsKey(i));
  for (let i = 0; i < rand.int(0, 5); i += 1)
    out.push(
      bucket(i, {
        versioning: rand.pick(["Enabled", "Suspended"] as const),
        ...(rand.chance(0.5) ? { key: rand.int(0, 3) } : {}),
      }),
    );
  for (let i = 0; i < rand.int(0, 4); i += 1) out.push(securityGroup(i, { world: rand.chance(0.5) }));
  return out;
}

export function rule(match: Wdc1Rule["match"], over: Partial<Wdc1Rule> = {}): Wdc1Rule {
  return {
    lang: "wdc1",
    id: "CR-001",
    version: 1,
    title: "Instances that allow IMDSv1",
    what: "Every instance whose metadata service still answers without a session token.",
    severity: "medium",
    fields_sha256: FIELDS_SHA256,
    match,
    tests: { matched: [], unmatched: [] },
    ...over,
  };
}
