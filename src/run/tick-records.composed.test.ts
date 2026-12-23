import { describe, expect, it } from "vitest";
import type { LoadedConfig } from "../model/config.js";
import type { AccountId, EvidenceRecord, Finding, Region, RunId } from "../model/index.js";
import { Allowlists, eidFor, PolicyFile } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { AssetClassifier } from "../normalise/assets.js";
import { normaliseEvidence } from "../normalise/evidence.js";
import { HandleTable } from "../normalise/handles.js";
import { ACCOUNT, baseInput, healthyReceipts, REGION } from "../rules/__fixtures__/estate.js";
import { EXTERNAL_ACCOUNT, orgRecords } from "../rules/__fixtures__/V-009.js";
import { credentialReportRecord } from "../rules/__fixtures__/V-022.js";
import { admitsChangeRecords, isChangeRecord } from "../rules/change-records.js";
import { V009 } from "../rules/core/V-009.js";
import { CHANGE_RECORD_NOTE, MORE_GAPS, V010 } from "../rules/core/V-010.js";
import { buildRuleCtx, RuleCtxInput, ZERO_HASH } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { V015 } from "../rules/posture/V-015.js";
import { planRefresh, type RefreshTarget } from "./refresh.js";
import { awsliteDescriber } from "./tick-describe.js";
import {
  type ComposedAnswer,
  composedItem,
  composedOf,
  describedOf,
  overlayEvidence,
  readTickRecords,
  serialiseTickRecords,
  type TickNormaliser,
  type TickRecords,
  tickRecordsKey,
} from "./tick-records.js";
import { hourlyRules } from "./tick-work.js";

// The tick's IAM and S3 records (lane units, unit B): a write the lane names is read back as the record the sweep's
// boundary makes, V-010 and V-015 judge it, and the finding carries the identity a full run gives it. Only the SDK's
// answers are stood in for; the composition, the kind specs, the overlay and the rules are the production ones.

const A = ACCOUNT as AccountId;
const RUN = "01J9Q3ZK2M7HX8ABCDEFGHJKMN" as RunId;
const NOW = Date.parse("2026-09-08T06:00:00.000Z");
const OBSERVED = new Date(NOW).toISOString();
const ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess";
const keyed = keyedHasher();

const normalise: TickNormaliser = (p) => ({
  run_id: RUN,
  account: p.account as AccountId,
  region: p.region as Region,
  observed_at: p.observed_at,
  source: { api: p.api, page: 1, response_sha256: p.response_sha256 as never, request: {} },
  keyed,
  handles: new HandleTable({ rng: seededRng(7) }),
  assets: new AssetClassifier(),
});

const target = (api: RefreshTarget["api"], id: string, region = "global"): RefreshTarget => ({
  account: A,
  region,
  collector: api.startsWith("s3") ? "s3" : "iam",
  api,
  id,
});

it("keeps a running EKS node that the EC2 join emits only at the end of the describe", () => {
  const id = "i-0123456789abcdef0";
  const t = { ...target("ec2:DescribeInstances", id, REGION), collector: "ec2" as const };
  const instance = { InstanceId: id, State: { Name: "running" }, Tags: [{ Key: "eks:cluster-name", Value: "prod" }] };
  const eid = eidFor("ec2.instance", A, REGION, id);
  const answer = describedOf(t, { Reservations: [{ Instances: [instance] }] }, normalise, OBSERVED);
  expect(answer).toMatchObject({ outcome: "found", record: { eid, kind: "ec2.instance" } });
  expect(answer.gone_eid).toBeUndefined();
  expect(describedOf(t, { Reservations: [] }, normalise, OBSERVED)).toEqual({ outcome: "gone", gone_eid: eid });
});

function recordOf(t: RefreshTarget, a: ComposedAnswer): EvidenceRecord {
  const d = composedOf(t, a, normalise, OBSERVED as never, REGION);
  if (d.record === undefined) throw new Error("no record");
  return d.record;
}

const ec2Trust = encodeURIComponent(
  JSON.stringify({
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" }],
  }),
);
const user = {
  UserName: "bench-user",
  UserId: "AIDAEXAMPLEUSER00001",
  Arn: `arn:aws:iam::${A}:user/bench-user`,
  Path: "/",
  CreateDate: new Date("2026-09-08T05:58:00Z"),
};
const role = {
  RoleName: "bench-role",
  RoleId: "AROAEXAMPLEROLE00001",
  Arn: `arn:aws:iam::${A}:role/bench-role`,
  Path: "/",
  CreateDate: new Date("2026-09-08T05:58:00Z"),
  AssumeRolePolicyDocument: ec2Trust,
  MaxSessionDuration: 3600,
  RoleLastUsed: {},
};
const adminAttached = [{ PolicyName: "AdministratorAccess", PolicyArn: ADMIN }];
const userAnswer = (attached: unknown[]): Extract<ComposedAnswer, { kind: "iam.user" }> => ({
  kind: "iam.user",
  user,
  attached,
  inline: ["notes"],
  groups: [],
  mfa: [],
  login: null,
});

// A role item as GetAccountAuthorizationDetails returns it, normalised the way the sweep's boundary does.
function gaadRecord(kind: "iam.role" | "iam.user", raw: object): EvidenceRecord {
  const r = normaliseEvidence(
    kind,
    raw,
    normalise({
      account: A,
      region: "global",
      api: "iam:GetAccountAuthorizationDetails",
      response_sha256: "a".repeat(64),
      observed_at: OBSERVED as never,
    }),
  );
  if (!r.ok) throw new Error(r.detail);
  return r.record;
}

const judge = (rules: (typeof V010)[], evidence: EvidenceRecord[]) =>
  runEngine(rules, buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence }))), "detect").findings;

describe("the refresh names the instance profile and the account block", () => {
  it("plans one target for each write the table now names, and the account itself for the account block", () => {
    const ev = (eventSource: string, eventName: string, requestParameters?: Record<string, unknown>) => ({
      account: A,
      event: {
        eventSource,
        eventName,
        awsRegion: REGION,
        recipientAccountId: A,
        ...(requestParameters === undefined ? {} : { requestParameters }),
      } as never,
    });
    const plan = planRefresh(
      [
        ev("iam.amazonaws.com", "CreateInstanceProfile", { instanceProfileName: "bench-profile" }),
        ev("iam.amazonaws.com", "AddRoleToInstanceProfile", { instanceProfileName: "bench-profile", roleName: "r" }),
        ev("s3.amazonaws.com", "PutAccountPublicAccessBlock", { PublicAccessBlockConfiguration: {} }),
        ev("s3.amazonaws.com", "DeleteAccountPublicAccessBlock"),
        ev("iam.amazonaws.com", "AttachUserPolicy", { userName: "bench-user", policyArn: ADMIN }),
      ],
      { accounts: new Set([A]), regions: new Set([REGION]) },
    );
    expect(plan.targets.map((t) => [t.api, t.region, t.id])).toEqual([
      ["iam:GetInstanceProfile", "global", "bench-profile"],
      ["iam:GetUser", "global", "bench-user"],
      ["s3:GetAccountPublicAccessBlock", "global", A],
    ]);
    expect(plan.skipped.duplicate).toBe(2);
  });
});

describe("the tick's records of a principal, a profile, a bucket and the account block", () => {
  it("makes the user the sweep's identity, marked as a change record, with policy names and no bodies", () => {
    const r = recordOf(target("iam:GetUser", "bench-user"), userAnswer(adminAttached));
    expect(r.kind).toBe("iam.user");
    expect(r.eid).toBe(eidFor("iam.user", A, "global", user.UserId));
    expect(r.source.api).toBe("iam:GetUser");
    expect(isChangeRecord(r)).toBe(true);
    expect(JSON.stringify(r.material)).not.toContain("PolicyDocument");
    // No name, ARN or account id reaches the record in the clear: names go to handles, ARNs to keyed hashes.
    expect(JSON.stringify(r.material)).not.toContain("bench-user");
    expect(JSON.stringify(r)).not.toContain(`:user/`);
  });

  it("keeps the instance profile and the account block whole: the same reads the sweep makes, unmarked", () => {
    const profile = recordOf(target("iam:GetInstanceProfile", "bench-profile"), {
      kind: "iam.instance_profile",
      profile: {
        InstanceProfileName: "bench-profile",
        InstanceProfileId: "AIPAEXAMPLEPROFILE01",
        Arn: `arn:aws:iam::${A}:instance-profile/bench-profile`,
        Path: "/",
        CreateDate: new Date("2026-09-08T05:59:00Z"),
        Roles: [role],
      },
    });
    expect(profile.eid).toBe(eidFor("iam.instance_profile", A, "global", "AIPAEXAMPLEPROFILE01"));
    expect(isChangeRecord(profile)).toBe(false);
    const block = recordOf(target("s3:GetAccountPublicAccessBlock", A, REGION), { kind: "s3.account_pab", pab: null });
    expect(block.kind).toBe("s3.account_pab");
    expect(block.source.api).toBe("s3control:GetPublicAccessBlock");
    expect(block.material).toMatchObject({ PublicAccessBlockConfiguration: { BlockPublicPolicy: false } });
  });

  it("counts an answer the boundary refuses as a failed read, never as recorded", () => {
    const { UserId: _id, ...nameless } = user;
    const d = composedOf(
      target("iam:GetUser", "bench-user"),
      { ...userAnswer([]), user: nameless },
      normalise,
      OBSERVED as never,
      REGION,
    );
    expect(d).toEqual({ outcome: "failed" });
  });

  it("places the bucket in the home region, as the s3 collector does, and says which reads answered", () => {
    const r = recordOf(target("s3:GetBucketPolicy", "bench-bucket", "eu-west-1"), {
      kind: "s3.bucket",
      bucket: "bench-bucket",
      pab: null,
      policy_status: { PolicyStatus: { IsPublic: true } },
      policy: JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::bench-bucket/*" },
        ],
      }),
      ownership: null,
      acl: { Grants: [] },
    });
    expect(r.eid).toBe(eidFor("s3.bucket", A, REGION, "bench-bucket"));
    expect(isChangeRecord(r)).toBe(true);
    expect(r.material).toMatchObject({
      Reads: { public_access_block: true, policy_status: true, policy: true, ownership_controls: true, acl: true },
    });
    expect(r.material).toMatchObject({ Reads: { versioning: false, logging: false } });
  });
});

describe("V-010 and V-015 judge the tick's records, with the ids a full run gives them", () => {
  it("files ADMIN_MANAGED on a new user the tick read with AdministratorAccess attached, and says the record is thinner", () => {
    const tick = recordOf(target("iam:GetUser", "bench-user"), userAnswer(adminAttached));
    const found = judge([V010], [tick]);
    const f = found.find((x) => x.facts.code === "ADMIN_MANAGED");
    expect(f?.evidence[0]?.ref).toBe(tick.eid);
    expect(f?.coverage_note).toContain(CHANGE_RECORD_NOTE);
    // The same user as the sweep reads it (a GetAccountAuthorizationDetails item): the same finding id, no note.
    const gaad = normaliseEvidence(
      "iam.user",
      {
        ...user,
        CreateDate: "2026-09-08T05:58:00Z",
        AttachedManagedPolicies: adminAttached,
        UserPolicyList: [],
        GroupList: [],
        MFADevices: [],
      },
      normalise({
        account: A,
        region: "global",
        api: "iam:GetAccountAuthorizationDetails",
        response_sha256: "a".repeat(64),
        observed_at: OBSERVED as never,
      }),
    );
    if (!gaad.ok) throw new Error(gaad.detail);
    const full = judge([V010], [gaad.record]).find((x) => x.facts.code === "ADMIN_MANAGED");
    expect(full?.fingerprint).toBe(f?.fingerprint);
    expect(full?.coverage_note).toBeUndefined();
  });

  it("keeps the finding schema-valid when every coverage gap is noted at once, the change record's note first", () => {
    const tick = recordOf(target("iam:GetUser", "bench-user"), {
      kind: "iam.user",
      user: {
        ...user,
        PermissionsBoundary: {
          PermissionsBoundaryType: "Policy",
          PermissionsBoundaryArn: `arn:aws:iam::${A}:policy/unread-boundary`,
        },
      },
      attached: [...adminAttached, { PolicyName: "unread", PolicyArn: `arn:aws:iam::${A}:policy/unread` }],
      inline: [],
      groups: ["unread-group"],
      mfa: [],
      login: null,
    });
    const f = judge([V010], [tick]).find((x) => x.facts.code === "ADMIN_MANAGED");
    expect(f?.coverage_note?.startsWith(CHANGE_RECORD_NOTE)).toBe(true);
    expect(f?.coverage_note?.length).toBeLessThanOrEqual(200);
    // A gap left off for length is said to be.
    expect(f?.coverage_note?.endsWith(MORE_GAPS)).toBe(true);
  });

  it("files nothing on the same user before the policy is attached", () => {
    const tick = recordOf(target("iam:GetUser", "bench-user"), userAnswer([]));
    expect(judge([V010], [tick]).filter((x) => x.facts.code === "ADMIN_MANAGED")).toEqual([]);
  });

  it("files ADMIN_MANAGED on a role an instance profile carries, citing the profile record the tick read", () => {
    const tickRole = recordOf(target("iam:GetRole", "bench-role"), {
      kind: "iam.role",
      role: {
        ...role,
        AssumeRolePolicyDocument: encodeURIComponent(JSON.stringify({ Version: "2012-10-17", Statement: [] })),
      },
      attached: adminAttached,
      inline: [],
    });
    const profile = recordOf(target("iam:GetInstanceProfile", "bench-profile"), {
      kind: "iam.instance_profile",
      profile: {
        InstanceProfileName: "bench-profile",
        InstanceProfileId: "AIPAEXAMPLEPROFILE01",
        Arn: `arn:aws:iam::${A}:instance-profile/bench-profile`,
        Path: "/",
        CreateDate: new Date("2026-09-08T05:59:00Z"),
        Roles: [role],
      },
    });
    // A role that trusts no service and sits in no profile is not service-shaped: AWS-managed admin is not counted.
    expect(judge([V010], [tickRole]).filter((x) => x.facts.code === "ADMIN_MANAGED")).toEqual([]);
    const f = judge([V010], [tickRole, profile]).find((x) => x.facts.code === "ADMIN_MANAGED");
    expect(f?.facts.instance_profile).toBe(true);
    expect(f?.evidence.map((e) => e.ref)).toEqual([tickRole.eid, profile.eid]);
  });

  it("files V-015 public_read and bucket_pab on a bucket the tick read open, with the account block off", () => {
    const bucket = recordOf(target("s3:GetBucketPolicy", "bench-bucket", REGION), {
      kind: "s3.bucket",
      bucket: "bench-bucket",
      pab: null,
      policy_status: { PolicyStatus: { IsPublic: true } },
      policy: JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::bench-bucket/*" },
        ],
      }),
      ownership: { OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] } },
      acl: { Grants: [] },
    });
    const block = recordOf(target("s3:GetAccountPublicAccessBlock", A, REGION), { kind: "s3.account_pab", pab: null });
    const checks = judge([V015], [bucket, block])
      .filter((f) => f.state !== "UNOBSERVED")
      .map((f) => f.facts.check)
      .sort();
    expect(checks).toEqual(["bucket_pab", "public_read"]);
    // With the account's block fully on, nothing the bucket says is public: no exposure finding.
    const on = recordOf(target("s3:GetAccountPublicAccessBlock", A, REGION), {
      kind: "s3.account_pab",
      pab: {
        PublicAccessBlockConfiguration: {
          BlockPublicAcls: true,
          IgnorePublicAcls: true,
          BlockPublicPolicy: true,
          RestrictPublicBuckets: true,
        },
      },
    });
    expect(judge([V015], [bucket, on]).filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
  });

  it("files no AWS-managed admin on a console user the tick read, as the full run with its credential report does not", () => {
    const login = { UserName: "bench-user", CreateDate: new Date("2026-09-08T05:58:30Z"), PasswordResetRequired: true };
    const tick = recordOf(target("iam:GetUser", "bench-user"), { ...userAnswer(adminAttached), login });
    expect(tick.material).toMatchObject({ LoginProfile: { PasswordResetRequired: true } });
    expect(judge([V010], [tick]).filter((x) => x.facts.code === "ADMIN_MANAGED")).toEqual([]);
    // The sweep's user names no login profile; its credential report row says the console password is on.
    const gaad = gaadRecord("iam.user", {
      ...user,
      CreateDate: "2026-09-08T05:58:00Z",
      AttachedManagedPolicies: adminAttached,
      UserPolicyList: [],
      GroupList: [],
      MFADevices: [],
    });
    const row = credentialReportRecord(user.Arn, keyed(user.Arn), { password_enabled: true, mfa_active: false });
    expect(judge([V010], [gaad, row]).filter((x) => x.facts.code === "ADMIN_MANAGED")).toEqual([]);
    // Without the login read the tick would have judged the same user a workload and filed what the full run does not.
    const thin = recordOf(target("iam:GetUser", "bench-user"), userAnswer(adminAttached));
    expect(judge([V010], [thin]).filter((x) => x.facts.code === "ADMIN_MANAGED")).toHaveLength(1);
  });

  it("files V-009's outside-account trust on the role the tick read, with the id the full run gives the same trust", () => {
    const outside = encodeURIComponent(
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${EXTERNAL_ACCOUNT}:root` }, Action: "sts:AssumeRole" },
        ],
      }),
    );
    const tick = recordOf(target("iam:GetRole", "bench-role"), {
      kind: "iam.role",
      role: { ...role, AssumeRolePolicyDocument: outside },
      attached: [],
      inline: [],
    });
    expect(isChangeRecord(tick)).toBe(true);
    const fromTick = judge([V009], [tick, ...orgRecords()]).filter(
      (f) => f.facts.check === "third_party_no_external_id",
    );
    expect(fromTick).toHaveLength(1);
    const f = fromTick[0] as Finding;
    expect(f.evidence[0]?.ref).toBe(tick.eid);
    expect(f.exposure.external_principal).toBe(true);
    expect(f.facts.decidable).toBe(true);
    // The change-record filter lets it through, as the tick's state pass applies it.
    expect(admitsChangeRecords(f, (eid) => (eid === tick.eid ? tick : undefined))).toBe(true);
    const gaad = gaadRecord("iam.role", {
      ...role,
      CreateDate: "2026-09-08T05:58:00Z",
      AssumeRolePolicyDocument: outside,
      AttachedManagedPolicies: [],
      RolePolicyList: [],
      InstanceProfileList: [],
    });
    expect(gaad.eid).toBe(tick.eid);
    const full = judge([V009], [gaad, ...orgRecords()]).find((x) => x.facts.check === "third_party_no_external_id");
    expect(full?.fingerprint).toBe(f.fingerprint);
    // A trust document that admits only a service files nothing.
    const quiet = recordOf(target("iam:GetRole", "bench-role"), { kind: "iam.role", role, attached: [], inline: [] });
    expect(judge([V009], [quiet, ...orgRecords()])).toEqual([]);
  });

  it("gives V-015 on the tick's bucket the id the sweep's record of the same bucket gets", () => {
    const answer: ComposedAnswer = {
      kind: "s3.bucket",
      bucket: "bench-bucket",
      pab: null,
      policy_status: { PolicyStatus: { IsPublic: true } },
      policy: JSON.stringify({
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::bench-bucket/*" },
        ],
      }),
      ownership: { OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] } },
      acl: { Grants: [] },
    };
    // A write in another region: the record still lands where the s3 collector puts every bucket, the home region.
    const tick = recordOf(target("s3:GetBucketPolicy", "bench-bucket", "eu-west-1"), answer);
    const block = recordOf(target("s3:GetAccountPublicAccessBlock", A), { kind: "s3.account_pab", pab: null });
    const raw = composedItem(answer, A, OBSERVED as never);
    if (raw === null) throw new Error("no item");
    const swept = normaliseEvidence(
      "s3.bucket",
      raw,
      normalise({
        account: A,
        region: REGION,
        api: "s3:ListBuckets" as never,
        response_sha256: "b".repeat(64),
        observed_at: OBSERVED as never,
      }),
    );
    if (!swept.ok) throw new Error(swept.detail);
    expect(isChangeRecord(swept.record)).toBe(false);
    expect(swept.record.eid).toBe(tick.eid);
    const ids = (bucket: EvidenceRecord) =>
      judge([V015], [bucket, block])
        .filter((f) => f.state !== "UNOBSERVED")
        .map((f) => f.fingerprint)
        .sort();
    expect(ids(tick)).toHaveLength(2);
    expect(ids(tick)).toEqual(ids(swept.record));
  });

  it("lets no other rule file on a change record; a whole record stays open to every rule", () => {
    const tick = recordOf(target("iam:GetUser", "bench-user"), userAnswer(adminAttached));
    const byEid = (eid: string) => (eid === tick.eid ? tick : undefined);
    const citing = (rule_id: string) => ({ rule_id, evidence: [{ ref: tick.eid }] }) as unknown as Finding;
    expect(admitsChangeRecords(citing("V-010"), byEid)).toBe(true);
    expect(admitsChangeRecords(citing("V-009"), byEid)).toBe(true);
    expect(admitsChangeRecords(citing("V-041"), byEid)).toBe(false);
    expect(admitsChangeRecords({ ...citing("V-041"), evidence: [{ ref: "e/other" }] } as never, byEid)).toBe(true);
  });
});

describe("the records go out with the cycle and come back under the next run", () => {
  it("writes the tick object, reads it back, and lays the record over the held user", async () => {
    const tick = recordOf(target("iam:GetUser", "bench-user"), userAnswer(adminAttached));
    const cycle = "20260908T060000Z-0a0b0c0d";
    const rec: TickRecords = { v: 1, cycle, records: [tick], gone: [] };
    const key = `p/${tickRecordsKey(cycle)}`;
    const store = {
      prefix: "p",
      listKeys: (dir: string) => Promise.resolve({ keys: key.startsWith(dir) ? [key] : [], complete: true }),
      getBytes: (k: string) =>
        Promise.resolve(k === key ? new Uint8Array(Buffer.from(serialiseTickRecords(rec), "utf8")) : null),
    };
    const read = await readTickRecords(store, NOW - 3_600_000, NOW + 60_000);
    expect(read).toMatchObject({ objects: 1, unread: false });
    const over = overlayEvidence([], read.cycles, new Date(NOW - 3_600_000).toISOString() as never);
    expect(over.evidence.map((r) => r.eid)).toEqual([tick.eid]);
    expect(isChangeRecord(over.evidence[0] as EvidenceRecord)).toBe(true);
  });
});

describe("the describer reads a composed record through the run's SDK clients", () => {
  it("answers found with the record, and a denied read as denied with no record", async () => {
    const creds = () => Promise.resolve({ accessKeyId: "AKIAEXAMPLE", secretAccessKey: "secret" });
    const nope = () => Promise.reject(new Error("not called"));
    const describe = (composed: () => Promise<ComposedAnswer>) =>
      awsliteDescriber({
        credentialsFor: creds,
        home_region: REGION,
        sdk: { bucketPolicy: nope, secret: nope, dbInstance: nope, composed },
        records: { normalise, now: () => NOW },
      });
    const signal = new AbortController().signal;
    const found = await describe(() => Promise.resolve(userAnswer(adminAttached)))(
      target("iam:GetUser", "bench-user"),
      signal,
    );
    expect(typeof found === "object" && found.record?.kind).toBe("iam.user");
    const denied = await describe(() => Promise.reject(Object.assign(new Error("x"), { name: "AccessDenied" })))(
      target("iam:GetUser", "bench-user"),
      signal,
    );
    expect(denied).toBe("denied");
  });
});

describe("the tick's state pass counts what the describer recorded", () => {
  const config = {
    config: { instance_id: "wardensec", cloudtrail: { source: "auto" } },
    policy: PolicyFile.parse({}),
    allowlists: Allowlists.parse({}),
    hashes: { config_hash: ZERO_HASH, suppressions_hash: ZERO_HASH, allowlists_hash: ZERO_HASH },
  } as unknown as LoadedConfig;
  const pass = (records: EvidenceRecord[]) =>
    hourlyRules(
      config,
      "1",
    )({
      now: OBSERVED as never,
      run_id: RUN,
      hub_account: A,
      events: [],
      receipts: [],
      event_families: [],
      scope: {
        regions_by_account: { [A]: [REGION as Region] },
        clusters: [],
        held: {
          status: "read",
          run_id: RUN,
          age_hours: 1,
          evidence: [],
          receipts: healthyReceipts(),
          regions_by_account: { [A]: [REGION as Region] },
          clusters: [],
        },
      },
      records,
    }).state;

  // The old tick's describer made no record of a principal (an outcome only), so its state pass had nothing to count.
  it("counts the admin user the describer read back, and nothing when the describer kept no record", async () => {
    const nope = () => Promise.reject(new Error("not called"));
    const describer = awsliteDescriber({
      credentialsFor: () => Promise.resolve({ accessKeyId: "AKIAEXAMPLE", secretAccessKey: "secret" }),
      home_region: REGION,
      sdk: {
        bucketPolicy: nope,
        secret: nope,
        dbInstance: nope,
        composed: () => Promise.resolve(userAnswer(adminAttached)),
      },
      records: { normalise, now: () => NOW },
    });
    const out = await describer(target("iam:GetUser", "bench-user"), new AbortController().signal);
    const record = typeof out === "object" ? out.record : undefined;
    expect(record?.kind).toBe("iam.user");
    expect(pass(record === undefined ? [] : [record])?.findings).toBeGreaterThan(0);
    expect(pass([])).toBeNull();
  });
});
