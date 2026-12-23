import { describe, expect, it } from "vitest";
import { ACCOUNT, finding } from "../model/__fixtures__/samples.js";
import type { EventRecord, EvidenceRecord, Finding, KeyedHash } from "../model/index.js";
import { eidFor } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { normaliseCloudTrailRecord } from "../normalise/events.js";
import { HandleTable } from "../normalise/handles.js";
import { IpClassifier } from "../normalise/ipclass.js";
import { dashboardFinding } from "./digest.js";
import { heldHandlesOf, inOwnHandles, NO_HELD, shownFirst } from "./held-handles.js";

// A change check's held records carry the handles of the run that read them. Every one of these cases draws the held
// record's handle so that this run's table holds the same number for another value: what the check reads itself (its
// events) is the only place a name can come from, and it is found by the keyed identity both runs share.

const keyed = keyedHasher();
const OTHER = "eks:network-policy-controller|patch|networking.k8s.aws|policyendpoints||wardensec|allow";
const BUCKET = "audit-logs-example";
const GROUP = "sg-0123456789abcdef0";
const TRAIL_ARN = `arn:aws:cloudtrail:us-east-1:${ACCOUNT}:trail/org-trail`;
const ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/vendor-access`;
let serial = 0;

function call(source: string, name: string, request: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  serial += 1;
  return {
    eventVersion: "1.09",
    userIdentity: { type: "IAMUser", principalId: "AIDAEXAMPLE0000000001", arn: `arn:aws:iam::${ACCOUNT}:user/alice` },
    eventTime: "2026-11-14T04:12:00Z",
    eventSource: `${source}.amazonaws.com`,
    eventName: name,
    awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.7",
    userAgent: "aws-cli/2.17.0",
    requestParameters: request,
    responseElements: null,
    eventID: `4b1c9e0a-1234-4abc-8def-${serial.toString(16).padStart(12, "0")}`,
    readOnly: false,
    recipientAccountId: ACCOUNT,
    ...extra,
  };
}

function run(raws: Record<string, unknown>[]): { handles: HandleTable; events: EventRecord[]; taken: string } {
  const handles = new HandleTable({ rng: seededRng(7) });
  // This run drew the held record's number first, for something else.
  const taken = handles.resource(OTHER);
  const ctx = {
    keyed,
    handles,
    ipClass: IpClassifier.from(["198.51.100.0/24"], [], [], [], []),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [],
  };
  const events = raws.map((raw) => {
    const r = normaliseCloudTrailRecord(raw, ctx);
    if (!r.ok) throw new Error(`fixture rejected: ${r.detail}`);
    return r.record;
  });
  return { handles, events, taken };
}

function held(
  kind: EvidenceRecord["kind"],
  type: string,
  id: string,
  handle: string,
  arnH?: KeyedHash,
): EvidenceRecord {
  return {
    eid: eidFor(kind, ACCOUNT, "global", id),
    ahash: "a".repeat(64),
    vhash: "b".repeat(64),
    kind,
    source: {
      api: "s3:ListBuckets",
      account: ACCOUNT,
      region: "global",
      page: 1,
      response_sha256: "c".repeat(64),
      request: {},
    },
    resource: { type, stable_id_h: keyed(id), handle: handle as `res-${number}` },
    observed_at: "2026-11-14T04:00:00.000Z",
    material: arnH === undefined ? {} : { Arn_h: arnH },
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
  } as EvidenceRecord;
}

function citing(...records: EvidenceRecord[]): Finding {
  return {
    ...finding(),
    evidence: records.map((r) => ({ ref: r.eid, fields: [], ahash_at_eval: r.ahash })),
    resources: records.map((r) => ({ handle: r.resource.handle, type: r.resource.type, asset_class: r.asset_class })),
  } as Finding;
}

const nameOf = (handles: HandleTable, h: string | null) => (h === null ? null : String(handles.expand(h)?.text));

describe("a held record's resource, named in this run", () => {
  it("names a bucket by the policy write that named it", () => {
    const { handles, events, taken } = run([call("s3", "PutBucketPolicy", { bucketName: BUCKET })]);
    const record = held("s3.bucket", "AWS::S3::Bucket", BUCKET, taken);
    const f = citing(record);
    const own = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed }).own(f, f.resources[0] as never);
    expect(own).not.toBe(taken);
    expect(nameOf(handles, own)).toBe(BUCKET);
  });

  it("names a security group by the rule write that named it", () => {
    const { handles, events, taken } = run([call("ec2", "AuthorizeSecurityGroupIngress", { groupId: GROUP })]);
    const record = held("ec2.security_group", "AWS::EC2::SecurityGroup", GROUP, taken);
    const f = citing(record);
    const own = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed }).own(f, f.resources[0] as never);
    expect(nameOf(handles, own)).toBe(GROUP);
  });

  it("names a trail by the stop call that named it by its bare name", () => {
    const { handles, events, taken } = run([call("cloudtrail", "StopLogging", { name: "org-trail" })]);
    const record = held("cloudtrail.trail", "AWS::CloudTrail::Trail", TRAIL_ARN, taken);
    const f = citing(record);
    const own = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed }).own(f, f.resources[0] as never);
    expect(nameOf(handles, own)).toBe("org-trail");
  });

  it("names a role by the ARN its creation returned, and by the bare name a trust write named", () => {
    const created = run([
      call("iam", "CreateRole", { roleName: "vendor-access" }, { responseElements: { role: { arn: ROLE_ARN } } }),
    ]);
    const record = held("iam.role", "AWS::IAM::Role", "AROAEXAMPLE0000000041", created.taken, keyed(ROLE_ARN));
    const f = citing(record);
    const input = { held: [record], evidence: [], events: created.events, handles: created.handles, keyed };
    expect(nameOf(created.handles, heldHandlesOf(input).own(f, f.resources[0] as never))).toBe(ROLE_ARN);

    const trust = run([call("iam", "UpdateAssumeRolePolicy", { roleName: "vendor-access" })]);
    const other = { ...input, events: trust.events, handles: trust.handles };
    expect(nameOf(trust.handles, heldHandlesOf(other).own(f, f.resources[0] as never))).toBe(ROLE_ARN);
  });

  it("names the account's public access block by its one word, as a full scan does", () => {
    const { handles, events, taken } = run([]);
    const record = held("s3.account_pab", "AWS::S3::AccountPublicAccessBlock", "account-public-access-block", taken);
    const f = citing(record);
    const own = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed }).own(f, f.resources[0] as never);
    expect(nameOf(handles, own)).toBe("account-public-access-block");
  });

  it("names nothing where nothing this run read names the resource, and never this run's entry of that number", () => {
    const { handles, events, taken } = run([call("s3", "PutBucketPolicy", { bucketName: "another-bucket" })]);
    const record = held("s3.bucket", "AWS::S3::Bucket", BUCKET, taken);
    const f = citing(record);
    const held_ = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed });
    expect(held_.own(f, f.resources[0] as never)).toBeNull();
    // Out of what reads this run's numbering, the resource is dropped rather than looked up.
    expect(inOwnHandles(f, held_).resources).toEqual([]);
  });

  it("leaves a resource this run named itself as it is, whatever number a cited held record has", () => {
    const { handles, events, taken } = run([call("s3", "PutBucketPolicy", { bucketName: BUCKET })]);
    const record = held("s3.bucket", "AWS::S3::Bucket", BUCKET, taken);
    const f = { ...citing(record), resources: [{ handle: taken, type: "AWS::IAM::Role", asset_class: "identity" }] };
    const held_ = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed });
    expect(held_.own(f as Finding, f.resources[0] as never)).toBe(taken);
    expect(NO_HELD.own(f as Finding, f.resources[0] as never)).toBe(taken);
    expect(inOwnHandles(f as Finding, held_)).toBe(f);
  });

  it("names nothing for one number two held records of different resources share", () => {
    // Two records a five-minute check read, each normalised under a table of its own, drew the same number.
    const { handles, events, taken } = run([
      call("s3", "PutBucketPolicy", { bucketName: BUCKET }),
      call("s3", "PutBucketPolicy", { bucketName: "another-bucket" }),
    ]);
    const one = held("s3.bucket", "AWS::S3::Bucket", BUCKET, taken);
    const two = held("s3.bucket", "AWS::S3::Bucket", "another-bucket", taken);
    const f = citing(one, two);
    expect(
      heldHandlesOf({ held: [one, two], evidence: [], events, handles, keyed }).own(f, f.resources[0] as never),
    ).toBeNull();
  });

  it("keeps a resource of this run that a cited call names, whatever held record of its type shares the number", () => {
    const created = `arn:aws:iam::${ACCOUNT}:role/made-today`;
    const { handles, events } = run([
      call("iam", "CreateRole", { roleName: "made-today" }, { responseElements: { role: { arn: created } } }),
      call("iam", "UpdateAssumeRolePolicy", { roleName: "vendor-access" }),
    ]);
    const create = events[0] as EventRecord;
    const own = create.resources[0]?.handle as string;
    // A held role, another resource, that drew the same number in its own run.
    const record = held("iam.role", "AWS::IAM::Role", "AROAEXAMPLE0000000041", own, keyed(ROLE_ARN));
    const f = {
      ...citing(record),
      evidence: [{ ref: create.tid, fields: [], ahash_at_eval: "a".repeat(64) }, ...citing(record).evidence],
      resources: [{ handle: own, type: "AWS::IAM::Role", asset_class: "identity" }],
    } as Finding;
    const resolved = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed }).own(
      f,
      f.resources[0] as never,
    );
    expect(nameOf(handles, resolved)).toBe(created);
  });

  it("names a held record a finding names without citing it by its identity, never by this run's entry", () => {
    const { handles, events, taken } = run([call("s3", "PutBucketPolicy", { bucketName: BUCKET })]);
    const record = held("s3.bucket", "AWS::S3::Bucket", BUCKET, taken);
    const f = { ...citing(record), evidence: [] } as Finding;
    const held_ = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed });
    expect(nameOf(handles, held_.own(f, f.resources[0] as never))).toBe(BUCKET);
    // Nothing this run read names it: no name, never the other entry under that number.
    const quiet = run([]);
    const none = heldHandlesOf({ held: [record], evidence: [], events: quiet.events, handles: quiet.handles, keyed });
    expect(none.own(f, f.resources[0] as never)).toBeNull();
  });

  // A call's request values carry no type: a number one of them shares with a held record of another kind is not
  // that record's name here.
  const keyFinding = (tid: string, handle: string, type: string) =>
    ({
      ...finding(),
      evidence: [{ ref: tid, fields: [], ahash_at_eval: "a".repeat(64) }],
      resources: [{ handle, type, asset_class: "identity" }],
    }) as Finding;

  it("never names a held key it does not cite by a cited call's request value of the same number", () => {
    const { handles, events } = run([call("s3", "PutBucketPolicy", { bucketName: BUCKET })]);
    const write = events[0] as EventRecord;
    const number = write.request.bucketName as string;
    // A held key, named by the revocation rule without citing it, that drew the bucket's number in its own run.
    const key = held("iam.access_key", "AWS::IAM::AccessKey", "AKIAEXAMPLE0000000042", number);
    const f = keyFinding(write.tid, number, "AWS::IAM::AccessKey");
    const resolved = heldHandlesOf({ held: [key], evidence: [], events, handles, keyed }).own(
      f,
      f.resources[0] as never,
    );
    expect(resolved).toBeNull();
  });

  it("keeps this run's name for what a cited call's request names, alone or as the same resource in both runs", () => {
    const { handles, events } = run([call("s3", "PutBucketPolicy", { bucketName: BUCKET })]);
    const write = events[0] as EventRecord;
    const number = write.request.bucketName as string;
    const f = keyFinding(write.tid, number, "AWS::S3::Bucket");
    // No held record of that kind under that number.
    const other = held("iam.access_key", "AWS::IAM::AccessKey", "AKIAEXAMPLE0000000042", number);
    expect(heldHandlesOf({ held: [other], evidence: [], events, handles, keyed }).own(f, f.resources[0] as never)).toBe(
      number,
    );
    // The held record is the same bucket, under the same number.
    const same = held("s3.bucket", "AWS::S3::Bucket", BUCKET, number);
    const own = heldHandlesOf({ held: [same], evidence: [], events, handles, keyed }).own(f, f.resources[0] as never);
    expect(nameOf(handles, own)).toBe(BUCKET);
  });
});

describe("a five-minute check's held policy and instance profile, named by the write the check read", () => {
  const ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess";
  const PROFILE = `arn:aws:iam::${ACCOUNT}:instance-profile/bench-profile`;

  it("names an AWS-owned policy by the ARN an AttachUserPolicy or AttachRolePolicy call gave", () => {
    for (const [name, request] of [
      ["AttachUserPolicy", { userName: "bench-user", policyArn: ADMIN }],
      ["AttachRolePolicy", { roleName: "bench-host", policyArn: ADMIN }],
    ] as const) {
      const { handles, events, taken } = run([call("iam", name, request)]);
      const record = held("iam.policy", "AWS::IAM::Policy", "ANPAEXAMPLEADMIN0001", taken, keyed(ADMIN));
      const f = citing(record);
      const own = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed }).own(
        f,
        f.resources[0] as never,
      );
      expect(nameOf(handles, own), name).toBe(ADMIN);
    }
  });

  it("names an instance profile by the name an AddRoleToInstanceProfile call gave, in its account", () => {
    const { handles, events, taken } = run([
      call("iam", "AddRoleToInstanceProfile", { instanceProfileName: "bench-profile", roleName: "bench-host" }),
    ]);
    const record = held("iam.instance_profile", "AWS::IAM::InstanceProfile", "AIPAEXAMPLE0001", taken, keyed(PROFILE));
    const f = citing(record);
    const own = heldHandlesOf({ held: [record], evidence: [], events, handles, keyed }).own(f, f.resources[0] as never);
    expect(nameOf(handles, own)).toBe(PROFILE);
    // Another profile of the account is not named by it.
    const other = held(
      "iam.instance_profile",
      "AWS::IAM::InstanceProfile",
      "AIPAEXAMPLE0002",
      taken,
      keyed(`${PROFILE}-2`),
    );
    const g = citing(other);
    expect(
      heldHandlesOf({ held: [other], evidence: [], events, handles, keyed }).own(g, g.resources[0] as never),
    ).toBeNull();
  });
});

describe("what a cited call names on a finding", () => {
  const shownNames = (handles: HandleTable, f: Finding, events: EventRecord[]) =>
    heldHandlesOf({ held: [], evidence: [], events, handles, keyed })
      .shown(f, true)
      .map((x) => (x.own === null ? null : String(handles.expand(x.own)?.text)));
  const about = (rule: string, events: EventRecord[], resources: Finding["resources"]): Finding =>
    ({
      ...finding(),
      rule_id: rule,
      evidence: events.map((e) => ({ ref: e.tid, fields: [], ahash_at_eval: "a".repeat(64) })),
      resources,
    }) as Finding;
  const caller = (e: EventRecord) => ({
    handle: e.principal.handle,
    type: "AWS::IAM::Principal",
    asset_class: "identity" as const,
  });

  it("is nothing from reads a lister chose: a listing burst leads with its principal and shows no chosen name", () => {
    const reads = Array.from({ length: 26 }, (_, i) => ({
      ...call("iam", "GetRole", { roleName: `chosen-name-${i}` }),
      readOnly: true,
    }));
    const { handles, events } = run(reads);
    const f = about("V-043", events, [caller(events[0] as EventRecord)]);
    const shown = shownNames(handles, f, events);
    expect(shown).toEqual([`arn:aws:iam::${ACCOUNT}:user/alice`]);
    expect(JSON.stringify(shown)).not.toContain("chosen-name");
  });

  it("is nothing from a refused write, and the role from the same write when it succeeded", () => {
    const trust = (extra: Record<string, unknown>) =>
      call("iam", "UpdateAssumeRolePolicy", { roleName: "vendor-access", policyDocument: "{}" }, extra);
    const refused = run([trust({ errorCode: "AccessDenied", errorMessage: "denied" })]);
    const f = about("V-009", refused.events, [caller(refused.events[0] as EventRecord)]);
    expect(shownNames(refused.handles, f, refused.events)).toEqual([`arn:aws:iam::${ACCOUNT}:user/alice`]);
    const done = run([trust({})]);
    const g = about("V-009", done.events, [caller(done.events[0] as EventRecord)]);
    expect(shownNames(done.handles, g, done.events)).toEqual([ROLE_ARN, `arn:aws:iam::${ACCOUNT}:user/alice`]);
  });

  it("keeps the caller first where the rule is about the caller, with what its writes name after it", () => {
    const { handles, events } = run([call("iam", "CreateRole", { roleName: "vendor-access" })]);
    const f = about("V-017a", events, [caller(events[0] as EventRecord)]);
    expect(shownNames(handles, f, events)).toEqual([`arn:aws:iam::${ACCOUNT}:user/alice`, ROLE_ARN]);
  });

  it("is an IAM name only from IAM's own calls: a security group write's group name is no IAM group", () => {
    const { handles, events } = run([
      call("ec2", "AuthorizeSecurityGroupIngress", { groupId: GROUP, groupName: "default", ipPermissions: {} }),
    ]);
    const f = about("V-051", events, [caller(events[0] as EventRecord)]);
    const shown = heldHandlesOf({ held: [], evidence: [], events, handles, keyed }).shown(f, true);
    expect(shown.map((x) => x.type)).toEqual(["AWS::EC2::SecurityGroup", "AWS::IAM::Principal"]);
    expect(JSON.stringify(shown.map((x) => handles.expand(String(x.own))?.text))).not.toContain("group/default");
  });
});

describe("what cited writes name, ranked and counted", () => {
  const ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess";
  const BACKDOOR = `arn:aws:iam::${ACCOUNT}:role/backdoor`;
  // Four bucket versioning calls first, then an admin policy attached to a role, as the finding cites them.
  const day = () => {
    const writes = [
      ...[0, 1, 2, 3].map((i) => call("s3", "PutBucketVersioning", { bucketName: `throwaway-${i}` })),
      call("iam", "AttachRolePolicy", { roleName: "backdoor", policyArn: ADMIN }),
    ];
    const { handles, events } = run(writes);
    const e = events[0] as EventRecord;
    const caller = { handle: e.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" as const };
    const about = (rule: string) =>
      ({
        ...finding(),
        rule_id: rule,
        evidence: events.map((x) => ({ ref: x.tid, fields: [], ahash_at_eval: "a".repeat(64) })),
        resources: [caller],
      }) as Finding;
    const held = heldHandlesOf({ held: [], evidence: [], events, handles, keyed });
    const text = (rule: string) =>
      held.shown(about(rule), true).map((x) => String(handles.expand(String(x.own))?.text));
    return { handles, held, about, text, caller };
  };
  const BUCKETS = [0, 1, 2, 3].map((i) => `throwaway-${i}`);
  const ALICE = `arn:aws:iam::${ACCOUNT}:user/alice`;

  it("leads with the role and the policy before the buckets, and counts every name", () => {
    const { text } = day();
    expect(text("V-003")).toEqual([BACKDOOR, ADMIN, ...BUCKETS, ALICE]);
    // Where the caller is the subject, the caller first and the same ranked names after it.
    expect(text("V-017")).toEqual([ALICE, BACKDOOR, ADMIN, ...BUCKETS]);
  });

  it("puts all of them on the board row and its count, and the shortest list keeps the finding's own", () => {
    const { handles, held, about, caller } = day();
    const f = about("V-003");
    const row = dashboardFinding(f, {
      handles,
      verdicts: null,
      suppressions: [],
      accounts: [],
      coverage: { receipts: [] } as never,
      made: new Set([f.fingerprint]),
      held,
    });
    expect(row.resources_total).toBe(7);
    expect(row.resources.map((r) => r.name)).toEqual(expect.arrayContaining([BACKDOOR, ADMIN]));
    expect(row.resources[0]?.name).toBe(BACKDOOR);
    expect(shownFirst(held.shown(f, true), 3).map((x) => x.handle)).toContain(caller.handle);
  });
});

describe("which calls name a resource on a finding", () => {
  const alice = `arn:aws:iam::${ACCOUNT}:user/alice`;
  const names = (raw: Record<string, unknown>) => {
    const { handles, events } = run([raw]);
    const e = events[0] as EventRecord;
    const f = {
      ...finding(),
      rule_id: "V-009",
      evidence: [{ ref: e.tid, fields: [], ahash_at_eval: "a".repeat(64) }],
      resources: [{ handle: e.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" }],
    } as Finding;
    return heldHandlesOf({ held: [], evidence: [], events, handles, keyed })
      .shown(f, true)
      .map((x) => String(handles.expand(String(x.own))?.text));
  };

  it("is only a write in the table: a call outside it, or one marked read-only, names nothing", () => {
    expect(names(call("iam", "TagRole", { roleName: "vendor-access" }))).toEqual([alice]);
    expect(names({ ...call("iam", "CreateRole", { roleName: "vendor-access" }), readOnly: true })).toEqual([alice]);
    expect(names(call("iam", "CreateRole", { roleName: "vendor-access" }))).toEqual([ROLE_ARN, alice]);
  });
});
