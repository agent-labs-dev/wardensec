import { describe, expect, it } from "vitest";
import { ACCOUNT, OTHER_ACCOUNT } from "../model/__fixtures__/samples.js";
import { EventRecord } from "../model/index.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "./events.js";
import { HandleTable } from "./handles.js";
import { IpClassifier } from "./ipclass.js";
import { roleKey, userKey } from "./lineage.js";

// The lineage facts leave the normaliser keyed, from AWS-written fields only, and key the same identity the same
// way on both sides: the user a CreateUser names is the IAM user that later calls; the role a CreateRole or AssumeRole
// names is the role whose sessions later call; an instance's, function's or task's id is the session name its role
// sessions carry.

const keyed = keyedHasher();
const OUTSIDE = "999988887777";
const ctx = (): EventContext => ({
  keyed,
  handles: new HandleTable({ rng: seededRng(9) }),
  ipClass: IpClassifier.from([], [], [], [], []),
  orgAccounts: new Set([ACCOUNT, OTHER_ACCOUNT]),
});

let n = 0;
function record(source: string, name: string, over: Record<string, unknown> = {}): EventRecord {
  n += 1;
  const raw = {
    eventVersion: "1.08",
    userIdentity: {
      type: "IAMUser",
      arn: `arn:aws:iam::${ACCOUNT}:user/alice`,
      accountId: ACCOUNT,
      accessKeyId: "AKIAALICE00000000001",
      userName: "alice",
    },
    eventTime: "2026-09-08T03:12:08Z",
    eventSource: source,
    eventName: name,
    awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.7",
    userAgent: "aws-cli/2.15.0",
    eventID: `4b1c9e0a-1234-4abc-8def-${String(n).padStart(12, "0")}`,
    readOnly: false,
    recipientAccountId: ACCOUNT,
    ...over,
  };
  const r = normaliseCloudTrailRecord(raw, ctx());
  if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
  expect(EventRecord.safeParse(r.record).success).toBe(true);
  return r.record;
}

const roleSession = (role: string, session: string, extra: Record<string, unknown> = {}) => ({
  type: "AssumedRole",
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${role}/${session}`,
  accountId: ACCOUNT,
  accessKeyId: "ASIASESSION000000001",
  sessionContext: {
    sessionIssuer: {
      type: "Role",
      arn: `arn:aws:iam::${ACCOUNT}:role/app/${role}`,
      accountId: ACCOUNT,
      userName: role,
    },
    ...extra,
  },
});

describe("lineage facts", () => {
  it("key a created user as the user who later calls", () => {
    const created = record("iam.amazonaws.com", "CreateUser", { requestParameters: { userName: "mallory" } });
    expect(created.lineage).toEqual({ user_h: keyed(userKey(ACCOUNT, "mallory")) });
    const later = record("s3.amazonaws.com", "ListBuckets", {
      userIdentity: {
        type: "IAMUser",
        arn: `arn:aws:iam::${ACCOUNT}:user/mallory`,
        accountId: ACCOUNT,
        userName: "mallory",
      },
    });
    expect(later.principal.name_h).toBe(created.lineage?.user_h);
    expect(later.principal.session_name_h).toBeUndefined();
  });

  it("key a created or assumed role as the role whose sessions call, and the session name apart", () => {
    const created = record("iam.amazonaws.com", "CreateRole", { requestParameters: { roleName: "worker" } });
    const assumed = record("sts.amazonaws.com", "AssumeRole", {
      requestParameters: { roleArn: `arn:aws:iam::${ACCOUNT}:role/app/worker`, roleSessionName: "s1" },
      responseElements: { credentials: { accessKeyId: "ASIASESSION000000001" } },
    });
    const session = record("s3.amazonaws.com", "ListBuckets", { userIdentity: roleSession("worker", "s1") });
    expect(created.lineage?.role_h).toBe(keyed(roleKey(ACCOUNT, "worker")));
    expect(assumed.lineage?.role_h).toBe(created.lineage?.role_h);
    expect(session.principal.name_h).toBe(created.lineage?.role_h);
    expect(session.principal.session_name_h).toBe(keyed("s1"));
  });

  it("record a trust policy's outside accounts, never the organization's or the event's own", () => {
    const doc = {
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { AWS: [`arn:aws:iam::${OUTSIDE}:root`, OTHER_ACCOUNT, ACCOUNT] },
          Action: "sts:AssumeRole",
        },
        { Effect: "Deny", Principal: { AWS: "111111111111" }, Action: "sts:AssumeRole" },
        { Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" },
      ],
    };
    const e = record("iam.amazonaws.com", "UpdateAssumeRolePolicy", {
      requestParameters: { roleName: "worker", policyDocument: encodeURIComponent(JSON.stringify(doc)) },
    });
    expect(e.lineage?.outside).toEqual([OUTSIDE]);
    expect(JSON.stringify(e)).not.toContain("worker");
  });

  it("key an instance's id as its role sessions' session name, with the profile it was handed", () => {
    const run = record("ec2.amazonaws.com", "RunInstances", {
      requestParameters: { iamInstanceProfile: { arn: `arn:aws:iam::${ACCOUNT}:instance-profile/admin` } },
      responseElements: { instancesSet: { items: [{ instanceId: "i-0b" }, { instanceId: "i-0a" }] } },
    });
    expect(run.lineage).toEqual({
      workload: "instance",
      passed_h: keyed(`arn:aws:iam::${ACCOUNT}:instance-profile/admin`),
      workloads_h: [keyed("i-0a"), keyed("i-0b")],
    });
    const session = record("s3.amazonaws.com", "ListBuckets", {
      userIdentity: roleSession("admin", "i-0a", { ec2RoleDelivery: "2.0" }),
    });
    expect(run.lineage?.workloads_h).toContain(session.principal.session_name_h);
    expect(session.principal.ec2_role_delivery).toBe(true);
  });

  it("key a function by its plain name under the role it was handed, and a task by its task id", () => {
    const role = `arn:aws:iam::${ACCOUNT}:role/app/fn`;
    const fn = record("lambda.amazonaws.com", "CreateFunction20150331", {
      requestParameters: { functionName: `arn:aws:lambda:us-east-1:${ACCOUNT}:function:exfil:1`, role },
    });
    expect(fn.lineage).toEqual({ workload: "function", passed_h: keyed(role), workloads_h: [keyed("exfil")] });
    const session = record("s3.amazonaws.com", "ListBuckets", { userIdentity: roleSession("fn", "exfil") });
    expect(session.principal.session_issuer_h).toBe(fn.lineage?.passed_h);
    const task = record("ecs.amazonaws.com", "RunTask", {
      requestParameters: { overrides: { taskRoleArn: role } },
      responseElements: { tasks: [{ taskArn: `arn:aws:ecs:us-east-1:${ACCOUNT}:task/c1/0123abcd` }] },
    });
    expect(task.lineage).toEqual({ workload: "task", passed_h: keyed(role), workloads_h: [keyed("0123abcd")] });
  });

  it("record nothing for a call that names nothing the tree reads", () => {
    expect(record("s3.amazonaws.com", "ListBuckets").lineage).toBeUndefined();
  });
});
