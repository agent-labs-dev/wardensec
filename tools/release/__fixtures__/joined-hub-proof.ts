import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { canonTemplate } from "../../../src/release/canon.js";

type Statement = {
  Sid?: string;
  Action?: string | string[];
  Resource?: unknown;
  Condition?: unknown;
  [field: string]: unknown;
};
interface Resource {
  Type: string;
  Condition?: string;
  Properties: { PolicyDocument?: { Statement: Statement[] }; [field: string]: unknown };
}
interface Hub {
  Conditions: Record<string, unknown>;
  Parameters: Record<string, { Default?: string }>;
  Metadata?: unknown;
  Resources: Record<string, Resource>;
}

const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const decode = (bytes: Uint8Array) => JSON.parse(Buffer.from(canonTemplate(bytes)).toString("utf8")) as Hub;
const sub = (value: string) => ({ "Fn::Sub": value });

function policy(hub: Hub, id: string): Statement[] {
  const statement = hub.Resources[id]?.Properties.PolicyDocument?.Statement;
  assert.ok(statement, id);
  return statement;
}

function bySid(rows: Statement[], sid: string): Statement {
  const row = rows.find((statement) => statement.Sid === sid);
  assert.ok(row, sid);
  return row;
}

function sortField(row: Statement, field: "Action" | "Resource") {
  const values = row[field];
  assert.ok(Array.isArray(values), field);
  values.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
}

/** Compare canonical template values. The gate separately binds the exact packed bytes and canonical hashes. */
export function proveJoinedHubDelta(stock: Uint8Array, approved: Uint8Array, joined: Uint8Array): void {
  assert.equal(sha(stock), "7191a4b676a78bd3355538058920f8953e43211af1cab19fe938ad1e3a69829d");
  assert.equal(sha(approved), "b5ed07d47e62952edabd98a5ac78260e4ce551dfac097f978a74933b98d99918");
  const original = decode(stock);
  const reviewed = decode(approved);

  const changed = [...new Set([...Object.keys(original.Resources), ...Object.keys(reviewed.Resources)])].filter(
    (id) => JSON.stringify(original.Resources[id]) !== JSON.stringify(reviewed.Resources[id]),
  );
  assert.deepEqual(changed.sort(), [
    "HubTrailRecon",
    "LaneInRule",
    "LaneQueuePolicy",
    "LaneReconInRule",
    "LaneUndeliveredAlarm",
  ]);
  assert.equal(reviewed.Parameters.ReconEnabled?.Default, "no");
  assert.deepEqual(reviewed.Conditions.ReconOn, { "Fn::Equals": [{ Ref: "ReconEnabled" }, "yes"] });
  assert.equal(reviewed.Resources.HubTrailRecon?.Condition, "ReconOn");

  const expected = structuredClone(reviewed);
  const actual = decode(joined);
  const reads = policy(expected, "ReadExtras");
  const scanner = bySid(reads, "ScannerReads");
  assert.ok(Array.isArray(scanner.Action));
  const moved = bySid(reads, "CollectorReads").Action;
  assert.ok(Array.isArray(moved));
  assert.deepEqual([...moved].sort(), [
    "account:GetRegionOptStatus",
    "account:ListRegions",
    "ec2:GetInstanceMetadataDefaults",
    "ec2:GetSnapshotBlockPublicAccessState",
    "guardduty:DescribePublishingDestination",
  ]);
  scanner.Action.push(
    ...moved,
    "ec2:DescribeInternetGateways",
    "ec2:DescribeNetworkAcls",
    "ec2:DescribeRouteTables",
    "ec2:DescribeVpcBlockPublicAccessOptions",
    "elasticloadbalancing:DescribeTargetGroupAttributes",
  );
  reads.splice(reads.indexOf(bySid(reads, "CollectorReads")), 1);
  const selfCheck = bySid(reads, "SelfCheck");
  assert.ok(Array.isArray(selfCheck.Action));
  selfCheck.Action = selfCheck.Action.filter((action) => action !== "sns:GetTopicAttributes");
  for (const hub of [expected, actual]) {
    for (const sid of ["ScannerReads", "SelfCheck"]) sortField(bySid(policy(hub, "ReadExtras"), sid), "Action");
  }

  for (const sid of ["RunObjectsWriteOnce", "NoUnversionedDelete"]) {
    const row = bySid(policy(expected, "StateBucketPolicy"), sid);
    assert.ok(Array.isArray(row.Resource), sid);
    const prefix = `arn:\${AWS::Partition}:s3:::\${StateBucket}/wardensec/\${InstallId}/`;
    row.Resource.push(sub(`${prefix}notify/case-intents/*`), sub(`${prefix}profiles/log/notify/case-intents/*`));
    for (const hub of [expected, actual]) sortField(bySid(policy(hub, "StateBucketPolicy"), sid), "Resource");
  }

  const authority = policy(expected, "AuthorityBucketPolicy");
  const retire = sub(`arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/Wardensec-Gate-Retire`);
  const snapshot = sub(`arn:\${AWS::Partition}:s3:::\${AuthorityBucket}/uninstall/manifests/*`);
  const notary = sub(`arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/Wardensec-Authority-Notary`);
  bySid(authority, "NotaryOnlyWrites").Condition = { ArnNotEquals: { "aws:PrincipalArn": [notary, retire] } };
  const deny = { Action: "s3:PutObject", Effect: "Deny", Principal: "*" };
  authority.push(
    {
      ...deny,
      Sid: "RetireWritesOnlySnapshot",
      NotResource: snapshot,
      Condition: { ArnEquals: { "aws:PrincipalArn": retire } },
    },
    {
      ...deny,
      Sid: "OnlyRetireWritesSnapshot",
      Resource: snapshot,
      Condition: { ArnNotEquals: { "aws:PrincipalArn": retire } },
    },
    {
      ...deny,
      Sid: "RetireSnapshotWriteOnce",
      Resource: snapshot,
      Condition: { StringNotEquals: { "s3:if-none-match": "*" } },
    },
  );
  for (const hub of [expected, actual])
    policy(hub, "AuthorityBucketPolicy").sort((a, b) => (a.Sid ?? "").localeCompare(b.Sid ?? ""));

  assert.deepEqual(actual, expected);
}
