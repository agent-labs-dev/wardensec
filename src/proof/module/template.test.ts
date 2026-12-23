import { describe, expect, it } from "vitest";
import { templateShape } from "../../../tools/release/assemble.js";
import { PROOF_FILES } from "../../release/files.js";
import { proofKeyPolicy, proofKeyRequest } from "../estate-key.js";
import { MODULE_PIECES, PROOF_MODULE_OWED } from "../module.js";
import { ADMIN, evaluate, type PolicyDoc } from "../policy-eval.js";
import { STATE_TABLE_ENV } from "../runner/lambda.js";
import { ATTESTOR_ENV, attestorPolicy, attestorTrust } from "./attestor.js";
import { ATTESTOR_ZIP, estateNames, MODULE_TAG_VALUE, moduleNames } from "./names.js";
import { refereePolicy, refereeTrust } from "./referee.js";
import { runSessionPolicy, runSessionTrust } from "./run-session.js";
import { runSessionReachPolicy } from "./run-session-reach.js";
import {
  ACCOUNT_SLOT,
  ACCOUNT_SUB,
  ESTATE_SLOTS,
  moduleRunnerPolicy,
  moduleTemplate,
  REGION_SLOT,
  recordsBucketPolicy,
  renderModule,
  resolveModule,
  runnerTrust,
} from "./template.js";

type Res = { Type: string; DeletionPolicy?: string; Properties: Record<string, unknown> };

const HUB = "111111111111";
const REGION = "eu-west-1";
const n = moduleNames(HUB, REGION);
const ESTATE = {
  install: "abcdefgh",
  trailLogGroup: "aws-cloudtrail-logs",
  clusterAuditLogGroup: "/aws/eks/prod/cluster",
};
const e = estateNames(n, ESTATE);
const resolved = resolveModule(renderModule(), HUB, REGION, ESTATE) as { Resources: Record<string, Res> };
const R = resolved.Resources;
const prop = (id: string, k: string): unknown => R[id]?.Properties[k];

describe("the Proof module template", () => {
  it("passes the released-template shape rules", () => {
    expect(templateShape(Buffer.from(moduleTemplate().body))).toEqual([]);
  });

  it("is the same bytes every time and names no account or Region of its own", () => {
    expect(moduleTemplate()).toEqual(moduleTemplate());
    const body = moduleTemplate().body;
    expect(body).not.toContain(ACCOUNT_SLOT);
    expect(body).not.toContain(REGION_SLOT);
    for (const slot of Object.values(ESTATE_SLOTS)) expect(body).not.toContain(slot);
    expect(body).not.toMatch(/\d{12}/);
    expect(body).toContain(ACCOUNT_SUB);
  });

  it("carries the runner, its table, its log group, the records bucket, R1b, R2 with the executor, R6, R9, R8 and R7", () => {
    expect(Object.fromEntries(Object.entries(R).map(([id, r]) => [id, r.Type]))).toEqual({
      ProofRecordsBucket: "AWS::S3::Bucket",
      ProofRecordsBucketPolicy: "AWS::S3::BucketPolicy",
      ProofStateTable: "AWS::DynamoDB::Table",
      ProofRunnerLogGroup: "AWS::Logs::LogGroup",
      ProofRunnerRole: "AWS::IAM::Role",
      ProofRunnerFunction: "AWS::Lambda::Function",
      ProofRunSessionPolicy: "AWS::IAM::ManagedPolicy",
      ProofRunSessionReachPolicy: "AWS::IAM::ManagedPolicy",
      ProofRunSessionRole: "AWS::IAM::Role",
      ProofExecutorLogGroup: "AWS::Logs::LogGroup",
      ProofEcsCluster: "AWS::ECS::Cluster",
      ProofExecutorRole: "AWS::IAM::Role",
      ProofExecutorPullRole: "AWS::IAM::Role",
      ProofExecutorTaskDefinition: "AWS::ECS::TaskDefinition",
      ProofPodExecRole: "AWS::IAM::Role",
      ProofStopLogGroup: "AWS::Logs::LogGroup",
      ProofStopRole: "AWS::IAM::Role",
      ProofStopFunction: "AWS::Lambda::Function",
      ProofStopScheduleRole: "AWS::IAM::Role",
      ProofSentinelRule: "AWS::Events::Rule",
      ProofStopFromSentinel: "AWS::Lambda::Permission",
      ProofStopFromConsole: "AWS::Lambda::Permission",
      ProofStopFromOperator: "AWS::Lambda::Permission",
      ProofRefereeRole: "AWS::IAM::Role",
      ProofKey: "AWS::KMS::Key",
      ProofAttestorLogGroup: "AWS::Logs::LogGroup",
      ProofAttestorRole: "AWS::IAM::Role",
      ProofAttestorFunction: "AWS::Lambda::Function",
    });
  });

  it("puts every principal under the proof path with the module tag", () => {
    for (const [id, r] of Object.entries(R)) {
      if (r.Type === "AWS::IAM::Role" || r.Type === "AWS::IAM::ManagedPolicy")
        expect(r.Properties.Path, id).toBe("/wardensec-proof/");
      if (r.Type === "AWS::IAM::Role")
        expect(r.Properties.Tags, id).toEqual([{ Key: "wardensec-proof", Value: MODULE_TAG_VALUE }]);
    }
    // No run id can take the module's tag value, so the lister's sweep for a run never meets the module.
    expect(MODULE_TAG_VALUE).not.toMatch(/^[a-z0-9]{6,12}$/);
  });

  it("gives R1 the runner policy and a Lambda trust pinned to the hub", () => {
    expect(prop("ProofRunnerRole", "RoleName")).toBe("Proof-Runner");
    expect(prop("ProofRunnerRole", "AssumeRolePolicyDocument")).toEqual(runnerTrust(n));
    expect(prop("ProofRunnerRole", "Policies")).toEqual([
      { PolicyName: "runner", PolicyDocument: moduleRunnerPolicy(n) },
    ]);
  });

  it("gives R1b its trust and its identity policy as run-session.ts renders them", () => {
    expect(prop("ProofRunSessionRole", "RoleName")).toBe("Proof-RunSession");
    expect(prop("ProofRunSessionRole", "AssumeRolePolicyDocument")).toEqual(runSessionTrust(n));
    expect(prop("ProofRunSessionRole", "ManagedPolicyArns")).toEqual([
      { Ref: "ProofRunSessionPolicy" },
      { Ref: "ProofRunSessionReachPolicy" },
    ]);
    expect(prop("ProofRunSessionPolicy", "PolicyDocument")).toEqual(runSessionPolicy(n));
    expect(prop("ProofRunSessionReachPolicy", "PolicyDocument")).toEqual(runSessionReachPolicy(n));
    expect(prop("ProofRunSessionReachPolicy", "ManagedPolicyName")).toBe("Proof-RunSessionReach");
    expect(prop("ProofRunSessionRole", "PermissionsBoundary")).toBeUndefined();
  });

  it("runs the release's runner zip with the state table named", () => {
    const raw = (renderModule().Resources as Record<string, Res>).ProofRunnerFunction?.Properties.Code as Record<
      string,
      unknown
    >;
    expect(raw.S3Key).toEqual({ "Fn::Sub": `releases/\${Release}/${PROOF_FILES.runner}` });
    const code = prop("ProofRunnerFunction", "Code") as Record<string, unknown>;
    expect(code.S3ObjectVersion).toEqual({ Ref: "RunnerCodeVersion" });
    expect(prop("ProofRunnerFunction", "Environment")).toEqual({
      Variables: { [STATE_TABLE_ENV]: { Ref: "ProofStateTable" } },
    });
    expect(prop("ProofRunnerFunction", "Role")).toEqual({ "Fn::GetAtt": ["ProofRunnerRole", "Arn"] });
    expect(prop("ProofRunnerLogGroup", "LogGroupName")).toBe(n.logGroup);
    expect(prop("ProofRunnerFunction", "FunctionName")).toBe(n.functionName);
  });

  it("keys the run-state table by run, encrypted, recoverable and retained", () => {
    expect(prop("ProofStateTable", "TableName")).toBe(n.stateTable);
    expect(prop("ProofStateTable", "KeySchema")).toEqual([{ AttributeName: "run", KeyType: "HASH" }]);
    expect(prop("ProofStateTable", "SSESpecification")).toEqual({ SSEEnabled: true });
    expect(prop("ProofStateTable", "PointInTimeRecoverySpecification")).toEqual({ PointInTimeRecoveryEnabled: true });
    expect(R.ProofStateTable?.DeletionPolicy).toBe("Retain");
  });

  it("makes the records bucket owner-enforced, private, encrypted, versioned and TLS-only", () => {
    expect(prop("ProofRecordsBucket", "BucketName")).toBe(n.bucket);
    expect(prop("ProofRecordsBucket", "OwnershipControls")).toEqual({
      Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }],
    });
    expect(Object.values(prop("ProofRecordsBucket", "PublicAccessBlockConfiguration") as object)).toEqual([
      true,
      true,
      true,
      true,
    ]);
    expect(JSON.stringify(prop("ProofRecordsBucket", "BucketEncryption"))).toContain("AES256");
    expect(prop("ProofRecordsBucket", "VersioningConfiguration")).toEqual({ Status: "Enabled" });
    expect(R.ProofRecordsBucket?.DeletionPolicy).toBe("Retain");
    const bp = prop("ProofRecordsBucketPolicy", "PolicyDocument") as PolicyDoc;
    expect(bp).toEqual(recordsBucketPolicy(n));
    for (const resource of [n.bucketArn, `${n.bucketArn}/orders/abc123.json`]) {
      const r = { action: "s3:GetObject", resource, context: { "aws:SecureTransport": "false" } };
      expect(evaluate({ identity: [ADMIN, bp], boundary: null }, r)).toBe("explicit_deny");
      expect(
        evaluate({ identity: [ADMIN, bp], boundary: null }, { ...r, context: { "aws:SecureTransport": "true" } }),
      ).toBe("allow");
    }
  });

  it("lets CloudTrail Lake deliver query results under lake/ only, from this hub's stores only", () => {
    const bp = recordsBucketPolicy(n);
    const deliver = bp.Statement.find((s) => s.Sid === "LakeDeliversResults");
    expect(deliver?.Principal).toEqual({ Service: "cloudtrail.amazonaws.com" });
    expect(deliver?.Resource).toBe(`${n.bucketArn}/lake/*`);
    expect(deliver?.Condition).toEqual({
      StringEquals: { "aws:SourceAccount": HUB },
      ArnLike: { "aws:SourceArn": `arn:aws:cloudtrail:${REGION}:${HUB}:eventdatastore/*` },
    });
    for (const s of bp.Statement.filter((x) => x.Effect === "Allow"))
      expect(s.Principal, s.Sid).toEqual({ Service: "cloudtrail.amazonaws.com" });
  });

  it("gives R8 its trust and read-only policy", () => {
    expect(prop("ProofRefereeRole", "RoleName")).toBe("Proof-Referee");
    expect(prop("ProofRefereeRole", "AssumeRolePolicyDocument")).toEqual(refereeTrust(n));
    expect(prop("ProofRefereeRole", "Policies")).toEqual([
      { PolicyName: "referee", PolicyDocument: refereePolicy(n, e) },
    ]);
  });

  it("makes the estate key as estate-key.ts asks for it, retained, after R7 exists", () => {
    const req = proofKeyRequest({ account: HUB }, ESTATE.install);
    expect(prop("ProofKey", "KeySpec")).toBe(req.KeySpec);
    expect(prop("ProofKey", "KeyUsage")).toBe(req.KeyUsage);
    expect(prop("ProofKey", "Origin")).toBe("AWS_KMS");
    expect(prop("ProofKey", "MultiRegion")).toBe(false);
    expect(prop("ProofKey", "KeyPolicy")).toEqual(proofKeyPolicy({ account: HUB }));
    expect(prop("ProofKey", "Tags")).toEqual([
      { Key: "product", Value: "wardensec" },
      { Key: "install", Value: ESTATE.install },
    ]);
    expect(prop("ProofKey", "EnableKeyRotation")).toBeUndefined();
    const raw = (renderModule().Resources as Record<string, Res & { DependsOn?: string[] }>).ProofKey;
    expect(raw?.DependsOn).toEqual(["ProofAttestorRole"]);
    expect(raw?.DeletionPolicy).toBe("Retain");
  });

  it("gives R7 its trust and its policy on the key the template makes", () => {
    expect(prop("ProofAttestorRole", "RoleName")).toBe("Proof-Attestor");
    expect(prop("ProofAttestorRole", "AssumeRolePolicyDocument")).toEqual(attestorTrust(n));
    const KEY = "zz-key";
    const want = JSON.parse(
      JSON.stringify(attestorPolicy(n, e, KEY)).replaceAll(
        `"${KEY}"`,
        JSON.stringify({ "Fn::GetAtt": ["ProofKey", "Arn"] }),
      ),
    );
    expect(prop("ProofAttestorRole", "Policies")).toEqual([{ PolicyName: "attestor", PolicyDocument: want }]);
  });

  it("runs the release's attestor zip as R7, told the key, the records bucket and the state bucket", () => {
    const code = prop("ProofAttestorFunction", "Code") as Record<string, unknown>;
    expect(code.S3Key).toBe(`releases/\${Release}/${ATTESTOR_ZIP}`);
    expect(code.S3ObjectVersion).toEqual({ Ref: "AttestorCodeVersion" });
    expect(prop("ProofAttestorFunction", "FunctionName")).toBe("wardensec-proof-attestor");
    expect(prop("ProofAttestorFunction", "Role")).toEqual({ "Fn::GetAtt": ["ProofAttestorRole", "Arn"] });
    expect(prop("ProofAttestorFunction", "Environment")).toEqual({
      Variables: {
        [ATTESTOR_ENV.key]: { "Fn::GetAtt": ["ProofKey", "Arn"] },
        [ATTESTOR_ENV.records]: { Ref: "ProofRecordsBucket" },
        [ATTESTOR_ENV.state]: `wardensec-state-${HUB}-${ESTATE.install}`,
      },
    });
    expect(n.attestorFunctionArn).toBe(`arn:aws:lambda:${REGION}:${HUB}:function:wardensec-proof-attestor`);
  });

  it("takes every parameter from the launcher, none defaulted", () => {
    const params = (renderModule().Parameters ?? {}) as Record<string, Record<string, unknown>>;
    expect(Object.keys(params).sort()).toEqual([
      "AttackerModelArn",
      "AttestorCodeVersion",
      "ClusterAuditLogGroup",
      "ExecutorImageDigest",
      "ExecutorRepository",
      "InstallId",
      "OperatorRoleName",
      "Release",
      "ReleaseBucket",
      "RunnerCodeVersion",
      "StopCodeVersion",
      "TrailLogGroupName",
    ]);
    for (const [k, p] of Object.entries(params)) {
      expect(p.Default, k).toBeUndefined();
      expect(typeof p.AllowedPattern, k).toBe("string");
    }
  });
});

describe("R1's runner policy in the template", () => {
  const p = moduleRunnerPolicy(n);
  const ask = (action: string, resource: string, docs: PolicyDoc[] = [p]) =>
    evaluate({ identity: docs, boundary: null }, { action, resource, context: { "sts:SourceIdentity": "wdr-abc123" } });

  it("gets and puts run-state items and writes its own log", () => {
    expect(ask("dynamodb:GetItem", n.stateTableArn)).toBe("allow");
    expect(ask("dynamodb:PutItem", n.stateTableArn)).toBe("allow");
    expect(ask("logs:PutLogEvents", `${n.logGroupArn}:log-stream:x`)).toBe("allow");
    expect(ask("sts:AssumeRole", n.runSessionRoleArn)).toBe("allow");
  });

  it("invokes Proof-Stop and the attestor, and no other function, even with an administrator policy attached", () => {
    expect(ask("lambda:InvokeFunction", n.stopFunctionArn)).toBe("allow");
    expect(ask("lambda:InvokeFunction", n.attestorFunctionArn)).toBe("allow");
    for (const docs of [[p], [p, ADMIN]]) {
      expect(ask("lambda:InvokeFunction", `${n.attestorFunctionArn}:1`, docs)).toBe("explicit_deny");
      expect(ask("lambda:UpdateFunctionCode", n.attestorFunctionArn, docs)).toBe("explicit_deny");
      expect(ask("lambda:InvokeFunction", n.functionArn, docs)).toBe("explicit_deny");
      expect(ask("lambda:UpdateFunctionCode", n.stopFunctionArn, docs)).toBe("explicit_deny");
    }
  });

  it("reaches no other table, log group or action, even with an administrator policy attached", () => {
    for (const docs of [[p], [p, ADMIN]]) {
      expect(ask("dynamodb:GetItem", `arn:aws:dynamodb:${REGION}:${HUB}:table/payments`, docs)).toBe("explicit_deny");
      expect(ask("dynamodb:DeleteItem", n.stateTableArn, docs)).toBe("explicit_deny");
      expect(ask("dynamodb:Scan", n.stateTableArn, docs)).toBe("explicit_deny");
      expect(ask("logs:PutLogEvents", `arn:aws:logs:${REGION}:${HUB}:log-group:/wardensec/ledger:*`, docs)).toBe(
        "explicit_deny",
      );
      expect(ask("iam:CreateRole", "*", docs)).toBe("explicit_deny");
      expect(ask("sts:AssumeRole", n.executorRoleArn, docs)).toBe("explicit_deny");
    }
  });
});

describe("the module's pieces", () => {
  it("lists R1, R1b, R2, R6, R8, R9 and both of R7's pieces as rendered, and R6's member role as owed", () => {
    for (const id of ["R1", "R1b", "R2", "R6", "R8", "R9"])
      expect(
        PROOF_MODULE_OWED.some((m) => m.startsWith(`${id} `)),
        id,
      ).toBe(false);
    expect(PROOF_MODULE_OWED).toEqual([
      "Proof-Stop's own role in each member account, trusting the hub's (the stop's reach beyond the hub)",
    ]);
    expect(PROOF_MODULE_OWED.filter((m) => m.startsWith("R7 "))).toEqual([]);
  });

  it("derives the owed list from the pieces, one entry each", () => {
    expect(PROOF_MODULE_OWED).toEqual(MODULE_PIECES.filter((p) => !p.rendered).map((p) => p.piece));
    expect(new Set(MODULE_PIECES.map((p) => p.id)).size).toBe(MODULE_PIECES.length);
    expect(Object.isFrozen(MODULE_PIECES) && Object.isFrozen(PROOF_MODULE_OWED)).toBe(true);
  });
});
