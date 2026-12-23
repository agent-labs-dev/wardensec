import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { WindowWorld } from "../../install/__fixtures__/deploy-window.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { WINDOW_ACTIONS } from "../../install/deploy-window.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { SdkError, sdkLoader } from "../__fixtures__/sdk.js";
import { notFound, recordingAws, sha256, verifiedWith } from "../__fixtures__/verified.js";
import { SETUP_ACTIONS } from "../actions.js";
import { APPLIER_CONCURRENCY_READ } from "./applier-reservation.js";
import { bootstrapChangeSetReceipts, bootstrapProposalIntent } from "./change-set-receipts.js";
import { BOOTSTRAP_DEPLOYMENT_WRITES } from "./deployment.js";
import {
  acknowledgedBootstrapProposal,
  BOOTSTRAP_ACTIONS,
  BOOTSTRAP_READ_ACTIONS,
  BOOTSTRAP_STACKS,
  bootstrapAws,
  deleteReceiptedChangeSet,
  proposalOutcomeCause,
  submitBootstrapChange,
} from "./door.js";
import { bootstrapStack, GATE_OBJECTS } from "./index.js";

// Change sets only for wardensec-base, wardensec-base-deploy, wardensec-release and wardensec-gate, from bytes equal
// to the release; puts of the gate zip and the gate template at their keys. The door covers the release store and the
// gate as well as the base.

const DIR = fileURLToPath(new URL(".", import.meta.url));
const BASE = new TextEncoder().encode(
  "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  ReleaseBucket:\n    Type: AWS::S3::Bucket\n",
);
const GATE_ZIP = new TextEncoder().encode("gate zip bytes");
const STORE = new TextEncoder().encode("AWSTemplateFormatVersion: '2010-09-09'\nDescription: store\nResources: {}\n");
const release = verifiedWith({
  "wardensec-base.yaml": { bytes: BASE, delivery: ["inline"] },
  "wardensec-release.yaml": { bytes: STORE, delivery: ["inline"] },
  "wardensec-gate.zip": { bytes: GATE_ZIP },
});
const DEPLOY = "arn:aws:iam::111122223333:role/Wardensec-Deploy";
const storeParams = (o: Record<string, string> = {}) => ({
  BootstrapPrincipalArn: "arn:aws:iam::111122223333:role/Admin",
  GateTemplateSha256: release.text.files.find((f) => f.name === "wardensec-gate.yaml")?.sha256 ?? "",
  GateZipSha256: sha256(GATE_ZIP),
  InstallId: "abcd2345",
  NodeRoleArn: "",
  ...o,
});

const ARN = "arn:aws:cloudformation:eu-central-1:111122223333:changeSet/wd-bootstrap-x/1";
function fakeAws(o: { exists?: string; holdsOurs?: boolean } = {}) {
  let exists = o.exists;
  return recordingAws({
    "cloudformation:DescribeStacks": () => {
      if (exists !== undefined) return { Stacks: [{ StackId: "id", StackStatus: exists }] };
      // The client's normalised detail for CloudFormation's "Stack with id ... does not exist".
      throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
    },
    // A review shell goes at once.
    "cloudformation:DeleteStack": () => {
      exists = undefined;
      return {};
    },
    "cloudformation:CreateChangeSet": () => ({ Id: ARN, StackId: "stack/wardensec-base/1" }),
    "cloudformation:DescribeChangeSet": (input) => {
      // By stack and name: the change set an earlier run left on a review shell, if it is this release's.
      if (input.StackName !== undefined) {
        if (o.holdsOurs !== true) return notFound("cloudformation", "DescribeChangeSet", "ChangeSetNotFound");
        return { Status: "FAILED", ExecutionStatus: "UNAVAILABLE", ChangeSetName: input.ChangeSetName };
      }
      return described;
    },
    "cloudformation:ExecuteChangeSet": () => ({}),
  });
}
const described = {
  Status: "CREATE_COMPLETE",
  ExecutionStatus: "AVAILABLE",
  ChangeSetName: "wd-bootstrap-x",
  Changes: [
    {
      Type: "Resource",
      ResourceChange: {
        Action: "Add",
        LogicalResourceId: "ReleaseBucket",
        ResourceType: "AWS::S3::Bucket",
        Scope: [],
        Details: [],
      },
    },
  ],
};

const deps = (aws: ReturnType<typeof fakeAws>, answer = true) => ({
  aws,
  window: new WindowWorld().port(),
  region: "us-east-1",
  confirm: vi.fn(async () => answer),
  sleep: () => Promise.resolve(),
});
const input = (o: Partial<Parameters<typeof bootstrapStack>[1]> = {}) => ({
  stack: "wardensec-base",
  release,
  template: BASE,
  parameters: { InstallId: "abcd1234", InstallerTrust: "role" },
  ...o,
});
const writes = (aws: ReturnType<typeof fakeAws>) =>
  aws.calls.filter((c) => !c.action.startsWith("Describe") && !c.action.startsWith("Get")).map((c) => c.action);

describe("the bootstrap door", () => {
  it("is four CloudFormation verbs and the put of the gate's two objects, and the deploy window's calls", () => {
    expect(BOOTSTRAP_ACTIONS.map(([s, a]) => `${s}:${a}`)).toEqual([
      "cloudformation:CreateChangeSet",
      "cloudformation:ExecuteChangeSet",
      "cloudformation:ContinueUpdateRollback",
      "cloudformation:DeleteStack",
      "s3:PutObject",
      "cognito-idp:UpdateUserPool",
      "route53:ChangeResourceRecordSets",
      ...WINDOW_ACTIONS.map(([s, a]) => `${s}:${a}`),
    ]);
    expect(BOOTSTRAP_READ_ACTIONS.map(([s, a]) => `${s}:${a}`)).toEqual([
      // The administrator reads the quota before provisioning.
      "lambda:GetAccountSettings",
      "logs:DescribeResourcePolicies",
      "cognito-idp:DescribeUserPool",
      "route53:ListResourceRecordSets",
      "route53:GetChange",
      "cloudformation:DescribeStacks",
      "cloudformation:DescribeChangeSet",
      // A proven empty stack of this install: every page of its resources and change sets before its delete.
      "cloudformation:ListStackResources",
      "cloudformation:ListChangeSets",
      // review: a stack named like ours is ours only when its original template is the release's; and the gate's
      // change set executes only when the template CloudFormation read from the bucket is the verified file.
      "cloudformation:GetTemplate",
      "s3:HeadObject",
      "s3:HeadBucket",
      "s3:GetBucketVersioning", // The initial v2 journal is admitted only inside a verified versioned bucket.
      "s3:GetObject",
      "s3:ListObjectsV2",
      "cloudformation:DescribeStackEvents",
      "iam:GetRole",
      "iam:ListPolicies",
      "iam:SimulatePrincipalPolicy",
      "iam:GetContextKeysForPrincipalPolicy",
      // The administrator's Pod Identity associations, read back after the sign-in stack makes them.
      "eks:DescribePodIdentityAssociation",
      "eks:ListPodIdentityAssociations",
    ]);
    expect([...BOOTSTRAP_STACKS]).toEqual([
      "wardensec-release-foundation",
      "wardensec-base",
      "wardensec-base-sign-in",
      "wardensec-boundaries",
      "wardensec-base-deploy",
      "wardensec-release",
      "wardensec-gate",
    ]);
    // The context-key lookup stays in the administrator bootstrap door along with its stack writes.
    const setup = new Set(SETUP_ACTIONS.map(([s, a]) => `${s}:${a}`));
    // The window's role writes are the administrator's too, and setup's door holds none of them: A17's readback is
    // the install service's. The fuse's deadline writes and reads ride with them, on its one policy.
    const windowWrites = WINDOW_ACTIONS.filter(([, a]) => !/^(List|Describe)/.test(a));
    expect(windowWrites.map(([, a]) => a)).toEqual([
      "TagRole",
      "UntagRole",
      "AttachRolePolicy",
      "DetachRolePolicy",
      "CreatePolicyVersion",
      "DeletePolicyVersion",
      "GetPolicy",
      "GetPolicyVersion",
    ]);
    expect(windowWrites.filter(([s, a]) => setup.has(`${s}:${a}`)).map(([, a]) => a)).toEqual([]);
    expect(
      [...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS].filter(
        ([s, a]) => !setup.has(`${s}:${a}`) && !WINDOW_ACTIONS.some(([ws, wa]) => ws === s && wa === a),
      ),
    ).toEqual([
      ["cloudformation", "CreateChangeSet"],
      ["cloudformation", "ExecuteChangeSet"],
      ["cloudformation", "ContinueUpdateRollback"],
      ["cloudformation", "DeleteStack"],
      ["cognito-idp", "UpdateUserPool"],
      ["route53", "ChangeResourceRecordSets"],
      ["route53", "GetChange"],
      ["cloudformation", "ListStackResources"],
      ["s3", "HeadBucket"],
      ["s3", "GetBucketVersioning"],
      ["iam", "GetContextKeysForPrincipalPolicy"],
    ]);
  });

  it("holds every call site in the tree to the bootstrap door, with literal pairs only", () => {
    const allowed = new Set([...BOOTSTRAP_ACTIONS, ...BOOTSTRAP_READ_ACTIONS].map(([s, a]) => `${s}:${a}`));
    const scoped = new Map([
      ["deployment.ts", new Set(BOOTSTRAP_DEPLOYMENT_WRITES.map(([s, a]) => `${s}:${a}`))],
      ["applier-reservation.ts", new Set(APPLIER_CONCURRENCY_READ.map(([s, a]) => `${s}:${a}`))],
    ]);
    expect(APPLIER_CONCURRENCY_READ).toEqual([["lambda", "GetFunctionConcurrency"]]);
    const offenders: string[] = [];
    let sites = 0;
    for (const name of readdirSync(DIR).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))) {
      const text = readFileSync(join(DIR, name), "utf8");
      const literal = [...text.matchAll(/\baws\s*\.call\(\s*"([a-z0-9-]+)"\s*,\s*"([A-Za-z0-9]+)"/g)];
      const all = [...text.matchAll(/\baws\s*\.call\(/g)].length;
      sites += all;
      if (literal.length !== all) offenders.push(`${name}: a computed pair`);
      const door = scoped.get(name);
      // The door's one collision delete, through the caller that admits only it.
      const own = name === "door.ts" ? new Set(["cloudformation:DeleteChangeSet"]) : new Set<string>();
      for (const [, s, a] of literal)
        if (!(door ?? allowed).has(`${s}:${a}`) && !own.has(`${s}:${a}`)) offenders.push(`${name}: ${s}:${a}`);
      if (name === "door.ts")
        expect(literal.filter(([, s, a]) => `${s}:${a}` === "cloudformation:DeleteChangeSet")).toHaveLength(1);
      if (door) expect(new Set(literal.map(([, s, a]) => `${s}:${a}`))).toEqual(door);
    }
    expect(offenders).toEqual([]);
    expect(sites).toBeGreaterThanOrEqual(3);
    // Both stores share one upload site. The legacy release keys and the protected template/code keys carry the
    // verified content digest.
    const index = readFileSync(join(DIR, "index.ts"), "utf8");
    const puts = [...index.matchAll(/aws\.call\(\s*"s3",\s*"PutObject",\s*\{[^}]*\}/g)].map((m) => m[0]);
    expect(puts).toHaveLength(1);
    expect(puts[0]).toMatch(/Key: key,/);
    expect(index).toContain("const key = input.key ?? releaseObjectKey(input.sha256);");
    expect(index).toContain(`key: \`code/\${applierLine.sha256}\``);
    expect(index).toContain(`key: \`code/\${zipLine.sha256}\``);
    expect(index).toContain(
      `key: zip ? \`code/\${artifact.digest}\` : \`templates/\${artifact.name.slice(0, -5)}/\${artifact.digest}.yaml\``,
    );
    expect([...GATE_OBJECTS]).toEqual(["wardensec-gate.zip", "wardensec-gate.yaml"]);
  });

  it.each(["pending", "no collision", "wrong stack", "executing", "executed", "still present"] as const)(
    "leaves an unproved A02 collision untouched (%s)",
    async (state) => {
      const region = "eu-central-1";
      const account = "111122223333";
      const stack = "wardensec-applier";
      const prefix = `arn:aws:cloudformation:${region}:${account}:`;
      const name = `wd-applier-activate-${"a".repeat(32)}`;
      const uuid = (n: number) => `00000000-0000-0000-0000-${String(n).padStart(12, "0")}`;
      const stackId = `${prefix}stack/${stack}/${uuid(1)}`;
      const prior = `${prefix}changeSet/${name}/${uuid(2)}`;
      const fresh = `${prefix}changeSet/${name}/${uuid(3)}`;
      const order: string[] = [];
      const tokens: unknown[] = [];
      const proof = vi.fn();
      const aws = bootstrapAws({
        region,
        loader: sdkLoader(
          {
            "cloudformation:CreateChangeSet": (request) => {
              order.push("create");
              tokens.push(request.ClientToken);
              if (tokens.length === 1 && state !== "no collision") throw new SdkError("AlreadyExistsException", 400);
              return { Id: fresh, StackId: stackId };
            },
            "cloudformation:DescribeStacks": () => {
              order.push("stack");
              return {
                Stacks: [
                  {
                    StackId: state === "wrong stack" ? `${prefix}stack/${stack}/${uuid(4)}` : stackId,
                    StackStatus: "UPDATE_COMPLETE",
                  },
                ],
              };
            },
            "cloudformation:DescribeChangeSet": (at) => {
              order.push("read");
              expect(at.StackName).toBe(stackId);
              if (at.ChangeSetName === prior && state !== "still present") throw new SdkError("ChangeSetNotFound", 404);
              return {
                ChangeSetId: prior,
                ChangeSetName: name,
                StackId: stackId,
                StackName: stack,
                ExecutionStatus:
                  ({ executing: "EXECUTE_IN_PROGRESS", executed: "EXECUTE_COMPLETE" } as Record<string, string>)[
                    state
                  ] ?? "AVAILABLE",
              };
            },
            "cloudformation:DeleteChangeSet": (at) => {
              order.push("delete");
              expect(at).toEqual({ ChangeSetName: prior, StackName: stackId });
              return {};
            },
          },
          { Account: account, Arn: `arn:aws:iam::${account}:role/Admin` },
        ).loader,
      });
      const attempt = submitBootstrapChange(
        aws,
        { account, region, stack },
        {
          StackName: stackId,
          ChangeSetName: name,
          ChangeSetType: "UPDATE",
          Parameters: [{ ParameterKey: "InstallId", ParameterValue: "abcd2345" }],
        },
        proof,
      );
      if (state === "no collision") {
        await expect(attempt).resolves.toEqual({ Id: fresh, StackId: stackId });
      } else {
        await expect(attempt).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
      }
      expect(order).toEqual(["create"]);
      expect(proof).toHaveBeenCalledTimes(tokens.length);
      expect(new Set(tokens).size).toBe(tokens.length);
    },
  );

  it("never takes a review shell on a CREATE collision: its origin is not readable through this door", async () => {
    const region = "eu-central-1";
    const account = "111122223333";
    const stack = "wardensec-base";
    const name = `wd-bootstrap-${"a".repeat(16)}`;
    const order: string[] = [];
    const aws = bootstrapAws({
      region,
      loader: sdkLoader(
        {
          "cloudformation:CreateChangeSet": () => {
            order.push("create");
            throw new SdkError("AlreadyExistsException", 400);
          },
          "cloudformation:DescribeStacks": () => {
            order.push("stack");
            return {
              Stacks: [
                {
                  StackId: `arn:aws:cloudformation:${region}:${account}:stack/${stack}/x`,
                  StackStatus: "REVIEW_IN_PROGRESS",
                },
              ],
            };
          },
          "cloudformation:DescribeChangeSet": () => {
            order.push("read");
            return {};
          },
          "cloudformation:DeleteChangeSet": () => {
            order.push("delete");
            return {};
          },
        },
        { Account: account, Arn: `arn:aws:iam::${account}:role/Admin` },
      ).loader,
    });
    const attempt = submitBootstrapChange(
      aws,
      { account, region, stack },
      { StackName: stack, ChangeSetName: name, ChangeSetType: "CREATE", Parameters: [] },
      vi.fn(),
    );
    await expect(attempt).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(order).toEqual(["create"]);
  });

  it("refuses an unattributed review shell with the whole walk on, as with it off", async () => {
    const walk = { installId: "abcd2345", account: "111122223333", region: "eu-west-1", committed: {} };
    for (const holdsOurs of [true, false]) {
      const aws = fakeAws({ exists: "REVIEW_IN_PROGRESS", ...(holdsOurs ? { holdsOurs } : {}) });
      expect(await bootstrapStack({ ...deps(aws), walk }, input())).toMatchObject({
        code: "BOOTSTRAP_STACK_HELD",
      });
      expect(writes(aws)).toEqual([]);
    }
  });

  it("refuses every other verb before it loads a client", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("the SDK must not be loaded")));
    const aws = bootstrapAws({ region: "eu-central-1", loader });
    for (const [s, a] of [
      ["s3", "DeleteObject"],
      ["cloudformation", "UpdateStack"],
      ["cloudformation", "CreateStack"],
      ["cloudformation", "DeleteChangeSet"],
      ["ecr", "PutImage"],
      ["lambda", "GetFunctionConcurrency"],
    ] as const) {
      await expect(aws.call(s, a, {}, z.unknown())).rejects.toMatchObject({ code: "ActionNotAllowed" });
    }
    expect(loader).not.toHaveBeenCalled();
  });
});

describe("bootstrapStack", () => {
  it("creates the base by a CREATE change set whose TemplateBody is the release's exact bytes, then executes", async () => {
    const aws = fakeAws();
    const d = deps(aws);
    const out = await bootstrapStack(d, input());
    expect(out).toEqual({ state: "executed", changeSetId: ARN, stackId: "stack/wardensec-base/1" });
    const create = aws.calls.find((c) => c.action === "CreateChangeSet");
    expect(create?.input.StackName).toBe("wardensec-base");
    expect(create?.input.ChangeSetType).toBe("CREATE");
    expect(create?.input.TemplateBody).toBe(Buffer.from(BASE).toString("utf8"));
    expect(create?.input).not.toHaveProperty("TemplateURL");
    expect(writes(aws)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(d.confirm).toHaveBeenCalledOnce();
    expect(aws.calls.every((c) => c.service === "cloudformation")).toBe(true);
  });

  it("refuses any stack but the bootstrap stacks, before any call", async () => {
    for (const stack of ["wardensec-hub", "wardensec-base-x", "other"]) {
      const aws = fakeAws();
      const out = await bootstrapStack(deps(aws), input({ stack }));
      expect(out).toMatchObject({ state: "refused", code: "BOOTSTRAP_STACK_REFUSED" });
      expect(aws.calls).toEqual([]);
    }
  });

  it("refuses bytes that differ from the release's line, before any call", async () => {
    const aws = fakeAws();
    const tampered = new TextEncoder().encode("AWSTemplateFormatVersion: '2010-09-09'\nResources: {X: 1}\n");
    expect(await bootstrapStack(deps(aws), input({ template: tampered }))).toMatchObject({
      code: "BOOTSTRAP_TEMPLATE_MISMATCH",
    });
    expect(aws.calls).toEqual([]);
  });

  it("refuses a template the release does not deliver inline", async () => {
    const aws = fakeAws();
    const bucketOnly = verifiedWith({ "wardensec-base.yaml": { bytes: BASE, delivery: ["bucket"] } });
    expect(await bootstrapStack(deps(aws), input({ release: bucketOnly }))).toMatchObject({
      code: "BOOTSTRAP_NOT_INLINE",
    });
    expect(aws.calls).toEqual([]);
  });

  it("refuses a release store whose gate hashes are not the release's, or that is not under Wardensec-Deploy", async () => {
    const store = { stack: "wardensec-release", template: STORE, roleArn: DEPLOY };
    for (const bad of [
      { ...store, parameters: storeParams({ GateZipSha256: sha256("other") }) },
      { ...store, parameters: storeParams({ GateTemplateSha256: sha256("other") }) },
      { ...store, parameters: storeParams({ OrgId: "" }) },
      { stack: "wardensec-release", template: STORE, parameters: storeParams() },
    ]) {
      const aws = fakeAws();
      const out = await bootstrapStack(deps(aws), input(bad));
      expect(out).toMatchObject({ code: "BOOTSTRAP_PARAM_MISMATCH" });
      expect(aws.calls).toEqual([]);
    }
    // The base, the administrator's own: never under a service role.
    const aws = fakeAws();
    expect(await bootstrapStack(deps(aws), input({ roleArn: DEPLOY }))).toMatchObject({
      code: "BOOTSTRAP_PARAM_MISMATCH",
      detail: "the base is created under the administrator's own session",
    });
    expect(aws.calls).toEqual([]);
  });

  it("refuses an existing stack and an unattributed review shell", async () => {
    for (const status of ["CREATE_COMPLETE", "ROLLBACK_COMPLETE", "UPDATE_COMPLETE"]) {
      const aws = fakeAws({ exists: status });
      expect(await bootstrapStack(deps(aws), input())).toMatchObject({ code: "BOOTSTRAP_STACK_EXISTS" });
      expect(writes(aws)).toEqual([]);
    }
    // A familiar change-set name does not prove the original review-shell incarnation.
    // Warden's own hold, never an AWS failure: no receipt of this install names the shell's ARN.
    const ours = fakeAws({ exists: "REVIEW_IN_PROGRESS", holdsOurs: true });
    expect(await bootstrapStack(deps(ours), input())).toMatchObject({ code: "BOOTSTRAP_STACK_HELD" });
    expect(writes(ours)).toEqual([]);
    const foreign = fakeAws({ exists: "REVIEW_IN_PROGRESS" });
    expect(await bootstrapStack(deps(foreign), input())).toMatchObject({ code: "BOOTSTRAP_STACK_HELD" });
    expect(writes(foreign)).toEqual([]);
  });

  it("executes nothing when the change list is not confirmed", async () => {
    const aws = fakeAws();
    expect(await bootstrapStack(deps(aws, false), input())).toEqual({ state: "not_executed", changeSetId: ARN });
    expect(writes(aws)).toEqual(["CreateChangeSet"]);
  });
});

it.each([
  ["wardensec-gate", "CREATE", `wd-bootstrap-${"a".repeat(16)}`],
  ["wardensec-applier", "CREATE", `wd-applier-create-${"a".repeat(32)}`],
  ["wardensec-release", "UPDATE", `wd-bootstrap-seal-${"a".repeat(16)}`],
] as const)("does not choose a new token when recovering the saved A02 %s proposal", async (stack, type, name) => {
  const dir = makeTempDir("whole-walk-proposal-token-");
  const now = Date.now();
  const scope = { stack, region: "us-east-1", account: "111122223333" };
  const suffix = "00000000-0000-4000-8000-000000000001";
  const prefix = `arn:aws:cloudformation:${scope.region}:${scope.account}`;
  const stackId = `${prefix}:stack/${stack}/${suffix}`;
  const changeSetId = `${prefix}:changeSet/${name}/${suffix}`;
  const request = { StackName: type === "CREATE" ? stack : stackId, ChangeSetName: name, ChangeSetType: type };
  let sentToken: string | null = null;
  let received = false;
  let operationReadFinished = false;
  const newToken = vi.fn(() => "a02-saved-token");
  const send = vi.fn((_service, action, input) => {
    if (action !== "CreateChangeSet")
      throw new AwsCallError("cloudformation", action, "ValidationError", 400, "Stack does not exist");
    if (typeof input.ClientToken !== "string") throw new Error("Missing proposal token");
    sentToken = input.ClientToken;
    throw new AwsCallError("cloudformation", action, "Timeout", null);
  });
  const aws = { call: send } as AwsCaller;
  const recovery = () => ({
    journal: bootstrapChangeSetReceipts(dir),
    approval: "approved-a02",
    now: () => now,
    sleep: async () => undefined,
    newToken,
    reads: {
      describeStacks: vi.fn().mockResolvedValue({ items: [{ stackId }], next: null }),
      describeChangeSet: vi.fn().mockResolvedValue({ changeSetId, stackId, changeSetName: name, stackName: stack }),
      describeStackOperations: vi.fn(async () => {
        await Promise.resolve();
        operationReadFinished = true;
        return {
          next: null,
          items: received
            ? [
                {
                  stackId,
                  operationId: "proposal",
                  operationType: "CREATE_CHANGESET",
                  time: new Date(now),
                  clientRequestToken: sentToken,
                },
              ]
            : [],
        };
      }),
    },
  });
  await expect(submitBootstrapChange(aws, scope, request, vi.fn(), recovery())).rejects.toMatchObject({
    code: "CFN_OUTCOME_UNKNOWN",
  });
  expect(newToken).toHaveBeenCalledOnce();
  newToken.mockClear();
  received = true;
  const resumed = recovery();
  operationReadFinished = false;
  const proof = vi.fn(() => expect(operationReadFinished).toBe(true));
  await expect(submitBootstrapChange(aws, scope, request, proof, resumed)).resolves.toEqual({
    Id: changeSetId,
    StackId: stackId,
  });
  expect(proof, "T-D: record one proof after reading the token-bearing event").toHaveBeenCalledExactlyOnceWith(
    expect.objectContaining({ ClientToken: sentToken }),
  );
  expect(proof.mock.invocationCallOrder[0]).toBeGreaterThan(
    resumed.reads.describeStackOperations.mock.invocationCallOrder[0] ?? Infinity,
  );
  expect(newToken).not.toHaveBeenCalled();
  expect(send.mock.calls.filter(([, action]) => action === "CreateChangeSet")).toHaveLength(1);
});

it("stops without a mutation when a name-only CREATE receipt points at another stack with no matching event", async () => {
  const dir = makeTempDir("proposal-stack-event-");
  const journal = bootstrapChangeSetReceipts(dir);
  const stack = "wardensec-gate";
  const region = "us-east-1";
  const account = "111122223333";
  const name = `wd-bootstrap-${"a".repeat(16)}`;
  const arn = `arn:aws:cloudformation:${region}:${account}`;
  const otherStack = `${arn}:stack/${stack}/00000000-0000-4000-8000-000000000002`;
  const proposal = `${arn}:changeSet/${name}/00000000-0000-4000-8000-000000000003`;
  const request = { StackName: stack, ChangeSetName: name, ChangeSetType: "CREATE", ClientToken: "saved-token" };
  const approval = "approved-a02";
  const scope = { stack, region, account };
  const intent = bootstrapProposalIntent({ ...scope, approval }, stack, request);
  journal.claimProposal?.(intent, { request, started: 123 });
  const path = join(
    dir,
    "bootstrap-change-sets",
    `${createHash("sha256").update(intent).digest("hex")}.proposal-intent.json`,
  );
  const { body } = JSON.parse(readFileSync(path, "utf8"));
  const changed = JSON.parse(body);
  changed.saved.request.StackName = otherStack;
  const bytes = JSON.stringify(changed);
  writeFileSync(path, JSON.stringify({ body: bytes, digest: createHash("sha256").update(bytes).digest("hex") }));

  const call = vi.fn();
  const reads = {
    describeStacks: vi.fn().mockResolvedValue({ items: [{ stackId: otherStack }], next: null }),
    describeChangeSet: vi
      .fn()
      .mockResolvedValue({ changeSetId: proposal, stackId: otherStack, changeSetName: name, stackName: stack }),
    describeStackOperations: vi.fn().mockResolvedValue({
      items: [
        {
          stackId: otherStack,
          operationId: "other-proposal",
          operationType: "CREATE_CHANGESET",
          clientRequestToken: "different-token",
          time: new Date(124),
        },
      ],
      next: null,
    }),
  };
  const proof = vi.fn();
  await expect(
    submitBootstrapChange({ call } as AwsCaller, scope, request, proof, {
      journal,
      approval,
      now: () => 124,
      sleep: async () => undefined,
      reads,
    }),
  ).rejects.toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  expect(reads.describeStacks).toHaveBeenCalledWith(otherStack, null);
  expect(reads.describeStackOperations).toHaveBeenCalledWith(otherStack, null, proposal);
  expect(proof).not.toHaveBeenCalled();
  expect(call).not.toHaveBeenCalled();
});

it("does not retire an exact refusal when restarting a name-only CREATE (T-B)", async () => {
  const journal = bootstrapChangeSetReceipts(makeTempDir("door-create-retirement-"));
  const scope = { stack: "wardensec-gate", region: "us-east-1", account: "111122223333" };
  const { stack, region, account } = scope;
  const name = `wd-bootstrap-${"a".repeat(16)}`;
  const arn = `arn:aws:cloudformation:${region}:${account}`;
  const original = `${arn}:stack/${stack}/00000000-0000-4000-8000-000000000001`;
  const replacement = original.replace(/.$/, "2");
  const originalProposal = `${arn}:changeSet/${name}/00000000-0000-4000-8000-000000000003`;
  const replacementProposal = originalProposal.replace(/.$/, "4");
  const request = { StackName: stack, ChangeSetName: name, ChangeSetType: "CREATE" };
  const approval = "approved-a02";
  const recovery = { journal, approval, now: () => 124, sleep: async () => undefined, newToken: () => "saved-token" };
  const originalCall = vi.fn((_service, action) => {
    if (action === "DescribeStacks")
      throw new AwsCallError("cloudformation", action, "ValidationError", 400, "Stack does not exist");
    throw new AwsCallError("cloudformation", action, "AccessDenied", 403);
  });
  await expect(
    submitBootstrapChange(
      { call: originalCall } as AwsCaller,
      scope,
      { ...request, StackName: original },
      vi.fn(),
      recovery,
    ),
  ).rejects.toMatchObject({ code: "AccessDenied" });
  expect(originalCall.mock.calls.map(([, action]) => action)).toEqual(["DescribeStacks", "CreateChangeSet"]);

  const reads = {
    describeStacks: vi.fn(async (target: string | null) => ({
      next: null,
      items: [
        {
          stackId: target === original ? original : replacement,
          stackName: stack,
          stackStatus: "REVIEW_IN_PROGRESS",
          creationTime: new Date(123),
          lastUpdatedTime: null,
          changeSetId: target === original ? originalProposal : replacementProposal,
          roleArn: null,
          enableTerminationProtection: false,
          driftStatus: null,
          capabilities: [],
          parameters: [],
          outputs: [],
          tags: [],
        },
      ],
    })),
    describeChangeSet: vi.fn(async (_name: string, _next: string | null, target?: string) => ({
      stackId: target === original ? original : replacement,
      changeSetId: target === original ? originalProposal : replacementProposal,
      stackName: stack,
      changeSetName: name,
      description: null,
      status: "CREATE_COMPLETE",
      statusReason: null,
      executionStatus: "AVAILABLE",
      parameters: [],
      capabilities: [],
      notificationArns: [],
      includeNestedStacks: false,
      changes: [],
      next: null,
    })),
    describeStackOperations: vi.fn(async () => ({ next: null, items: [] })),
  };
  const call = vi.fn((_service, action, _input) => {
    // The by-name census has not caught up with the replacement; the exact reads still answer.
    if (action === "DescribeStacks")
      throw new AwsCallError("cloudformation", action, "ValidationError", 400, "Stack does not exist");
    return Promise.resolve({ Id: replacementProposal, StackId: replacement });
  });
  const proof = vi.fn();
  const result: unknown = await submitBootstrapChange({ call } as AwsCaller, scope, request, proof, {
    ...recovery,
    reads,
  }).catch((error) => error);
  expect(
    call.mock.calls
      .filter(([, action]) => action !== "DescribeStacks")
      .map(([, action, input]) => [action, input.StackName === stack ? replacement : input.StackName]),
  ).toEqual([]);
  expect(result).toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
  expect(reads.describeStacks).toHaveBeenCalledWith(original, null);
  expect(reads.describeStackOperations).toHaveBeenCalledWith(original, null, originalProposal);
  expect(proof).not.toHaveBeenCalled();
});

describe("the receipted change-set delete", () => {
  const changeSetId =
    "arn:aws:cloudformation:eu-central-1:111122223333:changeSet/wd-bootstrap-0123456789abcdef/00000000-0000-4000-8000-000000000001";
  const stackId =
    "arn:aws:cloudformation:eu-central-1:111122223333:stack/wardensec-gate/00000000-0000-4000-8000-000000000001";

  it("reads back a lost delete reply through the bootstrap caller itself, where no proposal reader is held", async () => {
    let present = true;
    const aws = recordingAws({
      "cloudformation:DeleteChangeSet": () => {
        present = false;
        throw new AwsCallError("cloudformation", "DeleteChangeSet", "ServiceUnavailable", 503);
      },
      "cloudformation:DescribeChangeSet": () => {
        if (!present) throw new AwsCallError("cloudformation", "DescribeChangeSet", "ChangeSetNotFound", 404);
        return { ChangeSetId: changeSetId, StackId: stackId };
      },
    });
    await expect(deleteReceiptedChangeSet(aws, changeSetId, stackId)).resolves.not.toThrow();
    expect(aws.calls.map((c) => c.action)).toEqual(["DeleteChangeSet", "DescribeChangeSet"]);
  });

  it("holds a lost delete reply unknown when its own read also fails, and sends it once", async () => {
    const aws = recordingAws({
      "cloudformation:DeleteChangeSet": () => {
        throw new AwsCallError("cloudformation", "DeleteChangeSet", "ServiceUnavailable", 503);
      },
      "cloudformation:DescribeChangeSet": () => {
        throw new AwsCallError("cloudformation", "DescribeChangeSet", "ServiceUnavailable", 503);
      },
    });
    await expect(deleteReceiptedChangeSet(aws, changeSetId, stackId)).rejects.toMatchObject({
      code: "CFN_OUTCOME_UNKNOWN",
      operation: "DeleteChangeSet",
    });
    expect(aws.calls.filter((c) => !c.action.startsWith("Describe")).map((c) => c.action)).toEqual(["DeleteChangeSet"]);
  });

  it("passes a definite delete refusal through untouched", async () => {
    const refused = new AwsCallError("cloudformation", "DeleteChangeSet", "ValidationError", 400);
    const aws = recordingAws({
      "cloudformation:DeleteChangeSet": () => {
        throw refused;
      },
    });
    await expect(deleteReceiptedChangeSet(aws, changeSetId, stackId)).rejects.toBe(refused);
    expect(aws.calls.map((c) => c.action)).toEqual(["DeleteChangeSet"]);
  });
});

// AWS's own reply to a saved proposal, kept when it came: a later session adopts that exact change set through the
// door's own caller, with no event read and no second create; anything that does not read back as it stays unknown.
describe("an acknowledged A02 proposal", () => {
  const scope = { stack: "wardensec-gate", region: "us-east-1", account: "111122223333" };
  const name = `wd-bootstrap-${"a".repeat(16)}`;
  const prefix = `arn:aws:cloudformation:${scope.region}:${scope.account}`;
  const stackId = `${prefix}:stack/${scope.stack}/00000000-0000-4000-8000-000000000001`;
  const changeSetId = `${prefix}:changeSet/${name}/00000000-0000-4000-8000-000000000002`;
  const role = `arn:aws:iam::${scope.account}:role/Wardensec-DeployV2`;
  const approval = "approved-a02";
  const request = {
    StackName: scope.stack,
    ChangeSetName: name,
    ChangeSetType: "CREATE",
    Capabilities: ["CAPABILITY_NAMED_IAM"],
    Description: "wardensec bootstrap",
    RoleARN: role,
    Parameters: [{ ParameterKey: "InstallId", ParameterValue: "abcd2345" }],
  };
  const saved = { request: { ...request, ClientToken: "saved-token" }, started: 123 };
  const intent = bootstrapProposalIntent({ ...scope, approval }, scope.stack, request);
  const held = {
    ChangeSetId: changeSetId,
    ChangeSetName: name,
    StackId: stackId,
    StackName: scope.stack,
    Status: "CREATE_COMPLETE",
    ExecutionStatus: "AVAILABLE",
    Description: request.Description,
    Capabilities: request.Capabilities,
    NotificationARNs: [],
    IncludeNestedStacks: false,
  };
  const shell = { StackId: stackId, StackStatus: "REVIEW_IN_PROGRESS", RoleARN: role };
  function journalWith(ack: Record<string, string> | null = { clientToken: "saved-token", changeSetId, stackId }) {
    const journal = bootstrapChangeSetReceipts(makeTempDir("door-acknowledged-"));
    expect(journal.claimProposal?.(intent, saved)).toBe(true);
    if (ack) journal.acknowledgeProposal?.(intent, ack as never);
    return journal;
  }
  const eventsRead = () => ({
    describeStacks: vi.fn(() => Promise.reject(new Error("the typed reader must not be used"))),
    describeChangeSet: vi.fn(() => Promise.reject(new Error("the typed reader must not be used"))),
    describeStackOperations: vi.fn(() => Promise.reject(new Error("DescribeEvents must not be read"))),
  });
  const run = (
    o: {
      stack?: object;
      change?: object | (() => never);
      ack?: Record<string, string> | null;
      recoverOnly?: true;
    } = {},
  ) => {
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => ({ Stacks: [o.stack ?? shell] }),
      "cloudformation:DescribeChangeSet": () => (typeof o.change === "function" ? o.change() : (o.change ?? held)),
      "cloudformation:CreateChangeSet": () => ({ Id: changeSetId, StackId: stackId }),
    });
    const proof = vi.fn();
    const reads = eventsRead();
    const attempt = submitBootstrapChange(aws, scope, request, proof, {
      journal: journalWith(o.ack === undefined ? undefined : o.ack),
      approval,
      now: () => 124,
      sleep: async () => undefined,
      reads,
      ...(o.recoverOnly ? { recoverOnly: true as const } : {}),
    });
    return { aws, proof, reads, attempt };
  };

  it("is adopted by its exact ARN through the door caller, with no create and no event read", async () => {
    const { aws, proof, reads, attempt } = run();
    await expect(attempt).resolves.toEqual({ Id: changeSetId, StackId: stackId });
    expect(aws.calls.map((c) => [c.action, c.input])).toEqual([
      ["DescribeStacks", { StackName: stackId }],
      ["DescribeChangeSet", { ChangeSetName: changeSetId, StackName: stackId }],
    ]);
    expect(proof).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ ClientToken: "saved-token" }));
    expect(reads.describeStackOperations).not.toHaveBeenCalled();
  });

  it.each(["CREATE_PENDING", "CREATE_IN_PROGRESS"])("is handed on while %s, for its caller to wait out", async (s) => {
    const { attempt } = run({ change: { ...held, Status: s, ExecutionStatus: "UNAVAILABLE" } });
    await expect(attempt).resolves.toEqual({ Id: changeSetId, StackId: stackId });
  });

  const notFoundRead = () => notFound("cloudformation", "DescribeChangeSet", "ChangeSetNotFound");
  const throttled = () => {
    throw new AwsCallError("cloudformation", "DescribeChangeSet", "Throttling", 400);
  };
  it.each([
    ["a reply for another token", { ack: { clientToken: "other", changeSetId, stackId } }, "does not name"],
    [
      "a reply naming another change set",
      { ack: { clientToken: "saved-token", changeSetId: changeSetId.replace(name, `${name}0`), stackId } },
      "does not name",
    ],
    [
      "a reply in another account",
      { ack: { clientToken: "saved-token", changeSetId, stackId: stackId.replace("111122223333", "444455556666") } },
      "does not name",
    ],
    ["a recreated stack", { stack: { ...shell, StackId: stackId.replace(/1$/, "9") } }, "not the unexecuted shell"],
    ["an executed stack", { stack: { ...shell, StackStatus: "CREATE_COMPLETE" } }, "not the unexecuted shell"],
    [
      "another role",
      { stack: { ...shell, RoleARN: `arn:aws:iam::${scope.account}:role/Other` } },
      "not the unexecuted",
    ],
    ["no role", { stack: { StackId: stackId, StackStatus: "REVIEW_IN_PROGRESS" } }, "not the unexecuted shell"],
    ["a gone change set", { change: notFoundRead }, "could not be read: AWS answered ChangeSetNotFound"],
    ["a throttled read", { change: throttled }, "could not be read: AWS answered Throttling"],
    ["a replaced change set", { change: { ...held, ChangeSetId: changeSetId.replace(/2$/, "7") } }, "not exactly"],
    ["another stack name", { change: { ...held, StackName: "wardensec-other" } }, "not exactly"],
    ["another description", { change: { ...held, Description: "other" } }, "not exactly"],
    ["other capabilities", { change: { ...held, Capabilities: [] } }, "not exactly"],
    ["a tag", { change: { ...held, Tags: [{ Key: "k", Value: "v" }] } }, "not exactly"],
    ["a notification target", { change: { ...held, NotificationARNs: [`arn:aws:sns:us-east-1:1:t`] } }, "not exactly"],
    ["nested stacks", { change: { ...held, IncludeNestedStacks: true } }, "not exactly"],
    ["imported resources", { change: { ...held, ImportExistingResources: true } }, "not exactly"],
    ["a failure mode", { change: { ...held, OnStackFailure: "DELETE" } }, "not exactly"],
    ["a failed change set", { change: { ...held, Status: "FAILED", ExecutionStatus: "UNAVAILABLE" } }, "failed"],
    ...["EXECUTE_IN_PROGRESS", "EXECUTE_COMPLETE", "EXECUTE_FAILED", "OBSOLETE"].map(
      (e) => [`an ${e} change set`, { change: { ...held, ExecutionStatus: e } }, "not executable"] as const,
    ),
  ] as const)("stays unknown with %s: nothing is sent and nothing proved", async (_what, o, why) => {
    const { aws, proof, reads, attempt } = run(o);
    const error = await attempt.catch((e: unknown) => e);
    expect(error).toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(proposalOutcomeCause(error)).toContain(why);
    expect(aws.calls.filter((c) => !c.action.startsWith("Describe"))).toEqual([]);
    expect(proof).not.toHaveBeenCalled();
    expect(reads.describeStackOperations).not.toHaveBeenCalled();
  });

  it("names the failed change set it kept, for its exact review line", async () => {
    const { attempt } = run({ change: { ...held, Status: "FAILED", ExecutionStatus: "UNAVAILABLE" } });
    const error = await attempt.catch((e: unknown) => e);
    expect((error as { cause?: { changeSetId?: string } }).cause?.changeSetId).toBe(changeSetId);
  });

  it.each([
    ["no saved request", "no saved request matches this approval, and no window is open to send it"],
    ["a saved request with no reply", "no reply to this request is saved, and no window is open to send it"],
  ] as const)("refuses before any call when recovering only and it finds %s", async (what, why) => {
    const aws = recordingAws({});
    const proof = vi.fn();
    const journal = what === "no saved request" ? bootstrapChangeSetReceipts(makeTempDir("door-recover-only-")) : null;
    const error = await submitBootstrapChange(aws, scope, request, proof, {
      journal: journal ?? journalWith(null),
      approval,
      now: () => 124,
      sleep: async () => undefined,
      reads: eventsRead(),
      recoverOnly: true,
    }).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(proposalOutcomeCause(error)).toBe(why);
    expect(aws.calls).toEqual([]);
    expect(proof).not.toHaveBeenCalled();
  });

  it("finds the reply on the attempt the door adopts, past a retired one, before any window", async () => {
    const journal = journalWith(null);
    // The first request was refused before any effect; its retry under that token was acknowledged.
    journal.recordIntent?.({ operation: "CreateChangeSet", intent, request: saved.request, preEffectRefusal: true });
    const retry = JSON.stringify([intent, "saved-token"]);
    const retried = { request: { ...request, ClientToken: "retry-token" }, started: 125 };
    expect(journal.claimProposal?.(retry, retried)).toBe(true);
    const ack = { clientToken: "retry-token", changeSetId, stackId };
    journal.acknowledgeProposal?.(retry, ack);
    expect(acknowledgedBootstrapProposal(journal, scope, request, approval)).toEqual({ state: "acknowledged", ack });
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => ({ Stacks: [shell] }),
      "cloudformation:DescribeChangeSet": () => held,
    });
    const proof = vi.fn();
    await expect(
      submitBootstrapChange(aws, scope, request, proof, {
        journal,
        approval,
        now: () => 126,
        sleep: async () => undefined,
        reads: eventsRead(),
        recoverOnly: true,
      }),
    ).resolves.toEqual({ Id: changeSetId, StackId: stackId });
    expect(proof).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ ClientToken: "retry-token" }));
  });

  it.each([
    ["a saved request with no reply", () => journalWith(null), "none"],
    ["no saved request", () => bootstrapChangeSetReceipts(makeTempDir("door-precheck-")), "none"],
    [
      "a truncated reply",
      () => {
        const dir = makeTempDir("door-precheck-truncated-");
        const journal = bootstrapChangeSetReceipts(dir);
        journal.claimProposal?.(intent, saved);
        journal.acknowledgeProposal?.(intent, { clientToken: "saved-token", changeSetId, stackId });
        const parent = join(dir, "bootstrap-change-sets");
        const ack = readdirSync(parent).find((f) => f.endsWith(".proposal-ack.json")) ?? "";
        writeFileSync(join(parent, ack), "{");
        return journal;
      },
      "unreadable",
    ],
    [
      "an unreadable journal",
      () => {
        const journal = journalWith(null);
        journal.findProposal = () => {
          throw new Error("unreadable");
        };
        return journal;
      },
      "unreadable",
    ],
    [
      "an unreadable spent mark",
      () => {
        const journal = journalWith(null);
        journal.hasIntent = () => {
          throw new Error("unreadable");
        };
        return journal;
      },
      "unreadable",
    ],
  ] as const)("tells %s apart from an acknowledgment", (_what, make, state) => {
    expect(acknowledgedBootstrapProposal(make(), scope, request, approval)).toMatchObject({ state });
  });

  it("keeps AWS's reply the moment it comes, bound to the sent token; an unkept reply is unknown", async () => {
    const dir = makeTempDir("door-acknowledge-");
    const send = (journal: ReturnType<typeof bootstrapChangeSetReceipts>) =>
      submitBootstrapChange(
        recordingAws({
          "cloudformation:DescribeStacks": () => {
            throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
          },
          "cloudformation:CreateChangeSet": () => ({ Id: changeSetId, StackId: stackId }),
        }),
        scope,
        request,
        vi.fn(),
        { journal, approval, now: () => 124, sleep: async () => undefined, newToken: () => "sent-token" },
      );
    const journal = bootstrapChangeSetReceipts(dir);
    await expect(send(journal)).resolves.toEqual({ Id: changeSetId, StackId: stackId });
    expect(journal.findAcknowledged?.(intent)).toEqual({ clientToken: "sent-token", changeSetId, stackId });
    const unkept = bootstrapChangeSetReceipts(makeTempDir("door-acknowledge-fails-"));
    unkept.acknowledgeProposal = () => {
      throw new Error("disk full");
    };
    const error = await send(unkept).catch((e: unknown) => e);
    expect(error).toMatchObject({ code: "CFN_OUTCOME_UNKNOWN" });
    expect(proposalOutcomeCause(error)).toBe("AWS's reply to this request could not be kept");
  });

  it("says a distinct cause at each place a saved request's outcome stays unknown", async () => {
    const causes = new Map<string, string | null>();
    const attempt = async (journal: Parameters<typeof submitBootstrapChange>[4] extends infer R ? R : never) =>
      proposalOutcomeCause(
        await submitBootstrapChange(
          recordingAws({
            "cloudformation:DescribeStacks": () => ({ Stacks: [shell] }),
          }),
          scope,
          request,
          vi.fn(),
          journal,
        ).catch((e: unknown) => e),
      );
    const base = { approval, now: () => 124, sleep: async () => undefined };
    const unreadable = journalWith(null);
    unreadable.findProposal = () => {
      throw new Error("unreadable");
    };
    causes.set("journal", await attempt({ ...base, journal: unreadable }));
    const retired = journalWith(null);
    retired.hasIntent = () => true;
    retired.findProposal = () => saved;
    causes.set("retired", await attempt({ ...base, journal: retired }));
    causes.set("shell", await attempt({ ...base, journal: bootstrapChangeSetReceipts(makeTempDir("door-shell-")) }));
    causes.set("recover", await attempt({ ...base, journal: journalWith(null) }));
    expect(Object.fromEntries(causes)).toEqual({
      journal: "the saved request could not be read from the journal",
      retired: "the saved request's token was already retired once",
      shell: "no saved request matches this approval, and a review shell already exists",
      recover: "no reply was saved and this session holds no reader for the request's own events",
    });
  });
});
