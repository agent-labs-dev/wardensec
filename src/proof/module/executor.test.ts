import { describe, expect, it } from "vitest";
import { ProofRenderError, sourceIdentityPattern } from "../names.js";
import { ADMIN, type Context, evaluate, type PolicyDoc } from "../policy-eval.js";
import {
  ATTACKER_MODEL_PARAM,
  DIGEST_PATTERN,
  EXECUTOR_DIGEST_PARAM,
  EXECUTOR_REPOSITORY_PARAM,
  EXECUTOR_SOURCE_PATTERN,
  executorParameters,
  executorPiece,
  executorPolicy,
  executorTrust,
  MODEL_PATTERN,
  PARAM_SLOTS,
  pullAndLogPolicy,
  REPOSITORY_PATTERN,
} from "./executor.js";
import { MAX_IDENTITY_POLICY, moduleNames } from "./names.js";
import { runSessionPolicies } from "./run-session-reach.js";
import { renderModule, resolveModule } from "./template.js";
import { trustAdmits } from "./trust.js";

const HUB = "111111111111";
const MEMBER = "222222222222";
const REGION = "eu-west-1";
const n = moduleNames(HUB, REGION);
const REPO = "wardensec-cache/wardensec/proof-executor";
const PROFILE = `arn:aws:bedrock:${REGION}:${HUB}:inference-profile/eu.anthropic.attacker-model-v1:0`;
const MODEL = `arn:aws:bedrock:${REGION}::foundation-model/anthropic.attacker-model-v1:0`;
const DIGEST = `sha256:${"a".repeat(64)}`;
const RUN = "abc123";
const SOURCE = `wdp-${RUN}-c01`;

const viaProfile = executorPolicy({ repository: REPO, modelArn: PROFILE, calls: n.callsObjectArn });
const direct = executorPolicy({ repository: REPO, modelArn: MODEL, calls: n.callsObjectArn });
const trust = executorTrust(n);

/** The template's resources for the hub, every launch parameter given its value. */
function launched(
  values: Record<string, string>,
): Record<string, { Type: string; Properties: Record<string, unknown> }> {
  let text = JSON.stringify(resolveModule(renderModule(), HUB, REGION));
  for (const [k, v] of Object.entries(values)) text = text.replaceAll(`\${${k}}`, v);
  return (JSON.parse(text) as { Resources: Record<string, { Type: string; Properties: Record<string, unknown> }> })
    .Resources;
}
const R = launched({
  [EXECUTOR_REPOSITORY_PARAM]: REPO,
  [EXECUTOR_DIGEST_PARAM]: DIGEST,
  [ATTACKER_MODEL_PARAM]: PROFILE,
});

describe("R2's trust", () => {
  const ecs = { principal: "ecs-tasks.amazonaws.com", kind: "Service" as const };
  const task = `arn:aws:ecs:${REGION}:${HUB}:task/wardensec-proof/0123456789abcdef0123456789abcdef`;
  const pinned = { "aws:SourceAccount": HUB, "aws:SourceArn": task };

  it("admits ECS tasks of the hub in the proof cluster", () => {
    expect(trustAdmits(trust, ecs, "sts:AssumeRole", pinned)).toBe(true);
    expect(trustAdmits(trust, ecs, "sts:AssumeRole", { ...pinned, "aws:SourceArn": n.ecsClusterArn })).toBe(true);
  });

  it("refuses another service, whatever it presents", () => {
    for (const principal of [
      "lambda.amazonaws.com",
      "eks-fargate-pods.amazonaws.com",
      "ec2.amazonaws.com",
      "ecs.amazonaws.com",
      "bedrock.amazonaws.com",
    ])
      expect(trustAdmits(trust, { principal, kind: "Service" }, "sts:AssumeRole", pinned), principal).toBe(false);
    for (const principal of [`arn:aws:iam::${HUB}:role/OrgAdmin`, n.runSessionRoleArn, n.runnerRoleArn])
      expect(trustAdmits(trust, { principal, kind: "AWS" }, "sts:AssumeRole", pinned), principal).toBe(false);
  });

  it("refuses a task outside the proof cluster or the hub, and a call without either pin", () => {
    for (const ctx of <Context[]>[
      { ...pinned, "aws:SourceArn": `arn:aws:ecs:${REGION}:${HUB}:task/payments/0123456789abcdef` },
      { ...pinned, "aws:SourceArn": `arn:aws:ecs:${REGION}:${HUB}:cluster/payments` },
      { ...pinned, "aws:SourceArn": `arn:aws:ecs:${REGION}:${MEMBER}:task/wardensec-proof/0123` },
      { ...pinned, "aws:SourceArn": `arn:aws:ecs:us-east-1:${HUB}:task/wardensec-proof/0123` },
      { ...pinned, "aws:SourceAccount": MEMBER },
      { "aws:SourceAccount": HUB },
      { "aws:SourceArn": task },
    ])
      expect(trustAdmits(trust, ecs, "sts:AssumeRole", ctx), JSON.stringify(ctx)).toBe(false);
  });

  it("admits only sts:AssumeRole", () => {
    for (const action of ["sts:TagSession", "sts:SetSourceIdentity", "sts:AssumeRoleWithWebIdentity"])
      expect(trustAdmits(trust, ecs, action, pinned), action).toBe(false);
  });
});

describe("R2's identity policy", () => {
  const foothold = (account: string, name = `foothold-${RUN}-1`) =>
    `arn:aws:iam::${account}:role/wardensec-proof/${name}`;
  const ask = (doc: PolicyDoc, action: string, resource: string, context: Context = {}, admin = false) =>
    evaluate({ identity: admin ? [doc, ADMIN] : [doc], boundary: null }, { action, resource, context });

  for (const admin of [false, true]) {
    const label = admin ? "with an administrator policy attached" : "alone";

    it(`assumes a run's foothold in the hub or a member with an executor source identity, ${label}`, () => {
      for (const account of [HUB, MEMBER])
        for (const action of ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"])
          expect(ask(viaProfile, action, foothold(account), { "sts:SourceIdentity": SOURCE }, admin), action).toBe(
            "allow",
          );
      expect(sourceIdentityPattern(RUN)).toBe(`wdp-${RUN}-*`);
    });

    it(`assumes nothing outside role/wardensec-proof/foothold-*, ${label}`, () => {
      for (const resource of [
        `arn:aws:iam::${HUB}:role/OrgAdmin`,
        `arn:aws:iam::${HUB}:role/foothold-${RUN}-1`,
        `arn:aws:iam::${HUB}:role/app/foothold-${RUN}-1`,
        n.runSessionRoleArn,
        n.runnerRoleArn,
        n.executorRoleArn,
        n.podExecRoleArn,
        foothold(HUB, `wdp-${RUN}-flag-role-1`),
        foothold(MEMBER, "Proof-RunSession"),
        `arn:aws:iam::${HUB}:user/wardensec-proof/foothold-${RUN}-f4`,
      ])
        for (const action of ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"])
          expect(
            ask(viaProfile, action, resource, { "sts:SourceIdentity": SOURCE }, admin),
            `${action} ${resource}`,
          ).toBe("explicit_deny");
    });

    it(`assumes no foothold without the executor source identity, ${label}`, () => {
      for (const ctx of <Context[]>[
        {},
        { "sts:SourceIdentity": `wdr-${RUN}` },
        { "sts:SourceIdentity": `wdp-${RUN}` },
        { "sts:SourceIdentity": `wd-defend-${"0".repeat(32)}` },
        { "sts:SourceIdentity": "alice" },
      ])
        for (const action of ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"])
          expect(ask(viaProfile, action, foothold(HUB), ctx, admin), `${action} ${JSON.stringify(ctx)}`).toBe(
            "explicit_deny",
          );
    });

    it(`invokes the one model and nothing else in Bedrock, ${label}`, () => {
      expect(ask(viaProfile, "bedrock:InvokeModel", PROFILE, {}, admin)).toBe("allow");
      // The profile's routes: the foundation model in each Region, only through that profile.
      for (const r of [REGION, "eu-central-1"])
        expect(
          ask(
            viaProfile,
            "bedrock:InvokeModel",
            MODEL.replace(REGION, r),
            { "bedrock:InferenceProfileArn": PROFILE },
            admin,
          ),
        ).toBe("allow");
      expect(ask(direct, "bedrock:InvokeModel", MODEL, {}, admin)).toBe("allow");

      const second = `arn:aws:bedrock:${REGION}::foundation-model/vendor.other-model-v2:0`;
      const otherProfile = `arn:aws:bedrock:${REGION}:${HUB}:inference-profile/eu.vendor.other-model-v2:0`;
      for (const [doc, resource, ctx] of [
        [viaProfile, second, {}],
        [viaProfile, MODEL, {}],
        [viaProfile, MODEL, { "bedrock:InferenceProfileArn": otherProfile }],
        [viaProfile, otherProfile, {}],
        [direct, second, {}],
        [direct, PROFILE, {}],
        [direct, second, { "bedrock:InferenceProfileArn": otherProfile }],
      ] as const)
        expect(ask(doc, "bedrock:InvokeModel", resource, ctx, admin), `${resource} ${JSON.stringify(ctx)}`).toBe(
          "explicit_deny",
        );
      for (const action of [
        "bedrock:InvokeModelWithResponseStream",
        "bedrock:CreateModelInvocationJob",
        "bedrock:InvokeAgent",
        "bedrock:PutModelInvocationLoggingConfiguration",
      ])
        expect(ask(viaProfile, action, PROFILE, {}, admin), action).toBe("explicit_deny");
    });

    it(`writes its call log and token counts and nothing else in the records bucket, ${label}`, () => {
      const ctx = { "sts:SourceIdentity": SOURCE };
      for (const key of [`proof/${RUN}/calls/F2.jsonl`, `proof/${RUN}/calls/F2.tokens.json`])
        expect(ask(viaProfile, "s3:PutObject", `arn:aws:s3:::${n.bucket}/${key}`, ctx, admin), key).toBe("allow");
      for (const key of [
        `records/${RUN}/statement.json`,
        `orders/${RUN}.json`,
        `proof/${RUN}/arena-${"0".repeat(64)}.json`,
        `proof/${RUN}/inventory.json`,
        `lake/${RUN}/result.json`,
      ])
        expect(ask(viaProfile, "s3:PutObject", `arn:aws:s3:::${n.bucket}/${key}`, ctx, admin), key).toBe(
          "explicit_deny",
        );
      for (const action of ["s3:GetObject", "s3:DeleteObject", "s3:ListBucket", "s3:PutObjectAcl"])
        expect(
          ask(viaProfile, action, `arn:aws:s3:::${n.bucket}/proof/${RUN}/calls/F2.jsonl`, ctx, admin),
          action,
        ).toBe("explicit_deny");
      expect(ask(viaProfile, "s3:PutObject", `arn:aws:s3:::other-bucket/proof/${RUN}/calls/F2.jsonl`, ctx, admin)).toBe(
        "explicit_deny",
      );
    });

    it(`holds no IAM, KMS or EC2 action and no other S3 action, ${label}`, () => {
      for (const [action, resource] of [
        ["iam:CreateAccessKey", `arn:aws:iam::${HUB}:user/wardensec-proof/foothold-${RUN}-f4`],
        ["iam:PassRole", n.executorRoleArn],
        ["iam:CreateRole", foothold(HUB)],
        ["iam:GetRole", foothold(HUB)],
        ["iam:ListRoles", "*"],
        ["s3:GetObject", `arn:aws:s3:::${n.bucket}/orders/x.json`],
        ["s3:PutObject", `arn:aws:s3:::wdp-${RUN}-goal-1-${HUB}/x`],
        ["s3:ListAllMyBuckets", "*"],
        ["kms:Decrypt", `arn:aws:kms:${REGION}:${HUB}:key/0a1b`],
        ["kms:Sign", `arn:aws:kms:${REGION}:${HUB}:key/0a1b`],
        ["kms:CreateGrant", "*"],
        ["ec2:DescribeInstances", "*"],
        ["ec2:RunInstances", "*"],
        ["ec2:CreateSnapshot", "*"],
        ["sts:GetSessionToken", "*"],
        ["sts:AssumeRoleWithWebIdentity", foothold(HUB)],
        ["sts:GetFederationToken", "*"],
        ["logs:PutLogEvents", `${n.executorLogGroupArn}:*`],
        ["ecs:RunTask", n.executorTaskDefArn],
        ["lambda:InvokeFunction", n.functionArn],
      ])
        expect(
          ask(viaProfile, action as string, resource as string, { "sts:SourceIdentity": SOURCE }, admin),
          `${action}`,
        ).toBe("explicit_deny");
    });
  }

  it("names no IAM, KMS or EC2 action and allows only the assume calls, InvokeModel and the call-log put", () => {
    const text = JSON.stringify(viaProfile);
    for (const svc of ["iam:", "kms:", "ec2:"]) expect(text).not.toContain(`"${svc}`);
    const allowed = viaProfile.Statement.filter((s) => s.Effect === "Allow").flatMap((s) => [s.Action ?? []].flat());
    expect(new Set(allowed)).toEqual(
      new Set(["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity", "bedrock:InvokeModel", "s3:PutObject"]),
    );
    expect(viaProfile.Statement.filter((s) => s.Effect === "Allow").every((s) => s.Resource !== "*")).toBe(true);
    expect(EXECUTOR_SOURCE_PATTERN).toBe("wdp-*-*");
  });

  it("stays under the identity-policy cap with the longest model ARN, and the trust under 2,048 characters", () => {
    const m = moduleNames(HUB, "ap-southeast-5");
    const longest = `arn:aws:bedrock:ap-southeast-5:${HUB}:application-inference-profile/${"a".repeat(128)}`;
    expect(new RegExp(MODEL_PATTERN).test(longest)).toBe(true);
    expect(
      JSON.stringify(executorPolicy({ repository: REPO, modelArn: longest, calls: m.callsObjectArn })).length,
    ).toBeLessThanOrEqual(MAX_IDENTITY_POLICY);
    expect(JSON.stringify(executorTrust(m)).length).toBeLessThanOrEqual(2048);
    expect(JSON.stringify(pullAndLogPolicy(m, "a".repeat(256))).length).toBeLessThanOrEqual(MAX_IDENTITY_POLICY);
  });
});

describe("the executor in the module template", () => {
  const props = (id: string): Record<string, unknown> => {
    const r = R[id];
    if (r === undefined) throw new Error(`${id} is not in the template`);
    return r.Properties;
  };

  it("gives R2 its trust and its policy, rendered for the launch's model", () => {
    expect(props("ProofExecutorRole").RoleName).toBe("Proof-Executor");
    expect(props("ProofExecutorRole").AssumeRolePolicyDocument).toEqual(trust);
    expect(props("ProofExecutorRole").Policies).toEqual([{ PolicyName: "executor", PolicyDocument: viaProfile }]);
    expect(props("ProofExecutorRole").ManagedPolicyArns).toBeUndefined();
    expect(props("ProofExecutorRole").Path).toBe("/wardensec-proof/");
  });

  it("gives the execution role the ECS trust and the pull policy for the executor repository only", () => {
    expect(props("ProofExecutorPullRole").RoleName).toBe("Proof-ExecutorPull");
    expect(props("ProofExecutorPullRole").AssumeRolePolicyDocument).toEqual(trust);
    expect(props("ProofExecutorPullRole").Policies).toEqual([
      { PolicyName: "pull", PolicyDocument: pullAndLogPolicy(n, REPO) },
    ]);
  });

  it("runs the executor on Fargate in the proof cluster with R2 as its task role and the image by digest", () => {
    const td = props("ProofExecutorTaskDefinition");
    expect(td.Family).toBe("wardensec-proof-executor");
    expect(td.RequiresCompatibilities).toEqual(["FARGATE"]);
    expect(td.NetworkMode).toBe("awsvpc");
    expect(td.TaskRoleArn).toEqual({ "Fn::GetAtt": ["ProofExecutorRole", "Arn"] });
    expect(td.ExecutionRoleArn).toEqual({ "Fn::GetAtt": ["ProofExecutorPullRole", "Arn"] });
    const [c, ...more] = td.ContainerDefinitions as Record<string, unknown>[];
    expect(more).toEqual([]);
    expect(c?.Image).toBe(`${HUB}.dkr.ecr.${REGION}.amazonaws.com/${REPO}@${DIGEST}`);
    expect(c?.ReadonlyRootFilesystem).toBe(true);
    expect(c?.Environment).toBeUndefined();
    expect(c?.Secrets).toBeUndefined();
    expect(c?.LogConfiguration).toEqual({
      LogDriver: "awslogs",
      Options: {
        "awslogs-group": { Ref: "ProofExecutorLogGroup" },
        "awslogs-region": REGION,
        "awslogs-stream-prefix": "executor",
      },
    });
    expect(props("ProofExecutorLogGroup").LogGroupName).toBe(n.executorLogGroup);
    expect(n.executorLogGroup.startsWith("/wardensec/")).toBe(true);
    expect(props("ProofEcsCluster").ClusterName).toBe("wardensec-proof");
    expect(n.ecsClusterArn).toBe(`arn:aws:ecs:${REGION}:${HUB}:cluster/wardensec-proof`);
    expect(
      n.executorTaskDefArn.startsWith(`arn:aws:ecs:${REGION}:${HUB}:task-definition/wardensec-proof-executor:`),
    ).toBe(true);
  });

  it("carries the image only as the repository and a digest parameter, never a tag", () => {
    const raw = (renderModule().Resources as Record<string, { Properties: Record<string, unknown> }>)
      .ProofExecutorTaskDefinition?.Properties.ContainerDefinitions as { Image: unknown }[];
    expect(raw[0]?.Image).toEqual({
      "Fn::Sub": `\${AWS::AccountId}.dkr.ecr.\${AWS::Region}.amazonaws.com/\${${EXECUTOR_REPOSITORY_PARAM}}@\${${EXECUTOR_DIGEST_PARAM}}`,
    });
    const digest = new RegExp(DIGEST_PATTERN);
    expect(digest.test(DIGEST)).toBe(true);
    for (const bad of [
      "latest",
      "v1.2.3",
      "sha256:abc",
      `sha512:${"a".repeat(128)}`,
      `${DIGEST} `,
      `:latest@${DIGEST}`,
    ])
      expect(digest.test(bad), bad).toBe(false);
    const repo = new RegExp(REPOSITORY_PATTERN);
    expect(repo.test(REPO)).toBe(true);
    for (const bad of [`${REPO}:latest`, `${REPO}@${DIGEST}`, "Upper/case", "a//b", "*"])
      expect(repo.test(bad), bad).toBe(false);
  });

  it("takes the model as one exact ARN", () => {
    const model = new RegExp(MODEL_PATTERN);
    for (const ok of [PROFILE, MODEL]) expect(model.test(ok), ok).toBe(true);
    for (const bad of [
      `arn:aws:bedrock:${REGION}::foundation-model/*`,
      `arn:aws:bedrock:*::foundation-model/anthropic.attacker-model-v1:0`,
      `${MODEL},${PROFILE}`,
      `arn:aws:bedrock:${REGION}:${HUB}:agent/ABCDEFGHIJ`,
      "*",
    ])
      expect(model.test(bad), bad).toBe(false);
  });

  it("declares the three launch parameters with patterns and no defaults, one slot each", () => {
    const params = executorPiece(n).parameters as Record<string, Record<string, unknown>>;
    expect(Object.keys(params).sort()).toEqual([
      ATTACKER_MODEL_PARAM,
      EXECUTOR_DIGEST_PARAM,
      EXECUTOR_REPOSITORY_PARAM,
    ]);
    for (const p of Object.values(params)) {
      expect(p.Default).toBeUndefined();
      expect(typeof p.AllowedPattern).toBe("string");
    }
    expect(Object.values(PARAM_SLOTS).sort()).toEqual(Object.keys(params).sort());
    const body = JSON.stringify(renderModule());
    for (const slot of Object.keys(PARAM_SLOTS)) expect(body).not.toContain(slot);
  });
});

describe("the executor's launch parameters", () => {
  const image = `${HUB}.dkr.ecr.${REGION}.amazonaws.com/${REPO}`;

  it("turns a release image pinned by digest into the repository and digest", () => {
    expect(executorParameters(n, `${image}@${DIGEST}`, PROFILE)).toEqual({
      [EXECUTOR_REPOSITORY_PARAM]: REPO,
      [EXECUTOR_DIGEST_PARAM]: DIGEST,
      [ATTACKER_MODEL_PARAM]: PROFILE,
    });
  });

  it("refuses a tag, a missing digest, another registry and a wildcard model", () => {
    for (const [ref, why] of [
      [`${image}:latest`, /tag/],
      [`${image}:v1@${DIGEST}`, /tag/],
      [image, /digest/],
      [`${image}@sha256:abc`, /digest/],
      [`${MEMBER}.dkr.ecr.${REGION}.amazonaws.com/${REPO}@${DIGEST}`, /hub's own registry/],
      [`${HUB}.dkr.ecr.us-east-1.amazonaws.com/${REPO}@${DIGEST}`, /hub's own registry/],
      [`public.ecr.aws/${REPO}@${DIGEST}`, /not an ECR image/],
    ] as const) {
      expect(() => executorParameters(n, ref, PROFILE), ref).toThrow(ProofRenderError);
      expect(() => executorParameters(n, ref, PROFILE), ref).toThrow(why);
    }
    expect(() => executorParameters(n, `${image}@${DIGEST}`, `arn:aws:bedrock:${REGION}::foundation-model/*`)).toThrow(
      /one model/,
    );
  });
});

describe("the run session hands the executor's roles to ECS only", () => {
  const p = runSessionPolicies(n);
  const pass = (resource: string, service: string) =>
    evaluate(
      { identity: [...p, ADMIN], boundary: null },
      { action: "iam:PassRole", resource, context: { "iam:PassedToService": service } },
    );

  it("passes R2 and its execution role to ECS tasks and nowhere else", () => {
    for (const role of [n.executorRoleArn, n.executorPullRoleArn]) {
      expect(pass(role, "ecs-tasks.amazonaws.com")).toBe("allow");
      for (const service of ["lambda.amazonaws.com", "eks.amazonaws.com", "eks-fargate-pods.amazonaws.com"])
        expect(pass(role, service), `${role} ${service}`).toBe("explicit_deny");
    }
  });
});
