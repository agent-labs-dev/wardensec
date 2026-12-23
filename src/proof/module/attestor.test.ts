import { describe, expect, it } from "vitest";
import { proofKeyPolicy } from "../estate-key.js";
import { ESTATE_SALT_KEY } from "../estate-salt.js";
import { ADMIN, evaluate, type PolicyDoc } from "../policy-eval.js";
import { ATTESTOR_ACTIONS, attestorEscapes, attestorPolicy, attestorTrust, IAM_PROBES } from "./attestor.js";
import { estateNames, moduleNames } from "./names.js";
import { refereePolicy, refereeTrust } from "./referee.js";
import { runSessionTrust } from "./run-session.js";
import { runSessionPolicies } from "./run-session-reach.js";
import { moduleRunnerPolicy } from "./template.js";
import { keyPolicyDecision, trustAdmits } from "./trust.js";

const HUB = "111111111111";
const REGION = "eu-west-1";
const n = moduleNames(HUB, REGION);
const e = estateNames(n, {
  install: "abcdefgh",
  trailLogGroup: "aws-cloudtrail-logs",
  clusterAuditLogGroup: "/aws/eks/prod-eks/cluster",
});
const KEY = `arn:aws:kms:${REGION}:${HUB}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
const policy = attestorPolicy(n, e, KEY);
const keyPolicy = proofKeyPolicy({ account: HUB }) as unknown as PolicyDoc;
const fromFn = { "lambda:SourceFunctionArn": n.attestorFunctionArn };
const ed = { "kms:SigningAlgorithm": "ED25519_SHA_512", "kms:MessageType": "RAW" };

describe("the estate key's policy with every caller's IAM policies", () => {
  const sign = { action: "kms:Sign", resource: KEY, context: { ...ed, ...fromFn } };

  it("lets R7 sign from the attestor function", () => {
    expect(keyPolicyDecision(keyPolicy, { arn: n.attestorRoleArn, identity: [policy] }, sign)).toBe("allow");
  });

  it("refuses R7's credentials used from anywhere but the attestor function", () => {
    const r = { ...sign, context: ed };
    expect(keyPolicyDecision(keyPolicy, { arn: n.attestorRoleArn, identity: [policy] }, r)).toBe("explicit_deny");
  });

  it("refuses Sign to every other principal, administrators holding allow-everything included", () => {
    for (const arn of [
      `arn:aws:iam::${HUB}:root`,
      `arn:aws:iam::${HUB}:role/OrgAdmin`,
      `arn:aws:iam::${HUB}:role/Wardensec-Deploy`,
      `arn:aws:iam::${HUB}:user/admin`,
      n.runnerRoleArn,
      n.runSessionRoleArn,
      n.refereeRoleArn,
      n.executorRoleArn,
      `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-abc123-1`,
      `arn:aws:iam::${HUB}:role/Proof-Attestor`,
      `arn:aws:iam::222222222222:role/wardensec-proof/Proof-Attestor`,
    ]) {
      for (const identity of [[ADMIN], [ADMIN, policy]])
        expect(keyPolicyDecision(keyPolicy, { arn, identity }, sign), arn).toBe("explicit_deny");
    }
  });

  it("refuses everyone a grant or a key-material move, so no second signer can be made", () => {
    for (const arn of [n.attestorRoleArn, `arn:aws:iam::${HUB}:role/OrgAdmin`, `arn:aws:iam::${HUB}:root`])
      for (const action of ["kms:CreateGrant", "kms:ImportKeyMaterial", "kms:ReplicateKey"])
        expect(keyPolicyDecision(keyPolicy, { arn, identity: [ADMIN] }, { action, resource: KEY }), action).toBe(
          "explicit_deny",
        );
  });

  it("lets R7 read the public half through its own IAM policy", () => {
    const r = { action: "kms:GetPublicKey", resource: KEY, context: fromFn };
    expect(keyPolicyDecision(keyPolicy, { arn: n.attestorRoleArn, identity: [policy] }, r)).toBe("allow");
  });
});

describe("R7's trust", () => {
  it("admits Lambda in the hub and nothing else", () => {
    const t = attestorTrust(n);
    const svc = (principal: string) => ({ principal, kind: "Service" as const });
    expect(trustAdmits(t, svc("lambda.amazonaws.com"), "sts:AssumeRole", { "aws:SourceAccount": HUB })).toBe(true);
    expect(trustAdmits(t, svc("lambda.amazonaws.com"), "sts:AssumeRole", { "aws:SourceAccount": "222222222222" })).toBe(
      false,
    );
    expect(trustAdmits(t, svc("lambda.amazonaws.com"), "sts:AssumeRole")).toBe(false);
    expect(trustAdmits(t, svc("ecs-tasks.amazonaws.com"), "sts:AssumeRole", { "aws:SourceAccount": HUB })).toBe(false);
    for (const principal of [n.runSessionRoleArn, n.runnerRoleArn, n.refereeRoleArn, `arn:aws:iam::${HUB}:root`])
      expect(trustAdmits(t, { principal, kind: "AWS" }, "sts:AssumeRole", { "aws:SourceAccount": HUB })).toBe(false);
  });
});

describe("R7's identity policy", () => {
  for (const [label, docs] of [
    ["alone", [policy]],
    ["with an administrator policy attached", [policy, ADMIN]],
  ] as const) {
    it(`answers every escape question as wanted, ${label}`, () => {
      for (const q of attestorEscapes(n, e, KEY)) {
        const d = evaluate({ identity: docs, boundary: null }, q.request);
        expect(d, q.name).toBe(q.want === "allow" ? "allow" : "explicit_deny");
      }
    });
  }

  it("signs only with the estate key", () => {
    for (const resource of [KEY.replace("1234abcd", "ffffabcd"), "*", `arn:aws:kms:us-east-1:${HUB}:key/x`])
      expect(
        evaluate({ identity: [policy, ADMIN], boundary: null }, { action: "kms:Sign", resource, context: fromFn }),
        resource,
      ).toBe("explicit_deny");
    const allowed = policy.Statement.filter((s) => s.Effect === "Allow").flatMap((s) => [s.Action ?? []].flat());
    expect(allowed.filter((a) => a.startsWith("kms:"))).toEqual([...ATTESTOR_ACTIONS.key]);
  });

  it("puts objects only under records/ in the proof records bucket", () => {
    const ask = (resource: string) =>
      evaluate({ identity: [policy, ADMIN], boundary: null }, { action: "s3:PutObject", resource, context: fromFn });
    expect(ask(`${n.bucketArn}/records/abc123/statement.json`)).toBe("allow");
    for (const resource of [
      `${n.bucketArn}/orders/abc123.json`,
      `${n.bucketArn}/lake/abc123/x`,
      `${n.bucketArn}/x`,
      `${e.stateBucketArn}/${ESTATE_SALT_KEY}`,
      `arn:aws:s3:::wardensec-proof-222222222222-${REGION}/records/x`,
      "arn:aws:s3:::payments-data/x",
    ])
      expect(ask(resource), resource).toBe("explicit_deny");
  });

  it("reads back only its own records, the Lake results and the salt", () => {
    const ask = (resource: string) =>
      evaluate({ identity: [policy, ADMIN], boundary: null }, { action: "s3:GetObject", resource, context: fromFn });
    for (const resource of [
      `${n.bucketArn}/records/abc123/start.json`,
      `${n.bucketArn}/lake/abc123/x`,
      `${e.stateBucketArn}/${ESTATE_SALT_KEY}`,
    ])
      expect(ask(resource), resource).toBe("allow");
    for (const resource of [
      `${n.bucketArn}/proof/abc123/calls/x`,
      `${n.bucketArn}/x`,
      `${e.stateBucketArn}/authority/x`,
      `arn:aws:s3:::wardensec-proof-222222222222-${REGION}/records/x`,
      "arn:aws:s3:::payments-data/x",
    ])
      expect(ask(resource), resource).toBe("explicit_deny");
  });

  it("does nothing in IAM but read the boundary, even with an administrator policy attached", () => {
    expect(JSON.stringify(policy)).not.toContain('"iam:*"');
    for (const action of IAM_PROBES)
      for (const resource of [n.boundaryArn, n.attestorRoleArn, `arn:aws:iam::${HUB}:role/OrgAdmin`, "*"])
        expect(
          evaluate({ identity: [policy, ADMIN], boundary: null }, { action, resource, context: fromFn }),
          `${action} ${resource}`,
        ).toBe("explicit_deny");
    const iam = policy.Statement.filter((s) => s.Effect === "Allow").flatMap((s) =>
      [s.Action ?? []].flat().filter((a) => a.startsWith("iam:")),
    );
    expect(iam).toEqual(["iam:GetPolicy", "iam:GetPolicyVersion"]);
  });

  it("makes no call at all from credentials outside the attestor function", () => {
    for (const q of attestorEscapes(n, e, KEY).filter((x) => x.want === "allow")) {
      const r = { ...q.request, context: { ...q.request.context, "lambda:SourceFunctionArn": n.functionArn } };
      expect(evaluate({ identity: [policy, ADMIN], boundary: null }, r), q.name).toBe("explicit_deny");
    }
  });
});

describe("the estate salt", () => {
  const read = { action: "s3:GetObject", resource: e.saltObjectArn };

  it("is in the state bucket at the salt key, and R7 reads it", () => {
    expect(e.saltObjectArn).toBe(`arn:aws:s3:::wardensec-state-${HUB}-abcdefgh/${ESTATE_SALT_KEY}`);
    expect(evaluate({ identity: [policy], boundary: null }, { ...read, context: fromFn })).toBe("allow");
  });

  it("is read by no other module role, and no other module role can become R7", () => {
    const sid = { "sts:SourceIdentity": "wdr-abc123" };
    // R8 and R1 refuse it by explicit Deny whatever is attached beside them; R1b holds no read of the state bucket.
    for (const docs of [
      [refereePolicy(n, e), ADMIN],
      [moduleRunnerPolicy(n), ADMIN],
    ] as PolicyDoc[][])
      expect(evaluate({ identity: docs, boundary: null }, { ...read, context: sid })).toBe("explicit_deny");
    expect(evaluate({ identity: runSessionPolicies(n), boundary: null }, { ...read, context: sid })).not.toBe("allow");
    // R7's trust admits only Lambda, and R1b may hand R7 to no service.
    const t = attestorTrust(n);
    for (const principal of [n.runnerRoleArn, n.runSessionRoleArn, n.refereeRoleArn, n.executorRoleArn])
      expect(trustAdmits(t, { principal, kind: "AWS" }, "sts:AssumeRole", { "aws:SourceAccount": HUB })).toBe(false);
    const pass = {
      action: "iam:PassRole",
      resource: n.attestorRoleArn,
      context: { "iam:PassedToService": "lambda.amazonaws.com" },
    };
    expect(evaluate({ identity: [...runSessionPolicies(n), ADMIN], boundary: null }, pass)).toBe("explicit_deny");
    expect(evaluate({ identity: [moduleRunnerPolicy(n), ADMIN], boundary: null }, pass)).toBe("explicit_deny");
    expect(evaluate({ identity: [refereePolicy(n, e), ADMIN], boundary: null }, pass)).toBe("explicit_deny");
    // Neither R1 nor R1b nor R8 trusts R7, so R7 cannot be the way in either.
    for (const tr of [runSessionTrust(n), refereeTrust(n)])
      expect(
        trustAdmits(tr, { principal: n.attestorRoleArn, kind: "AWS" }, "sts:AssumeRole", {
          ...sid,
          "aws:PrincipalAccount": HUB,
        }),
      ).toBe(false);
  });
});
