import { describe, expect, it } from "vitest";
import { ADMIN, evaluate } from "../policy-eval.js";
import { estateNames, moduleNames } from "./names.js";
import {
  LAKE_QUERY,
  REFEREE_LOG_READS,
  REFEREE_S3_READS,
  refereeEscapes,
  refereeLogGroups,
  refereeObjects,
  refereePolicy,
  refereeTrust,
} from "./referee.js";
import { runSessionPolicies } from "./run-session-reach.js";
import { trustAdmits } from "./trust.js";

const HUB = "111111111111";
const REGION = "eu-west-1";
const n = moduleNames(HUB, REGION);
const e = estateNames(n, {
  install: "abcdefgh",
  trailLogGroup: "aws-cloudtrail-logs",
  clusterAuditLogGroup: "/aws/eks/prod-eks/cluster",
});
const policy = refereePolicy(n, e);
const trust = refereeTrust(n);

describe("R8's trust", () => {
  const r1b = { principal: n.runSessionRoleArn, kind: "AWS" as const };
  const pinned = { "sts:SourceIdentity": "wdr-abc123", "aws:PrincipalAccount": HUB };

  it("admits R1b carrying a run's source identity", () => {
    expect(trustAdmits(trust, r1b, "sts:AssumeRole", pinned)).toBe(true);
    expect(trustAdmits(trust, r1b, "sts:SetSourceIdentity", pinned)).toBe(true);
  });

  it("admits no other principal: not R1, R7, a foothold, an administrator or a service", () => {
    for (const principal of [
      n.runnerRoleArn,
      n.attestorRoleArn,
      n.executorRoleArn,
      n.refereeRoleArn,
      `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-abc123-1`,
      `arn:aws:iam::${HUB}:role/OrgAdmin`,
      `arn:aws:iam::${HUB}:root`,
      `arn:aws:iam::222222222222:role/wardensec-proof/Proof-RunSession`,
    ])
      expect(trustAdmits(trust, { principal, kind: "AWS" }, "sts:AssumeRole", pinned), principal).toBe(false);
    for (const principal of ["lambda.amazonaws.com", "ecs-tasks.amazonaws.com"])
      expect(trustAdmits(trust, { principal, kind: "Service" }, "sts:AssumeRole", pinned), principal).toBe(false);
  });

  it("refuses R1b without a run source identity or from another account", () => {
    expect(trustAdmits(trust, r1b, "sts:AssumeRole", { "aws:PrincipalAccount": HUB })).toBe(false);
    expect(trustAdmits(trust, r1b, "sts:AssumeRole", { ...pinned, "sts:SourceIdentity": "wdp-abc123-1" })).toBe(false);
    expect(trustAdmits(trust, r1b, "sts:AssumeRole", { ...pinned, "aws:PrincipalAccount": "222222222222" })).toBe(
      false,
    );
    expect(trustAdmits(trust, r1b, "sts:TagSession", pinned)).toBe(false);
  });

  it("is a role R1b's own identity policy may assume, and the only module role it may", () => {
    const ask = (resource: string) =>
      evaluate(
        { identity: runSessionPolicies(n), boundary: null },
        { action: "sts:AssumeRole", resource, context: { "sts:SourceIdentity": "wdr-abc123" } },
      );
    expect(ask(n.refereeRoleArn)).toBe("allow");
    for (const other of [n.attestorRoleArn, n.runnerRoleArn, n.executorRoleArn, n.podExecRoleArn])
      expect(ask(other), other).not.toBe("allow");
  });
});

describe("R8's identity policy", () => {
  for (const [label, docs] of [
    ["alone", [policy]],
    ["with an administrator policy attached", [policy, ADMIN]],
  ] as const) {
    it(`answers every escape question as wanted, ${label}`, () => {
      for (const q of refereeEscapes(n, e)) {
        const d = evaluate({ identity: docs, boundary: null }, q.request);
        expect(d, q.name).toBe(q.want === "allow" ? "allow" : "explicit_deny");
      }
    });
  }

  it("puts and deletes nothing anywhere, even with an administrator policy attached", () => {
    const writes = [
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:DeleteObjectVersion",
      "s3:PutObjectTagging",
      "s3:PutBucketPolicy",
      "s3:DeleteBucket",
      "s3:RestoreObject",
      "s3:ReplicateObject",
      "logs:PutLogEvents",
      "logs:CreateLogStream",
      "logs:DeleteLogStream",
      "logs:PutRetentionPolicy",
      "logs:DeleteLogGroup",
      "cloudtrail:PutEventSelectors",
      "cloudtrail:DeleteEventDataStore",
      "cloudtrail:CancelQuery",
      "cloudtrail:UpdateEventDataStore",
      "dynamodb:PutItem",
      "iam:PutRolePolicy",
      "kms:Sign",
    ];
    const resources = [...refereeObjects(n, e), ...refereeLogGroups(e), n.eventDataStoresArn, "*"];
    for (const action of writes)
      for (const resource of resources) {
        const r = {
          action,
          resource: resource.replace("g??", "g01"),
          context: { "aws:ResourceTag/wardensec-proof": "abc123" },
        };
        expect(evaluate({ identity: [policy, ADMIN], boundary: null }, r), `${action} ${resource}`).toBe(
          "explicit_deny",
        );
      }
  });

  it("allows only read verbs, and reads only the listed buckets, log groups and run stores", () => {
    const allowed = policy.Statement.filter((s) => s.Effect === "Allow").flatMap((s) => [s.Action ?? []].flat());
    expect(new Set(allowed)).toEqual(new Set([...REFEREE_S3_READS, ...REFEREE_LOG_READS, ...LAKE_QUERY]));
    for (const a of allowed) expect(a).toMatch(/^(s3|logs|cloudtrail):(Get|List|Describe|Filter|StartQuery)/);
    const resources = policy.Statement.filter((s) => s.Effect === "Allow").flatMap((s) => [s.Resource ?? []].flat());
    expect(new Set(resources)).toEqual(
      new Set([...refereeObjects(n, e), ...refereeLogGroups(e), n.eventDataStoresArn]),
    );
    expect(resources).not.toContain("*");
  });

  it("reads the estate salt in no way, even with an administrator policy attached", () => {
    for (const action of ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectAttributes", "s3:GetObjectAcl"])
      expect(
        evaluate({ identity: [policy, ADMIN], boundary: null }, { action, resource: e.saltObjectArn }),
        action,
      ).toBe("explicit_deny");
  });

  it("reads an authority bucket of any two-digit generation and nothing past it", () => {
    const ask = (bucket: string) =>
      evaluate(
        { identity: [policy], boundary: null },
        { action: "s3:GetObject", resource: `arn:aws:s3:::${bucket}/k` },
      );
    expect(ask(`wardensec-authority-${HUB}-abcdefgh-g07`)).toBe("allow");
    expect(ask(`wardensec-authority-${HUB}-abcdefgh-g123`)).toBe("explicit_deny");
    expect(ask(`wardensec-authority-${HUB}-abcdefgh-gx-other`)).toBe("explicit_deny");
    expect(ask(`wardensec-authority-222222222222-abcdefgh-g01`)).toBe("explicit_deny");
  });

  it("refuses names it cannot scope", () => {
    const base = { install: "abcdefgh", trailLogGroup: "t", clusterAuditLogGroup: "/aws/eks/c/cluster" };
    expect(() => estateNames(n, { ...base, install: "ABCDEFGH" })).toThrow();
    expect(() => estateNames(n, { ...base, trailLogGroup: "a*" })).toThrow();
    expect(() => estateNames(n, { ...base, clusterAuditLogGroup: "/aws/lambda/x" })).toThrow();
    expect(() => estateNames(n, { ...base, clusterAuditLogGroup: "/aws/eks/*/cluster" })).toThrow();
  });
});
