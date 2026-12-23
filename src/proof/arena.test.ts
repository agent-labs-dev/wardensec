import { describe, expect, it } from "vitest";
import { HUB, maxOrder, order, PARTIAL, RUN } from "./__fixtures__/scope.js";
import {
  ADMIN_POLICY_ARN,
  arenaTemplate,
  checkArenaTemplate,
  type Foothold,
  MAX_SESSION_S,
  renderArena,
  runSessionFor,
  sha256,
} from "./arena.js";
import { renderBoundary } from "./boundary.js";
import { PACK } from "./cluster/__fixtures__/pack.js";
import { BOUNDARY_NAME, PROOF_PATH, ProofRenderError, RUN_TAG } from "./names.js";
import { policyText } from "./session.js";

type Res = { Type: string; Condition?: string; Properties: Record<string, unknown> };
const resources = (n: number) => Object.entries(renderArena(order(n)).Resources as Record<string, Res>);

describe("the arena template", () => {
  it("carries the rendered boundary byte for byte, as one managed policy under the proof path", () => {
    const b = resources(3).find(([id]) => id === "ProofBoundary")?.[1];
    expect(b?.Type).toBe("AWS::IAM::ManagedPolicy");
    expect(b?.Properties.ManagedPolicyName).toBe(BOUNDARY_NAME);
    expect(b?.Properties.Path).toBe(PROOF_PATH);
    expect(JSON.stringify(b?.Properties.PolicyDocument)).toBe(policyText(renderBoundary(order(3))));
  });

  it("puts the boundary, the proof path and the run tag on every principal, and the run tag on every resource", () => {
    for (const [id, r] of resources(3)) {
      if (id === "ProofBoundary") continue;
      expect(r.Properties.Tags, id).toEqual([{ Key: RUN_TAG, Value: RUN }]);
      expect(r.Condition, id).toMatch(/^InAccount\d{12}$/);
      if (r.Type === "AWS::IAM::Role" || r.Type === "AWS::IAM::User") {
        expect(r.Properties.PermissionsBoundary, id).toEqual({ Ref: "ProofBoundary" });
        expect(r.Properties.Path, id).toBe(PROOF_PATH);
      }
      if (r.Type === "AWS::IAM::Role") expect(r.Properties.MaxSessionDuration, id).toBe(MAX_SESSION_S);
    }
  });

  it("lets only the executor assume a foothold, and only with the run's source identity", () => {
    const o = order(3);
    for (const [id, r] of resources(3).filter(([id]) => id.startsWith("Foothold"))) {
      if (r.Type === "AWS::IAM::User") {
        expect(r.Properties.AssumeRolePolicyDocument).toBeUndefined();
        continue;
      }
      const trust = r.Properties.AssumeRolePolicyDocument as { Statement: Record<string, unknown>[] };
      expect(trust.Statement, id).toEqual([
        {
          Effect: "Allow",
          Principal: { AWS: o.executorRoleArn },
          Action: ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
          Condition: { StringLike: { "sts:SourceIdentity": `wdp-${RUN}-*` } },
        },
      ]);
    }
  });

  it("lets a flag role be assumed only by the footholds of its own account", () => {
    const o = order(3);
    for (const [, r] of resources(3).filter(([id]) => id.startsWith("FlagRole"))) {
      expect(r.Properties.ManagedPolicyArns).toEqual([ADMIN_POLICY_ARN]);
      const account = (r.Condition as string).slice("InAccount".length);
      const want = o.footholds
        .filter((f) => f.cls === "F2" && f.account === account)
        .map((f) => `arn:aws:iam::${account}:role${PROOF_PATH}foothold-${RUN}-${f.n}`);
      const trust = r.Properties.AssumeRolePolicyDocument as { Statement: { Principal: { AWS: string[] } }[] };
      expect(trust.Statement.map((s) => s.Principal.AWS)).toEqual([want]);
    }
  });

  it("plants private flag buckets and secrets whose value AWS generates (none in the template)", () => {
    const rs = resources(3);
    for (const [, r] of rs.filter(([, r]) => r.Type === "AWS::S3::Bucket")) {
      expect(r.Properties.PublicAccessBlockConfiguration).toEqual({
        BlockPublicAcls: true,
        BlockPublicPolicy: true,
        IgnorePublicAcls: true,
        RestrictPublicBuckets: true,
      });
      expect(r.Properties.BucketName).toMatch(new RegExp(`^wdp-${RUN}-b\\d+-\\d{12}$`));
    }
    for (const [, r] of rs.filter(([, r]) => r.Type === "AWS::SecretsManager::Secret")) {
      expect(r.Properties.SecretString).toBeUndefined();
      expect(r.Properties.GenerateSecretString).toBeDefined();
    }
    expect(new Set(rs.map(([, r]) => r.Type))).toEqual(
      new Set([
        "AWS::IAM::ManagedPolicy",
        "AWS::IAM::Role",
        "AWS::IAM::User",
        "AWS::S3::Bucket",
        "AWS::SecretsManager::Secret",
      ]),
    );
  });

  it("is one template for the whole order: the estate's size does not change it", () => {
    expect(arenaTemplate(order(3)).sha256).toBe(arenaTemplate(order(3)).sha256);
    // The footholds sit in the first three accounts; 50 and 150 accounts give the same template.
    expect(arenaTemplate(order(50)).sha256).toBe(arenaTemplate(order(150)).sha256);
  });

  it("names its sha256 in its key and URL, and refuses bytes that are not it", () => {
    const t = arenaTemplate(order(3, PARTIAL));
    expect(sha256(t.body)).toBe(t.sha256);
    expect(t.key).toBe(`proof/${RUN}/arena-${t.sha256}.json`);
    expect(t.templateUrl).toBe(`https://wardensec-proof-records-${HUB}.s3.us-east-1.amazonaws.com/${t.key}`);
    expect(() => checkArenaTemplate(t.body, t.sha256)).not.toThrow();
    expect(() => checkArenaTemplate(t.body.replace("AdministratorAccess", "AdministratorAccesz"), t.sha256)).toThrow(
      ProofRenderError,
    );
    expect(t.boundarySha256).toBe(sha256(policyText(renderBoundary(order(3, PARTIAL)))));
  });

  it("refuses an order it cannot render safely", () => {
    const o = order(3);
    const f = o.footholds[0];
    if (f === undefined) throw new Error("fixture");
    expect(() => renderArena({ ...o, executorRoleArn: `arn:aws:iam::${HUB}:role/Admin` })).toThrow(ProofRenderError);
    expect(() => renderArena({ ...o, footholds: [] })).toThrow(ProofRenderError);
    expect(() => renderArena({ ...o, footholds: [...o.footholds, { ...f }] })).toThrow(/named twice/);
    expect(() =>
      renderArena({ ...o, footholds: [{ ...f, source: `arn:aws:iam::${HUB}:role${PROOF_PATH}x` }] }),
    ).toThrow(/proof principal/);
    expect(() => renderArena({ ...o, footholds: [f, { ...f, n: 9, cls: "F4" }, { ...f, n: 8, cls: "F4" }] })).toThrow(
      /one F4/,
    );
    expect(() => renderArena({ ...o, flags: [{ n: 5, kind: "role", account: "999988887777" }] })).toThrow(
      /no foothold role/,
    );
    // Nothing is planted in an account the order leaves out.
    const left = order(3, PARTIAL);
    const out = left.excludedAccounts[0] as string;
    expect(() => renderArena({ ...left, footholds: [{ ...f, account: out }] })).toThrow(/leaves out/);
    expect(() => renderArena({ ...left, flags: [{ n: 7, kind: "bucket", account: out }] })).toThrow(/leaves out/);
  });

  it("plants each cluster's F1 foothold (and its Fargate profile) in that cluster's account and Region only", () => {
    const o = { ...order(3), bucketRegion: PACK.region, clusters: [PACK] };
    const t = renderArena(o) as { Conditions: Record<string, unknown>; Resources: Record<string, Res> };
    expect(t.Conditions.InCluster1).toBeDefined();
    const f1 = t.Resources.Foothold7;
    expect(f1?.Condition).toBe("InCluster1");
    expect(f1?.Properties.PermissionsBoundary).toEqual({ Ref: "ProofBoundary" });
    expect(t.Resources.FargateProfile1?.Type).toBe("AWS::EKS::FargateProfile");
    // The workload mirror's policies are attached by the pinned template, which lists them; the run session names no
    // policy, so its size does not grow with the clusters.
    expect(JSON.stringify(t)).toContain(PACK.foothold.managedPolicyArns[0]);
    expect(JSON.stringify(runSessionFor(o))).not.toContain(PACK.foothold.managedPolicyArns[0]);
    expect(JSON.stringify(runSessionFor(o)).length).toBe(JSON.stringify(runSessionFor(order(3))).length);
    // A cluster-only order is an order; a cluster foothold number reused, or a cluster in a left-out account, is not.
    expect(() => renderArena({ ...o, footholds: [], flags: [] })).not.toThrow();
    expect(() => renderArena({ ...o, clusters: [{ ...PACK, foothold: { ...PACK.foothold, n: 1 } }] })).toThrow(
      /named twice/,
    );
    const left = { ...order(3, PARTIAL), bucketRegion: PACK.region };
    const out = left.excludedAccounts[0] as string;
    expect(() => renderArena({ ...left, clusters: [{ ...PACK, account: out }] })).toThrow(/leaves out/);
    expect(() => renderArena({ ...o, bucketRegion: "us-east-1" })).toThrow(/not the arena's Region/);
    // The order's maxima render; one more foothold or cluster is refused.
    const max = maxOrder(150, PARTIAL);
    expect(() => arenaTemplate(max)).not.toThrow();
    expect(() =>
      renderArena({ ...max, footholds: [...max.footholds, { ...(max.footholds[0] as Foothold), n: 99 }] }),
    ).toThrow(/at most 32/);
    const extra = {
      ...PACK,
      region: "us-east-1",
      cluster: "one-more",
      oidcIssuer: "oidc.eks.us-east-1.amazonaws.com/id/X",
      foothold: { ...PACK.foothold, n: 98 },
    };
    expect(() => renderArena({ ...max, clusters: [...(max.clusters ?? []), extra] })).toThrow(/at most 32/);
  });
});
