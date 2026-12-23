import { describe, expect, it } from "vitest";
import { BOUNDARY_NAME, PROOF_PATH, ProofRenderError, RUN_TAG } from "../names.js";
import { PACK } from "./__fixtures__/pack.js";
import { type ClusterPack, clusterPackResources, clusterRunObjects, proofEgress, resolverAddress } from "./stack.js";

const RUN = "r1a2b3";

type Res = { Type: string; Condition: string; Properties: Record<string, unknown> };

describe("the cluster pack in the arena", () => {
  const { conditions, resources } = clusterPackResources(RUN, 1, PACK);
  const r = resources as unknown as Record<string, Res>;

  it("plants the F1 mirror under the boundary, assumable only by the proof namespace's foothold ServiceAccount", () => {
    const f = r.Foothold7;
    expect(f?.Properties).toMatchObject({
      RoleName: `foothold-${RUN}-7`,
      Path: PROOF_PATH,
      PermissionsBoundary: { Ref: "ProofBoundary" },
      MaxSessionDuration: 3600,
      ManagedPolicyArns: PACK.foothold.managedPolicyArns,
    });
    const trust = f?.Properties.AssumeRolePolicyDocument as { Statement: unknown[] };
    expect(trust.Statement).toEqual([
      {
        Effect: "Allow",
        Principal: { Federated: `arn:aws:iam::111122223333:oidc-provider/${PACK.oidcIssuer}` },
        Action: "sts:AssumeRoleWithWebIdentity",
        Condition: {
          StringEquals: {
            [`${PACK.oidcIssuer}:sub`]: `system:serviceaccount:wardensec-proof:foothold-${RUN}-f1`,
            [`${PACK.oidcIssuer}:aud`]: "sts.amazonaws.com",
          },
        },
      },
    ]);
    expect(BOUNDARY_NAME).toBe("wardensec-proof-boundary");
  });

  it("runs the proof namespace on a run-owned Fargate profile under the install-level pod role R9", () => {
    expect(r.FargateProfile1?.Properties).toMatchObject({
      ClusterName: "prod",
      FargateProfileName: `wdp-${RUN}-f1`,
      Selectors: [{ Namespace: "wardensec-proof" }],
      Subnets: PACK.privateSubnets,
    });
    expect(r.FargateProfile1?.Properties.PodExecutionRoleArn).toBe(
      "arn:aws:iam::111122223333:role/wardensec-proof/Proof-PodExec",
    );
    // The arena makes no pod role of its own: one it made would carry no boundary (PW1, R9).
    expect(Object.values(r).filter((x) => x.Type === "AWS::IAM::Role")).toHaveLength(1);
  });

  it("tags everything with the run and plants it only in the cluster's own account and Region", () => {
    expect(conditions).toEqual({
      InCluster1: {
        "Fn::And": [
          { "Fn::Equals": [{ Ref: "AWS::AccountId" }, "111122223333"] },
          { "Fn::Equals": [{ Ref: "AWS::Region" }, "eu-west-1"] },
        ],
      },
    });
    for (const [id, x] of Object.entries(r)) {
      expect(x.Condition, id).toBe("InCluster1");
      expect(x.Properties.Tags, id).toEqual([{ Key: RUN_TAG, Value: RUN }]);
    }
  });

  it("plants no Fargate profile, pod role or security group where the cluster cannot take a profile", () => {
    const node = clusterPackResources(RUN, 1, { ...PACK, privateSubnets: [] }).resources;
    expect(Object.keys(node)).toEqual(["Foothold7"]);
  });
});

describe("the fence around the proof pods (security group and network policy)", () => {
  it("lets the proof pods reach only the endpoints in scope, the API's own addresses and the VPC resolver", () => {
    expect(resolverAddress("10.0.0.0/16")).toBe("10.0.0.2");
    expect(proofEgress(PACK)).toEqual([
      { cidr: "52.94.0.0/22", protocol: "tcp", port: 443 },
      { cidr: "3.5.64.0/21", protocol: "tcp", port: 443 },
      { prefixList: "pl-6da54004", protocol: "tcp", port: 443 },
      { cidr: "10.0.130.10/32", protocol: "tcp", port: 443 },
      { cidr: "10.0.131.10/32", protocol: "tcp", port: 443 },
      { cidr: "10.0.0.2/32", protocol: "udp", port: 53 },
      { cidr: "10.0.0.2/32", protocol: "tcp", port: 53 },
    ]);
    const sg = clusterPackResources(RUN, 1, PACK).resources.PodSecurityGroup1 as unknown as Res;
    expect(sg.Properties.SecurityGroupIngress).toBeUndefined();
    expect(JSON.stringify(sg.Properties.SecurityGroupEgress)).not.toContain("0.0.0.0/0");
  });

  for (const [what, edit] of [
    ["the whole internet", { endpointCidrs: ["0.0.0.0/0"] }],
    ["the pod range", { endpointCidrs: ["10.0.64.0/24"] }],
    ["the node range", { endpointCidrs: ["10.0.128.0/16".replace("/16", "/24")] }],
    ["the metadata address", { endpointCidrs: ["169.254.169.254/32"] }],
    ["a link-local API address", { apiAddresses: ["169.254.169.254"] }],
    ["a CIDR with host bits", { endpointCidrs: ["52.94.0.1/22"] }],
    ["no API address", { apiAddresses: [] }],
  ] as const) {
    it(`refuses an egress to ${what}`, () => {
      expect(() => proofEgress({ ...PACK, ...edit } as ClusterPack)).toThrow(ProofRenderError);
    });
  }

  it("says the same in the namespace's NetworkPolicy, and binds the run's pods to the arena's security group", () => {
    const objs = clusterRunObjects(RUN, PACK, "sg-0123456789abcdef0");
    expect(objs.map((o) => `${o.kind} ${o.metadata.name}`)).toEqual([
      `ServiceAccount foothold-${RUN}-f1`,
      `NetworkPolicy wdp-${RUN}-fence`,
      `SecurityGroupPolicy wdp-${RUN}-sg`,
    ]);
    expect(objs[0]?.metadata).toMatchObject({
      namespace: "wardensec-proof",
      annotations: {
        "eks.amazonaws.com/role-arn": `arn:aws:iam::111122223333:role/wardensec-proof/foothold-${RUN}-7`,
      },
    });
    expect(objs[1]?.spec).toEqual({
      podSelector: {},
      policyTypes: ["Ingress", "Egress"],
      ingress: [],
      egress: [
        {
          to: ["52.94.0.0/22", "3.5.64.0/21", "10.0.130.10/32", "10.0.131.10/32"].map((cidr) => ({
            ipBlock: { cidr },
          })),
          ports: [{ protocol: "TCP", port: 443 }],
        },
        { to: [{ ipBlock: { cidr: "10.0.0.2/32" } }], ports: [{ protocol: "UDP", port: 53 }] },
        { to: [{ ipBlock: { cidr: "10.0.0.2/32" } }], ports: [{ protocol: "TCP", port: 53 }] },
      ],
    });
    expect(objs[2]?.spec).toEqual({
      podSelector: { matchLabels: { "wardensec-proof": RUN } },
      securityGroups: { groupIds: ["sg-0123456789abcdef0"] },
    });
    expect(() => clusterRunObjects(RUN, PACK, null)).toThrow(ProofRenderError);
    expect(clusterRunObjects(RUN, { ...PACK, fargateInRegion: false }, null)).toHaveLength(2);
  });

  it("refuses a source that is a proof principal, and an issuer from another Region", () => {
    const bad = {
      ...PACK,
      foothold: { ...PACK.foothold, source: `arn:aws:iam::111122223333:role/wardensec-proof/x` },
    };
    expect(() => clusterPackResources(RUN, 1, bad)).toThrow(ProofRenderError);
    const issuer = { ...PACK, oidcIssuer: PACK.oidcIssuer.replace("eu-west-1", "us-east-1") };
    expect(() => clusterPackResources(RUN, 1, issuer)).toThrow(ProofRenderError);
  });
});
