import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { POD_IDENTITY_LINKS } from "../src/setup/pod-identity.js";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";
import { type Policy as IamPolicy, evaluate as iamEvaluate } from "./defend-iam.js";
import { ROOT } from "./deploy-policy.js";
import { evaluate, type Policy } from "./policy-eval.js";

// Embedded EKS: the administrator's pod roles, whose one permission is to become the attested roles the hub creates
// and tags, the associations that name both, and the trust that lets only the pod roles do it. These cases hold the
// sign-in template and the hub's trust together and simulate each pod role's effective permission.

const ACCOUNT = "111122223333";
const REGION = "eu-central-1";
const CLUSTER = "prod-1";
const VALUES: Readonly<Record<string, string>> = {
  "AWS::Partition": "aws",
  "AWS::AccountId": ACCOUNT,
  "AWS::Region": REGION,
  ClusterName: CLUSTER,
};
const load = (name: string) =>
  parseTemplate(readFileSync(join(ROOT, "infra", "cloudformation", name), "utf8")).Resources as Record<
    string,
    CfnObject
  >;
const signIn = load("wardensec-base-sign-in.yaml");
const hub = load("wardensec-hub.yaml");

/** A template value with this account, region, partition and cluster filled in. */
function fill(v: CfnValue | undefined): unknown {
  if (Array.isArray(v)) return v.map(fill);
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, CfnValue>;
    if (typeof o["Fn::Sub"] === "string")
      return (o["Fn::Sub"] as string).replace(/\$\{([A-Za-z:]+)\}/g, (_, name: string) => VALUES[name] ?? name);
    return Object.fromEntries(Object.entries(o).map(([k, x]) => [k, fill(x)]));
  }
  return v;
}
const props = (r: CfnObject | undefined) => (r?.Properties ?? {}) as Record<string, CfnValue>;
const role = (name: string) => `arn:aws:iam::${ACCOUNT}:role/${name}`;
const NOBODY: Policy = { Version: "2012-10-17", Statement: [] };

const BOUNDARY_ID = { scanner: "ScannerPodBoundary", console: "ConsolePodBoundary" } as const;
const boundaryOf = (name: keyof typeof BOUNDARY_ID) => fill(props(signIn[BOUNDARY_ID[name]]).PolicyDocument) as Policy;

describe("the administrator's pod roles on embedded EKS", () => {
  it.each(POD_IDENTITY_LINKS)("lets $podRole become $role and nothing else", (link) => {
    const id = link.name === "scanner" ? "ScannerPodRole" : "ConsolePodRole";
    const p = props(signIn[id]);
    const boundary = boundaryOf(link.name);
    expect(signIn[id]?.Condition).toBe("IsEks");
    expect(signIn[BOUNDARY_ID[link.name]]?.Condition).toBe("IsEks");
    expect(p.RoleName).toBe(link.podRole);
    // Outside every name Wardensec-Deploy may write (role/Wardensec-* and the templates' exact lower-case names).
    expect(link.podRole.startsWith("Wardensec-")).toBe(false);
    expect(p.PermissionsBoundary).toEqual({ Ref: BOUNDARY_ID[link.name] });
    expect(props(signIn[BOUNDARY_ID[link.name]]).ManagedPolicyName).toBe(link.boundary);
    const identity: Policy = {
      Version: "2012-10-17",
      Statement: ((p.Policies as CfnObject[]).map((x) => fill(x.PolicyDocument)) as Policy[]).flatMap(
        (d) => d.Statement,
      ),
    };
    const can = (action: string, resource: string) => {
      const req = { principal: role(link.podRole), action, resource };
      return (
        evaluate(NOBODY, identity, req, ACCOUNT).verdict === "allow" &&
        evaluate(NOBODY, boundary, req, ACCOUNT).verdict === "allow"
      );
    };
    expect(can("sts:AssumeRole", role(link.role))).toBe(true);
    expect(can("sts:TagSession", role(link.role))).toBe(true);
    const other = link.role === "Wardensec-Console" ? "Wardensec-Hub-ReadOnly" : "Wardensec-Console";
    for (const [action, resource] of [
      ["sts:AssumeRole", role(other)],
      ["sts:AssumeRole", role("Wardensec-Deploy")],
      ["sts:AssumeRole", role("Wardensec-Spoke-ReadOnly")],
      ["iam:UpdateAssumeRolePolicy", role(link.role)],
      ["iam:PutRolePolicy", role(link.podRole)],
      ["eks:UpdatePodIdentityAssociation", `arn:aws:eks:${REGION}:${ACCOUNT}:podidentityassociation/${CLUSTER}/a-1`],
      ["s3:GetObject", "arn:aws:s3:::any/key"],
    ])
      expect(can(action as string, resource as string), `${action} ${resource}`).toBe(false);
    // The boundary is what an attested role's trust grant to this pod role is limited by (an IAM role ARN in a
    // resource-based policy is limited by the role's permissions boundary): on its own, without the identity policy,
    // it admits this pod role's own hop and refuses the other attested role.
    const bounded = (action: string, resource: string) =>
      evaluate(NOBODY, boundary, { principal: role(link.podRole), action, resource }, ACCOUNT).verdict;
    for (const action of ["sts:AssumeRole", "sts:TagSession"]) {
      expect(bounded(action, role(link.role)), `${action} ${link.role}`).toBe("allow");
      expect(bounded(action, role(other)), `${action} ${other}`).not.toBe("allow");
    }
    expect(boundary.Statement).toHaveLength(1);
    expect(boundary.Statement[0]).toMatchObject({ Effect: "Allow", Action: ["sts:AssumeRole", "sts:TagSession"] });
    // Only Pod Identity, for this cluster, namespace and ServiceAccount, may take the pod role.
    expect(fill(p.AssumeRolePolicyDocument)).toEqual({
      Version: "2012-10-17",
      Statement: [
        {
          Effect: "Allow",
          Principal: { Service: "pods.eks.amazonaws.com" },
          Action: ["sts:AssumeRole", "sts:TagSession"],
          Condition: {
            StringEquals: {
              "aws:RequestTag/eks-cluster-arn": `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${CLUSTER}`,
              "aws:RequestTag/kubernetes-namespace": "wardensec",
              "aws:RequestTag/kubernetes-service-account": link.serviceAccount,
            },
          },
        },
      ],
    });
  });

  it.each(POD_IDENTITY_LINKS)("links $serviceAccount to $podRole with $role as the target", (link) => {
    const p = props(signIn[link.name === "scanner" ? "ScannerPodIdentity" : "ConsolePodIdentity"]);
    expect(p.ServiceAccount).toBe(link.serviceAccount);
    expect(p.Namespace).toBe("wardensec");
    expect(p.Tags).toBeUndefined();
    expect(p.RoleArn).toEqual({ "Fn::GetAtt": [link.name === "scanner" ? "ScannerPodRole" : "ConsolePodRole", "Arn"] });
    // EKS makes the hop to the attested role: the pod's container credentials are that role's, renewed by EKS.
    expect(fill(p.TargetRoleArn)).toBe(role(link.role));
  });

  it.each(POD_IDENTITY_LINKS)("lets only $podRole, with this pod's session tags, become $role on EKS", (link) => {
    const id = link.name === "scanner" ? "HubRole" : "ConsoleRole";
    const trust = props(hub[id]).AssumeRolePolicyDocument as CfnObject;
    const branches = (trust.Statement as CfnObject)["Fn::If"] as [string, CfnValue, CfnValue];
    expect(branches[0]).toBe("IsEcs");
    expect(fill(branches[2])).toEqual([
      {
        Sid: link.name === "scanner" ? "PodIdentityWardensecOnly" : "PodIdentityConsoleOnly",
        Effect: "Allow",
        Principal: { AWS: role(link.podRole) },
        Action: ["sts:AssumeRole", "sts:TagSession"],
        Condition: {
          StringEquals: {
            "aws:PrincipalTag/eks-cluster-arn": `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${CLUSTER}`,
            "aws:PrincipalTag/kubernetes-namespace": "wardensec",
            "aws:PrincipalTag/kubernetes-service-account": link.serviceAccount,
          },
        },
      },
    ]);
    // The chained hop carries Pod Identity's tags on the pod role's session, transitively, not on the request: a
    // request tag alone is refused, and no trust statement of this role conditions on a request tag for these keys.
    const policy = { Version: "2012-10-17", Statement: fill(branches[2]) } as IamPolicy;
    const tags = (kind: string, account: string) => ({
      [`aws:${kind}/eks-cluster-arn`]: `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${CLUSTER}`,
      [`aws:${kind}/kubernetes-namespace`]: "wardensec",
      [`aws:${kind}/kubernetes-service-account`]: account,
    });
    const otherAccount = link.serviceAccount === "wardensec" ? "wardensec-console" : "wardensec";
    const hop = (action: string, context: Record<string, string>) =>
      iamEvaluate(
        { identity: [], resource: policy },
        { principal: role(link.podRole), action, resource: role(link.role), context },
      ).verdict;
    for (const action of ["sts:AssumeRole", "sts:TagSession"]) {
      expect(hop(action, tags("PrincipalTag", link.serviceAccount)), action).toBe("allow");
      expect(hop(action, tags("RequestTag", link.serviceAccount)), action).not.toBe("allow");
      expect(hop(action, tags("PrincipalTag", otherAccount)), action).not.toBe("allow");
    }
    expect(JSON.stringify(fill(trust))).not.toMatch(/aws:RequestTag\/(eks-cluster-arn|kubernetes-)/);
    // The attestation stays on the attested role, written by the hub on both hostings.
    if (id === "HubRole")
      for (const key of ["reviewed-capabilities", "wardensec:genesis-commitment", "wardensec:a17-readback"])
        expect(JSON.stringify(props(hub.HubRole).Tags)).toContain(key);
  });
});
