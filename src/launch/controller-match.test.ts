import { describe, expect, it } from "vitest";
import { controllerVerdict, irsaControllers, podIdentityControllers, type RoleTrust } from "./controller-match.js";

// One decision, two fetchers (Launch 1's helper and `npm run up`). These are the cases where the two could
// disagree if the decision were not in its own file.

const ISSUER = "oidc.eks.us-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E";

function trust(name: string, sub: unknown, over: Record<string, unknown> = {}): RoleTrust {
  return {
    arn: `arn:aws:iam::123456789012:role/${name}`,
    name,
    statements: [
      {
        Effect: "Allow",
        Action: "sts:AssumeRoleWithWebIdentity",
        Principal: { Federated: `arn:aws:iam::123456789012:oidc-provider/${ISSUER}` },
        Condition: { StringEquals: { [`${ISSUER}:sub`]: sub } },
        ...over,
      },
    ],
  };
}

describe("irsaControllers", () => {
  it("takes a role whatever it is called, because the trust is the evidence and the name is not", () => {
    const roles = [trust("some-team-role-7f2a", "system:serviceaccount:kube-system:aws-load-balancer-controller")];
    expect(irsaControllers(roles, ISSUER).map((m) => m.sa)).toEqual([
      "system:serviceaccount:kube-system:aws-load-balancer-controller",
    ]);
  });

  it("refuses a wildcard sub, which names no ServiceAccount at all", () => {
    expect(irsaControllers([trust("alb-controller", "system:serviceaccount:*:*")], ISSUER)).toEqual([]);
    expect(irsaControllers([trust("alb-controller", "system:serviceaccount:kube-system:*")], ISSUER)).toEqual([]);
  });

  it("refuses another cluster's provider, and a role that is not a web-identity trust at all", () => {
    const other = "oidc.eks.us-east-1.amazonaws.com/id/0000000000000000000000000000000";
    expect(irsaControllers([trust("r", "system:serviceaccount:kube-system:lb-controller")], other)).toEqual([]);
    expect(
      irsaControllers(
        [trust("r", "system:serviceaccount:kube-system:lb-controller", { Action: "sts:AssumeRole" })],
        ISSUER,
      ),
    ).toEqual([]);
  });

  it("answers nothing when the cluster has no OIDC issuer", () => {
    expect(irsaControllers([trust("r", "system:serviceaccount:kube-system:lb-controller")], "")).toEqual([]);
  });
});

describe("podIdentityControllers", () => {
  it("names the association's ServiceAccount, and only the controller's", () => {
    expect(
      podIdentityControllers([
        { namespace: "kube-system", serviceAccount: "aws-load-balancer-controller" },
        { namespace: "default", serviceAccount: "some-app" },
      ]),
    ).toEqual(["system:serviceaccount:kube-system:aws-load-balancer-controller"]);
  });
});

describe("controllerVerdict", () => {
  const sa = "system:serviceaccount:kube-system:aws-load-balancer-controller";

  it("is found on exactly one, either way", () => {
    expect(controllerVerdict([sa], [])).toEqual({ kind: "found", how: "irsa", serviceAccount: sa });
    expect(controllerVerdict([], [sa])).toEqual({ kind: "found", how: "pod-identity", serviceAccount: sa });
    expect(controllerVerdict([sa, sa], [])).toEqual({ kind: "found", how: "irsa", serviceAccount: sa });
  });

  it("is ambiguous on two, because a launch cannot pick one for you", () => {
    const other = "system:serviceaccount:aws:alb-controller";
    expect(controllerVerdict([sa, other], []).kind).toBe("ambiguous");
    expect(controllerVerdict([], [sa, other]).kind).toBe("ambiguous");
  });

  it("prefers IRSA's answer over Pod Identity's when both are present", () => {
    expect(controllerVerdict([sa], ["system:serviceaccount:aws:alb-controller"])).toEqual({
      kind: "found",
      how: "irsa",
      serviceAccount: sa,
    });
  });

  it("is absent only when neither found anything", () => {
    expect(controllerVerdict([], [])).toEqual({ kind: "absent" });
  });
});
