import { describe, expect, it } from "vitest";
import {
  awsError,
  CLUSTER,
  CLUSTER_ARN,
  CLUSTER_CA,
  CLUSTER_ENDPOINT,
  CONSOLE,
  CONTROLLER_ROLE_ARN,
  type EstateOptions,
  edgeOutputs,
  estate,
  estateRoutes,
  NODE_NAT_ADDRESS,
  NODE_NAT_GATEWAY,
  PUBLIC_ROUTE_TABLE,
  PUBLIC_SUBNET,
  ruleArn,
  shapeIssues,
} from "../__fixtures__/estate.js";
import { KubeClientError } from "../kube/address.js";
import { EXTERNAL_SECRETS, LOAD_BALANCER_CONTROLLER, type ServedApis } from "../kube/prerequisites.js";
import { controllerDenyOnly, enforcesNetworkPolicy, r09Cluster } from "./r09-cluster.js";

async function r9(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r09Cluster(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

const decisions = (modify: string, register = "allowed") => ({
  "iam:SimulatePrincipalPolicy": (input: Readonly<Record<string, unknown>>) => {
    const action = String((input.ActionNames as string[])[0]);
    return {
      EvaluationResults: [
        { EvalActionName: action, EvalDecision: action === "elasticloadbalancing:ModifyRule" ? modify : register },
      ],
    };
  },
});

describe("R9 Cluster readiness", () => {
  it("is done when the cluster is ready and the controller is kept off Warden's console endpoint", async () => {
    const { e, result } = await r9();
    expect(result.status).toBe("done");
    expect(result.summary).toBe(
      "example-cluster is ready for Warden, and its load balancer controller is kept off Warden's console endpoint.",
    );
    expect(Object.fromEntries(result.evidence.map((x) => [x.label, x.value]))).toMatchObject({
      Kubernetes: "1.33",
      "Dedicated node group": "wardensec",
      // the cluster prerequisites are their own row now, read at R9 time; kube-dns stays at the first scan.
      "DNS through kube-dns": "Checked at the first scan",
      "External Secrets v1, TargetGroupBinding":
        "Not read from this page, which holds no Kubernetes access: warden --root-sha256=<root-sha256> setup --to <release> reads them with your own session, and A11's plan names either one if it is missing",
      "Controller Deny":
        "ModifyRule on Warden's rules: explicitDeny; RegisterTargets on the console target group: allowed",
    });
    expect(e.aws.calls.filter((c) => c.action === "SimulatePrincipalPolicy").map((c) => c.input)).toEqual([
      {
        PolicySourceArn: CONTROLLER_ROLE_ARN,
        ActionNames: ["elasticloadbalancing:ModifyRule"],
        ResourceArns: [ruleArn("0000000000000001")],
      },
      {
        PolicySourceArn: CONTROLLER_ROLE_ARN,
        ActionNames: ["elasticloadbalancing:RegisterTargets"],
        ResourceArns: [edgeOutputs().ConsoleTargetGroupArn],
      },
    ]);
  });

  it("renders the Deny for the platform owner when the controller may still edit the rules", async () => {
    const { result } = await r9({ routes: decisions("allowed") });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "The load balancer controller on example-cluster may still edit Warden's console endpoint rules (ModifyRule: allowed). Ask your platform owner to add the statement below to example-cluster-aws-lb-controller, then choose Check again. Until then a compromised controller could replace the signing page.",
    );
    expect(result.fix?.copy).toBe(edgeOutputs().ControllerDenyStatement);
    expect(result.fix?.link).toBe(`https://${CONSOLE}/install`);
    expect(controllerDenyOnly(result)).toBe(true);
  });

  it("is waived, not done, when ControllerDenyWaiver records the accepted risk", async () => {
    const { result } = await r9({
      routes: decisions("allowed"),
      edge: { parameters: { ControllerDenyWaiver: "Accepted until the platform owner applies it." } },
    });
    expect(result.status).toBe("waived");
    expect(result.evidence.at(-1)).toEqual({ label: "Waiver", value: "Accepted until the platform owner applies it." });
    expect(controllerDenyOnly(result)).toBe(true);
  });

  it("refuses a Deny broad enough to stop the controller registering the console pod", async () => {
    const { result } = await r9({ routes: decisions("explicitDeny", "explicitDeny") });
    expect(controllerDenyOnly(result)).toBe(false);
    expect(result.summary).toBe(
      "example-cluster-aws-lb-controller is denied RegisterTargets on the console target group, so the controller cannot register the console pod.",
    );
  });

  it("names the taint and the click path when the dedicated node group is labeled but not tainted", async () => {
    const { result } = await r9({
      routes: {
        "eks:DescribeNodegroup": (input) =>
          input.nodegroupName === "wardensec"
            ? { nodegroup: { nodegroupName: "wardensec", labels: { "node-group": "wardensec" }, taints: [] } }
            : { nodegroup: { nodegroupName: "system" } },
      },
    });
    expect(result.summary).toBe(
      "Node group wardensec has the label but not the taint dedicated=wardensec:NoSchedule. EKS → example-cluster → Compute → wardensec → Edit → Kubernetes taints.",
    );
    expect(result.fix?.link).toBe(
      "https://eu-central-1.console.aws.amazon.com/eks/clusters/example-cluster/node-groups/wardensec?region=eu-central-1",
    );
  });

  it("refuses each missing prerequisite in turn", async () => {
    const notFound = (action: string) => () => {
      throw awsError(action.split(":")[0] ?? "", action.split(":")[1] ?? "", "ResourceNotFoundException", 404);
    };
    expect((await r9({ routes: { "eks:DescribeCluster": notFound("eks:DescribeCluster") } })).result.summary).toBe(
      "Cluster example-cluster was not found in eu-central-1. Check the name at EKS → Clusters and the Region at the top right.",
    );
    expect(
      (await r9({ routes: { "eks:DescribeCluster": () => ({ cluster: { version: "1.31" } }) } })).result.summary,
    ).toBe("example-cluster runs Kubernetes 1.31; EKS no longer serves it, and this release supports 1.32 or later.");
    expect((await r9({ routes: { "eks:DescribeAddon": notFound("eks:DescribeAddon") } })).result.summary).toBe(
      "example-cluster has no active EKS Pod Identity agent, so the scanner would get no AWS credentials.",
    );
    const cni = (values: string) => ({
      "eks:DescribeAddon": (input: Readonly<Record<string, unknown>>) =>
        input.addonName === "vpc-cni"
          ? { addon: { status: "ACTIVE", configurationValues: values } }
          : { addon: { status: "ACTIVE" } },
    });
    expect((await r9({ routes: cni("{}") })).result.summary).toBe(
      "The VPC CNI on example-cluster does not enforce NetworkPolicy, so Warden's policies would bound nothing.",
    );
    const noOidc = {
      "iam:GetOpenIDConnectProvider": () => {
        throw awsError("iam", "GetOpenIDConnectProvider", "NoSuchEntityException", 404);
      },
    };
    expect((await r9({ routes: noOidc })).result.summary).toBe(
      "example-cluster has no IAM OIDC provider, so the External Secrets readers cannot assume their roles.",
    );
    expect((await r9({ routes: { "eks:ListNodegroups": () => ({ nodegroups: ["system"] }) } })).result.summary).toBe(
      "example-cluster has no node group labeled node-group=wardensec, so every Warden pod would stay Pending.",
    );
    expect((await r9({ edge: { parameters: { ControllerRoleArn: "" } } })).result.summary).toBe(
      "wardensec-edge names no ControllerRoleArn, so Warden cannot check that the load balancer controller is kept off its console endpoint.",
    );
  });

  // A VPC's route tables and NAT gateways, and a cluster's node groups, answer in pages. Judged from the first page only,
  // the node subnet's route table is "not found" and the node group is "missing": a placement that is fine is refused.
  it("reads every page of the route tables, the NAT gateways and the node groups", async () => {
    const whole = await r9();
    const base = estateRoutes();
    const fixture = async (key: string, input: Record<string, unknown>) => {
      const route = base[key];
      if (route === undefined) throw new Error(`no fixture ${key}`);
      return (await route(input, undefined)) as Record<string, unknown[]>;
    };
    const asked: Record<string, unknown[]> = {};
    /** The answer of `key`, one item to a page, the next page named by the field the service uses. */
    const onePerPage = (key: string, list: string, tokenField: string) => async (input: Record<string, unknown>) => {
      const items = (await fixture(key, input))[list] ?? [];
      const at = input[tokenField] === undefined ? 0 : Number(input[tokenField]);
      asked[key] = [...(asked[key] ?? []), input[tokenField]];
      return { [list]: items.slice(at, at + 1), ...(at + 1 < items.length ? { [tokenField]: String(at + 1) } : {}) };
    };
    const paged = await r9({
      routes: {
        "ec2:DescribeRouteTables": onePerPage("ec2:DescribeRouteTables", "RouteTables", "NextToken"),
        "ec2:DescribeNatGateways": onePerPage("ec2:DescribeNatGateways", "NatGateways", "NextToken"),
        "eks:ListNodegroups": onePerPage("eks:ListNodegroups", "nodegroups", "nextToken"),
      },
    });
    expect(paged.result.status).toBe(whole.result.status);
    expect(paged.result.summary).toBe(whole.result.summary);
    // The fixture's two route tables and two node groups were each read in two pages.
    expect(asked["ec2:DescribeRouteTables"]).toEqual([undefined, "1"]);
    expect(asked["eks:ListNodegroups"]).toEqual([undefined, "1"]);
    expect(asked["ec2:DescribeNatGateways"]).toEqual([undefined]);
  });

  it("leaves an unmanaged CNI to the first scan", async () => {
    const { result } = await r9({
      routes: {
        "eks:DescribeAddon": (input) => {
          if (input.addonName === "vpc-cni") throw awsError("eks", "DescribeAddon", "ResourceNotFoundException", 404);
          return { addon: { status: "ACTIVE" } };
        },
      },
    });
    expect(result.status).toBe("done");
    expect(result.evidence.find((x) => x.label === "NetworkPolicy")?.value).toBe(
      "Checked at the first scan: the VPC CNI is not a managed add-on",
    );
  });

  // WHERE the node group is. This row read the label and the taint and nothing else, so the node group that produced
  // the complaint — right label, right taint, public subnet — was green here while the first scan read 1 region of 17.
  it("names the node's subnets, its route table, its NAT and the hub's pin when it passes", async () => {
    const { result } = await r9();
    expect(result.evidence.find((x) => x.label === "Node subnets")?.value).toBe(
      `subnet-0a1b2c3d4e5f60718 (eu-central-1a, 10.0.128.0/20, private via rtb-0123456789abcdef0, NAT nat-0123456789abcdef0 198.51.100.10, pinned by the hub, S3 via vpce-0123456789abcdef0)`,
    );
  });

  it("REFUSES a node group in a public subnet, naming the subnet, its table and the route it found", async () => {
    const { result } = await r9({
      routes: {
        "eks:DescribeNodegroup": () => ({
          nodegroup: {
            nodegroupName: "wardensec",
            subnets: [PUBLIC_SUBNET],
            labels: { "node-group": "wardensec" },
            taints: [{ key: "dedicated", value: "wardensec", effect: "NO_SCHEDULE" }],
          },
        }),
      },
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain(PUBLIC_SUBNET);
    expect(result.summary).toContain(PUBLIC_ROUTE_TABLE);
    expect(result.summary).toContain("internet gateway");
    expect(result.fix?.text).toContain("step A05");
  });

  it("refuses a node group EKS reports no subnets for, rather than assuming they are private", async () => {
    const { result } = await r9({
      routes: {
        "eks:DescribeNodegroup": () => ({
          nodegroup: {
            nodegroupName: "wardensec",
            labels: { "node-group": "wardensec" },
            taints: [{ key: "dedicated", value: "wardensec", effect: "NO_SCHEDULE" }],
          },
        }),
      },
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("EKS reports no subnets for node group wardensec");
  });

  // A private subnet behind a NAT the hub's GDenyOffEstateUse does not pin is denied exactly as a public subnet is,
  // and this is the only check in the product that sees it.
  it("refuses a NAT the hub's NatEgressCidrs does not pin", async () => {
    const { result } = await r9({ hub: { parameters: { NatEgressCidrs: "203.0.113.99/32" } } });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain(NODE_NAT_GATEWAY);
    expect(result.summary).toContain(NODE_NAT_ADDRESS);
    expect(result.summary).toContain("NatEgressCidrs");
  });

  it("says so plainly when there is no hub yet to pin anything", async () => {
    const { result } = await r9({ hub: null });
    expect(result.status).toBe("done");
    expect(result.evidence.find((x) => x.label === "Node subnets")?.value).toContain("no hub yet, so nothing pins it");
  });

  // The name is a parameter of the cluster act now, so a row hard-coded to "wardensec" is a landmine the moment somebody
  // renames the group in their own values file.
  it("takes the node group's name from the cluster stack when that step has run", async () => {
    const { result } = await r9({ cluster: { parameters: { NodeGroupName: "sec-tools" } } });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "example-cluster has no node group labeled node-group=sec-tools, so every Warden pod would stay Pending.",
    );
  });

  it("reads enableNetworkPolicy from JSON or YAML configuration values", () => {
    expect(enforcesNetworkPolicy('{"enableNetworkPolicy":"true"}')).toBe(true);
    expect(enforcesNetworkPolicy('{"enableNetworkPolicy":true}')).toBe(true);
    expect(enforcesNetworkPolicy('enableNetworkPolicy: "true"\n')).toBe(true);
    expect(enforcesNetworkPolicy('{"enableNetworkPolicy":"false"}')).toBe(false);
    expect(enforcesNetworkPolicy("notEnableNetworkPolicy: true")).toBe(false);
    expect(enforcesNetworkPolicy(undefined)).toBe(false);
  });
});

describe("R9: the cluster prerequisites, read at R9 time", () => {
  const reader =
    (served: ServedApis, asked: unknown[] = []) =>
    (c: unknown) => {
      asked.push(c);
      return Promise.resolve(served);
    };

  it("reads the cluster's API discovery with its own endpoint and CA, and is done when both are served", async () => {
    const asked: unknown[] = [];
    const { result } = await r9({
      clusterApis: reader({ "external-secrets": true, "load-balancer-controller": true }, asked),
    });
    expect(result.status).toBe("done");
    expect(asked).toEqual([{ arn: CLUSTER_ARN, endpoint: CLUSTER_ENDPOINT, caBase64: CLUSTER_CA }]);
    expect(result.evidence.find((x) => x.label === "External Secrets v1, TargetGroupBinding")?.value).toBe(
      "Served by the cluster",
    );
  });

  it("is a problem naming the External Secrets Operator, with its install command, when v1 is not served", async () => {
    const { result } = await r9({
      clusterApis: reader({ "external-secrets": false, "load-balancer-controller": true }),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(EXTERNAL_SECRETS.sentence);
    expect(result.summary).toContain("IAM OIDC provider");
    expect(result.fix).toEqual({
      text: "Install it as the command below shows, then choose Check again.",
      copy: EXTERNAL_SECRETS.command(CLUSTER),
    });
  });

  it("says one fixed sentence per missing prerequisite, and both commands", async () => {
    const { result } = await r9({
      clusterApis: reader({ "external-secrets": false, "load-balancer-controller": false }),
    });
    expect(result.summary).toBe(`${EXTERNAL_SECRETS.sentence} ${LOAD_BALANCER_CONTROLLER.sentence}`);
    expect(result.fix?.copy).toBe(`${EXTERNAL_SECRETS.command(CLUSTER)}\n${LOAD_BALANCER_CONTROLLER.command(CLUSTER)}`);
  });

  it("says what it could not read, by the client's code alone, and claims nothing about it", async () => {
    const { result } = await r9({
      clusterApis: () =>
        Promise.reject(new KubeClientError("KUBE_FORBIDDEN", "a server message that never reaches the page")),
    });
    expect(result.status).toBe("done");
    const value = result.evidence.find((x) => x.label === "External Secrets v1, TargetGroupBinding")?.value;
    expect(value).toBe(
      "Not read: the API server could not be asked (KUBE_FORBIDDEN); A11's plan names either one if it is missing",
    );
    expect(value).not.toContain("server message");
  });

  it("does not ask without the cluster's endpoint and CA", async () => {
    const asked: unknown[] = [];
    const { result } = await r9({
      routes: {
        "eks:DescribeCluster": () => ({
          cluster: {
            version: "1.33",
            identity: { oidc: { issuer: "https://oidc.eks.eu-central-1.amazonaws.com/id/EXAMPLE" } },
          },
        }),
      },
      clusterApis: reader({ "external-secrets": false, "load-balancer-controller": false }, asked),
    });
    expect(asked).toEqual([]);
    expect(result.evidence.find((x) => x.label === "External Secrets v1, TargetGroupBinding")?.value).toBe(
      "Not read: EKS reported no endpoint or certificate authority for the cluster",
    );
  });
});
