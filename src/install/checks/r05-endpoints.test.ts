import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  awsError,
  type EstateOptions,
  estate,
  ORG_ID,
  STS_POLICY_ORG_ONLY,
  STS_POLICY_WITH_WEB_IDENTITY,
  shapeIssues,
  vpcEndpoints,
} from "../__fixtures__/estate.js";
import { awsOwnedStatement, estateCallersStatement, s3EndpointPolicy } from "../s3-endpoint-policy.js";
import { judgeS3EndpointPolicy } from "../s3-path.js";
import { admitsWebIdentity, r05Endpoints } from "./r05-endpoints.js";

async function r5(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r05Endpoints(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

const endpoints = (overrides: Parameters<typeof vpcEndpoints>[0]) => ({
  "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: vpcEndpoints(overrides) }),
});

const SPOKE = "Wardensec-Spoke-ReadOnly";
const INSTALL_STEP_8 = "https://wardensec.ai/docs/install-checks#step-8--vpc-endpoints-create-or-reuse";

describe("R5 Private network endpoints", () => {
  it("is done when every endpoint is available with private DNS and STS admits web identity", async () => {
    const { result, e } = await r5();
    expect(result.status).toBe("done");
    expect(result.summary).toBe("14 endpoints in vpc-0123456789abcdef0 carry the scanner's AWS calls.");
    expect(e.aws.calls.find((c) => c.action === "DescribeVpcEndpoints")?.input).toEqual({
      Filters: [{ Name: "vpc-id", Values: ["vpc-0123456789abcdef0"] }],
      MaxResults: 1000,
    });
  });

  describe("who reaches the hub's endpoints", () => {
    const VPC = "vpc-0123456789abcdef0";
    const vpc = (...cidrs: string[]) => ({
      "ec2:DescribeVpcs": () => ({
        Vpcs: [
          {
            VpcId: VPC,
            CidrBlockAssociationSet: cidrs.map((c) => ({ CidrBlock: c, CidrBlockState: { State: "associated" } })),
          },
        ],
      }),
    });
    const ingress = (EndpointIngressCidr: string, extra: Record<string, string> = {}) => ({
      parameters: { EndpointIngressCidr, ...extra },
    });

    it("is done when the hub's group admits every CIDR of the VPC, and says a later one waits for act A06", async () => {
      const { result } = await r5({
        hub: ingress("10.0.0.0/16,100.64.0.0/16"),
        routes: vpc("10.0.0.0/16", "100.64.0.0/16"),
      });
      expect(result.status).toBe("done");
      expect(result.evidence.find((x) => x.label === "Who reaches them")?.value).toBe(
        "Every CIDR of the VPC (2), on 443. A CIDR associated with the VPC later is not admitted until you run act A06 again.",
      );
    });

    it("refuses a CIDR associated with the VPC since act A06 ran, naming it, and sends the operator to run A06 again", async () => {
      const { result } = await r5({ hub: ingress("10.0.0.0/16"), routes: vpc("10.0.0.0/16", "100.64.0.0/16") });
      expect(result.status).toBe("problem");
      expect(result.summary).toBe(
        `${VPC}'s 100.64.0.0/16 is not in the hub's EndpointIngressCidr, so the endpoints' group drops the callers private DNS sends there from it.`,
      );
      expect(result.fix?.text).toBe(
        "Run act A06 again: it reads every CIDR associated with the VPC and gives each its own rule in the hub's endpoint group.",
      );
    });

    it("says it did not judge when the VPC's CIDRs could not be read", async () => {
      const { result } = await r5({
        hub: ingress("10.0.0.0/16"),
        routes: {
          "ec2:DescribeVpcs": () => Promise.reject(awsError("ec2", "DescribeVpcs", "UnauthorizedOperation", 403)),
        },
      });
      expect(result.status).toBe("done");
      expect(result.evidence.find((x) => x.label === "Who reaches them")?.value).toBe(
        "Not judged: the VPC's CIDRs could not be read (UnauthorizedOperation). A CIDR associated with the VPC after act A06 last ran is not admitted until you run act A06 again.",
      );
    });

    it("judges nothing when the hub reuses the environment's endpoints: their groups are not the hub's", async () => {
      const { result, e } = await r5({
        hub: ingress("10.0.0.0/16", { ReuseEndpointIds: "vpce-0123456789abcdef1" }),
        routes: vpc("10.0.0.0/16", "100.64.0.0/16"),
      });
      expect(result.status).toBe("done");
      expect(result.evidence.find((x) => x.label === "Who reaches them")).toBeUndefined();
      expect(e.aws.calls.some((c) => c.action === "DescribeVpcs")).toBe(false);
    });
  });

  it("reads every page of the VPC's endpoints: ones past the first page are not read as missing", async () => {
    const all = vpcEndpoints({});
    const asked: unknown[] = [];
    const { result } = await r5({
      routes: {
        "ec2:DescribeVpcEndpoints": (input: Record<string, unknown>) => {
          asked.push(input.NextToken);
          return input.NextToken === undefined
            ? { VpcEndpoints: all.slice(0, 5), NextToken: "page-2" }
            : { VpcEndpoints: all.slice(5) };
        },
      },
    });
    expect(asked).toEqual([undefined, "page-2"]);
    expect(result.status).toBe("done");
    expect(result.summary).toBe("14 endpoints in vpc-0123456789abcdef0 carry the scanner's AWS calls.");
  });

  it("does not treat pre-existing endpoints as evidence the hub was created", async () => {
    const { result } = await r5({ hub: null });
    expect(result.status).toBe("not_needed");
    expect(result.summary).toContain("The hub has yet to be created");
  });

  it("leaves the endpoint decision to setup before the hub exists", async () => {
    const { result } = await r5({ hub: null, routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: [] }) } });
    expect(result.status).toBe("not_needed");
    expect(result.summary).toContain("Setup checks the existing endpoint path");
  });

  it("still asks for them when the hub is there and they are not", async () => {
    const { result } = await r5({ routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: [] }) } });
    expect(result.status).toBe("needs_you");
    expect(result.summary).toContain("has none of the endpoints");
  });

  it("refuses an STS endpoint policy that only pins the caller's organization, with the statement to add", async () => {
    const { result } = await r5({ routes: endpoints({ sts: { PolicyDocument: STS_POLICY_ORG_ONLY } }) });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "The STS endpoint's policy pins only the caller (aws:PrincipalOrgID or aws:PrincipalAccount). Web-identity calls are unsigned, so every pod-role refresh in this VPC would fail. Add the web-identity statement shown below.",
    );
    expect(JSON.parse(result.fix?.copy ?? "{}")).toEqual({
      Sid: "WebIdentityIntoOrgRoles",
      Effect: "Allow",
      Principal: "*",
      Action: "sts:AssumeRoleWithWebIdentity",
      Resource: "*",
      Condition: { StringEquals: { "aws:ResourceOrgID": ORG_ID } },
    });
    expect(result.fix?.link).toBe(INSTALL_STEP_8);
  });

  it("reads the organization id when the hub's cannot be read, and never prints a fill-in", async () => {
    const read = await r5({
      hub: null,
      routes: {
        ...endpoints({ sts: { PolicyDocument: STS_POLICY_ORG_ONLY } }),
        "organizations:DescribeOrganization": () => ({ Organization: { Id: ORG_ID } }),
      },
    });
    expect(JSON.parse(read.result.fix?.copy ?? "{}").Condition).toEqual({
      StringEquals: { "aws:ResourceOrgID": ORG_ID },
    });
    const denied = await r5({
      hub: null,
      routes: {
        ...endpoints({ sts: { PolicyDocument: STS_POLICY_ORG_ONLY } }),
        "organizations:DescribeOrganization": () => {
          throw awsError("organizations", "DescribeOrganization", "AccessDeniedException");
        },
      },
    });
    expect(JSON.parse(denied.result.fix?.copy ?? "{}").Condition).toEqual({
      StringEquals: { "aws:ResourceAccount": [ACCOUNT] },
    });
    expect(denied.result.fix?.text).toContain(
      "aws organizations describe-organization --query Organization.Id --output text",
    );
    for (const r of [read.result, denied.result]) expect(JSON.stringify(r)).not.toMatch(/<[a-z ]+>/);
  });

  it("offers the account-pinned web-identity statement to a hub installed with no organization", async () => {
    const { result } = await r5({
      hub: { parameters: { OrgId: "" } },
      routes: endpoints({ sts: { PolicyDocument: STS_POLICY_ORG_ONLY } }),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "The STS endpoint's policy pins only the caller (aws:PrincipalOrgID or aws:PrincipalAccount). Web-identity calls are unsigned, so every pod-role refresh in this VPC would fail. Add the web-identity statement shown below.",
    );
    expect(JSON.parse(result.fix?.copy ?? "{}")).toEqual({
      Sid: "WebIdentityIntoOrgRoles",
      Effect: "Allow",
      Principal: "*",
      Action: "sts:AssumeRoleWithWebIdentity",
      Resource: "*",
      Condition: { StringEquals: { "aws:ResourceAccount": [ACCOUNT] } },
    });
  });

  it("names the environment's roles, not the organization's, when STS admits web identity", async () => {
    const { result } = await r5();
    expect(result.evidence.find((x) => x.label === "STS policy")?.value).toBe(
      "Admits web-identity calls into the environment's roles",
    );
  });

  it("refuses a missing endpoint or private DNS off, linking INSTALL", async () => {
    const missing = await r5({ routes: endpoints({ guardduty: null, s3: null }) });
    expect(missing.result.summary).toBe("vpc-0123456789abcdef0 has no available endpoint for guardduty, s3.");
    expect(missing.result.fix?.link).toBe(INSTALL_STEP_8);
    const dns = await r5({ routes: endpoints({ ec2: { PrivateDnsEnabled: false } }) });
    expect(dns.result.summary).toBe("Private DNS is off on the ec2 endpoint, so calls leave the VPC.");
  });

  it("waits for endpoints still being created, and needs the operator when there are none", async () => {
    const pending = await r5({ routes: endpoints({ kms: { State: "pending" } }) });
    expect(pending.result.status).toBe("waiting");
    expect(pending.result.summary).toBe("The endpoints for kms are still being created.");
    const none = await r5({ routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: [] }) } });
    expect(none.result.status).toBe("needs_you");
    expect(none.result.summary).toBe("vpc-0123456789abcdef0 has none of the endpoints the scanner's calls need.");
  });

  it("also needs iam, organizations and account when the hub runs in its global region", async () => {
    const { result } = await r5({ hub: { parameters: { GlobalRegion: "eu-central-1" } } });
    expect(result.summary).toBe("vpc-0123456789abcdef0 has no available endpoint for iam, organizations, account.");
  });

  // Live: the hub's iam endpoint is com.amazonaws.iam, which R5 read as missing.
  it("finds the hub's iam endpoint by its global service name, available, in the hub's VPC", async () => {
    const global = (service: string, name: string, state = "available") => ({
      VpcEndpointId: `vpce-0${service.length}${"a".repeat(15)}`,
      VpcEndpointType: "Interface",
      ServiceName: name,
      State: state,
      PrivateDnsEnabled: true,
      PolicyDocument: STS_POLICY_ORG_ONLY,
    });
    const rows = (iam: string, iamState = "available") => [
      ...vpcEndpoints(),
      global("iam", iam, iamState),
      global("organizations", "com.amazonaws.eu-central-1.organizations"),
      global("account", "com.amazonaws.eu-central-1.account"),
    ];
    const hub = { parameters: { GlobalRegion: "eu-central-1" } };
    const live = await r5({
      hub,
      routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: rows("com.amazonaws.iam") }) },
    });
    expect(live.result.summary).toBe("17 endpoints in vpc-0123456789abcdef0 carry the scanner's AWS calls.");
    expect(live.result.status).toBe("done");
    // The regional spelling, which a reused endpoint of some partition may carry, is read as well.
    const regional = await r5({
      hub,
      routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: rows("com.amazonaws.eu-central-1.iam") }) },
    });
    expect(regional.result.status).toBe("done");
    // Another service's name is not iam's.
    const other = await r5({
      hub,
      routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: rows("com.amazonaws.iam-fips") }) },
    });
    expect(other.result.summary).toBe("vpc-0123456789abcdef0 has no available endpoint for iam.");
    // A pending iam endpoint waits.
    const pending = await r5({
      hub,
      routes: { "ec2:DescribeVpcEndpoints": () => ({ VpcEndpoints: rows("com.amazonaws.iam", "pending") }) },
    });
    expect(pending.result.status).toBe("waiting");
    expect(pending.result.summary).toBe("The endpoints for iam are still being created.");
  });

  it("admits web identity only through a statement with no principal-keyed condition", () => {
    expect(admitsWebIdentity(undefined)).toBe(true);
    expect(admitsWebIdentity(STS_POLICY_WITH_WEB_IDENTITY)).toBe(true);
    expect(admitsWebIdentity(STS_POLICY_ORG_ONLY)).toBe(false);
    expect(admitsWebIdentity("{not json")).toBe(false);
  });
});

// The S3 gateway endpoint policy is judged by the one list the hub template ships.
describe("R5 and the S3 gateway endpoint policy", () => {
  const REGION = "eu-central-1";
  const pinned = s3EndpointPolicy({ orgId: ORG_ID }, "aws", REGION, SPOKE) as { Statement: unknown[] };
  const withoutException = JSON.stringify({
    ...pinned,
    Statement: [...pinned.Statement.slice(0, 2), ...pinned.Statement.slice(3)],
  });

  it("accepts the org pin plus exactly the AWS-owned exception on the endpoint the hub created", async () => {
    const { result } = await r5({ hub: { parameters: { RouteTableIds: "rtb-0abcdef012345678a" } } });
    expect(result.status).toBe("done");
    expect(result.evidence.find((x) => x.label === "S3 gateway")?.value).toBe("vpce-0s3gateway000000");
  });

  it("refuses the created endpoint's policy without the exception, giving the full policy and what it governs", async () => {
    const { result } = await r5({
      hub: { parameters: { RouteTableIds: "rtb-0abcdef012345678a" } },
      routes: endpoints({ s3: { PolicyDocument: withoutException } }),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("vpce-0s3gateway000000, the S3 gateway endpoint the hub created");
    expect(result.fix?.text).toContain("It governs all S3 traffic of the route tables the endpoint is attached to.");
    expect(JSON.parse(result.fix?.copy ?? "{}")).toEqual(pinned);
    expect(JSON.parse(result.fix?.copy ?? "{}").Statement).toContainEqual(awsOwnedStatement("aws", REGION));
  });

  // A customer's S3 gateway on its own route tables sits beside the hub's by design; whichever DescribeVpcEndpoints lists
  // first, R5 judges the hub's and never offers the hub's policy for the customer's.
  const CUSTOMER_GATEWAY = {
    VpcEndpointId: "vpce-0c0570e70000000a",
    VpcEndpointType: "Gateway",
    ServiceName: `com.amazonaws.${REGION}.s3`,
    State: "available",
    RouteTableIds: ["rtb-0c0570e700000001"],
  };
  const customerFirst = (hubGateway: Record<string, unknown>) => ({
    "ec2:DescribeVpcEndpoints": () => {
      const all = vpcEndpoints({ s3: hubGateway }) as Record<string, unknown>[];
      return { VpcEndpoints: [CUSTOMER_GATEWAY, ...all] };
    },
  });

  it("judges the hub's own gateway, not a customer's full-access gateway listed before it", async () => {
    const { result } = await r5({
      hub: { parameters: { RouteTableIds: "rtb-0abcdef012345678a" } },
      routes: customerFirst({}),
    });
    expect(result.status).toBe("done");
    expect(result.evidence.find((x) => x.label === "S3 gateway")?.value).toBe("vpce-0s3gateway000000");
  });

  it("refuses a tampered hub gateway even when a customer's gateway is listed before it", async () => {
    const { result } = await r5({
      hub: { parameters: { RouteTableIds: "rtb-0abcdef012345678a" } },
      routes: customerFirst({ PolicyDocument: undefined }),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("vpce-0s3gateway000000, the S3 gateway endpoint the hub created");
    expect(result.summary).not.toContain("vpce-0c0570e70000000a");
  });

  it("finds the hub's gateway by its VpceIds output when its route tables were changed", async () => {
    const { result } = await r5({
      hub: {
        parameters: { RouteTableIds: "rtb-0abcdef012345678a" },
        outputs: { VpceIds: "vpce-0123456789abcdef0,vpce-0a5b0000000000001" },
      },
      routes: customerFirst({ VpcEndpointId: "vpce-0a5b0000000000001", RouteTableIds: [], PolicyDocument: undefined }),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("vpce-0a5b0000000000001, the S3 gateway endpoint the hub created");
  });

  it("judges no policy when no gateway is identified as the hub's, and offers none to set", async () => {
    const { result } = await r5({
      hub: { parameters: { RouteTableIds: "rtb-0abcdef012345678a" } },
      routes: customerFirst({ RouteTableIds: ["rtb-0d00000000000001"] }),
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("none of them is identified as the one the hub created");
    expect(result.fix?.copy).toBeUndefined();
  });

  it("refuses a full-access policy on the created endpoint", async () => {
    const { result } = await r5({ routes: endpoints({ s3: { PolicyDocument: undefined } }) });
    expect(result.status).toBe("problem");
  });

  it("leaves a reused endpoint's policy alone: done, saying it is judged now and not later, with the policy to pin it", async () => {
    const { result } = await r5({
      hub: { parameters: { ReuseS3EndpointId: "vpce-0123456789abcdef9", RouteTableIds: "" } },
      routes: endpoints({ s3: { VpcEndpointId: "vpce-0123456789abcdef9", PolicyDocument: undefined } }),
    });
    expect(result.status).toBe("done");
    const gateway = result.evidence.find((x) => x.label === "S3 gateway")?.value;
    expect(gateway).toContain("nothing re-judges it later, and a change to it sends a notice");
    expect(gateway).not.toMatch(/V-025|VPCE_POLICY_UNPINNED/);
    expect(result.fix?.text).toContain("It governs all S3 traffic of the route tables the endpoint is attached to");
    expect(JSON.parse(result.fix?.copy ?? "{}")).toEqual(pinned);
  });

  it("asks for no S3 gateway when the hub planned none", async () => {
    const { result } = await r5({
      hub: { parameters: { ReuseS3EndpointId: "", RouteTableIds: "" } },
      routes: endpoints({ s3: null }),
    });
    expect(result.status).toBe("done");
    expect(result.summary).toBe("13 endpoints in vpc-0123456789abcdef0 carry the scanner's AWS calls.");
    expect(result.evidence.find((x) => x.label === "S3 gateway")?.value).toContain("keeps the VPC's existing path");
  });

  // The hub creates its S3 gateway only when it creates the interface endpoints too; reusing the estate's, it creates
  // none, whatever route tables it carries.
  it("asks for no S3 gateway when the hub reuses the environment's interface endpoints, whatever tables it carries", async () => {
    const { result } = await r5({
      hub: {
        parameters: {
          ReuseEndpointIds: "vpce-0123456789abcdef1",
          ReuseS3EndpointId: "",
          RouteTableIds: "rtb-0abcdef012345678a",
        },
      },
      routes: endpoints({ s3: null }),
    });
    expect(result.status).toBe("done");
    expect(result.evidence.find((x) => x.label === "S3 gateway")?.value).toContain("keeps the VPC's existing path");
  });

  it("judges the no-organization form by the environment's accounts", () => {
    const accounts = { accounts: [ACCOUNT, "222233334444"] };
    const doc = JSON.stringify(s3EndpointPolicy(accounts, "aws", REGION, SPOKE));
    expect(judgeS3EndpointPolicy(doc, accounts, "aws", REGION, SPOKE)).toEqual({ pinned: true });
    expect(judgeS3EndpointPolicy(doc, { accounts: [ACCOUNT] }, "aws", REGION, SPOKE).pinned).toBe(false);
  });

  it("refuses the exception for another region, a widened exception and an unpinned extra statement", () => {
    const pin = { orgId: ORG_ID };
    const ok = JSON.stringify(pinned);
    expect(judgeS3EndpointPolicy(ok, pin, "aws", REGION, SPOKE)).toEqual({ pinned: true });
    expect(judgeS3EndpointPolicy(ok, pin, "aws", "us-east-1", SPOKE)).toEqual({ pinned: false, why: "unpinned" });
    expect(judgeS3EndpointPolicy(withoutException, pin, "aws", REGION, SPOKE)).toEqual({
      pinned: false,
      why: "no_exception",
    });
    const widened = JSON.stringify({
      ...pinned,
      Statement: [...pinned.Statement.slice(0, 2), { ...awsOwnedStatement("aws", REGION), Action: "s3:*" }],
    });
    expect(judgeS3EndpointPolicy(widened, pin, "aws", REGION, SPOKE).pinned).toBe(false);
    const extra = JSON.stringify({
      ...pinned,
      Statement: [...pinned.Statement, { Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "*" }],
    });
    expect(judgeS3EndpointPolicy(extra, pin, "aws", REGION, SPOKE).pinned).toBe(false);
    expect(judgeS3EndpointPolicy("{not json", pin, "aws", REGION, SPOKE)).toEqual({ pinned: false, why: "unreadable" });
  });

  it("requires the statement that leaves every other environment caller alone, excluding exactly Warden's roles", () => {
    const pin = { orgId: ORG_ID };
    const callers = estateCallersStatement(pin, "aws", SPOKE) as {
      Condition: { ArnNotLike: Record<string, string[]> };
    };
    const without = JSON.stringify({ ...pinned, Statement: pinned.Statement.slice(0, 3) });
    expect(judgeS3EndpointPolicy(without, pin, "aws", REGION, SPOKE)).toEqual({
      pinned: false,
      why: "no_estate_callers",
    });
    // A spoke role left out of the exclusion would reach any bucket through the endpoint.
    const leaky = JSON.stringify({
      ...pinned,
      Statement: [
        ...pinned.Statement.slice(0, 3),
        {
          ...callers,
          Condition: {
            ...callers.Condition,
            ArnNotLike: { "aws:PrincipalArn": callers.Condition.ArnNotLike["aws:PrincipalArn"]?.slice(0, 3) },
          },
        },
      ],
    });
    expect(judgeS3EndpointPolicy(leaky, pin, "aws", REGION, SPOKE).pinned).toBe(false);
    const elsewhere = JSON.stringify(s3EndpointPolicy({ orgId: "o-zzzzzzzzzz" }, "aws", REGION, SPOKE));
    expect(judgeS3EndpointPolicy(elsewhere, pin, "aws", REGION, SPOKE).pinned).toBe(false);
    expect(judgeS3EndpointPolicy(JSON.stringify(pinned), pin, "aws", REGION, "Another-Spoke").pinned).toBe(false);
  });
});
