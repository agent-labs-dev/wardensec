import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildCatalogue } from "../../tools/acts/index.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { SdkError, sdkLoader } from "./__fixtures__/sdk.js";
import { catalogueSha256 } from "./catalogue.js";
import { type SetupDeps, setupDispatch } from "./dispatch.js";

// A00's card over the real setup dispatch, with only AWS replaced: a cluster whose access mode refuses names the
// person's one-way change under IRREVERSIBLE, and the refusal's sentence and command each print once.

const REGION = "eu-central-1";
const CLUSTER = "demo-cluster";
const ANSWERS = {
  v: 2,
  region: REGION,
  zone: "wardensec.example.com",
  cluster: CLUSTER,
  whereDnsLives: "elsewhere",
  firstOperatorEmail: "you@example.com",
  stateRetentionDays: "30",
  watchScope: "this-account",
};
const COMMAND = `aws eks update-cluster-config --name ${CLUSTER} --access-config authenticationMode=API_AND_CONFIG_MAP --region ${REGION}`;
const REFUSAL = "Switch to API_AND_CONFIG_MAP with this command before A02";

const { sha256: _built, ...body } = buildCatalogue({ release: "v0.4.1" }) as { sha256?: string };
const actsJson = JSON.stringify({ ...body, sha256: catalogueSha256(body as never) });

function estate(
  authenticationMode: string,
  options: { subnets?: readonly string[]; iamUser?: boolean; subjects?: readonly string[]; podIdentity?: boolean } = {},
) {
  const dir = makeTempDir("warden-a00-");
  writeFileSync(join(dir, "answers.json"), JSON.stringify(ANSWERS), "utf8");
  const acts = join(dir, "acts.json");
  writeFileSync(acts, actsJson, "utf8");
  const oidc = "oidc.eks.eu-central-1.amazonaws.com/id/test";
  const { loader, calls } = sdkLoader(
    {
      "cloudformation:DescribeStacks": ({ StackName }) => {
        throw Object.assign(new SdkError("ValidationError", 400), {
          message: `Stack with id ${String(StackName)} does not exist`,
        });
      },
      "organizations:DescribeOrganization": () => {
        throw new SdkError("AWSOrganizationsNotInUseException", 400);
      },
      "eks:DescribeCluster": () => ({
        cluster: {
          name: CLUSTER,
          version: "1.32",
          endpoint: "https://cluster.example.com",
          certificateAuthority: { data: "Y2E=" },
          arn: `arn:aws:eks:${REGION}:123456789012:cluster/${CLUSTER}`,
          accessConfig: { authenticationMode },
          identity: { oidc: { issuer: `https://${oidc}` } },
          resourcesVpcConfig: {
            endpointPrivateAccess: true,
            vpcId: "vpc-0123456789abcdef0",
            clusterSecurityGroupId: "sg-0123456789abcdef0",
            subnetIds: options.subnets ?? ["subnet-00000001", "subnet-00000002"],
          },
        },
      }),
      "ec2:DescribeVpcs": () => ({
        Vpcs: [
          {
            VpcId: "vpc-0123456789abcdef0",
            CidrBlock: "10.0.0.0/16",
            CidrBlockAssociationSet: [{ CidrBlock: "10.0.0.0/16", CidrBlockState: { State: "associated" } }],
          },
        ],
      }),
      "ec2:DescribeSubnets": () => ({
        Subnets: [
          { SubnetId: "subnet-00000001", CidrBlock: "10.0.0.0/24", AvailabilityZoneId: "euc1-az1" },
          { SubnetId: "subnet-00000002", CidrBlock: "10.0.1.0/24", AvailabilityZoneId: "euc1-az2" },
        ],
      }),
      "ec2:DescribeRouteTables": () => ({ RouteTables: [] }),
      "ec2:DescribeInternetGateways": () => ({
        InternetGateways: [{ InternetGatewayId: "igw-0123456789abcdef0" }],
      }),
      "iam:GetRole": () => {
        throw new SdkError("NoSuchEntity", 404);
      },
      "logs:DescribeResourcePolicies": () => ({ resourcePolicies: [] }),
      "iam:ListRoles": () => ({
        Roles:
          options.subjects === undefined
            ? []
            : [
                {
                  RoleName: "controller",
                  Arn: "arn:aws:iam::123456789012:role/controller",
                  AssumeRolePolicyDocument: encodeURIComponent(
                    JSON.stringify({
                      Statement: [
                        {
                          Effect: "Allow",
                          Action: "sts:AssumeRoleWithWebIdentity",
                          Principal: { Federated: `arn:aws:iam::123456789012:oidc-provider/${oidc}` },
                          Condition: { StringEquals: { [`${oidc}:sub`]: options.subjects } },
                        },
                      ],
                    }),
                  ),
                },
              ],
      }),
      "eks:ListPodIdentityAssociations": () => ({
        associations: options.podIdentity
          ? [{ namespace: "kube-system", serviceAccount: "aws-load-balancer-controller" }]
          : [],
      }),
    },
    options.iamUser ? { Arn: "arn:aws:iam::123456789012:user/test", Account: "123456789012" } : undefined,
  );
  return { dir, acts, loader, calls };
}

function run(e: ReturnType<typeof estate>, over: Partial<SetupDeps> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: REGION, AWS_PROFILE: "example" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: false,
    now: () => Date.parse("2026-10-23T09:00:00.000Z"),
    sleep: () => Promise.resolve(),
    loader: e.loader,
    ...over,
  };
  const cmd = (...rest: string[]) => setupDispatch(["setup", ...rest, "--journal", e.dir, "--steps", e.acts], deps);
  return { cmd, text: () => out.join(""), errors: () => err.join("") };
}

const count = (text: string, part: string): number => text.split(part).length - 1;

function expectOneWayCard(printed: string): void {
  // Read as a person copies it: wrapped prose rejoined, a command's shell continuations joined.
  const text = printed.replace(/\\\n */g, "");
  expect(text.replace(/\s+/g, " ")).toContain("you make this change, not Warden:");
  expect(text).not.toContain("nothing here is irreversible");
  expect(count(text.replace(/\s+/g, " "), REFUSAL)).toBe(1);
  const commandLines = text.split("\n").filter((l) => l.includes(COMMAND));
  expect(commandLines).toHaveLength(1);
  expect(commandLines[0]?.trim()).toBe(COMMAND);
  expect(commandLines[0]?.startsWith(" ")).toBe(true);
}

describe("A00's card while access entries are off", () => {
  it("`setup show --step A00` names the one-way switch under IRREVERSIBLE; sentence and command print once", async () => {
    const r = run(estate("CONFIG_MAP"));
    expect(await r.cmd("show", "--step", "A00"), r.errors()).toBe(0);
    expectOneWayCard(r.text());
  });

  it("the verbose walk names it before preflight status and prints each line once", async () => {
    const answers = ["quit"];
    const r = run(estate("CONFIG_MAP"), {
      isTTY: true,
      prompt: () => ({ ask: () => Promise.resolve(answers.shift() ?? "quit"), close: () => undefined }),
    });
    await r.cmd("--verbose");
    // From the card on: the plan list above it is the walk's overview of every step.
    const all = r.text();
    const text = all.slice(all.indexOf("NOW — A00 of"));
    expect(text).toContain("A00 Preflight:");
    expectOneWayCard(text);
    expect(text.indexOf("you make this change, not Warden:")).toBeLessThan(text.indexOf("A00 Preflight:"));
  });

  it("says nothing here is irreversible once access entries are on", async () => {
    const r = run(estate("API_AND_CONFIG_MAP"));
    expect(await r.cmd("show", "--step", "A00"), r.errors()).toBe(0);
    expect(r.text()).toContain("nothing here is irreversible.");
    expect(r.text()).not.toContain("you make this change, not Warden:");
  });
});

const CONTROLLER = "system:serviceaccount:kube-system:aws-load-balancer-controller";
const OTHER_CONTROLLER = "system:serviceaccount:other:aws-load-balancer-controller";
const binding = (serviceAccount: string) => [
  { serviceAccount, irsaRoleArn: "arn:aws:iam::123456789012:role/controller" },
];

describe("prerequisites known before approval", () => {
  it("does not refuse default people roles for an IAM-user installer (E3: no Identity Center needed)", async () => {
    const e = estate("API", { iamUser: true });
    const r = run(e);
    expect(await r.cmd("show", "--step", "A00")).toBe(0);
    expect(r.text()).not.toContain("refused (IAM_USER_PEOPLE_ROLES)");
    expect(r.text()).not.toContain("--plan-sha");
    expect(e.calls.every((call) => /^(Describe|Get|List)/.test(call.action))).toBe(true);
  });

  it("name the ambiguous controller before approval with one applicable remedy", async () => {
    const e = estate("API", { subjects: [CONTROLLER, OTHER_CONTROLLER] });
    const r = run(e, { controllerPods: async () => binding(CONTROLLER) });
    expect(await r.cmd("show", "--step", "A00")).toBe(0);
    expect(r.text()).toContain("refused (CONTROLLER_SERVICE_ACCOUNT)");
    expect(r.text()).toContain("A10 needs one ControllerServiceAccount");
    expect(r.text()).toContain("--parameter ControllerServiceAccount");
    expect(r.text()).not.toMatch(/Install the controller with IRSA or Pod Identity|launch again/);
    expect(e.calls.every((call) => /^(Describe|Get|List)/.test(call.action))).toBe(true);
  });

  it("checks a typed subject against the running binding without changing trust", async () => {
    const e = estate("API", { subjects: [CONTROLLER, OTHER_CONTROLLER] });
    const r = run(e, { controllerPods: async () => binding(CONTROLLER) });
    expect(await r.cmd("show", "--step", "A00", "--parameter", `ControllerServiceAccount=${CONTROLLER}`)).toBe(0);
    expect(r.text()).toContain("A00 Preflight: nothing refuses");
    expect(e.calls.every((call) => /^(Describe|Get|List)/.test(call.action))).toBe(true);
    const wrong = run(e, { controllerPods: async () => binding(OTHER_CONTROLLER) });
    expect(await wrong.cmd("show", "--step", "A00", "--parameter", `ControllerServiceAccount=${CONTROLLER}`)).toBe(0);
    expect(wrong.text()).toContain("cannot match ControllerServiceAccount");
  });

  it("refuses a controller association whose IAM role cannot be verified", async () => {
    const e = estate("API", { podIdentity: true });
    const r = run(e, { controllerPods: async () => [{ serviceAccount: CONTROLLER, irsaRoleArn: null }] });
    expect(await r.cmd("show", "--step", "A00")).toBe(0);
    expect(r.text().replace(/\s+/g, " ")).toContain("could not verify an IRSA role for ControllerServiceAccount");
    expect(e.calls.some((call) => call.action === "ListPodIdentityAssociations")).toBe(false);
    expect(r.text().replace(/\s+/g, " ")).toContain("choose ECS hosting");
    expect(e.calls.every((call) => /^(Describe|Get|List)/.test(call.action))).toBe(true);
  });

  it("reports the actual Defend subnet limit while letting Watch proceed", async () => {
    const e = estate("API", { subnets: Array.from({ length: 6 }, (_, n) => `subnet-0000000${n}`) });
    const r = run(e);
    expect(await r.cmd("show", "--step", "A00")).toBe(0);
    expect(r.text().replace(/\s+/g, " ")).toContain("6 control-plane subnets and Defend supports at most 4");
    expect(r.text()).not.toContain("The preflight refuses nothing.");
  });
  it("preview the A02 role before A06 without blank release flags", async () => {
    const r = run(estate("API"));
    expect(await r.cmd("show", "--step", "A06")).toBe(0);
    expect(r.text()).toContain("AnalystRoleName  wardensec-analyst (A02 creates it)");
    expect(r.text()).not.toMatch(/refused|--parameter (Release|ReleaseBucket|NotaryCodeVersion)=|--plan-sha/);
  });
});
