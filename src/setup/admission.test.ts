import { describe, expect, it, vi } from "vitest";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { isSignerIngressCidrs } from "../install/cidr-patterns.js";
import { configuredAdmission } from "../install/console-admission.js";
import { TEMPLATE_PARAM_SOURCES } from "../install/param-sources.js";
import { supportsParameterValue } from "../install/parameter-changes.js";
import { approvalAdmissionWords, readClosingAdmission } from "./admission.js";
import { AnswersV2 } from "./answers.js";
import { closingScreenLines, finalCard } from "./card.js";
import { albInternetRanges } from "./eks-network-stack.js";
import type { WholePlan } from "./go-plan.js";

const scope = { partition: "aws", region: "us-east-1", account: "123456789012" };
const at = "2026-11-01T10:30:00.000Z";
const values = {
  ConsoleIngressCidrs: "192.0.2.0/24",
  SignerIngressCidrs: "192.0.2.40/32",
  AdministratorAlbSecurityGroupId: "",
};
const edge = {
  StackId: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-edge/9f2cb1c0-a811-11ef-99af-0242ac120002`,
  StackStatus: "UPDATE_COMPLETE",
  Parameters: Object.entries(values).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
};
const caller = (run: () => unknown): AwsCaller => ({
  call: vi.fn(async (_service, _operation, _input, schema) => schema.parse(run())),
});

it("uses the settled edge stack for the admission shown on both terminal closing screens", async () => {
  const aws = caller(() => ({ Stacks: [edge] }));
  const admissionReadback = await readClosingAdmission(aws, scope, () => Date.parse(at));
  expect(aws.call).toHaveBeenCalledWith(
    "cloudformation",
    "DescribeStacks",
    { StackName: "wardensec-edge" },
    expect.anything(),
  );
  const card = { consoleHostname: "console.example.test", ownerEmail: "owner@example.test", admissionReadback };
  for (const text of [closingScreenLines(card), finalCard(card)].map((lines) => lines.join("\n"))) {
    expect(text).toContain("The console admits 192.0.2.0/24");
    expect(text).toContain("signing page also requires a source address in 192.0.2.40/32");
    expect(text).toContain(`CloudFormation (wardensec-edge), read at ${at}`);
  }
});

it.each([
  [
    "denied",
    () => {
      throw new AwsCallError("cloudformation", "DescribeStacks", "AccessDenied", 403);
    },
  ],
  [
    "throttled",
    () => {
      throw new AwsCallError("cloudformation", "DescribeStacks", "Throttling", 429);
    },
  ],
  [
    "timed out",
    () => {
      throw new AwsCallError("cloudformation", "DescribeStacks", "ETIMEDOUT", 504);
    },
  ],
  ["no matching stack", () => ({ Stacks: [] })],
  ["unsettled", () => ({ Stacks: [{ ...edge, StackStatus: "UPDATE_IN_PROGRESS" }] })],
  ["another account", () => ({ Stacks: [{ ...edge, StackId: edge.StackId.replace(scope.account, "111111111111") }] })],
  ["missing value", () => ({ Stacks: [{ ...edge, Parameters: edge.Parameters.slice(0, -1) }] })],
  [
    "the signing parameter was returned without a value",
    () => ({
      Stacks: [
        {
          ...edge,
          Parameters: [
            ...edge.Parameters.filter((p) => p.ParameterKey !== "SignerIngressCidrs"),
            { ParameterKey: "SignerIngressCidrs" },
            { ParameterKey: "ConsoleHostname", ParameterValue: "console.example.test" },
            { ParameterKey: "SigningHostname", ParameterValue: "sign.example.test" },
          ],
        },
      ],
    }),
  ],
  ["ambiguous", () => ({ Stacks: [edge], NextToken: "another-page" })],
] as const)("shows read failure when the terminal read is %s", async (_reason, run) => {
  const read = await readClosingAdmission(caller(run), scope, () => Date.parse(at));
  expect(read).toEqual([`Console admission read failed. CloudFormation (wardensec-edge), read at ${at}.`]);
});

it.each([
  "192.0.2.999/24",
  "192.0.2.0/33",
  "192.0.2.0/24,",
  "0.0.0.0/0",
  "255.255.255.255/32",
  "192.0.2.1/32,192.0.2.2/32,192.0.2.3/32,192.0.2.4/32",
  "192.0.2.1/24",
  "192.0.2.0/24,192.0.2.0/24",
  "192.0.2.1/32\n",
])("rejects invalid signing source ranges before approval (%j)", (value) => {
  expect(isSignerIngressCidrs(value)).toBe(false);
  expect(AnswersV2.shape.signerIngressCidrs.safeParse(value).success).toBe(false);
  const signerSource = TEMPLATE_PARAM_SOURCES.SignerIngressCidrs;
  expect(signerSource?.from).toBe("keeper");
  expect(signerSource?.from === "keeper" ? signerSource.schema.safeParse(value).success : true).toBe(false);
  expect(supportsParameterValue("edge", "SignerIngressCidrs", value)).toBe(false);
  expect(configuredAdmission({ ...values, SignerIngressCidrs: value })).toBeNull();
});

it.each(["192.0.2.1/24", "192.0.2.0/24,192.0.2.0/24", "0.0.0.1/0"])(
  "rejects a noncanonical or duplicate console range before approval (%j)",
  (value) => {
    expect(AnswersV2.shape.consoleIngressCidrs.safeParse(value).success).toBe(false);
    const consoleSource = TEMPLATE_PARAM_SOURCES.ConsoleIngressCidrs;
    expect(consoleSource?.from).toBe("keeper");
    expect(consoleSource?.from === "keeper" ? consoleSource.schema.safeParse(value).success : true).toBe(false);
    expect(supportsParameterValue("edge", "ConsoleIngressCidrs", value)).toBe(false);
  },
);

it.each([
  ["", undefined, "open to the internet behind sign-in"],
  ["sg-0123456789abcdef0", undefined, "sg-0123456789abcdef0"],
  ["", "192.0.2.0/24", "The console admits 192.0.2.0/24"],
])(
  "describes pre-upgrade admission with administrator group %j and console ranges %j",
  async (group, consoleCidrs, expected) => {
    const old = {
      ...edge,
      Parameters: [
        { ParameterKey: "AdministratorAlbSecurityGroupId", ParameterValue: group },
        { ParameterKey: "ConsoleHostname", ParameterValue: "console.example.test" },
        { ParameterKey: "SigningHostname", ParameterValue: "sign.example.test" },
        ...(consoleCidrs === undefined ? [] : [{ ParameterKey: "ConsoleIngressCidrs", ParameterValue: consoleCidrs }]),
      ],
    };
    const lines = await readClosingAdmission(
      caller(() => ({ Stacks: [old] })),
      scope,
      () => Date.parse(at),
    );
    expect(lines).toContain("Configured admission before the upgrade");
    expect(lines.join(" ")).toContain(expected);
    expect(lines.join(" ")).toContain("signing page uses the same network admission");
    expect(lines.join(" ")).toContain(`read at ${at}`);
    expect(lines.join(" ")).not.toContain("read failed");
  },
);

// Live on EKS the plan named the administrator-owned group and stopped there, while the network stack Warden reviews
// makes that group admit 0.0.0.0/0 on 80 and 443: the plan now says the console is on the internet, and where to narrow it.
describe("the EKS plan's admission words", () => {
  const ALB = "sg-0b707b2c0b707b2c0";
  const network = {
    clusterArn: "arn:aws:eks:us-east-1:123456789012:cluster/demo",
    installId: "abcd2345",
    release: "a".repeat(64),
    vpcId: "vpc-0123456789abcdef0",
    apiGroup: "sg-01234567",
    s3PrefixList: "pl-6ea54007",
    verifier: false,
    groups: { AlbSecurityGroupId: ALB },
  };
  const plan = (signer = "", group = ALB) =>
    ({
      acts: [
        {
          id: "A10",
          committed: {
            ConsoleIngressCidrs: "0.0.0.0/0",
            SignerIngressCidrs: signer,
            AdministratorAlbSecurityGroupId: group,
          },
        },
      ],
      embedded_network: network,
    }) as unknown as WholePlan;

  it("says the console and signing page are open to the internet through that group", () => {
    const words = approvalAdmissionWords(plan()).join("\n");
    expect(words).toContain(
      `security group (${ALB}) admits 0.0.0.0/0: the console is open to the internet behind sign-in.`,
    );
    expect(words).toContain(
      "The signing page is open the same way. Approving accepts this; narrow it with that group's inbound rules.",
    );
    expect(approvalAdmissionWords(plan(), true).join("\n")).toContain(
      `The group ${ALB} opens the console and signing to the internet behind sign-in. Narrow access with that group's inbound rules.`,
    );
    const signer = approvalAdmissionWords(plan("203.0.113.0/24")).join("\n");
    expect(signer).toContain("the console is open to the internet behind sign-in.");
    expect(signer).toContain(
      "The signing page also requires a source address in 203.0.113.0/24. Approving accepts this; narrow it with",
    );
  });

  it("names a group it did not review without claiming either way", () => {
    const words = approvalAdmissionWords(plan("", "sg-0fedcba9876543210")).join("\n");
    expect(words).toContain("(sg-0fedcba9876543210) sets console access.");
    expect(words).not.toContain("internet");
  });

  it("reads the open ranges from the reviewed stack itself", () => {
    expect(albInternetRanges(network)).toEqual(["0.0.0.0/0"]);
  });
});
