import { existsSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { buildCatalogue } from "../../../tools/acts/index.js";
import type { Transport } from "../../awslite/http.js";
import { type AdministratorGroups, afterUninstallOf, type Left } from "../../cli/footprint-view.js";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { SdkError } from "../__fixtures__/sdk.js";
import { answersPath } from "../answers.js";
import { setupDispatch } from "../dispatch.js";
import { embeddedNetworkStack } from "../eks-network-stack.js";
import { batchRecorder } from "./local-approval.js";
import { nodeNamesIo } from "./names.js";

// A guided EKS install leaves the administrator's network stack to the administrator. Its five groups carry the
// install's tag, so the final search finds them: they must neither fail the uninstall nor hide a real leftover.

const ACCOUNT = "111111111111";
const REGION = "us-east-1";
const VPC = "vpc-00000000000000001";
const GROUPS = {
  NodeSecurityGroupId: "sg-00000000000000001",
  HandsSecurityGroupId: "sg-00000000000000002",
  ConsoleSecurityGroupId: "sg-00000000000000003",
  AlbSecurityGroupId: "sg-00000000000000004",
  ChecksSecurityGroupId: "sg-00000000000000005",
};
const CAPABILITIES = "tools/__fixtures__/capabilities.golden.json";
const LOOKALIKE = "sg-00000000000000009";
const arnOf = (group: string) => `arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/${group}`;

interface Fault {
  /** A security group that carries the install's tag and is not one of the stack's outputs. */
  lookalike?: true;
  stackId?: string;
  template?: string;
  ownerTag?: string;
  installTag?: string;
  denied?: true;
}

const CATALOGUE = JSON.stringify(buildCatalogue({ release: "v1.4.2" }));
const temps: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of temps.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function guided(fault: Fault = {}) {
  let standing = true;
  let lookalike = fault.lookalike === true;
  const tagged = [...Object.values(GROUPS), ...(lookalike ? [LOOKALIKE] : [])];
  const live = () => [...(standing ? Object.values(GROUPS) : []), ...(lookalike ? [LOOKALIKE] : [])];
  const e = uninstallEstate({
    // Serves the signed records themselves, so the command reads the real authority as a customer's run does.
    sharedNote: "Retire this installation",
    historicalTags: tagged.map(arnOf),
    historicalReads: {
      "ec2:DescribeSecurityGroups": (i) => {
        const id = (i.GroupIds as string[])[0] ?? "";
        if (!live().includes(id)) throw new SdkError("InvalidGroup.NotFound", 400);
        return { SecurityGroups: [{ GroupId: id }] };
      },
      "ec2:DescribeSecurityGroupReferences": () => ({ SecurityGroupReferenceSet: [] }),
    },
  });
  const install = e.inventory.install_id;
  const reviewed = embeddedNetworkStack({
    clusterArn: `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/prod`,
    installId: install,
    release: "a".repeat(64),
    vpcId: VPC,
    apiGroup: "sg-0000000000000000a",
    s3PrefixList: "pl-00000000000000001",
    verifier: false,
  });
  const stackId = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${reviewed.name}/00000000-0000-0000-0000-000000000009`;
  const journal = makeTempDir("administrator-network-");
  temps.push(journal);
  const catalogue = join(journal, "..", `${journal.split("/").at(-1) ?? ""}-acts.json`);
  temps.push(catalogue);
  writeFileSync(catalogue, CATALOGUE);
  writeFileSync(join(journal, "install-id"), `${install}\n`);
  writeFileSync(
    answersPath(journal),
    JSON.stringify({
      v: 2,
      cluster: "prod",
      region: REGION,
      zone: "warden.example.com",
      whereDnsLives: "elsewhere",
      firstOperatorEmail: "operator@example.com",
      stateRetentionDays: "400",
      watchScope: "this-account",
    }),
  );
  // The customer's zone delegation is already withdrawn, so its DNS wait is over.
  batchRecorder(nodeNamesIo(), journal).recordDelegationWithdrawn?.(install, "ZWARDENDNS", 1, 172_800);
  writeFileSync(join(journal, `eks-network-${install}.json`), reviewed.template);
  writeFileSync(join(journal, `eks-network-${reviewed.sha256}.stack`), stackId);

  const names = [reviewed.name, stackId, ...(fault.stackId ? [fault.stackId] : [])];
  const loader = async (pkg: string) => {
    const module = (await e.loader(pkg)) as Record<string, unknown>;
    if (pkg !== "@aws-sdk/client-cloudformation") return module;
    const Base = module.CloudFormationClient as new (o: object) => { send(c: unknown): Promise<unknown> };
    class CloudFormationClient extends Base {
      override send(command: { action: string; input: Record<string, unknown> }): Promise<unknown> {
        if (!names.includes(command.input.StackName as string)) return super.send(command);
        if (command.action === "DeleteStack") {
          standing = false;
          return Promise.resolve({});
        }
        if (command.action === "GetTemplate")
          return Promise.resolve({ TemplateBody: fault.template ?? reviewed.template });
        if (!standing) {
          const error = new SdkError("ValidationError", 400);
          error.message = `Stack with id ${String(command.input.StackName)} does not exist`;
          return Promise.reject(error);
        }
        return Promise.resolve({
          Stacks: [
            {
              StackName: reviewed.name,
              StackId: fault.stackId ?? stackId,
              StackStatus: "CREATE_COMPLETE",
              CreationTime: new Date("2026-10-01T00:00:00Z"),
              Outputs: Object.entries(GROUPS).map(([OutputKey, OutputValue]) => ({ OutputKey, OutputValue })),
            },
          ],
        });
      }
    }
    // The fake makes each command class when it is asked for, so the module is wrapped rather than copied.
    return new Proxy(module, {
      get: (target, name) => (name === "CloudFormationClient" ? CloudFormationClient : Reflect.get(target, name)),
    });
  };
  const item = (tag: string, body: string) => `<${tag}>${body}</${tag}>`;
  const transport: Transport = async (request) => {
    if (request.host !== `ec2.${REGION}.amazonaws.com`) return await e.transport(request);
    const action = new URLSearchParams(request.body.toString("utf8")).get("Action") ?? "";
    if (fault.denied)
      return {
        status: 403,
        headers: {},
        body: Buffer.from(
          "<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>denied</Message></Error></Errors><RequestID>r</RequestID></Response>",
        ),
      };
    const groups = live()
      .map((id) =>
        item(
          "item",
          [
            item("groupId", id),
            item("groupName", id),
            item("ownerId", ACCOUNT),
            item("vpcId", VPC),
            item(
              "tagSet",
              [
                ["wardensec:install", fault.installTag ?? install],
                ["wardensec:network-owner", fault.ownerTag ?? "administrator"],
              ]
                .map(([key, value]) => item("item", item("key", key as string) + item("value", value as string)))
                .join(""),
            ),
          ].join(""),
        ),
      )
      .join("");
    const inner =
      action === "DescribeSecurityGroups"
        ? item("securityGroupInfo", groups)
        : action === "DescribeSecurityGroupRules"
          ? item("securityGroupRuleSet", "")
          : item("networkInterfaceSet", "");
    return {
      status: 200,
      headers: {},
      body: Buffer.from(
        `<${action}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>r</requestId>${inner}</${action}Response>`,
      ),
    };
  };

  let clock = e.clock();
  e.clock = () => clock;
  vi.spyOn(Date, "now").mockImplementation(() => clock);
  const run = async (args: string[]) => {
    let out = "";
    const steps = args[0] === "eks-access-remove" ? ["--steps", catalogue, "--capabilities", CAPABILITIES] : [];
    const code = await setupDispatch(["setup", ...args, "--journal", journal, ...steps], {
      env: { AWS_REGION: REGION },
      stdout: (s) => {
        out += s;
      },
      stderr: (s) => {
        out += s;
      },
      isTTY: true,
      stdoutIsTTY: false,
      exists: () => false,
      prompt: () => ({ ask: () => Promise.resolve(install), close: () => undefined }),
      loader,
      awsTransport: transport,
      now: () => clock,
      sleep: (ms: number) => {
        clock += ms;
        return Promise.resolve();
      },
    });
    return { code, out };
  };
  return {
    e,
    run,
    journal,
    reviewed,
    install,
    standing: () => standing,
    removeByHand: () => {
      standing = false;
    },
    removeLookalike: () => {
      lookalike = false;
    },
  };
}

const SKIP = ["uninstall", "--skip-restoration"];
const CLEANUP = (sha: string) => `eks-access-remove --plan-sha ${sha}`;

describe("the administrator's network groups after a guided EKS uninstall", () => {
  it("finishes the uninstall, prints the cleanup that removes them, and each later check and command works", async () => {
    const g = guided();
    const removal = await g.run(SKIP);
    expect(removal.code, removal.out.slice(-1800)).toBe(0);
    expect(removal.out).toContain("Uninstall finished.");
    expect(removal.out).toContain("0 of them should not be there; 5 are administrator network groups");
    for (const id of Object.values(GROUPS)) expect(removal.out).toContain(arnOf(id));
    expect(removal.out).toContain(CLEANUP(g.reviewed.sha256));
    // The uninstall itself never deletes the administrator's stack.
    expect(g.standing()).toBe(true);

    const before = await g.run(["footprint", "--after-uninstall"]);
    expect(before.code, before.out).toBe(0);
    expect(before.out.match(/^ADMIN-STEP {2}/gm)).toHaveLength(5);
    expect(before.out).not.toContain("SHOULD-NOT");
    expect(before.out).toContain(CLEANUP(g.reviewed.sha256));

    const cleanup = await g.run(["eks-access-remove", "--plan-sha", g.reviewed.sha256]);
    expect(cleanup.code, cleanup.out).toBe(0);
    expect(cleanup.out).toContain("The recorded administrator network stack and groups are absent.");
    expect(g.standing()).toBe(false);

    const after = await g.run(["footprint", "--after-uninstall"]);
    expect(after.code, after.out).toBe(0);
    expect(after.out).not.toContain("ADMIN-STEP");
  }, 60_000);

  it("prints no network cleanup when the administrator already removed the stack", async () => {
    const g = guided();
    g.removeByHand();
    const removal = await g.run(SKIP);
    expect(removal.code, removal.out.slice(-1800)).toBe(0);
    expect(removal.out).not.toContain(CLEANUP(g.reviewed.sha256));
  }, 60_000);

  it("still fails on a tagged group outside the stack, naming that one and not the five", async () => {
    const g = guided({ lookalike: true });
    const removal = await g.run(SKIP);
    expect(removal.code).not.toBe(0);
    expect(removal.out).toContain("UNINSTALL_PROOF_FAILED");
    expect(removal.out).toContain("1 of them should not be there; 5 are administrator network groups");
    const left = removal.out.split("\n").filter((l) => l.startsWith("Left:"));
    expect(left).toEqual([expect.stringContaining(arnOf(LOOKALIKE))]);

    // Once the real leftover is gone, the next run goes on after the hub and finishes with the five still standing.
    g.removeLookalike();
    const again = await g.run(SKIP);
    expect(again.code, again.out.slice(-1800)).toBe(0);
    expect(again.out).toContain("0 of them should not be there; 5 are administrator network groups");
    expect(again.out).toContain(CLEANUP(g.reviewed.sha256));
    expect(g.standing()).toBe(true);
    const after = await g.run(["footprint", "--after-uninstall"]);
    expect(after.code, after.out).toBe(0);
  }, 60_000);

  it("lets the administrator remove the network while the uninstall still waits on another leftover", async () => {
    const g = guided({ lookalike: true });
    expect((await g.run(SKIP)).out).toContain("UNINSTALL_PROOF_FAILED");
    expect(existsSync(join(g.journal, "removal-started"))).toBe(true);
    const cleanup = await g.run(["eks-access-remove", "--plan-sha", g.reviewed.sha256]);
    expect(cleanup.code, cleanup.out).toBe(0);
    expect(g.standing()).toBe(false);
  }, 60_000);

  it("refuses the network cleanup while the install's stacks still stand", async () => {
    const g = guided();
    const early = await g.run(["eks-access-remove", "--plan-sha", g.reviewed.sha256]);
    expect(early.code).not.toBe(0);
    expect(early.out).toContain("EKS_NETWORK_IN_USE");
    expect(g.standing()).toBe(true);
  }, 60_000);

  it.each<[string, Fault]>([
    ["the stack was replaced", { stackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/other/1` }],
    ["the template differs from the reviewed one", { template: '{"Resources":{}}' }],
    ["a group lost the administrator's tag", { ownerTag: "someone" }],
    ["a group names another install", { installTag: "zzzzzzzz" }],
    ["the groups cannot be read", { denied: true }],
  ])(
    "counts all five as leftovers when %s",
    async (_why, fault) => {
      const g = guided(fault);
      const removal = await g.run(SKIP);
      expect(removal.code).not.toBe(0);
      expect(removal.out).toContain("UNINSTALL_PROOF_FAILED");
      expect(removal.out).toContain("5 of them should not be there;");
      expect(removal.out).not.toContain("administrator network groups");
    },
    60_000,
  );
});

describe("afterUninstallOf and the proven groups", () => {
  const e = uninstallEstate();
  const proven: AdministratorGroups = {
    install: e.inventory.install_id,
    arns: Object.values(GROUPS).map(arnOf),
    command: "warden setup eks-access-remove",
  };
  const left: Left = { account: ACCOUNT, region: REGION, arn: arnOf(GROUPS.NodeSecurityGroupId) };

  it("takes a live, exact match and nothing else", () => {
    const of = (
      l: Left,
      groups: AdministratorGroups | null = proven,
      inventory: typeof e.inventory | null = e.inventory,
    ) => afterUninstallOf([l], inventory, null, undefined, groups);
    expect(of(left)).toMatchObject({ administrator: [left], stray: [] });
    expect(of(left, null)).toMatchObject({ administrator: [], stray: [left] });
    expect(of(left, { ...proven, install: "zzzzzzzz" })).toMatchObject({ administrator: [], stray: [left] });
    expect(of(left, proven, null)).toMatchObject({ administrator: [], stray: [left] });
    for (const other of [
      { ...left, account: "222222222222" },
      { ...left, region: "eu-west-1" },
      { ...left, arn: arnOf(LOOKALIKE) },
    ])
      expect(of(other), JSON.stringify(other)).toMatchObject({ administrator: [], stray: [other] });
    // A group whose state could not be read is still unchecked, whatever the stack says.
    const unread = { ...left, unread: `aws ec2 describe-security-groups --region ${REGION} --group-ids x` };
    expect(of(unread)).toMatchObject({ administrator: [], unread: [unread], stray: [] });
  });
});
