import { describe, expect, it } from "vitest";
import type { PlanStep, UninstallPlan } from "../../footprint/uninstall-plan.js";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { SdkError } from "../__fixtures__/sdk.js";
import { setupAws } from "../aws.js";
import { uninstallEntry } from "../uninstall-entry.js";
import { expiredAfterHubReport, unconfirmedSteps } from "./window-stop.js";

// A signed removal whose every step is settled and whose approval has since ended. The kept buckets are gone, so only
// what the account still holds decides: the same final search as inside the window, read again before any success.

const REGION = "us-east-1";
const ACCOUNT = "111111111111";
const NAT = `arn:aws:ec2:${REGION}:${ACCOUNT}:natgateway/nat-06b77bf81b8794ca8`;
const DAY = 86_400_000;

function settled() {
  const nat = { state: "deleted" as "deleted" | "available" | "denied" };
  const e = uninstallEstate({
    boundStorage: true,
    historicalTags: [NAT],
    historicalReads: {
      "ec2:DescribeNatGateways": (i) => {
        if (nat.state === "denied") throw new SdkError("UnauthorizedOperation", 403);
        return { NatGateways: [{ NatGatewayId: (i.NatGatewayIds as string[])[0], State: nat.state }] };
      },
    },
  });
  const files = new Map<string, { text: string; mode: number }>();
  const run = async (waited = 0) => {
    const printed: string[] = [];
    let clock = e.clock() + waited;
    e.clock = () => clock;
    const r = await uninstallEntry({
      aws: setupAws({ region: REGION, loader: e.loader }),
      readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
      loader: e.loader,
      transport: e.transport,
      region: REGION,
      account: ACCOUNT,
      partition: "aws",
      caller: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/you`,
      ask: () => Promise.resolve(e.inventory.install_id),
      print: (lines) => void printed.push(...lines),
      now: () => clock,
      sleep: (ms: number) => {
        clock += ms;
        return Promise.resolve();
      },
      fold: e.fold,
      journalDir: "/journal",
      namesIo: withdrawnZoneJournal(memoryNamesIo(files)),
    });
    return { r, text: printed.join("\n") };
  };
  return { e, nat, run };
}

it.each([
  ["a NAT gateway could not be checked", "denied", "UNINSTALL_PROOF_NOT_READ", `Could not be checked: ${ACCOUNT}/`],
  ["a NAT gateway still stands", "available", "UNINSTALL_PROOF_FAILED", `Left: ${ACCOUNT}/`],
] as const)("does not finish an ended approval while %s", async (_name, state, code, said) => {
  const { e, nat, run } = settled();
  const first = await run();
  expect(first.r, first.text).toEqual({ exit: 0, code: null });
  const writes = [e.otherWrites.length, e.deletes.length];

  nat.state = state;
  const ended = await run(3 * DAY);
  expect(ended.r, ended.text).toEqual({ exit: 1, code });
  expect(ended.text).toContain("The signed removal window ended.");
  expect(ended.text).toContain(said);
  expect(ended.text).toContain(NAT);
  expect(ended.text).not.toContain("Uninstall finished.");
  if (state === "denied") {
    expect(ended.text).toContain("Final check: not complete. The uninstall is not finished until it is.");
    expect(ended.text).not.toContain("After uninstall:");
  }

  nat.state = "deleted";
  const clean = await run(DAY);
  expect(clean.r, clean.text).toEqual({ exit: 0, code: null });
  expect(clean.text).toMatch(/^After uninstall: \d+ left; 0 of them should not be there/m);
  expect([e.otherWrites.length, e.deletes.length]).toEqual(writes);
});

describe("the recovery commands for a member StackSet an earlier release numbered by an instance's stack", () => {
  const id = "0a1b2c3d-0000-4000-8000-000000000001";
  const step = (n: number, action: PlanStep["action"], set: string) =>
    ({ n, phase: "stacks", by: "retire", action, place: null, target: `StackSet-${set}-${id}`, id: null }) as PlanStep;
  const plan = {
    steps: ["wardensec-member", "wardensec-member-defend"].flatMap((set, i) => [
      step(2 * i + 1, "delete_stackset_instances", set),
      step(2 * i + 2, "delete_stackset", set),
    ]),
  } as unknown as UninstallPlan;
  const scope = { account: ACCOUNT, region: REGION, install: "abcd2345", partition: "aws" };
  const aws: AwsCaller = {
    call: (service, action, _input, output) =>
      action === "DescribeStackSet"
        ? Promise.resolve(output.parse({ StackSet: { Status: "ACTIVE" } }))
        : Promise.reject(new AwsCallError(service, action, "AccessDenied", 403)),
  };

  it.each([false, true])("name the StackSet, once each, with its steps recorded done: %s", async (done) => {
    const report = await expiredAfterHubReport(
      aws,
      scope,
      {},
      plan,
      () => done,
      { roleId: "AROAEXAMPLE", stacks: {} },
      { ...scope, admin: aws, signed: () => Promise.reject(new Error("unexpected write")) },
      Date.now,
    );
    const inspect = report.lines.filter((line) => line.startsWith("Inspect "));
    expect(inspect).toEqual([
      expect.stringMatching(/^Inspect wardensec-member from the management account with /),
      expect.stringMatching(new RegExp(`^Inspect wardensec-member-defend from account ${ACCOUNT} with `)),
    ]);
    expect([...inspect.join(" ").matchAll(/--stack-set-name ([^`\s]+)/g)].map((m) => m[1])).toEqual([
      "wardensec-member",
      "wardensec-member",
      "wardensec-member-defend",
      "wardensec-member-defend",
    ]);
    expect(report.open).toEqual(expect.arrayContaining(["step 1", "step 2", "step 3", "step 4"]));
  });

  it("names it the same way among the unconfirmed steps", () => {
    const lines = unconfirmedSteps(plan, () => false).join(" ");
    expect(lines).toContain("Completion unconfirmed for wardensec-member-defend.");
    expect(lines).not.toContain(id);
  });
});
