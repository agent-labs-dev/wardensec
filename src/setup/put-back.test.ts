import { describe, expect, it } from "vitest";
import { ACCOUNT, fakeAws, memoryJournal } from "./__fixtures__/acts.js";
import { bootstrapChangeAttempt, bootstrapChangeIdentity, type StackRead } from "./a06c.js";
import { closeBootstrap } from "./a11.js";
import { lastChangePutBack, readUnseenRollbacks } from "./put-back.js";

const REGION = "eu-central-1";
const URL = "https://wardensec-release.s3.eu-central-1.amazonaws.com/sha256/gate.yaml";
const idOf = (stack: string) =>
  `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${stack}/00000000-0000-4000-8000-000000000001`;
const NOW = new Date("2026-09-12T12:00:00.000Z");

/** One stack as CloudFormation shows it: its status and its own events, oldest first. */
function account(stack: string, status: string, events: readonly (readonly [string, string])[]) {
  const StackId = idOf(stack);
  return fakeAws((action) => {
    if (action === "DescribeStacks")
      return {
        Stacks: [
          {
            StackId,
            StackName: stack,
            StackStatus: status,
            CreationTime: new Date(0),
            Parameters: [{ ParameterKey: "GateBootstrap", ParameterValue: "yes" }],
          },
        ],
      };
    if (action === "DescribeStackEvents")
      return {
        StackEvents: [...events].reverse().map(([ResourceStatus, ClientRequestToken]) => ({
          StackId,
          LogicalResourceId: stack,
          PhysicalResourceId: StackId,
          ResourceType: "AWS::CloudFormation::Stack",
          ResourceStatus,
          ClientRequestToken,
        })),
      };
    throw new Error(`unscripted ${action}`);
  });
}
const putBack = (token: string) =>
  [
    ["UPDATE_IN_PROGRESS", token],
    ["UPDATE_ROLLBACK_IN_PROGRESS", token],
    ["UPDATE_ROLLBACK_COMPLETE", token],
  ] as const;
const stuck = (token: string) =>
  [
    ["UPDATE_IN_PROGRESS", token],
    ["UPDATE_ROLLBACK_IN_PROGRESS", token],
    ["UPDATE_ROLLBACK_FAILED", token],
  ] as const;
const continued = [
  ["UPDATE_ROLLBACK_IN_PROGRESS", "by-hand"],
  ["UPDATE_ROLLBACK_COMPLETE", "by-hand"],
] as const;

describe("a rollback that ended while setup was not watching", () => {
  const stack = "wardensec-edge";
  const executed = () => {
    const made = memoryJournal();
    made.journal.append(
      { act_id: "A10", event: "executed", stack_id: idOf(stack), change_set_id: "change", client_token: "ours" },
      NOW,
    );
    return made.journal;
  };

  it.each([
    ["setup's own update", "UPDATE_ROLLBACK_COMPLETE", putBack("ours"), true],
    ["one an administrator had to finish", "UPDATE_ROLLBACK_COMPLETE", [...stuck("ours"), ...continued], true],
    ["somebody else's update", "UPDATE_ROLLBACK_COMPLETE", putBack("theirs"), false],
    [
      "somebody else's update after setup's",
      "UPDATE_ROLLBACK_COMPLETE",
      [...putBack("ours"), ...putBack("theirs")],
      false,
    ],
    ["an update that finished", "UPDATE_COMPLETE", putBack("ours"), false],
  ] as const)("%s", async (_name, status, events, accepted) => {
    const journal = executed();
    expect(await readUnseenRollbacks(account(stack, status, events).aws, journal, NOW)).toEqual([]);
    expect(lastChangePutBack(journal.lines(), idOf(stack))).toBe(accepted);
    // A second run adds nothing.
    const lines = journal.lines().length;
    await readUnseenRollbacks(account(stack, status, events).aws, journal, NOW);
    expect(journal.lines()).toHaveLength(lines);
  });

  it("names a stack CloudFormation could not put back, only when the change was setup's", async () => {
    const status = "UPDATE_ROLLBACK_FAILED";
    const ours = await readUnseenRollbacks(account(stack, status, stuck("ours")).aws, executed(), NOW);
    expect(ours).toEqual([{ stackId: idOf(stack), region: REGION }]);
    expect(await readUnseenRollbacks(account(stack, status, stuck("theirs")).aws, executed(), NOW)).toEqual([]);
  });
});

describe("the install service's own stack after AWS put a change back", () => {
  const stack = "wardensec-gate";
  const set = { GateBootstrap: "no" };
  const live = (status: string): StackRead => ({
    id: idOf(stack),
    status,
    parameters: { GateBootstrap: "yes" },
    outputs: {},
  });
  const tokenOf = (attempt?: number) => bootstrapChangeIdentity("a11e", URL, REGION, set, attempt).token;
  const attempt = (status: string, events: readonly (readonly [string, string])[]) =>
    bootstrapChangeAttempt(
      account(stack, status, events).aws,
      live(status),
      "a11e",
      { url: URL, region: REGION } as never,
      set,
    );

  it("sends each new attempt under a name and a token of its own", async () => {
    expect(await attempt("CREATE_COMPLETE", [])).toBe(1);
    expect(await attempt("UPDATE_ROLLBACK_COMPLETE", putBack(tokenOf()))).toBe(2);
    expect(await attempt("UPDATE_ROLLBACK_COMPLETE", putBack(tokenOf(2)))).toBe(3);
    expect(await attempt("UPDATE_ROLLBACK_COMPLETE", [...stuck(tokenOf()), ...continued])).toBe(2);
    const names = [1, 2, 3].map((n) => bootstrapChangeIdentity("a11e", URL, REGION, set, n).name);
    expect(new Set(names).size).toBe(3);
  });

  it("refuses a rollback of a change setup did not send, and a stack that has not settled", async () => {
    expect(await attempt("UPDATE_ROLLBACK_COMPLETE", putBack("theirs"))).toBeNull();
    expect(await attempt("UPDATE_ROLLBACK_COMPLETE", [])).toBeNull();
    expect(await attempt("UPDATE_ROLLBACK_FAILED", stuck(tokenOf()))).toBeNull();
    expect(await attempt("UPDATE_IN_PROGRESS", [])).toBeNull();
  });

  it("prints the command that finishes a stuck rollback, and never a delete", async () => {
    const out = await closeBootstrap({
      aws: account(stack, "UPDATE_ROLLBACK_FAILED", stuck(tokenOf())).aws,
      gate: null,
      releaseSha256: "a".repeat(64),
      image: {} as never,
      initial: { url: URL, region: REGION } as never,
      confirm: () => Promise.reject(new Error("nothing to confirm")),
      sleep: () => Promise.resolve(),
    });
    expect(out.state).toBe("unread");
    const detail = "detail" in out ? out.detail : "";
    expect(detail).toContain(
      `aws cloudformation continue-update-rollback --stack-name ${idOf(stack)} --region ${REGION}`,
    );
    expect(detail).not.toContain("delete-stack");
  });
});
