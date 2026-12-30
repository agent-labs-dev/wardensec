import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { markerKey, markerValue } from "./deploy-window.js";
import { serialStackRequestBytes } from "./window-context.js";
import { noSendProofApplies, type StackSendReads, savedStackSend, stackSendSettled } from "./window-no-send.js";

const REGION = "eu-central-1";
const STACK = "wardensec-hub";
const ID = `arn:aws:cloudformation:${REGION}:111122223333:stack/${STACK}/00000000-0000-4000-8000-000000000001`;
const TOKEN = "operation-one";
const hash = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");

function saved(action = "ExecuteChangeSet", over: Record<string, unknown> = {}) {
  const token = action === "CreateChangeSet" ? { ClientToken: TOKEN } : { ClientRequestToken: TOKEN };
  const request = serialStackRequestBytes(REGION, action, { StackName: ID, ChangeSetName: "change", ...token });
  const bytes = Buffer.from(
    canon({
      id: "claim",
      ref: { region: REGION, stack: STACK, token: TOKEN, exact: { stackId: ID, owner: "abcd2345" } },
      request: Buffer.from(request).toString("base64"),
      ...over,
    }),
  );
  const claim = {
    id: "claim",
    target: hash(JSON.stringify([REGION, STACK])),
    arn: hash(ID),
    request: hash(bytes),
    state: "submitting" as const,
  };
  return { bytes, claim };
}

const reads = (over: Partial<StackSendReads> = {}): StackSendReads => ({
  tokens: () => Promise.resolve([null, "another"]),
  changeSet: () => Promise.resolve({ status: "CREATE_COMPLETE", executionStatus: "AVAILABLE" }),
  ...over,
});
const at = (status: string | null) => () => Promise.resolve(status);
const sendOf = (action?: string) => {
  const { bytes, claim } = saved(action);
  const sent = savedStackSend(bytes, claim);
  if (!sent) throw new Error("the fixture request did not bind its claim");
  return sent;
};

describe("a saved stack request that never reached CloudFormation", () => {
  it("is read back only when every part binds its claim", () => {
    const { bytes, claim } = saved();
    expect(savedStackSend(bytes, claim)).toMatchObject({ action: "ExecuteChangeSet", ref: { token: TOKEN } });
    expect(savedStackSend(Buffer.concat([bytes, Buffer.from(" ")]), claim)).toBeNull();
    for (const wrong of [{ id: "other" }, { target: "b".repeat(64) }, { arn: null }])
      expect(savedStackSend(bytes, { ...claim, ...wrong })).toBeNull();
    // A request that names another token than the marker it was saved with.
    const other = serialStackRequestBytes(REGION, "ExecuteChangeSet", { StackName: ID, ClientRequestToken: "other" });
    const changed = saved("ExecuteChangeSet", { request: Buffer.from(other).toString("base64") });
    expect(savedStackSend(changed.bytes, changed.claim)).toBeNull();
  });

  it("leaves an operation without its exact marker, or a change set over earlier operations, to their own proof", () => {
    const execute = sendOf();
    const earlier = { ...execute.ref, token: "operation-zero" };
    const own = { [markerKey(execute.ref)]: markerValue(execute.ref) };
    const both = { ...own, [markerKey(earlier)]: markerValue(earlier) };
    expect(noSendProofApplies(execute, both, both)).toBe(true);
    expect(noSendProofApplies(execute, own, {})).toBe(false);
    // An earlier operation's marker went missing from the role.
    expect(noSendProofApplies(execute, both, own)).toBe(false);
    // Only the fenced recovery that journaled the proof may have removed the markers, and it removes them all at once.
    expect(noSendProofApplies(execute, both, { "wardensec:hosting": "ecs" }, true)).toBe(true);
    expect(noSendProofApplies(execute, both, own, true)).toBe(false);
    expect(noSendProofApplies(execute, {}, {}, true)).toBe(false);
    const create = sendOf("CreateChangeSet");
    expect(noSendProofApplies(create, own, {}, true)).toBe(false);
    expect(noSendProofApplies(create, {}, {})).toBe(true);
    expect(noSendProofApplies(create, own, own)).toBe(false);
  });

  it.each(["CREATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "REVIEW_IN_PROGRESS"])(
    "is proved by an available change set and no event on a stack in %s",
    async (status) => {
      expect(await stackSendSettled(reads(), at(status), sendOf())).toBe("a change set never executed");
    },
  );

  it.each([
    ["its token on any page of events", {}, reads({ tokens: () => Promise.resolve([null, "another", TOKEN]) })],
    [
      "a change set that is executing",
      {},
      reads({
        changeSet: () => Promise.resolve({ status: "CREATE_COMPLETE", executionStatus: "EXECUTE_IN_PROGRESS" }),
      }),
    ],
    ["a change set that is gone", {}, reads({ changeSet: () => Promise.resolve(null) })],
    ["a stack in progress", { status: "UPDATE_IN_PROGRESS" }, reads()],
    ["a stack that does not exist", { status: null }, reads()],
  ] as const)("is refused by %s", async (_why, over, evidence) => {
    const status = "status" in over ? over.status : "CREATE_COMPLETE";
    expect(await stackSendSettled(evidence, at(status), sendOf())).toBeNull();
  });

  it("is refused when a page of events cannot be read", async () => {
    const unread = reads({ tokens: () => Promise.reject(new Error("page two did not answer")) });
    await expect(stackSendSettled(unread, at("CREATE_COMPLETE"), sendOf())).rejects.toThrow("page two");
  });

  it("settles an update by its events alone, and a proposal by its change set", async () => {
    expect(await stackSendSettled(reads(), at("UPDATE_COMPLETE"), sendOf("UpdateStack"))).toBe("no operation");
    expect(await stackSendSettled(reads(), at("UPDATE_COMPLETE"), sendOf("CreateChangeSet"))).toBe(
      "a finished change set",
    );
    for (const [status, executionStatus, settled] of [
      ["CREATE_IN_PROGRESS", "UNAVAILABLE", null],
      ["FAILED", "UNAVAILABLE", "a finished change set"],
      ["CREATE_COMPLETE", "EXECUTE_COMPLETE", null],
    ] as const)
      expect(
        await stackSendSettled(
          reads({ changeSet: () => Promise.resolve({ status, executionStatus }) }),
          at("UPDATE_COMPLETE"),
          sendOf("CreateChangeSet"),
        ),
        status,
      ).toBe(settled);
    expect(
      await stackSendSettled(
        reads({ changeSet: () => Promise.resolve(null) }),
        at("UPDATE_COMPLETE"),
        sendOf("CreateChangeSet"),
      ),
    ).toBe("no change set");
    expect(await stackSendSettled(reads(), at("DELETE_COMPLETE"), sendOf())).toBe("a deleted stack");
  });
});
