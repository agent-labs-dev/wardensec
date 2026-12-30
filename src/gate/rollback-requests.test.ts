import { expect, it } from "vitest";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { RollbackNotContinued } from "./failure.js";
import type { JournalRecord } from "./journal.js";
import { claimRollbackRequest, continueRefusedAdoption, requireContinued } from "./rollback-requests.js";

const MIN = 60_000;
/** Ten minutes before a full clock hour. */
const START = Date.UTC(2026, 9, 5, 12, 50);
const stackId = (name: string) => `arn:aws:cloudformation:us-east-1:111122223333:stack/${name}/0001`;

function store() {
  const objects = new Map<string, Uint8Array>();
  return {
    objects,
    get: async (key: string) => objects.get(key) ?? null,
    putIfAbsent: (key: string, bytes: Uint8Array) => {
      if (objects.has(key)) return Promise.resolve("exists" as const);
      objects.set(key, bytes);
      return Promise.resolve("put" as const);
    },
  };
}

it("gives one request in 60 minutes for each stack, also across a full clock hour", async () => {
  const s = store();
  const hub = stackId("wardensec-hub");
  const granted: number[] = [];
  for (let minute = 0; minute <= 180; minute += 5)
    if (await claimRollbackRequest(s, hub, START + minute * MIN)) granted.push(minute);
  expect(granted).toEqual([0, 60, 120, 180]);
  expect(await claimRollbackRequest(s, stackId("wardensec-gate"), START + 5 * MIN)).toBe(true);
});

it("refuses while the record of the hour before cannot be judged", async () => {
  const s = store();
  const hub = stackId("wardensec-hub");
  expect(await claimRollbackRequest(s, hub, START)).toBe(true);
  for (const key of s.objects.keys()) s.objects.set(key, Buffer.from('{"token":"unread"}'));
  expect(await claimRollbackRequest(s, hub, START + 60 * MIN)).toBe(false);
});

/** The gate's bucket when S3 takes no write. */
const readOnly = () => ({ ...store(), putIfAbsent: () => Promise.reject(new Error("SlowDown")) });

it("tells a request that could not be recorded from one that was made before", async () => {
  await expect(claimRollbackRequest(readOnly(), stackId("wardensec-hub"), START)).rejects.toMatchObject({
    code: "GATE_ATTEMPT_UNRECORDED",
  });
  const s = store();
  expect(await claimRollbackRequest(s, stackId("wardensec-hub"), START)).toBe(true);
  expect(await claimRollbackRequest(s, stackId("wardensec-hub"), START)).toBe(false);
});

it.each([
  ["no answer", null, "APPLIER_UNAVAILABLE"],
  ["a throttled call", '{"ok":false,"code":"APPLIER_THROTTLED"}', "APPLIER_THROTTLED"],
  ["a refusal", '{"ok":false,"code":"APPLIER_ROLLBACK_UNPROVEN"}', "APPLIER_ROLLBACK_UNPROVEN"],
  ["a code from elsewhere", '{"ok":false,"code":"arn:aws:iam::111122223333:role/x"}', "APPLIER_REPLY_UNREAD"],
  ["no JSON", "Internal error", "APPLIER_REPLY_UNREAD"],
  ["null", "null", "APPLIER_REPLY_UNREAD"],
])("names %s of the applier by a fixed code", (_what, reply, code) => {
  let thrown: unknown;
  try {
    requireContinued(reply);
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(RollbackNotContinued);
  expect(thrown).toMatchObject({ code });
});

it("takes only the applier's exact word that the rollback continues", () => {
  expect(() => requireContinued('{"ok":true}')).not.toThrow();
  expect(() => requireContinued('{"ok":true,"code":"APPLIER_BUSY"}')).toThrow("APPLIER_BUSY");
});

const intents = Array.from(
  { length: 20 },
  (_, i): DeploymentIntent => ({
    v: 2,
    account: "111122223333",
    region: "us-east-1",
    install_id: "abcd2345",
    target: { kind: "stack", name: `wardensec-defend-cluster-c${i}` },
    release_sha256: "a".repeat(64),
    template_sha256: "b".repeat(64),
    parameters: {},
    code: {},
    before_sha256: "c".repeat(64),
    nonce: "d".repeat(64),
  }),
);
const refusal = (over: Partial<JournalRecord>) =>
  ({ record_sha256: "e".repeat(64), outcome: "refused", ...over }) as JournalRecord;

/** The names of the stacks that `passes` passes of the install service read, five minutes apart. */
async function read(refused: JournalRecord, passes: number, timeLeftMs = () => 600_000) {
  const s = store();
  const names: string[][] = [];
  let open = 0;
  let most = 0;
  for (let pass = 0; pass < passes; pass++) {
    const seen: string[] = [];
    names.push(seen);
    await continueRefusedAdoption(
      {
        store: s,
        now: () => Date.UTC(2026, 9, 5, 12) + pass * 5 * MIN,
        timeLeftMs,
        async continueRollback(intent) {
          most = Math.max(most, ++open);
          await Promise.resolve();
          seen.push(intent.target.name);
          open--;
        },
        notRead: (error) => {
          throw error;
        },
      },
      refused,
      intents,
    );
  }
  return { names, most };
}

it("reads only the stack that the refusal names", async () => {
  const failed = intents[7] as DeploymentIntent;
  const refused = refusal({
    refusal: "GATE_CHANGE_SET_FAILED",
    authority: "applier",
    proving_intent: deploymentIntentSha256(failed),
  });
  const { names } = await read(refused, 3);
  expect(names).toEqual([[failed.target.name], [failed.target.name], [failed.target.name]]);
});

it("reads all stacks once an hour when the refusal names no failed update, a few at a time", async () => {
  const { names, most } = await read(refusal({ refusal: "GATE_PLAN_STALE", authority: "gate" }), 13);
  expect(names.map(({ length }) => length)).toEqual([20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20]);
  expect(most).toBeGreaterThan(1);
  expect(most).toBeLessThanOrEqual(8);
});

it("stops the reads when little time is left", async () => {
  let left = 100_000;
  const { names } = await read(refusal({ refusal: "GATE_PLAN_STALE", authority: "gate" }), 1, () => {
    left -= 25_000;
    return left;
  });
  expect(names[0]).toHaveLength(8);
});

it("reports an hourly read that could not be recorded, reads nothing, and does not stop the pass", async () => {
  const errors: unknown[] = [];
  const read: string[] = [];
  await continueRefusedAdoption(
    {
      store: readOnly(),
      now: () => START,
      timeLeftMs: () => 600_000,
      continueRollback: async (intent) => void read.push(intent.target.name),
      notRead: (error) => void errors.push(error),
    },
    refusal({ refusal: "GATE_PLAN_STALE", authority: "gate" }),
    intents,
  );
  expect(errors).toMatchObject([{ code: "GATE_ATTEMPT_UNRECORDED" }]);
  expect(read).toEqual([]);
});
