import { expect, it } from "vitest";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import { journalKey } from "./lease.js";
import {
  claimRecordExecution,
  observationAttempt,
  observationPending,
  readRecordExecution,
  recordDecision,
} from "./record-refusal.js";

const sha = "a".repeat(64);
const stack = "wardensec-edge";
const execution = {
  plan: "b".repeat(64),
  token: "wardensec-0123456789abcdef",
  stackId: `arn:aws:cloudformation:eu-west-1:111122223333:stack/${stack}/fixture`,
};

it("accepts a string nonce and rejects a JSON array that coerces to the same nonce", async () => {
  const nonce = "a".repeat(22);
  const read = (retry_nonce: unknown) =>
    recordDecision(
      {
        get: async () =>
          Buffer.from(
            JSON.stringify({
              record_sha256: sha,
              outcome: "refused",
              refusal: "GATE_PLAN_STALE",
              retry_nonce,
            }),
          ),
      },
      sha,
    );
  expect((await read(nonce))?.retry_nonce).toBe(nonce);
  await expect(read([nonce])).rejects.toThrow();
});

it.each(["matching", "different approval", "other sequence", "degraded", "incomplete"] as const)(
  "retries an unread adoption only after its own progress was recorded (%s)",
  async (kind) => {
    const store = new MemoryGateStore(() => 0);
    const finish = await observationAttempt(store, sha);
    if (typeof finish === "string") throw new Error(finish);
    await finish(null, 3);
    expect(await observationPending(store, sha)).toBe(true);
    const row = {
      v: 1,
      seq: kind === "other sequence" ? 4 : 3,
      outcome: kind === "degraded" ? "degraded" : "ran",
      records: [],
      written: {},
      adoption_progress: {
        record_sha256: kind === "different approval" ? "b".repeat(64) : sha,
        release_sha256: "c".repeat(64),
        previous_sha256: "d".repeat(64),
        rolled_back_from: null,
        phase: "watching",
        kube_plan_sha256: null,
        since_ms: 1,
        code: kind === "incomplete" ? "GATE_ATTEMPT_UNKNOWN" : "GATE_ADOPT_HEALTH_UNPROVEN",
      },
    };
    await store.putIfAbsent(journalKey(3), Buffer.from(JSON.stringify(row)));
    expect(await observationPending(store, sha)).toBe(kind !== "matching");
  },
);

it("reads only an exact execution claim for the named stack", async () => {
  const store = new MemoryGateStore(() => 0);
  await claimRecordExecution(store, sha, stack, execution);
  expect(await readRecordExecution(store, sha, stack)).toEqual(execution);
  for (const bad of [
    { ...execution, token: [execution.token] },
    { ...execution, extra: true },
    { ...execution, stackId: execution.stackId.replace(stack, "wardensec-hub") },
  ]) {
    const malformed = new MemoryGateStore(() => 0);
    await malformed.putIfAbsent(`gate/refusals/${sha}.execution.${stack}.json`, Buffer.from(JSON.stringify(bad)));
    await expect(readRecordExecution(malformed, sha, stack)).rejects.toThrow();
  }
});
