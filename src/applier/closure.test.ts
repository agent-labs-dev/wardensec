import { readdirSync, readFileSync } from "node:fs";
import { expect, it, vi } from "vitest";
import { MAX_APPROVAL_INTENTS } from "../authority/deployment-limits.js";
import { canon } from "../authority/kernel/canon.js";
import { DEFAULT_DEADLINE_MS } from "../awslite/http.js";
import { finalDeploymentFailures } from "../gate/verified-outcome.js";
import { bootstrapCloseRecovery } from "./bootstrap-close-refusal.js";
import { closureLimit, readClosure, refusalPolicy, sealApproval } from "./closure.js";
import { outcomeAttemptKey, outcomeKey } from "./outcome.js";
import { deploymentAttempt, deploymentAttemptKey } from "./settled.js";
import { closureKey, stackSubmissionToken } from "./submission.js";
import { terminalFailureCodes } from "./terminal-closure.js";

it("requires a closure decision for every applier refusal code", () => {
  const dir = new URL("./", import.meta.url);
  const codes = new Set<string>();
  for (const file of readdirSync(dir)) {
    if (!file.endsWith(".ts") || file.endsWith(".test.ts") || file === "closure.ts") continue;
    for (const m of readFileSync(new URL(file, dir), "utf8").matchAll(/"(APPLIER_[A-Z_]+)"/g))
      codes.add(m[0].slice(1, -1));
  }
  expect(Object.keys(refusalPolicy).sort()).toEqual([...codes].sort());
  expect(Object.keys(finalDeploymentFailures).sort()).toEqual(
    Object.entries(refusalPolicy)
      .filter(([, reason]) => typeof reason === "string")
      .map(([code]) => code)
      .sort(),
  );
  for (const code of Object.keys(bootstrapCloseRecovery) as (keyof typeof bootstrapCloseRecovery)[]) {
    expect(refusalPolicy[code]).toEqual({ bootstrap: bootstrapCloseRecovery[code] });
  }
  expect(terminalFailureCodes).toEqual({
    failed: "APPLIER_CHANGE_SET_FAILED",
    "rolled-back": "APPLIER_CHANGE_SET_FAILED",
    "not-applied": "APPLIER_CHANGE_SET_FAILED",
  });
  for (const code of Object.values(terminalFailureCodes))
    expect(finalDeploymentFailures[code].code).toBe("GATE_CHANGE_SET_FAILED");
});
it("writes nothing until every sibling can be classified, then seals once", async () => {
  const approval = "a".repeat(64),
    refusing = "b".repeat(64),
    unread = "c".repeat(64),
    other = "d".repeat(64);
  const writes = new Map<string, Buffer>();
  let interrupted = true;
  const attempt = () =>
    sealApproval(
      approval,
      refusing,
      "APPLIER_STATE_CHANGED",
      [refusing, unread, other],
      undefined,
      123,
      (key) => {
        if (interrupted && key === outcomeAttemptKey(approval, unread)) throw Error("denied");
        return Promise.resolve(null);
      },
      (key, bytes) => {
        writes.set(key, bytes);
        return Promise.resolve();
      },
    );
  await expect(attempt()).rejects.toThrow("denied");
  expect(writes.size).toBe(0);
  interrupted = false;
  await attempt();
  expect([...writes.keys()]).toEqual([closureKey(approval)]);
  const bytes = writes.get(closureKey(approval));
  if (!bytes) throw Error("missing closure");
  expect(readClosure(bytes, approval)).toMatchObject({
    approval,
    refusing,
    time: 123,
    intents: { [refusing]: { state: "unsent" }, [unread]: { state: "unsent" }, [other]: { state: "unsent" } },
  });
});

it("keeps historical unknown rows readable without issuing new ones", () => {
  const approval = "a".repeat(64),
    hash = "b".repeat(64);
  const legacy = {
    v: 2,
    approval,
    refusing: hash,
    code: "APPLIER_STATE_CHANGED",
    reason: refusalPolicy.APPLIER_STATE_CHANGED,
    time: 123,
    intents: { [hash]: { state: "unknown" } },
  };
  expect(readClosure(Buffer.from(JSON.stringify(legacy)), approval)).toEqual(legacy);
});

it("cannot seal a terminal service failure without its protected operation", async () => {
  const approval = "a".repeat(64),
    hash = "b".repeat(64);
  const writes: string[] = [];
  await expect(
    sealApproval(
      approval,
      hash,
      "APPLIER_CHANGE_SET_FAILED",
      [hash],
      undefined,
      123,
      () => Promise.resolve(null),
      (key) => {
        writes.push(key);
        return Promise.resolve();
      },
    ),
  ).rejects.toThrow("terminal operation changed");
  expect(writes).toEqual([]);
});

it("seals a failed CREATE as unsent only while nothing was sent for it", async () => {
  const approval = "a".repeat(64),
    hash = "b".repeat(64);
  const writes: Buffer[] = [];
  const seal = (receipt: Buffer | null) =>
    sealApproval(
      approval,
      hash,
      "APPLIER_CHANGE_SET_FAILED",
      [hash],
      undefined,
      123,
      (key) => Promise.resolve(key === outcomeKey(approval, hash) ? receipt : null),
      (_key, bytes) => {
        writes.push(bytes);
        return Promise.resolve();
      },
      undefined,
      undefined,
      undefined,
      true,
    );
  const row = { v: 1, approval, intent: hash, slot: 1, operation: "stack", resource: "stack", template: hash } as const;
  for (const known of [
    { ...row, token: "wardensec-0123456789abcdef", result: "failed" },
    { ...row, token: null, result: "no-change" },
  ])
    await expect(seal(Buffer.from(canon(known)))).rejects.toThrow("terminal operation changed");
  expect(writes).toEqual([]);
  await seal(null);
  expect(readClosure(writes[0] ?? Buffer.alloc(0), approval)).toMatchObject({
    code: "APPLIER_CHANGE_SET_FAILED",
    intents: { [hash]: { state: "unsent" } },
  });
});

it("bounds a full closure scan even at the SDK deadline on every read", async () => {
  vi.useFakeTimers();
  vi.setSystemTime(0);
  try {
    const hashes = Array.from({ length: MAX_APPROVAL_INTENTS }, (_, i) => i.toString(16).padStart(64, "0"));
    const first = hashes[0];
    if (!first) throw Error("empty scope");
    let active = 0,
      peak = 0,
      reads = 0,
      bytes = Buffer.alloc(0);
    const latency = async () => {
      reads++;
      active++;
      peak = Math.max(peak, active);
      await new Promise((resolve) => setTimeout(resolve, DEFAULT_DEADLINE_MS));
      active--;
    };
    const job = sealApproval(
      "a".repeat(64),
      first,
      "APPLIER_STATE_CHANGED",
      hashes,
      undefined,
      Date.now(),
      async () => {
        await latency();
        return null;
      },
      (_key, value) => {
        bytes = Buffer.from(value);
        return Promise.resolve();
      },
      undefined,
      async () => {
        // Two exact legacy prefixes, each at the existing four-page bound.
        for (let page = 0; page < 8; page++) await latency();
        return false;
      },
    );
    await vi.runAllTimersAsync();
    await job;
    expect(peak).toBe(128);
    const handler = readFileSync(new URL("./handler.ts", import.meta.url), "utf8");
    expect(handler).toMatch(/httpsTransport\(\{ maxSockets: closureConcurrency \}\)/);
    expect(handler).toMatch(/s3Client\(\{[^}]*transport: applierS3Transport/s);
    expect(reads).toBe(13 * MAX_APPROVAL_INTENTS);
    expect(Date.now()).toBe(520_000);
    const snapshot = readClosure(bytes, "a".repeat(64));
    if (snapshot === "legacy") throw Error("missing table");
    expect(Object.keys(snapshot.intents)).toHaveLength(MAX_APPROVAL_INTENTS);
    for (const hash of hashes)
      snapshot.intents[hash] = {
        state: "attempted",
        slot: 2 ** 30,
        token: "wd-applier-" + "b".repeat(40),
        template: "c".repeat(64),
      };
    expect(Buffer.byteLength(JSON.stringify(snapshot))).toBeLessThan(closureLimit);
  } finally {
    vi.useRealTimers();
  }
});

it("ignores only a canonically bound foreign intent mirror when closing", async () => {
  const approval = "a".repeat(64),
    intent = "b".repeat(64),
    other = "c".repeat(64);
  const mirror = (token: string) =>
    deploymentAttempt("arn:aws:cloudformation:eu-west-1:123456789012:stack/hub/id", token, other);
  const put = vi.fn(() => Promise.resolve());
  const run = (bytes: Buffer) =>
    sealApproval(
      approval,
      intent,
      "APPLIER_STATE_CHANGED",
      [intent],
      undefined,
      123,
      async (key) => (key === deploymentAttemptKey(intent) ? bytes : null),
      put,
    );
  for (const bytes of [Buffer.from("unread"), mirror("unbound"), mirror(stackSubmissionToken(approval, intent))])
    await expect(run(bytes)).rejects.toThrow("prior submission");
  expect(put).not.toHaveBeenCalled();
  await run(mirror(stackSubmissionToken(other, intent)));
  expect(put).toHaveBeenCalledOnce();
});
