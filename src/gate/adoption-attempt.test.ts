import { expect, it, vi } from "vitest";
import { stageAccess, world } from "./__fixtures__/adopt-world.js";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import { type Driven, driveRelease, type HeadKubeDeps } from "./adopt.js";
import { adoptionAttempt } from "./adoption-attempt.js";
import { appliedKey, readKubeBirths } from "./kube/apply.js";
import { attemptKey } from "./record-refusal.js";

it.each([
  "before dispatch",
  "lost reply",
  "earlier receipt",
  "wrong plan",
  "API timeout",
  "result write",
  "refused",
] as const)("requires ownership before settling a union (%s)", async (failure) => {
  const w = await world();
  const sha = w.releases.next.sha;
  const record = "a".repeat(64);
  const step = `union-${sha}`;
  const result = `${attemptKey(record, `${step}-0`)}.result`;
  await stageAccess(w, sha, "setup");
  let interrupted = true;
  const sent: string[] = [];
  const head = {
    ...w.deps.head,
    async invoke(payload: string) {
      const { op, kube_plan_sha256 } = JSON.parse(payload);
      sent.push(op);
      if (op === "ownership" && interrupted) {
        if (failure === "result write") {
          w.bucket.failOnce.add(result);
          return w.deps.head.invoke(payload);
        }
        if (failure === "API timeout") {
          vi.spyOn(w.cluster, "handoff").mockRejectedValueOnce(new Error("timeout"));
          return w.deps.head.invoke(payload);
        }
        if (failure === "lost reply") await w.deps.head.invoke(payload);
        if (failure === "wrong plan") return JSON.stringify({ op, ok: true, kube_plan_sha256: record });
        if (failure === "refused")
          return JSON.stringify({
            op,
            ok: false,
            kube_plan_sha256,
            refusal: { code: "GATE_KUBE_REFUSED", detail: "The object changed." },
          });
        throw new Error("interrupted");
      }
      return w.deps.head.invoke(payload);
    },
  };
  const run = () =>
    adoptionAttempt(head, record, step, (port) => driveRelease({ ...w.deps, head: port }, sha, "setup"));
  const first = await run();
  const token = first.kube_plan_sha256;
  if (!token) throw new Error("Missing union attempt");
  expect((await readKubeBirths(w.bucket, token))?.births?.length).toBeGreaterThan(0);
  if (failure === "result write") {
    expect(sent.at(-1)).toBe("settle");
    expect(first).toMatchObject({ ok: false, code: "GATE_ATTEMPT_UNRECORDED" });
  } else {
    expect(sent).not.toContain("settle");
    expect(await w.bucket.get(appliedKey(token))).toBeNull();
  }
  if (failure !== "earlier receipt") expect(await w.bucket.get(result)).toBeNull();
  else await w.bucket.putIfAbsent(result, Buffer.from("union"));
  if (failure === "refused") {
    expect(first).toMatchObject({ ok: false, code: "GATE_KUBE_REFUSED" });
    return;
  }
  if (failure !== "result write")
    expect(first).toMatchObject({
      ok: false,
      code: failure === "API timeout" ? "GATE_KUBE_ROLLOUT_PENDING" : "GATE_EXECUTE_PENDING",
    });
  interrupted = false;
  sent.length = 0;
  expect(await run()).toEqual({ ok: true, kube_plan_sha256: token });
  expect(sent).toEqual(["ownership", "settle"]);
  expect(await w.bucket.get(appliedKey(token))).not.toBeNull();
  expect(Buffer.from((await w.bucket.get(result)) ?? []).toString()).toBe("union");
});

it("holds an unanswered workload apply even when a new plan hashes differently", async () => {
  let calls = 0;
  let token = "1".repeat(64);
  const step = "union-next";
  const record = "a".repeat(64);
  const store = new MemoryGateStore(() => 0);
  const head: HeadKubeDeps = {
    store,
    invoke: () => {
      calls++;
      return Promise.reject(new Error("apply reply lost"));
    },
  };
  const run = async (port: HeadKubeDeps): Promise<Driven> => {
    await port.invoke(JSON.stringify({ op: "apply", phase: "union", kube_plan_sha256: token })).catch(() => null);
    return { ok: false, code: "GATE_EXECUTE_PENDING", detail: "unanswered", kube_plan_sha256: token };
  };
  const expected = { ok: false, code: "GATE_ATTEMPT_UNKNOWN", kube_plan_sha256: token };
  expect(await adoptionAttempt(head, record, step, run)).toMatchObject(expected);
  token = "2".repeat(64);
  expect(await adoptionAttempt(head, record, step, run)).toMatchObject(expected);
  expect(calls).toBe(1);
  await adoptionAttempt(head, "b".repeat(64), step, run);
  expect(calls).toBe(2);
});
