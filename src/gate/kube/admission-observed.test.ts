import { describe, expect, it } from "vitest";
import type { DryRunOutcome, KubeObject } from "../../install/kube/client.js";
import {
  ADMISSION_OBSERVE_MS,
  admissionDeadline,
  generationDenial,
  observedSelection,
  selectedGenerations,
} from "./admission-observed.js";

const TARGET = "2".repeat(64);
const PREVIOUS = "1".repeat(64);
const MESSAGE = "Select only the administrator-approved generations and console target.";
const denied = (over: Partial<{ policy: string; binding: string; message: string; reason: string }> = {}) =>
  ({
    ok: false,
    why: "refused",
    status: 403,
    reason: over.reason ?? "Forbidden",
    fenced: `namespaces "wardensec" is forbidden: ValidatingAdmissionPolicy 'wardensec-namespace' with binding 'wardensec-namespace' denied request: ${MESSAGE}`,
    admission: {
      policy: over.policy ?? "wardensec-namespace",
      binding: over.binding ?? "wardensec-namespace",
      message: over.message ?? MESSAGE,
    },
  }) as DryRunOutcome;
const admitted = { ok: true, object: { apiVersion: "v1", kind: "Namespace", metadata: {} } } as DryRunOutcome;
const policy = (generations: string[], status: object = {}): KubeObject => ({
  apiVersion: "admissionregistration.k8s.io/v1",
  kind: "ValidatingAdmissionPolicy",
  metadata: { name: "wardensec-namespace", generation: 4 },
  spec: { validations: [{ expression: `[${JSON.stringify(generations)}].all(g, true)` }] },
  status,
});
const selection: KubeObject = {
  apiVersion: "v1",
  kind: "Namespace",
  metadata: {
    name: "wardensec",
    annotations: {
      "wardensec.ai/current-generation": TARGET,
      "wardensec.ai/scanner-generation": "closed",
      "wardensec.ai/leaving-generation": PREVIOUS,
      "wardensec.ai/console-target-arn": "",
    },
  },
};

function world(answers: DryRunOutcome[], stored: KubeObject | null) {
  let now = 1_000;
  const asked: number[] = [];
  const clock = {
    now: () => now,
    sleep: (ms: number) => {
      now += ms;
      return Promise.resolve();
    },
  };
  const ask = () => {
    asked.push(now);
    return Promise.resolve(answers.length > 1 ? (answers.shift() as DryRunOutcome) : (answers[0] as DryRunOutcome));
  };
  return { clock, ask, asked, client: { get: () => Promise.resolve(stored) } };
}

describe("namespace admission observation", () => {
  it("recognises only the namespace policy's own generation denial, from the Status cause", () => {
    expect(generationDenial(denied())).toBe(true);
    expect(generationDenial(denied({ message: `${MESSAGE} Request for Namespace wardensec by wardensec-gate.` }))).toBe(
      true,
    );
    for (const other of [
      denied({ policy: "wardensec-guard" }),
      denied({ binding: "wardensec-guard" }),
      denied({ message: "Warden may change only this namespace's approved release selection." }),
      denied({ message: `${MESSAGE} Unexpected suffix.` }),
      denied({ reason: "Invalid" }),
    ])
      expect(generationDenial(other)).toBe(false);
    // The same words with no structured cause (RBAC, a webhook, a proxy) are not this denial.
    const { admission: _, ...textOnly } = denied() as Extract<DryRunOutcome, { ok: false }>;
    expect(generationDenial(textOnly as DryRunOutcome)).toBe(false);
  });

  it("names the release generations of a selection, not 'closed' or the console target", () => {
    expect(selectedGenerations(selection)).toEqual([TARGET, PREVIOUS]);
  });

  it("asks again once a second until admission observes the stored policy, past the old ten seconds", async () => {
    const w = world([...Array.from({ length: 25 }, () => denied()), admitted], policy([TARGET, PREVIOUS]));
    const r = await observedSelection(w.client, w.clock, admissionDeadline(w.clock), [TARGET, PREVIOUS], w.ask);
    expect(r).toEqual({ answer: admitted });
    expect(w.asked).toHaveLength(26);
    expect(w.asked.at(-1)).toBe(1_000 + 25_000);
  });

  it("refuses on exhaustion, naming the policy generation, the selection and the observed generation", async () => {
    const w = world([denied()], policy([TARGET, PREVIOUS], { observedGeneration: 3 }));
    const r = await observedSelection(w.client, w.clock, admissionDeadline(w.clock), [TARGET, PREVIOUS], w.ask);
    expect(r).toEqual({
      unobserved: `Namespace admission has not observed ValidatingAdmissionPolicy wardensec-namespace generation 4 with binding wardensec-namespace within 60 seconds: it still refuses release generation ${"2".repeat(16)} and ${"1".repeat(16)}, and the policy reports observed generation 3. Nothing was written. Run warden setup go again.`,
    });
    expect(w.asked).toHaveLength(ADMISSION_OBSERVE_MS / 1000 + 1);
    expect(w.asked.at(-1)).toBeLessThanOrEqual(1_000 + ADMISSION_OBSERVE_MS);
  });

  it("shares one deadline: a later wait in the same invocation gets only what is left", async () => {
    const w = world([denied()], policy([TARGET, PREVIOUS]));
    const deadline = admissionDeadline(w.clock);
    await w.clock.sleep(ADMISSION_OBSERVE_MS - 3_000);
    const r = await observedSelection(w.client, w.clock, deadline, [TARGET, PREVIOUS], w.ask);
    expect("unobserved" in r && r.unobserved).toContain("observed generation none");
    expect(w.asked).toHaveLength(4);
  });

  it.each([
    ["another policy's denial", [denied({ policy: "wardensec-guard" })], policy([TARGET, PREVIOUS])],
    ["a stored policy that does not name the selection", [denied()], policy([PREVIOUS])],
    ["no stored policy", [denied()], null],
  ] as const)("does not wait on %s", async (_, answers, stored) => {
    const w = world([...answers], stored);
    const r = await observedSelection(w.client, w.clock, admissionDeadline(w.clock), [TARGET, PREVIOUS], w.ask);
    expect(r).toEqual({ answer: answers[0] });
    expect(w.asked).toHaveLength(1);
  });
});
