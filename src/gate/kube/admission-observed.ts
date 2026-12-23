import type { KubeRef } from "../../install/kube/address.js";
import type { DryRunOutcome, KubeClient, KubeObject } from "../../install/kube/client.js";
import { SETTLE_WAIT_MS } from "../../install/kube/controllers.js";

// Admission enforces a ValidatingAdmissionPolicy from the API server's own cache, which sees the administrator's update
// some time after it is stored. The API server reports nothing that proves the cache has it: a policy's status is
// written by the controller manager's type checker (and is empty where none runs), and a binding has no status. So the
// proof is admission's answer to the exact request. While that answer is exactly the namespace policy's generation
// denial and the stored policy already names every generation the request selects, the request is asked again once a
// second, within one deadline for the whole invocation. Nothing is written while it waits.

export const NAMESPACE_POLICY = "wardensec-namespace";
const GENERATION_DENIAL = "Select only the administrator-approved generations and console target.";
/** The minute the hands already allow a cluster controller to observe a change (controllers.ts). */
export const ADMISSION_OBSERVE_MS = SETTLE_WAIT_MS;
const POLL_MS = 1_000;
const POLICY: KubeRef = {
  apiVersion: "admissionregistration.k8s.io/v1",
  kind: "ValidatingAdmissionPolicy",
  namespace: null,
  name: NAMESPACE_POLICY,
};
const SELECTION_KEYS = [
  "wardensec.ai/current-generation",
  "wardensec.ai/leaving-generation",
  "wardensec.ai/scanner-generation",
];
const GENERATION = /^[0-9a-f]{64}$/;

export interface AdmissionClock {
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

export const systemClock: AdmissionClock = {
  now: () => Date.now(),
  sleep: (ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
};

/** The deadline every admission wait of one invocation shares. */
export const admissionDeadline = (clock: AdmissionClock): number => clock.now() + ADMISSION_OBSERVE_MS;

/** The namespace policy's generation denial, recognised from the Status reason and its cause, never its message. */
export function generationDenial(answer: DryRunOutcome): boolean {
  return (
    !answer.ok &&
    answer.why === "refused" &&
    answer.status === 403 &&
    answer.reason === "Forbidden" &&
    answer.admission?.policy === NAMESPACE_POLICY &&
    answer.admission.binding === NAMESPACE_POLICY &&
    (answer.admission.message === GENERATION_DENIAL ||
      answer.admission.message.startsWith(`${GENERATION_DENIAL} Request for `))
  );
}

/** The release generations a namespace selection names. */
export function selectedGenerations(namespace: KubeObject): string[] {
  const meta = namespace.metadata as { annotations?: Record<string, unknown> } | undefined;
  const values = SELECTION_KEYS.map((key) => meta?.annotations?.[key]);
  return [...new Set(values.filter((v): v is string => typeof v === "string" && GENERATION.test(v)))];
}

function namesAll(policy: KubeObject | null, generations: readonly string[]): boolean {
  const validations = JSON.stringify((policy?.spec as { validations?: unknown } | undefined)?.validations ?? null);
  return generations.length > 0 && generations.every((g) => validations.includes(g));
}

export type Observed = { readonly answer: DryRunOutcome } | { readonly unobserved: string };

/**
 * Asks `ask` (a dry run of the namespace selection) again while admission gives the generation denial, the
 * stored policy names every selected generation and the deadline holds. Any other answer is returned at once.
 */
export async function observedSelection(
  client: Pick<KubeClient, "get">,
  clock: AdmissionClock,
  deadline: number,
  generations: readonly string[],
  ask: () => Promise<DryRunOutcome>,
): Promise<Observed> {
  let answer = await ask();
  if (!generationDenial(answer) || !namesAll(await client.get(POLICY), generations)) return { answer };
  while (clock.now() + POLL_MS <= deadline) {
    await clock.sleep(POLL_MS);
    answer = await ask();
    if (!generationDenial(answer)) return { answer };
  }
  const policy = await client.get(POLICY);
  const meta = policy?.metadata as { generation?: unknown } | undefined;
  const status = policy?.status as { observedGeneration?: unknown } | undefined;
  const seen = typeof status?.observedGeneration === "number" ? String(status.observedGeneration) : "none";
  return {
    unobserved:
      `Namespace admission has not observed ValidatingAdmissionPolicy ${NAMESPACE_POLICY} generation ` +
      `${typeof meta?.generation === "number" ? meta.generation : "unread"} with binding ${NAMESPACE_POLICY} within ` +
      `${ADMISSION_OBSERVE_MS / 1000} seconds: it still refuses release generation ` +
      `${generations.map((g) => g.slice(0, 16)).join(" and ")}, and the policy reports observed generation ${seen}. ` +
      "Nothing was written. Run warden setup go again.",
  };
}
