import { z } from "zod";
import type { SimDecision, Simulator } from "./simulate.js";

// Apart from simulate.ts so the live measurement does not put an aws.call site into the deployed image's closure.

const SimulateOutput = z.object({
  EvaluationResults: z.array(z.object({ EvalDecision: z.enum(["allowed", "explicitDeny", "implicitDeny"]) })).length(1),
});

export interface SimulateAws {
  call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: z.ZodType<T>): Promise<T>;
}

/** IAM's simulator through the runner's client: one call per question, one result per call. */
export function iamSimulator(aws: SimulateAws): Simulator {
  return async (input) => {
    const out = await aws.call("iam", "SimulateCustomPolicy", { ...input }, SimulateOutput);
    return (out.EvaluationResults[0] as { EvalDecision: SimDecision }).EvalDecision;
  };
}
