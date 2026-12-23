import { z } from "zod";

// blast/sweep.json, the daily uniform simulator sweep's cache (src/intel/blast.ts SweepCache) and when the sweep last
// ran.

const Gap = z.enum([
  "resource_policies_not_evaluated",
  "cross_account_jewels",
  "too_many_jewels",
  "too_many_principals",
  "principal_not_simulable",
  "simulator_unavailable",
  "not_in_sweep_yet",
  "missing_context",
]);

export const SweepEntry = z.strictObject({
  principal_arn: z.string().max(2048),
  at: z.string().max(40),
  ok: z.boolean(),
  sim_ref: z
    .string()
    .regex(/^sim\/[0-9a-f]{16}$/)
    .nullable(),
  pairs: z
    .array(
      z.strictObject({
        action: z.string().max(128),
        resource: z.string().max(2048),
        decision: z.enum(["allowed", "possible"]),
      }),
    )
    .max(400),
  checked: z.array(z.string().max(2048)).max(400),
  gaps: z.array(Gap).max(8),
});

export const SweepState = z.strictObject({
  v: z.literal(1),
  last_sweep_at: z.string().max(40).nullable(),
  entries: z.array(SweepEntry).max(2_000),
});
export type SweepState = z.infer<typeof SweepState>;
