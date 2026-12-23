import { z } from "zod";
import { CryptoUseSchema } from "./evidence.js";

export const ruleClass = z.enum(["target", "interim", "below-target", "flagged", "not-listed"]);
export const construction = z.enum(["pure", "hybrid", "classical"]);
export type SuiteMatch = z.infer<typeof ruleClass> | "unknown";
export type Construction = z.infer<typeof construction> | "unknown";

const names = z.strictObject({ citation: z.string(), names: z.array(z.string()).min(1) });
export const suiteSchema = z.strictObject({
  version: z.literal(1),
  rules: z.array(
    z.strictObject({
      comment: z.string(),
      class: ruleClass,
      construction,
      uses: z.array(CryptoUseSchema).min(1),
      algorithms: z.array(z.string()).min(1),
      parameters: z.array(z.string()).optional(),
      parametersByAlgorithm: z.record(z.string(), z.array(z.string())).optional(),
      profile: z.string().optional(),
      application: z.enum(["internal-hardware", "general"]).optional(),
      minimumBits: z.number().int().positive().optional(),
      maximumBits: z.number().int().positive().optional(),
      anyParameter: z.literal(true).optional(),
      otherThan: z.array(z.string()).optional(),
      parameterProfile: z.string().optional(),
      recommendedParameterFamily: z.string().optional(),
      registeredModp: z.literal(true).optional(),
      recognisedPairing: z.literal(true).optional(),
    }),
  ),
  curves: z.array(names),
  pairing: z.array(names),
  modp: z.array(z.strictObject({ id: z.number().int().positive(), bits: z.string(), citation: z.string() })),
});
