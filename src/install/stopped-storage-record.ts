import { z } from "zod";

export const LockedStorage = z
  .object({
    authority: z.string(),
    state: z.string().optional(),
    ledger: z.object({ alias: z.string(), key: z.string() }).optional(),
  })
  .strict();
export type LockedStorage = z.infer<typeof LockedStorage>;
