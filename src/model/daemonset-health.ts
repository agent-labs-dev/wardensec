import { z } from "zod";

export const DAEMONSET_HEALTH_LIMIT = 12;
const Name = z
  .string()
  .max(253)
  .regex(/^[a-z0-9][a-z0-9.-]*$/);

export const DaemonSetFault = z.strictObject({
  namespace: Name.max(63),
  name: Name,
  reason: z
    .string()
    .max(64)
    .regex(/^[A-Za-z][A-Za-z0-9_-]*$/),
});
export type DaemonSetFault = z.infer<typeof DaemonSetFault>;

export const DaemonSetHealth = z.strictObject({
  at: z.iso.datetime(),
  complete: z.boolean(),
  faults: z.array(DaemonSetFault).max(DAEMONSET_HEALTH_LIMIT),
});
export type DaemonSetHealth = z.infer<typeof DaemonSetHealth>;
