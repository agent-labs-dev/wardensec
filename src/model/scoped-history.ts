import { z } from "zod";
import { BehavioralAggregates } from "./aggregates.js";

export const ScopedHistory = z.record(z.string().regex(/^[0-9]{12}\|[a-z]{2}(-[a-z]+)+-[0-9]$/), BehavioralAggregates);
export type ScopedHistory = z.infer<typeof ScopedHistory>;
