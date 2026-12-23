import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import { checkRun } from "./names.js";
import {
  ATTACKER_RETENTIONS,
  ATTACKER_ROUTES,
  type AttackerRetention,
  type AttackerRoute,
  CHAIN_ENDS,
  type ChainEnd,
  STOP_WORD,
} from "./statement.js";

// The chain record an executor writes beside its call log: how each chain ended. A free chain whose model declined or
// failed was not tested, and nothing else says so, because a declined chain looks to CloudTrail exactly like a chain
// that found nothing. The model's own words are attacker-written and are never in it.

export type { AttackerRetention, AttackerRoute, ChainEnd };

/**
 * What the attacker model's provider keeps of a call, from the model's row in models.lock. The lock holds no such row
 * yet (the ordinary attacker models need no retention setting), so every model it allows reads "none".
 */
export function attackerRetention(_base: string): AttackerRetention {
  return "none";
}

const Id = z.string().min(1).max(256);

export const ChainsDoc = z.strictObject({
  kind: z.literal("proof_chains"),
  v: z.literal(1),
  run: z.string().min(1),
  foothold: z.enum(["F1", "F2", "F3", "F4"]),
  /** Where the model was called from, and by what route; null when no chain of this foothold is free play. */
  region: z
    .string()
    .regex(/^[a-z]{2}(-gov)?-[a-z]+-\d$/)
    .nullable(),
  route: z.enum(ATTACKER_ROUTES).nullable(),
  retention: z.enum(ATTACKER_RETENTIONS).nullable(),
  chains: z
    .array(
      z.strictObject({
        id: z.string().regex(/^[A-Z]-\d{2}[a-z]?$/),
        track: z.enum(["scripted", "free"]),
        ended: z.enum(CHAIN_ENDS),
        stop_reason: z.string().regex(STOP_WORD).nullable(),
        calls: z.number().int().min(0),
        /** The id the model was called by, and its base id; null on a scripted chain. */
        model_id: Id.nullable(),
        base_model_id: Id.nullable(),
      }),
    )
    .max(64),
});
export type ChainsDoc = z.infer<typeof ChainsDoc>;

export function readChainsDoc(run: string, key: string, text: string): ChainsDoc {
  let raw: unknown;
  try {
    raw = parseUnknown(text);
  } catch {
    throw new Error(`${key} is not JSON`);
  }
  const r = ChainsDoc.safeParse(raw);
  if (!r.success) throw new Error(`${key} is not a chain record: ${r.error.issues[0]?.message ?? "invalid"}`);
  if (r.data.run !== checkRun(run)) throw new Error(`${key} names run ${r.data.run}`);
  return r.data;
}
