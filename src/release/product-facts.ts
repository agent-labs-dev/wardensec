import { z } from "zod";
import { GateInventoryGrants } from "../model/capabilities.js";
import { Hosting } from "../setup/hosting.js";

const Words = z.record(z.string(), z.string().min(1));
const Count = z.number().int().nonnegative();

const CommandCatalogueFacts = z.strictObject({
  relocated: Words,
  launcher: z.array(
    z.strictObject({
      id: z.string(),
      usage: z.string(),
      summary: z.string(),
      forms: z.array(z.string()),
      flags: z.array(z.string()).optional(),
      group: z.string().optional(),
      help: z.array(z.string()),
    }),
  ),
  setup: z.array(
    z.strictObject({
      verb: z.string(),
      hosting: z.union([Hosting, z.literal("both")]),
      help: z.array(z.string()),
    }),
  ),
});

// Exported from the product source at the commit used for the build. Pin that commit when consuming this file.
export const ProductFactsV1 = z.strictObject({
  v: z.literal(1),
  setup: z.strictObject({
    sbom_export_when_enabled: z.string(),
    metric_filter_group_read: z.strictObject({ action: z.string(), resource: z.literal("*"), purpose: z.string() }),
  }),
  words: z.strictObject({ account: Words, cases: Words, health: Words, runs: Words }),
  hosting: z.array(z.strictObject({ id: Hosting, catalogue_acts: z.array(z.string()) })),
  embedded_node_default: z
    .strictObject({ instance_type: z.string().min(1), count: z.number().int().positive() })
    .optional(),
  capabilities: z.strictObject({
    kubernetes_fallback: z.strictObject({ min: z.string(), max: z.string() }),
    registered_rules: Count,
    gate_inventory: GateInventoryGrants.optional(),
  }),
  licence: z.strictObject({
    states: z.array(z.string()),
    commands: z.array(z.string()),
    max_term_days: Count,
    expiring_days: Count,
    renewal_grace_hours: Count,
  }),
  commands: z.strictObject({
    authority: z.array(z.string()),
    catalogue: CommandCatalogueFacts.optional(),
    exit_codes: z.array(z.strictObject({ code: Count, meaning: z.string().min(1) })),
  }),
});

export type ProductFactsV1 = z.infer<typeof ProductFactsV1>;
