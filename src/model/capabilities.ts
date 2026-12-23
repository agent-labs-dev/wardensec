import canonicalize from "canonicalize";
import { z } from "zod";
import {
  AccountId,
  addIssue,
  InstanceId,
  type Sha256Hex,
  Sha256Hex as Sha256HexSchema,
  sha256Hex,
} from "./primitives.js";

// What Warden may read, write, dial and receive (D14, invariant I7).

const line = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .regex(/^[^\p{Cc}\p{Cf}]+$/u, "one line, no control characters");

export const GateInventoryGrants = z.array(
  z.strictObject({ action: line(128), resources: z.array(line(512)).min(1), role: line(128).optional() }),
);

export const CapabilityAwsRole = z.strictObject({
  role: line(128),
  // "hub" for the hub account's own role, or the accounts a spoke role is deployed to.
  accounts: z.union([z.literal("hub"), z.array(AccountId).max(1000)]).optional(),
  managed: z.array(line(128)).max(20).optional(),
  inline_sha256: Sha256HexSchema.optional(),
  actions: z
    .array(z.string().regex(/^[a-z0-9-]+:[A-Za-z0-9*]+$/, "expected an IAM action"))
    .max(500)
    .optional(),
  // A role that exists only for a while, e.g. "finish-setup".
  until: line(64).optional(),
});
export type CapabilityAwsRole = z.infer<typeof CapabilityAwsRole>;

// A Kubernetes identity's grant: short rule lines ("jobs get,list"), or the API groups it reads with the resources it
// never reads.
export const CapabilityKubernetesGrant = z.union([
  z.array(line(200)).max(100),
  z.strictObject({ groups: z.array(line(200)).max(200), never: z.array(line(64)).max(100) }),
]);
export type CapabilityKubernetesGrant = z.infer<typeof CapabilityKubernetesGrant>;

export const CapabilityWrite = z.strictObject({ who: line(64), where: line(512) });
export type CapabilityWrite = z.infer<typeof CapabilityWrite>;

export const CapabilityDial = z.strictObject({
  scanner_proxy: z.array(line(253)).max(2000),
  sink: z.array(line(253)).max(100),
  console_proxy: z.array(line(253)).max(100),
  install_responder: z.array(line(253)).max(100),
});
export type CapabilityDial = z.infer<typeof CapabilityDial>;

export const CapabilityReceive = z.strictObject({
  host: line(253),
  path: line(256).optional(),
  auth: line(64),
  to: line(256),
  until: line(64).optional(),
});
export type CapabilityReceive = z.infer<typeof CapabilityReceive>;

export const CapabilitySecret = z.strictObject({
  name: line(512),
  keys: z.array(line(128)).max(50),
  readers: z.array(line(128)).max(50),
});
export type CapabilitySecret = z.infer<typeof CapabilitySecret>;

// What one act of an install does, in the words the operator reads before they press Create (installer-v3 U2).
export const CapabilityPlanLine = z.strictObject({
  type: line(128),
  // The kind of that type where the kind is what changes the bill or the blast radius ("Interface", "Gateway").
  kind: line(64).optional(),
  count: z.number().int().min(0).max(1000),
  note: line(1000),
});
export type CapabilityPlanLine = z.infer<typeof CapabilityPlanLine>;

export const CapabilityPlanCost = z
  .strictObject({
    line: line(200),
    unit: line(200),
    charge: z.enum(["fixed", "usage", "none"]).optional(),
    unit_usd: z.number().min(0).max(1_000_000).optional(),
    count: z.number().int().min(0).max(100_000),
    monthly_usd: z.number().min(0).max(10_000_000).optional(),
    // Whether the count is the template's own count of that resource, or a number somebody typed.
    derived: z.boolean(),
    note: line(2000).optional(),
  })
  .refine((c) =>
    c.charge === undefined
      ? c.unit_usd !== undefined && c.monthly_usd !== undefined
      : c.unit_usd === undefined && c.monthly_usd === undefined,
  );
export type CapabilityPlanCost = z.infer<typeof CapabilityPlanCost>;

export const CapabilityPlanFailure = z.strictObject({
  when: line(300),
  leaves: z.array(line(300)).max(20),
  recovery: line(2000),
});
export type CapabilityPlanFailure = z.infer<typeof CapabilityPlanFailure>;

// A protection that refuses a resource's own delete, with the read that prints the id and the command that clears it.
export const CapabilityPlanBlocker = z.strictObject({
  resource: line(128),
  type: line(128),
  why: line(500),
  at_create: z.boolean(),
  once_finished: z.boolean(),
  retained: z.boolean(),
  fills: line(64),
  find: z.array(line(400)).max(20),
  command: z.array(line(400)).min(1).max(20),
  note: line(2000).optional(),
});
export type CapabilityPlanBlocker = z.infer<typeof CapabilityPlanBlocker>;

export const REGION_PRICE_RULE = "Priced from the schedule for your Region.";

export const CapabilityPlan = z
  .strictObject({
    template: line(64),
    template_sha256: Sha256HexSchema,
    creates: z.array(CapabilityPlanLine).max(100),
    modifies: z.array(CapabilityPlanLine).max(100),
    retains: z.array(CapabilityPlanLine).max(100),
    actions: z.array(z.string().regex(/^[a-z0-9-]+:[A-Za-z0-9*]+$/, "expected an IAM action")).max(500),
    cost: z.array(CapabilityPlanCost).max(50),
    price_basis: z.literal(REGION_PRICE_RULE).optional(),
    monthly_usd: z.number().min(0).max(10_000_000).optional(),
    irreversible: z.array(line(2000)).max(20),
    failure: z.array(CapabilityPlanFailure).max(20),
    blockers: z.array(CapabilityPlanBlocker).max(20),
    // Generated from the complement of everything above, never authored (tools/plan.ts WILL_NOT_BANK).
    will_not: z.array(line(300)).max(50),
  })
  .refine((p) =>
    p.price_basis === undefined
      ? p.monthly_usd !== undefined && p.cost.every((c) => c.charge === undefined)
      : p.monthly_usd === undefined && p.cost.every((c) => c.charge !== undefined),
  );
export type CapabilityPlan = z.infer<typeof CapabilityPlan>;

const bodyShape = {
  v: z.literal(1),
  release: line(64),
  instance: InstanceId,
  read: z.strictObject({
    gate_inventory: GateInventoryGrants.optional(),
    aws_roles: z.array(CapabilityAwsRole).max(100),
    kubernetes: z.record(line(128), CapabilityKubernetesGrant),
    // The AWS reads the vulnerability collectors make through the read roles' managed policies
    // (tools/capabilities/scanner.ts SCANNER_READS): a role row names its managed policies only, so a new read changes
    // this list and the hash. Optional so a manifest from before them still reads.
    aws_actions: z
      .array(z.string().regex(/^[a-z0-9-]+:[A-Za-z0-9]+$/, "expected an exact IAM action"))
      .max(500)
      .optional(),
  }),
  write: z.array(CapabilityWrite).max(100),
  dial: CapabilityDial,
  receive: z.array(CapabilityReceive).max(50),
  secrets: z.array(CapabilitySecret).max(50),
  // Optional so a manifest published before plans existed still reads: tools/__fixtures__/capabilities.origin-main.json
  // is exactly that, and the diff a reviewer reads has to be able to load both sides.
  plan: z.array(CapabilityPlan).max(20).optional(),
};

// The manifest before its hash is taken.
export const CapabilityManifestBody = z.strictObject(bodyShape);
export type CapabilityManifestBody = z.infer<typeof CapabilityManifestBody>;

export function capabilitiesSha256(manifest: CapabilityManifestBody | CapabilityManifest): Sha256Hex {
  const body = Object.fromEntries(Object.entries(manifest).filter(([key]) => key !== "sha256"));
  const text = canonicalize(body);
  if (text === undefined) throw new Error("the capability manifest has no canonical JSON form");
  return sha256Hex(text);
}

// capabilities.json as released: the hash must be the hash of everything else in the file.
export const CapabilityManifest = z.strictObject({ ...bodyShape, sha256: Sha256HexSchema }).check((ctx) => {
  if (capabilitiesSha256(ctx.value) !== ctx.value.sha256) {
    addIssue(ctx, ["sha256"], "sha256 is not the RFC 8785 hash of this manifest without its sha256 field");
  }
});
export type CapabilityManifest = z.infer<typeof CapabilityManifest>;
