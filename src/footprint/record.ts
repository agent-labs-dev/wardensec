export const CENSUS_DEADLINE = "wardensec-census-deadline";

// The stored install inventory: its types, its shape and where it lives.

import { z } from "zod";
import { isStoredPhysicalId } from "../awslite/svc/physical-id.js";
import { DetailFailure } from "../state/optional-details.js";
import { TEMPLATE_NAMES, type TemplateName, WHY_SINCE_V010, type WhyId, whyIds } from "./why.js";

export type AwsPlace = { readonly account: string; readonly region: string };
export type ClusterPlace = { readonly cluster: string; readonly namespace: string | null };
export type Place = AwsPlace | ClusterPlace;

/** The part of the install a row belongs to: its template, the chart, or what Defend made. */
export type Part = TemplateName | "chart" | "acts" | "install";

export type Origin = `stack:${string}` | "chart" | `defend:${string}` | `install:${string}`;

/** What uninstall does with a row. */
export type UninstallFate =
  | "removed"
  | "retained_ledger"
  | "removed_when_acts_end"
  | "removed_when_unused"
  | "keeper_task";

export const isAwsPlace = (p: Place): p is AwsPlace => "account" in p;

export type RowState = "present" | "not_read" | "recorded";

export interface FootprintRow {
  readonly place: Place;
  readonly kind: string;
  readonly name: string;
  readonly id: string;
  readonly part: Part;
  readonly origin: Origin;
  readonly why: WhyId | null;
  readonly usd_month: number | null;
  readonly usd_basis: string;
  readonly uninstall: UninstallFate;
  /** present: read live; not_read: its place could not be read; recorded: in the Defend ledger, not read live. */
  readonly state: RowState;
  /** True when `name` and `id` are estate text that matched nothing: render them through the untrusted path only. */
  readonly quarantined: boolean;
}

/** An expected row that a read that answered did not find. */
export type MissingRow = Omit<FootprintRow, "id" | "state" | "quarantined">;

export interface InstallInventory {
  readonly v: 1;
  readonly install_id: string;
  readonly at: string;
  readonly release: string;
  readonly rows: readonly FootprintRow[];
  readonly ecs_egress_cidr?: string;
  readonly totals: {
    readonly pods: number;
    readonly stacks: number;
    readonly accounts: number;
    readonly regions: number;
    readonly usd_month_fixed: number;
    readonly usd_month_usage_note: string;
    readonly usd_billed_last_30d: number | null;
  };
  readonly drift: { readonly unexpected: readonly FootprintRow[]; readonly missing: readonly MissingRow[] };
  /** Certificates a failed stack operation left that CloudFormation could not delete (stranded-certificate.ts). */
  readonly inventory_listing_gap?: string;
  readonly certificate_details_unread?: z.infer<typeof DetailFailure>;
  readonly stranded_certificates?: readonly string[];
  /**
   * The places a read did not answer for: nothing there is called missing. `node_groups`: the EKS node groups
   * (`<cluster>/<name>`) EKS did not answer for, whose instances' owner is therefore unread.
   */
  readonly unread: readonly ({ readonly source: "stack" | "k8s" | "tag"; readonly stack?: string | undefined } & {
    readonly place: Place;
    readonly node_groups?: readonly string[] | undefined;
  })[];
  /** The install's AWS application, when the hub's Application resource was read. */
  readonly application: { readonly account: string; readonly region: string; readonly id: string } | null;
}

const TEMPLATE_PART: ReadonlySet<string> = new Set(TEMPLATE_NAMES);

// ---- the stored record ----

const WHY_IDS: ReadonlySet<string> = new Set(whyIds());
const AwsPlaceSchema = z.strictObject({
  account: z.string().regex(/^[0-9]{12}$/),
  region: z.string().regex(/^([a-z]{2}(-[a-z]+)+-[0-9]|global|)$/),
});
const ClusterPlaceSchema = z.strictObject({
  cluster: z.string().min(1).max(128),
  namespace: z.string().max(128).nullable(),
});
const PlaceSchema = z.union([AwsPlaceSchema, ClusterPlaceSchema]);
const PartSchema = z.string().refine((p) => TEMPLATE_PART.has(p) || ["chart", "acts", "install"].includes(p));
const OriginSchema = z.string().regex(/^(stack:[A-Za-z0-9-]{1,128}|chart|defend:[0-9a-f]{12}|install:[a-z]{1,16})$/);
const Fate = z.enum(["removed", "retained_ledger", "removed_when_acts_end", "removed_when_unused", "keeper_task"]);
const Money = z.number().finite().min(0).max(1e9);
const Text = z.string().max(600);
const RowBase = {
  place: PlaceSchema,
  kind: z.string().min(1).max(128),
  name: z.string().min(1).max(512),
  part: PartSchema,
  origin: OriginSchema,
  why: z
    .string()
    .refine((w) => WHY_IDS.has(w))
    .nullable(),
  usd_month: Money.nullable(),
  usd_basis: Text,
  uninstall: Fate,
};
const RowSchema = z
  .strictObject({
    ...RowBase,
    id: z.string().max(1100),
    state: z.enum(["present", "not_read", "recorded"]),
    quarantined: z.boolean(),
  })
  .refine((row) => !row.origin.startsWith("stack:") || isStoredPhysicalId(row.id));
const MissingSchema = z.strictObject(RowBase);
export const InventorySchema = z.strictObject({
  v: z.literal(1),
  install_id: z.string().regex(/^[a-z2-7]{8}$/),
  at: z.iso.datetime(),
  release: z.string().regex(/^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]{1,32})?$/),
  rows: z.array(RowSchema).max(5000),
  ecs_egress_cidr: z
    .string()
    .regex(/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}\/32$/)
    .optional(),
  totals: z.strictObject({
    pods: z.number().int().min(0),
    stacks: z.number().int().min(0),
    accounts: z.number().int().min(0),
    regions: z.number().int().min(0),
    usd_month_fixed: Money,
    usd_month_usage_note: Text,
    usd_billed_last_30d: Money.nullable(),
  }),
  drift: z.strictObject({ unexpected: z.array(RowSchema).max(5000), missing: z.array(MissingSchema).max(5000) }),
  stranded_certificates: z
    .array(z.string().regex(/^arn:aws[a-z-]*:acm:[a-z0-9-]+:[0-9]{12}:certificate\/[0-9a-f-]{36}$/))
    .min(1)
    .max(100)
    .optional(),
  unread: z
    .array(
      z.strictObject({
        source: z.enum(["stack", "k8s", "tag"]),
        place: PlaceSchema,
        stack: z
          .string()
          .regex(/^wardensec-[a-zA-Z0-9-]{1,117}$/)
          .optional(),
        node_groups: z
          .array(z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}\/[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/))
          .max(100)
          .optional(),
      }),
    )
    .max(5000),
  application: z
    .strictObject({
      account: z.string().regex(/^[0-9]{12}$/),
      region: z.string().regex(/^[a-z]{2}(-[a-z]+)+-[0-9]$/),
      id: z.string().regex(/^[a-z0-9]{26}$/),
    })
    .nullable(),
});

export const InventoryExtras = InventorySchema.pick({ stranded_certificates: true });
export const StoredInventory = InventorySchema.omit({ stranded_certificates: true });

// Earlier inventories can contain a net credit. Keep those readable without widening the format we write.
const InventoryReadSchema = InventorySchema.extend({
  totals: InventorySchema.shape.totals.extend({
    usd_billed_last_30d: z.number().finite().min(-1e9).max(1e9).nullable(),
  }),
  certificate_details_unread: DetailFailure.optional(),
  inventory_listing_gap: z.string().max(120).optional(),
});

type Reasoned = { readonly part: Part; readonly name: string; readonly why: WhyId | null };
const laterId = (r: Reasoned) => WHY_SINCE_V010.find((id) => id === `${r.part}/${r.name}`);

/**
 * An inventory as it is saved. v0.1.0 refuses the whole document for one reason id it does not know, and a customer can
 * return to v0.1.0, so a later id is saved as null. The row itself says which id that was: `parseInventory` restores it.
 */
export function savedInventory<T extends Pick<InstallInventory, "rows" | "drift">>(inv: T): T {
  const save = <R extends Reasoned>(r: R): R => (r.why !== null && r.why === laterId(r) ? { ...r, why: null } : r);
  return { ...inv, rows: inv.rows.map(save), drift: { ...inv.drift, missing: inv.drift.missing.map(save) } };
}

/** A stored inventory, re-validated; null when it is anything but exactly the shape. */
export function parseInventory(value: unknown): InstallInventory | null {
  const r = InventoryReadSchema.safeParse(value);
  if (!r.success) return null;
  const inv = r.data as InstallInventory;
  const restore = <R extends Reasoned>(row: R): R => (row.why === null ? { ...row, why: laterId(row) ?? null } : row);
  return { ...inv, rows: inv.rows.map(restore), drift: { ...inv.drift, missing: inv.drift.missing.map(restore) } };
}

/** Where a run's inventory is stored. */
export function inventoryKey(runId: string): string {
  if (!/^[0-9A-HJKMNP-TV-Z]{26}$/.test(runId)) throw new TypeError("not a run id");
  return `footprint/${runId}.json`;
}
