// What the vulnerability pages and the next run read back: the run's view, the open matches, and the feed's guard,
// chain and held state. One answer type for all three: an object that is not there, or is there and does not read, is
// `read: false`, never an empty view.

import { z } from "zod";
import { type StateScope, stateKeys } from "../model/manifest.js";
import { IsoDateTime, Sha256Hex } from "../model/primitives.js";
import { KnowledgeState } from "../run/vuln-chain.js";
import type { StateStore } from "../state/s3.js";
import { PACKAGE_REPORTERS, PACKAGE_SOURCES, PLATFORM_IDENTITY_CLASSES } from "./inventory.js";
import { OpenState } from "./open.js";
import { ECOSYSTEMS } from "./purl.js";
import { BANDS } from "./rank.js";
import { VulnReceipts } from "./receipts.js";
import { VulnView } from "./view.js";

/** The per-run object (stateKeys.vulnsView): the view the rules read, with the run and time it stands for. */
export const VulnViewDoc = z.strictObject({
  v: z.literal(1),
  run_id: z.string().min(1).max(64),
  at: IsoDateTime,
  // The digest of the matches the view's items came from (the ledger record carries the same one).
  matches_sha256: Sha256Hex,
  view: VulnView,
  // Warden's own vulnerabilities in the adopted release (vulns/self.ts); absent when not checked.
  self: z
    .strictObject({
      release: z.string().min(1).max(64),
      vulns: z
        .array(
          z.strictObject({
            advisory: z.string().min(1).max(64),
            component: z.string().min(1).max(256),
            installed: z.string().min(1).max(128),
            fixed: z.string().min(1).max(128).nullable(),
            band: z.enum(BANDS),
            severity: z.enum(["critical", "high", "medium", "low", "info"]),
            workloads: z.array(z.string().min(1).max(64)).max(16),
            fixed_in_release: z.string().min(1).max(64).nullable(),
          }),
        )
        .max(10_000),
      unread_components: z.number().int().nonnegative(),
    })
    .optional(),
});
export type VulnViewDoc = z.infer<typeof VulnViewDoc>;

export type Read<T> = { read: true; value: T } | { read: false; reason: "missing" | "unreadable" };

type Store = Pick<StateStore, "getJson">;

async function readOne<S extends z.ZodType>(store: Store, schema: S, key: string): Promise<Read<z.output<S>>> {
  try {
    const v = await store.getJson(schema, key);
    return v === null ? { read: false, reason: "missing" } : { read: true, value: v };
  } catch {
    return { read: false, reason: "unreadable" };
  }
}

export function readVulnView(store: Store, scope: StateScope, runId: Parameters<typeof stateKeys.vulnsView>[1]) {
  return readOne(store, VulnViewDoc, stateKeys.vulnsView(scope, runId));
}

export function readOpenMatches(store: Store, scope: StateScope) {
  return readOne(store, OpenState, stateKeys.vulnsOpen(scope));
}

/** The feed's guard, chain and held state (stateKeys.knowledgeState): what the last full run's knowledge stood on. */
export function readFeedState(store: Store, scope: StateScope) {
  return readOne(store, KnowledgeState, stateKeys.knowledgeState(scope));
}

// the inventory a run matched (stateKeys.vulnsInventory), written once beside its manifest: what the tick re-matches
// against newer knowledge.
const Text = (max: number) => z.string().min(1).max(max);
const PlatformRow = z.strictObject({
  resource: Text(2048),
  identity_class: z.enum(PLATFORM_IDENTITY_CLASSES),
  name: Text(256),
  version: Text(128).optional(),
  version_reported: Text(128).optional(),
  reported_by: z.enum(PACKAGE_REPORTERS),
});
const PackageRow = z.strictObject({
  kind: z.literal("package"),
  purl: z.strictObject({
    ecosystem: z.enum(ECOSYSTEMS),
    distro: Text(128).optional(),
    name: Text(1024),
    version: Text(256),
    repository_url: Text(2048).optional(),
    file_owner: Text(1024).optional(),
  }),
  path: Text(4096).optional(),
  hash: Text(80).optional(),
  source: z.enum(PACKAGE_SOURCES),
  reported_by: z.enum(PACKAGE_REPORTERS),
});
const BinaryRow = z.strictObject({
  kind: z.literal("binary"),
  cpe: Text(512),
  version: Text(256),
  path: Text(4096).optional(),
  file_owner: Text(1024).optional(),
  source: z.enum(PACKAGE_SOURCES),
  reported_by: z.enum(PACKAGE_REPORTERS),
});
export const InventoryResource = z.strictObject({
  resource: Text(2048),
  digest: Text(80).optional(),
  receipt: Text(128),
  packages: z.array(z.discriminatedUnion("kind", [PackageRow, BinaryRow])),
  platforms: z.array(PlatformRow),
});
export const VulnInventoryDoc = z.strictObject({
  v: z.literal(1),
  run_id: z.string().min(1).max(64),
  at: IsoDateTime,
  // The adopted release whose root chain the run verified its knowledge against; the tick verifies against the same.
  release_sha256: Sha256Hex.nullable(),
  inventory: z.array(InventoryResource),
  // 4.7: what each source read in each scope, with the watermark it was matched under; absent when no sweep ran.
  receipts: VulnReceipts.optional(),
});
export type VulnInventoryDoc = z.infer<typeof VulnInventoryDoc>;
