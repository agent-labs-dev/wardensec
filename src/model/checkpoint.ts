import { z } from "zod";
import { EvidenceKind } from "./evidence.js";
import { Finding, RuleId } from "./finding.js";
import { Eid, FindingId, InstanceId, IsoDateTime, KeyedHash, RunId, Sha256Hex, Tid } from "./primitives.js";

// The freeze seal and the rules-only checkpoint (.2, 3.21).

export const FreezeSeal = z.strictObject({
  // reportHash: RFC 8785 of the findings sorted by finding_id.
  findings_sha256: Sha256Hex,
  // Applied decisions (suppressions, class acceptances, overlays, settings) and the git policy hashes.
  policy_sha256: Sha256Hex,
  // No graph producer at launch: the hash of `null`, so the field exists and moves when one lands.
  graph_sha256: Sha256Hex,
  // Previous aggregates, the baseline board and the resolved index as the scope step read them.
  baselines_read_sha256: Sha256Hex,
  // Per-record content of the snapshot: evidence (eid, ahash, vhash) and each event's canonical hash.
  snapshot_sha256: Sha256Hex,
  // The manifest's event ids hash (sorted tids).
  event_ids_sha256: Sha256Hex,
  // Sorted eids with their ahash.
  evidence_sha256: Sha256Hex,
  sealed_after: z.literal("rules"),
});
export type FreezeSeal = z.infer<typeof FreezeSeal>;

export const SEAL_FIELDS = [
  "findings_sha256",
  "policy_sha256",
  "graph_sha256",
  "baselines_read_sha256",
  "snapshot_sha256",
  "event_ids_sha256",
  "evidence_sha256",
] as const satisfies readonly (keyof FreezeSeal)[];
export type SealField = (typeof SEAL_FIELDS)[number];

export const CHECKPOINT_SCHEMA = "wardensec.checkpoint/1";

export const CheckpointFingerprint = z.strictObject({
  finding_id: FindingId,
  rule_id: RuleId,
  fingerprint: Sha256Hex,
  // The keyed stable ids of the evidence the finding cites, sorted and unique: what a Defend act's target must be.
  subjects: z.array(KeyedHash),
  citations: z.array(z.strictObject({ ref: z.union([Eid, Tid]), ahash: Sha256Hex })),
});
export type CheckpointFingerprint = z.infer<typeof CheckpointFingerprint>;

export const CheckpointInventoryEntry = z.strictObject({
  kind: EvidenceKind,
  stable_id_h: KeyedHash,
  ahash: Sha256Hex,
  vhash: Sha256Hex,
});
export type CheckpointInventoryEntry = z.infer<typeof CheckpointInventoryEntry>;

export const RunCheckpoint = z.strictObject({
  schema: z.literal(CHECKPOINT_SCHEMA),
  run_id: RunId,
  instance_id: InstanceId,
  sealed_at: IsoDateTime,
  // The run's chain link over the rules step's findings. chain_hash equals the manifest's whenever late meta added
  // nothing; prev_chain_hash always equals it.
  prev_chain_hash: Sha256Hex,
  report_hash: Sha256Hex,
  chain_hash: Sha256Hex,
  seal: FreezeSeal,
  findings: z.array(Finding),
  fingerprints: z.array(CheckpointFingerprint),
  inventory: z.record(Eid, CheckpointInventoryEntry),
});
export type RunCheckpoint = z.infer<typeof RunCheckpoint>;
