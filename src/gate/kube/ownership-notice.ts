import { createHash } from "node:crypto";
import type { KubeRef } from "../../install/kube/address.js";
import { logId } from "../../obs/fields.js";
import { obsLine } from "../../obs/line.js";

type OwnershipObject = Pick<KubeRef, "namespace" | "name"> & { readonly kind: string };

export const OWNERSHIP_OUTCOMES = [
  "already_held",
  "finished",
  "create_already_exists",
  "create_preview_refused",
  "create_preview_unread",
  "create_ownership_unproved",
  "create_write_refused",
  "create_write_unconfirmed",
  "create_readback_unproved",
  "create_receipt_missing",
  "handoff_unapproved",
  "handoff_object_missing",
  "handoff_uid_changed",
  "handoff_read_unavailable",
  "handoff_fields_changed",
  "handoff_default_changed",
  "handoff_version_unreadable",
  "handoff_owners_changed",
  "handoff_write_refused",
  "handoff_write_unconfirmed",
  "handoff_conflicts_exhausted",
  "handoff_journal_unread",
  "handoff_dispatch_unconfirmed",
  "handoff_dispatch_blocked",
] as const;

export type OwnershipOutcome = (typeof OWNERSHIP_OUTCOMES)[number];
export type OwnershipLog = (entry: {
  readonly object: OwnershipObject | null;
  readonly attempt: number;
  readonly outcome: OwnershipOutcome;
}) => void;

export function ownershipFingerprint({ kind, namespace, name }: OwnershipObject): string {
  // UTF-8 JSON array of kind, namespace (null for cluster scope), and name.
  return createHash("sha256")
    .update(JSON.stringify([kind, namespace, name]), "utf8")
    .digest("hex")
    .slice(0, 12);
}

export function ownershipObjectName(object: OwnershipObject): string {
  const scope = object.namespace === null ? "(cluster-scoped) " : `${object.namespace}/`;
  return `${object.kind} ${scope}${object.name} (fingerprint ${ownershipFingerprint(object)})`;
}

const log = obsLine({ component: "gate" });
export const logOwnership: OwnershipLog = ({ object, outcome, attempt }) => {
  log.info("install_gate.kube_ownership", {
    object: object === null ? null : logId("commitment_print", ownershipFingerprint(object)),
    attempt,
    outcome,
  });
};
