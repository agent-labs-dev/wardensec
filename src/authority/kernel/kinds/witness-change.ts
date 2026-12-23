// The `witness.change` kind: the only way the Witness's code changes.
//
// Keepers sign the release, the zip, the template and the duty digest their own `witness selftest` printed; the
// updater applies exactly that. It is root with the widening-row lock. The release must be one the ledger adopted (a
// rollback names an older adopted release), and a record is refused while another `witness.change` still waits, so
// two changes can never race to the updater.
//
// The input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files.

import { instantOf, isSha256, type JsonObject, ownFields } from "./read.js";

export interface WitnessChange {
  readonly release_sha256: string;
  readonly zip_sha256: string;
  readonly template_sha256: string;
  readonly duty_sha256: string;
  readonly runtime_version_arn: string;
  readonly runtime_until: string;
}

export const WITNESS_CHANGE_REFUSALS = Object.freeze(["release_not_adopted", "witness_change_pending"] as const);

const FIELDS = [
  "release_sha256",
  "zip_sha256",
  "template_sha256",
  "duty_sha256",
  "runtime_version_arn",
  "runtime_until",
] as const;
const RUNTIME_VERSION = /^arn:aws:lambda:[a-z]{2}(-[a-z]+)+-\d{1,2}::runtime:[0-9a-f]{64}$/;

/** A `witness.change` body's own fields, or null. */
export function readWitnessChange(body: JsonObject): WitnessChange | null {
  if (!ownFields(body, FIELDS)) return null;
  const { release_sha256, zip_sha256, template_sha256, duty_sha256, runtime_version_arn, runtime_until } = body;
  if (![release_sha256, zip_sha256, template_sha256, duty_sha256].every(isSha256)) return null;
  if (typeof runtime_version_arn !== "string" || !RUNTIME_VERSION.test(runtime_version_arn)) return null;
  if (instantOf(runtime_until) === null) return null;
  return Object.freeze({
    release_sha256: release_sha256 as string,
    zip_sha256: zip_sha256 as string,
    template_sha256: template_sha256 as string,
    duty_sha256: duty_sha256 as string,
    runtime_version_arn,
    runtime_until: runtime_until as string,
  });
}
