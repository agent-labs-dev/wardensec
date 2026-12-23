// The `secret.stage` kind.
//
// A keeper stages a secret by signing its fingerprint; the console writes the value, and the gate proves the value
// against the fingerprint of the newest effective stage before it reaches the pod. The kind is class `access`,
// `min(2, K)`, with the access lock (at once with two approvers, 1 hour with one; kinds/index.ts, data/floors.json).
//
// Which secrets. The two a webhook channel needs: `notify_address` (a Slack incoming-webhook URL or a signed webhook's
// URL) and `webhook_signing_key`. The models are reached through Bedrock under the agents' own role, so no model key
// exists to stage. A channel is still a sealed `witness.channels` entry
// recorded by its fingerprint; the stage is how the value behind that fingerprint reaches the one pod that sends, and
// the access lock is the hour a phished keeper's stage stands visible before it can be used. Staging a value adds
// no channel: only a `witness.channels` record does.
//
// Where it goes. The webhook values go to the push step's Secret, in the scanner pod, the one sender. The target is the
// kernel's, never the body's.
//
// Body fields, beside the header: `secret` (one of SECRET_STAGE_SECRETS), `value_id` (the console's id for the staged
// value), `fingerprint` (lowercase hex SHA-256 of the value). The input is attacker-controlled: nothing here throws,
// and a refusal is one fixed word. This file imports only sibling kernel files.

import { HEADER_FIELDS } from "../body.js";

export const SECRET_STAGE_SECRETS = Object.freeze(["notify_address", "webhook_signing_key"] as const);
export type StagedSecret = (typeof SECRET_STAGE_SECRETS)[number];

export interface SecretStageTarget {
  /** The only pod that mounts the Secret. */
  readonly pod: "scanner";
  /** The Kubernetes Secret in the install's namespace. */
  readonly secret: string;
  /** The data key inside it. */
  readonly key: string;
}

/** The one target per staged secret: each Secret is mounted by its one pod alone. */
export const SECRET_STAGE_TARGETS: Readonly<Record<StagedSecret, SecretStageTarget>> = Object.freeze({
  notify_address: Object.freeze({ pod: "scanner", secret: "wardensec-push-staged", key: "notify_address" }),
  webhook_signing_key: Object.freeze({ pod: "scanner", secret: "wardensec-push-staged", key: "webhook_signing_key" }),
});

export interface SecretStage {
  readonly secret: StagedSecret;
  readonly value_id: string;
  readonly fingerprint: string;
  readonly target: SecretStageTarget;
}

export type SecretStageResult =
  | { readonly ok: true; readonly stage: SecretStage }
  | { readonly ok: false; readonly reason: "bad_secret_stage" };

const VALUE_ID = /^[A-Za-z0-9_-]{1,64}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const FIELDS = Object.freeze(["secret", "value_id", "fingerprint"]);
const BAD: SecretStageResult = Object.freeze({ ok: false, reason: "bad_secret_stage" });

/** Reads a `secret.stage` body's own fields (header fields, when present, are left to body.ts). */
export function readSecretStage(v: unknown): SecretStageResult {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return BAD;
  const o = v as { readonly [k: string]: unknown };
  const own = Object.keys(o).filter((k) => !(HEADER_FIELDS as readonly string[]).includes(k));
  if (own.length !== FIELDS.length || !FIELDS.every((f) => Object.hasOwn(o, f))) return BAD;
  const { secret, value_id, fingerprint } = o;
  if (typeof secret !== "string" || !(SECRET_STAGE_SECRETS as readonly string[]).includes(secret)) return BAD;
  if (typeof value_id !== "string" || !VALUE_ID.test(value_id)) return BAD;
  if (typeof fingerprint !== "string" || !SHA256_HEX.test(fingerprint)) return BAD;
  const s = secret as StagedSecret;
  return Object.freeze({
    ok: true,
    stage: Object.freeze({ secret: s, value_id, fingerprint, target: SECRET_STAGE_TARGETS[s] }),
  });
}
