import { z } from "zod";
import { EMBER_KINDS, EmberRegistry, MAX_EMBERS } from "../model/config.js";
import type { EvidenceKind, EvidenceRecord } from "../model/evidence.js";
import { InstanceId, RunId, sha256Hex } from "../model/primitives.js";
import { buildMatchSet, type EmberMatchSet, type EmberWatch } from "./match.js";
import { proposeRegistration, type SecretEmber } from "./registry.js";

const Hash = z.string().regex(/^[0-9a-f]{64}$/);
const Watched = z.strictObject({ kind: z.enum(EMBER_KINDS), h: Hash });
const Match = z.strictObject({
  salt: Hash,
  watch: z.array(Watched).max(2 * MAX_EMBERS),
  aliases: z.array(z.tuple([Hash, z.array(Watched).max(MAX_EMBERS)])).max(4096),
});

export const EmberScan = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  instance_id: InstanceId,
  generation: z.int().min(1).max(99),
  based_on: Hash.nullable(),
  result: z.enum(["empty", "unreadable", "unverified", "ready", "registered", "inconsistent"]),
  mismatch: z.strictObject({ extra: z.int().nonnegative(), missing: z.int().nonnegative() }).nullable(),
  proposal: EmberRegistry.nullable(),
  match: Match.nullable(),
});
export type EmberScan = z.infer<typeof EmberScan>;

export const emberSetDigest = (set: EmberRegistry | null): string | null =>
  set === null ? null : sha256Hex(JSON.stringify([set.salt, set.embers.map((e) => `${e.kind}:${e.h}`).sort()]));

const KINDS: Readonly<Record<SecretEmber["kind"], EvidenceKind>> = {
  access_key: "iam.access_key",
  role: "iam.role",
  secret: "secretsmanager.secret",
  parameter: "ssm.parameter",
  kms_key: "kms.key",
};

export function scanEmbers(input: {
  readonly run: Pick<EmberScan, "run_id" | "instance_id" | "generation">;
  readonly account: string;
  readonly signed: EmberRegistry | null;
  readonly secret: readonly SecretEmber[] | null;
  readonly watch: EmberWatch;
  readonly evidence: readonly EvidenceRecord[];
  readonly keyed: (value: string) => string;
}): EmberScan {
  const { run, account, signed, watch, secret, evidence, keyed } = input;
  const base = {
    ...run,
    v: 1 as const,
    based_on: emberSetDigest(signed),
    mismatch: signed === null ? null : watch.mismatch,
    proposal: null,
    match: null,
  };
  if (signed !== null)
    return {
      ...base,
      result: watch.mismatch === null ? "registered" : "inconsistent",
      match: packMatch(watch.set),
    };

  if (secret === null) return { ...base, result: "unreadable" };
  if (secret.length === 0) return { ...base, result: "empty" };
  const proposal = proposeRegistration(secret, (kind, id) => {
    const h = keyed(id);
    const present = evidence.some(
      (r) =>
        r.kind === KINDS[kind] &&
        r.source.account === account &&
        r.collector_run_id === run.run_id &&
        (kind === "access_key"
          ? r.material.AccessKeyId_h === h && r.material.Status === "Active"
          : r.material.Arn_h === h),
    );
    return present ? "live" : "unknown";
  });
  if (!proposal.ok) return { ...base, result: "unverified" };
  return {
    ...base,
    result: "ready",
    proposal: proposal.value,
    match: packMatch(buildMatchSet(proposal.value.salt, proposal.value.embers, secret)),
  };
}

function packMatch(set: EmberMatchSet | null): EmberScan["match"] {
  if (set === null) return null;
  const watch = [...set.canonical].map((k) => {
    const [kind, h] = k.split(":");
    return Watched.parse({ kind, h });
  });
  return {
    salt: set.salt,
    watch,
    aliases: [...set.aliases].slice(0, 4096).map(([key, entries]) => [key, [...entries]]),
  };
}

/** Lane tasks can be alive across registrations. Use the latest scan's hashed aliases if they bind to this set. */
export function scannerEmberMatch(signed: EmberRegistry, scan: EmberScan | null): EmberMatchSet | null {
  if (scan === null || scan.match === null || scan.match.salt !== signed.salt) return null;
  const hash = emberSetDigest(signed);
  if (hash !== scan.based_on && hash !== emberSetDigest(scan.proposal)) return null;
  const set = buildMatchSet(signed.salt, [...signed.embers, ...scan.match.watch], null);
  return { ...set, aliases: new Map(scan.match.aliases) };
}
