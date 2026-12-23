import { createHash } from "node:crypto";
import { logId } from "../obs/fields.js";
import { readBody } from "./kernel/body.js";
import type { Now } from "./kernel/clock.js";
import type { EvidenceClass, EvidenceGap } from "./kernel/evidence-read.js";
import { type FoldHooks, type FoldInput, type FoldState, fold } from "./kernel/fold.js";
import { isObject } from "./kernel/kinds/read.js";
import { readDerived } from "./kernel/kinds/release-adopt.js";
import { walkObjects } from "./kernel/walk.js";
import { namesInstall, verifyCheckpoint } from "./kernel/witness.js";

const evidenceClasses: ReadonlySet<string> = new Set([
  "checkpoint",
  "release text",
  "parameters",
  "rule pack",
  "release stock",
  "guard manifest",
  "derived release",
  "run history",
  "record listing",
]);

export function readEvidenceGaps(value: unknown): readonly EvidenceGap[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((entry: unknown) => {
    if (typeof entry !== "object" || entry === null) return [];
    const { kind, key } = entry as { kind?: unknown; key?: unknown };
    return typeof kind === "string" && evidenceClasses.has(kind) && typeof key === "string"
      ? [evidenceGap(kind as EvidenceClass, key)]
      : [];
  });
}

export function evidenceGap(kind: EvidenceClass, key: string): EvidenceGap {
  return { kind, key: key.replace(/[^A-Za-z0-9/_:.=+-]/g, "?").slice(0, 256) };
}

const recoveryWords = {
  checkpoint: "verify that the checkpoint is present and signed",
  "release text": "check that the release text has been loaded",
  parameters: "check the parameters file named by the release",
  "rule pack": "check the rule pack named by the release",
  "release stock": "restore the verified stock manifest and its named objects before retrying the release or rollback",
  "guard manifest":
    "restore the verified release manifest named by the stock manifest before retrying the release or rollback",
  "derived release": "check the derived release files and the listing limit",
  "run history": "check access to the run log and verify its records",
  "record listing": "check the signed-record listing and the object named here",
} satisfies Record<EvidenceClass, string>;

export const evidenceLine = ({ kind, key }: EvidenceGap) =>
  `Could not read ${kind} at ${key}, so ${recoveryWords[kind]}.`;

export const evidenceLog = (gaps: readonly EvidenceGap[]) =>
  gaps.map(({ kind, key }) => ({ kind, evidence_ref: logId("evidence_ref", key) }));

export { type EvidenceClass, type EvidenceGap, retryEvidence } from "./kernel/evidence-read.js";

export function unreadEvidence(input: FoldInput, gaps: readonly EvidenceGap[]): FoldInput {
  return gaps.length === 0 ? input : { ...input, hub: null };
}

export function evidenceOf(state: FoldState): readonly EvidenceGap[] {
  return (state as FoldState & { evidence_gaps?: readonly EvidenceGap[] }).evidence_gaps ?? [];
}

export function foldEvidence(
  input: FoldInput,
  now: Now,
  gaps: readonly EvidenceGap[] = [],
  checkpointKey?: string,
  asOf?: number,
  hooks?: FoldHooks,
): FoldState {
  const state = fold(unreadEvidence(input, gaps), now, hooks);
  const unread = [...gaps];
  if (state.degraded === null) {
    const checkpoint = checkpointEvidence(input, state, checkpointKey, asOf);
    if (checkpoint) unread.push(checkpoint);
    unread.push(...replayEvidence(input, state));
  }
  if (!unread.length) return state;
  return Object.freeze({
    ...(state.degraded === null
      ? fold(unreadEvidence(input, unread), now, hooks?.check ? { check: hooks.check } : undefined)
      : state),
    evidence_gaps: unread,
  });
}

function replayEvidence(input: FoldInput, state: FoldState): EvidenceGap[] {
  const references = new Map<string, EvidenceClass>();
  for (const row of state.refused) {
    if (row.source !== "hub") continue;
    if (row.reason === "params_unknown") references.set(row.body_sha256, "parameters");
    if (row.reason === "pack_unknown") references.set(row.body_sha256, "rule pack");
    if (row.reason === "trust_unknown") references.set(row.body_sha256, "release text");
  }
  const adopts = new Set(state.decisions.filter((d) => d.kind === "release.adopt").map((d) => d.body_sha256));
  if (!references.size && !adopts.size) return [];
  const gaps: EvidenceGap[] = [];
  for (const row of walkObjects(input.hub, input.mailbox).hub) {
    const hash = createHash("sha256").update(row.record.body_c14n).digest("hex");
    const kind = references.get(hash);
    if (!kind && !adopts.has(hash)) continue;
    const decoded = readBody(row.record.body_c14n);
    if (!decoded.ok) continue;
    const body = decoded.body;
    if (kind) {
      const change = isObject(body.change) ? body.change : null;
      const value = isObject(change?.value) ? change.value : null;
      const named = kind === "rule pack" ? value?.sha256 : body.release_sha256;
      gaps.push(evidenceGap(kind, typeof named === "string" ? named : row.key));
    }
    if (!adopts.has(hash)) continue;
    const derived = body.derived_sha256;
    if (typeof derived === "string" && !readDerived(input.trust.manifests?.get(derived) ?? null))
      gaps.push(evidenceGap("derived release", `sha256/${derived}`));
    const params = body.params_sha256;
    if (typeof params === "string" && !input.trust.manifests?.has(params))
      gaps.push(evidenceGap("parameters", `sha256/${params}`));
  }
  return gaps;
}

export function checkpointEvidence(
  input: FoldInput,
  state: FoldState,
  key = input.bucket.name,
  asOf?: number,
): EvidenceGap | null {
  if (!input.checkpoint || !state.install) return null;
  // A ledger rewound to an earlier instant (snapshot.ts snapshotAt) is judged only by checkpoints signed by then. A
  // live fold judges every checkpoint, one signed ahead of its clock included.
  if (!state.witness) return asOf === undefined ? evidenceGap("checkpoint", key) : null;
  const checked = verifyCheckpoint(input.checkpoint, state.witness);
  if (checked.ok && asOf !== undefined && checked.checkpoint.at > asOf) return null;
  if (
    !checked.ok ||
    !namesInstall(checked.checkpoint, state.install, state.witness) ||
    state.chain.get(checked.checkpoint.head_seq) !== checked.checkpoint.head_hash
  )
    return evidenceGap("checkpoint", key);
  return null;
}
