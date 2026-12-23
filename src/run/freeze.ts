import type { ResolvedEntry } from "../diff/lifecycle.js";
import type { BehavioralAggregates } from "../model/aggregates.js";
import {
  CHECKPOINT_SCHEMA,
  type CheckpointFingerprint,
  type CheckpointInventoryEntry,
  type FreezeSeal,
  type RunCheckpoint,
  SEAL_FIELDS,
  type SealField,
} from "../model/checkpoint.js";
import type { PolicyHashes } from "../model/config.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import type { FindingId, InstanceId, IsoDateTime, RunId, Sha256Hex } from "../model/primitives.js";
import { sha256Hex } from "../model/primitives.js";
import type { ScopedHistory } from "../model/scoped-history.js";
import { eventIdsSha256 } from "../normalise/events.js";
import { errorInfo } from "../obs/errors.js";
import { isLateMetaFinding } from "../rules/index.js";
import { canonicalJson, linkChain, reportHash } from "../state/chain.js";
import type { RunObjectEntry } from "../state/rc.js";
import type { FindingsBoard, StateStore } from "../state/s3.js";
import { type Composition, compositionOf, degrade, hasComposition } from "./composition.js";
import { worstState } from "./exit.js";
import type { RunArtifacts, Stage, StageOutcome, StepContext } from "./lifecycle.js";

// The freeze seal.

export const FENCE_BREACH = "MODEL_FENCE_BREACH" as const;
export const CHECKPOINT_WRITE_FAILED = "CHECKPOINT_WRITE_FAILED" as const;

// What the seal hashes, gathered from the composition, the artifacts and the configuration.
export interface SealSubject {
  findings: readonly Finding[];
  evidence: readonly EvidenceRecord[];
  events: readonly EventRecord[];
  policy: { hashes: PolicyHashes };
  baselines: {
    run_id: RunId | null;
    scoped_history?: ScopedHistory;
    aggregates: BehavioralAggregates | null;
    board: FindingsBoard | null;
    revocations?: Composition["revocations"];
    resolved: readonly ResolvedEntry[];
  };
  // The frozen run carries no graph; FQ refuses the steps that need one (FQ_GRAPH_UNAVAILABLE).
  graph: null;
}

export function sealSubjectOf(c: Composition, a: RunArtifacts, hashes: PolicyHashes): SealSubject {
  return {
    findings: a.findings,
    evidence: a.evidence,
    events: a.events,
    policy: { hashes },
    baselines: {
      run_id: c.baseline?.run_id ?? null,
      ...(c.previousHistory ? { scoped_history: c.previousHistory } : {}),
      aggregates: c.previousAggregates,
      board: c.baselineBoard,
      ...(c.revocations?.length ? { revocations: c.revocations } : {}),
      resolved: c.resolved,
    },
    graph: null,
  };
}

function hashOf(value: unknown): Sha256Hex {
  return sha256Hex(canonicalJson(value));
}

function byString(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// The seal over a subject. Pure: the same subject in any record order gives the same seal.
export function computeSeal(s: SealSubject): FreezeSeal {
  const evidenceIds = s.evidence.map((r) => [r.eid, r.ahash] as const).sort((x, y) => byString(x[0], y[0]));
  const snapshot = {
    evidence: s.evidence.map((r) => [r.eid, r.ahash, r.vhash] as const).sort((x, y) => byString(x[0], y[0])),
    events: s.events.map((e) => [e.tid, hashOf(e)] as const).sort((x, y) => byString(x[0], y[0])),
  };
  return {
    findings_sha256: reportHash(s.findings),
    policy_sha256: hashOf(s.policy),
    graph_sha256: hashOf(s.graph),
    baselines_read_sha256: hashOf(s.baselines),
    snapshot_sha256: hashOf(snapshot),
    event_ids_sha256: eventIdsSha256(s.events),
    evidence_sha256: hashOf(evidenceIds),
    sealed_after: "rules",
  };
}

// The seal fields a subject does not match, in seal order; empty when nothing moved.
export function sealBreaches(seal: FreezeSeal, s: SealSubject, lateAtSeal: ReadonlySet<FindingId>): SealField[] {
  const findings = s.findings.filter((f) => !isLateMetaFinding(f) || lateAtSeal.has(f.finding_id));
  const now = computeSeal({ ...s, findings });
  return SEAL_FIELDS.filter((k) => now[k] !== seal[k]);
}

export interface CheckpointInput {
  run_id: RunId;
  instance_id: InstanceId;
  sealed_at: IsoDateTime;
  // The ledger head's chain hash; null on BOOTSTRAP.
  prev_chain_hash: Sha256Hex | null;
  seal: FreezeSeal;
  findings: readonly Finding[];
  evidence: readonly EvidenceRecord[];
}

// The checkpoint body.
export function checkpointOf(i: CheckpointInput): RunCheckpoint {
  const byEid = new Map(i.evidence.map((r) => [r.eid, r] as const));
  const findings = [...i.findings].sort((x, y) => byString(x.finding_id, y.finding_id));
  const fingerprints: CheckpointFingerprint[] = findings.map((f) => ({
    finding_id: f.finding_id,
    rule_id: f.rule_id,
    fingerprint: f.fingerprint,
    subjects: [
      ...new Set(
        f.evidence.flatMap((e) => {
          const r = byEid.get(e.ref);
          return r === undefined ? [] : [r.resource.stable_id_h];
        }),
      ),
    ].sort(byString),
    citations: f.evidence.map((e) => ({ ref: e.ref, ahash: e.ahash_at_eval })),
  }));
  const inventory: Record<string, CheckpointInventoryEntry> = {};
  for (const r of [...i.evidence].sort((x, y) => byString(x.eid, y.eid))) {
    inventory[r.eid] = { kind: r.kind, stable_id_h: r.resource.stable_id_h, ahash: r.ahash, vhash: r.vhash };
  }
  const link = linkChain(i.prev_chain_hash, i.seal.findings_sha256, i.run_id);
  return {
    schema: CHECKPOINT_SCHEMA,
    run_id: i.run_id,
    instance_id: i.instance_id,
    sealed_at: i.sealed_at,
    prev_chain_hash: link.prev_chain_hash,
    report_hash: link.report_hash,
    chain_hash: link.chain_hash,
    seal: i.seal,
    findings,
    fingerprints,
    inventory,
  };
}

// The run's seal, held beside its composition like the late-meta input (run/analyse.ts LATE_META).
interface Sealed {
  seal: FreezeSeal;
  lateAtSeal: ReadonlySet<FindingId>;
  checkpoint: (RunObjectEntry & { refused: boolean }) | null;
  breached: boolean;
}
const SEALS = new WeakMap<Composition, Sealed>();

export function sealOf(c: Composition): FreezeSeal | null {
  return SEALS.get(c)?.seal ?? null;
}

// The checkpoint's objects-list entry for persist; empty when no checkpoint write reached the bucket.
export function checkpointObjectsOf(c: Composition): (RunObjectEntry & { refused: boolean })[] {
  const cp = SEALS.get(c)?.checkpoint;
  return cp === null || cp === undefined ? [] : [cp];
}

// The seal step, at the end of the rules step: seal, then write the checkpoint. Sealing twice is refused (a second seal
// would bless whatever changed in between). A checkpoint that cannot be written degrades the run and is said; the seal
// stands without it.
export async function sealAfterRules(ctx: StepContext, a: RunArtifacts): Promise<StageOutcome> {
  const c = compositionOf(a);
  if (SEALS.has(c)) throw new Error("freeze seal: the run is already sealed");
  const config = ctx.run.config;
  const seal = computeSeal(sealSubjectOf(c, a, config.hashes));
  const lateAtSeal = new Set(a.findings.filter(isLateMetaFinding).map((f) => f.finding_id));
  const sealed: Sealed = { seal, lateAtSeal, checkpoint: null, breached: false };
  SEALS.set(c, sealed);
  ctx.log.info("freeze.sealed", { findings: a.findings.length, evidence: a.evidence.length, events: a.events.length });
  const store: StateStore | null = c.store;
  if (store === null) return {};
  const checkpoint = checkpointOf({
    run_id: ctx.run.run_id,
    instance_id: config.config.instance_id,
    sealed_at: new Date(ctx.run.clock.now()).toISOString(),
    prev_chain_hash: c.heads?.prev_chain_hash ?? null,
    seal,
    findings: a.findings,
    evidence: a.evidence,
  });
  try {
    await store.putCheckpoint(checkpoint, (o, outcome) => {
      sealed.checkpoint = { key: o.key, sha256: o.sha256, bytes: o.bytes, refused: outcome === "refused" };
    });
    ctx.log.info("checkpoint.written", { bytes: sealed.checkpoint?.bytes ?? 0 });
    return {};
  } catch (e) {
    ctx.log.error("checkpoint.failed", { code: CHECKPOINT_WRITE_FAILED, error: errorInfo(e) });
    degrade(c, "DEGRADED", CHECKPOINT_WRITE_FAILED);
    return { state: "DEGRADED" };
  }
}

// The fence check a later step runs before it reads the run: nothing when the run holds its seal (or was never sealed,
// because its rules step failed and the run is already FAILED); FAILED with MODEL_FENCE_BREACH, once, when anything
// moved.
export function holdTheSeal(ctx: StepContext, a: RunArtifacts): StageOutcome {
  if (!hasComposition(a)) return {};
  const c = compositionOf(a);
  const sealed = SEALS.get(c);
  if (sealed === undefined) return {};
  const moved = sealBreaches(sealed.seal, sealSubjectOf(c, a, ctx.run.config.hashes), sealed.lateAtSeal);
  if (moved.length === 0 && !sealed.breached) return {};
  if (moved.length > 0 && !sealed.breached) {
    sealed.breached = true;
    ctx.log.error("freeze.breach", { code: FENCE_BREACH, fields: moved });
    // The digest's failure line names the breach rather than a generic RUN_FAILED.
    if (c.failure === null) c.failure = { step: "render", code: FENCE_BREACH };
  }
  degrade(c, "FAILED", FENCE_BREACH);
  return { state: "FAILED" };
}

function merged(first: StageOutcome, second: StageOutcome): StageOutcome {
  const state =
    first.state === undefined
      ? second.state
      : second.state === undefined
        ? first.state
        : worstState(first.state, second.state);
  const note = first.note ?? second.note;
  return { ...(state === undefined ? {} : { state }), ...(note === undefined ? {} : { note }) };
}

// The rules step with the seal at its end. A rules stage that throws is never sealed.
export function sealedAtEnd(stage: Stage): Stage {
  return async (ctx, a) => {
    const out = await stage(ctx, a);
    return merged(out, await sealAfterRules(ctx, a));
  };
}

// A step that reads the run only after holding the seal (render, persist_post; learn when it lands).
export function fenced(stage: Stage): Stage {
  return async (ctx, a) => {
    const held = holdTheSeal(ctx, a);
    const out = await stage(ctx, a);
    return merged(out, held);
  };
}
