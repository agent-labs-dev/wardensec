import { createHash } from "node:crypto";
import { type EvidenceGap, evidenceLine } from "../authority/evidence.js";
import { type LinkTarget, readBody } from "../authority/kernel/body.js";
import type { FoldInput, FoldState } from "../authority/kernel/fold.js";
import { seqOfKey } from "../authority/kernel/record.js";
import { type HubVersion, walkObjects } from "../authority/kernel/walk.js";
import { isClean, type Lkg, verifiedLkg } from "../authority/lkg.js";
import { type PolicyView, policyView } from "../authority/project.js";
import { type LedgerPolicy, ledgerPolicy } from "../config/ledger-policy.js";
import { stagedSigningKeyFingerprint } from "../gate/openings.js";
import { pageHashPrefix } from "../render/escape.js";

export { pageHashPrefix };

type Channels = FoldState["witness_records"]["channels"];

interface WatchProjection {
  readonly ledger: LedgerPolicy;
  readonly channels: Channels;
  readonly verifiedAt: number;
  readonly head: LinkTarget;
  readonly signerFingerprint: string | null;
  readonly notifyFingerprints: readonly string[];
}

export interface StaleWatch {
  readonly projection: WatchProjection | null;
  readonly evidence: readonly EvidenceGap[];
  readonly bucket: string;
  readonly later: number | "unknown";
}

let held: { bucket: string; projection: WatchProjection } | undefined;
const warnedCold = new Set<string>();
const warnedStale = new Set<string>();

function projection(state: FoldState, head: LinkTarget, at: number): WatchProjection {
  return {
    ledger: ledgerPolicy(policyView(state), state),
    channels: state.witness_records.channels,
    verifiedAt: at,
    head,
    signerFingerprint: stagedSigningKeyFingerprint(state),
    notifyFingerprints: addressFingerprints(state),
  };
}

const scopeChanges = new Set(["policy.change", "release.adopt", "regenesis", "witness.bind", "witness.channels"]);

function afterHead(projection: WatchProjection, hub: readonly HubVersion[] | null): number | "unknown" | null {
  if (!hub) return null;
  const rows = walkObjects(
    hub.filter((row) => Number.isSafeInteger(row?.lm) && row.lm >= 0),
    [],
  ).hub;
  const anchor = rows.find((row) => row.seq === projection.head.seq);
  if (!anchor || createHash("sha256").update(anchor.raw).digest("hex") !== projection.head.hash) return null;
  const read = new Set(rows.map((row) => row.seq));
  if (
    hub.some((row) => {
      const seq = seqOfKey(row?.key ?? "");
      return seq !== null && seq > projection.head.seq && !read.has(seq);
    })
  )
    return "unknown";
  let later = 0;
  for (const row of rows) {
    if (row.seq === null || row.seq <= projection.head.seq) continue;
    const record = readBody(row.record.body_c14n);
    if (!record.ok) return "unknown";
    if (
      scopeChanges.has(record.header.kind) ||
      (record.header.kind === "secret.stage" &&
        (record.body.secret === "notify_address" || record.body.secret === "webhook_signing_key"))
    )
      later++;
  }
  return later;
}

export function watchScope(
  state: FoldState,
  input: FoldInput,
  at: number,
  stored: Lkg | null,
  gaps: readonly EvidenceGap[],
  observedHub: readonly HubVersion[] | null = input.hub,
): StaleWatch | undefined {
  const bucket = input.bucket.name;
  if (isClean(state) && state.head) {
    held = { bucket, projection: projection(state, state.head, at) };
  }
  if (!gaps.length) return undefined;
  const warm = held?.bucket === bucket ? held.projection : null;
  const count = warm && afterHead(warm, observedHub);
  if (warm && count !== null) return { projection: warm, evidence: gaps, bucket, later: count };
  const checked = stored ? verifiedLkg(stored, input) : null;
  const saved = checked && stored ? projection(checked, stored.head, stored.folded_at.early) : null;
  const later = saved && afterHead(saved, observedHub);
  return {
    projection: later === null ? null : saved,
    evidence: gaps,
    bucket,
    later: later ?? 0,
  };
}

export function pageWatchWarning(watch: StaleWatch | undefined): boolean {
  if (!watch || (watch.projection && watch.later === 0)) return false;
  const warned = watch.projection ? warnedStale : warnedCold;
  const keys = watch.evidence.map(({ kind, key }) => JSON.stringify([watch.bucket, kind, key]));
  if (!keys.some((key) => !warned.has(key))) return false;
  for (const key of keys) warned.add(key);
  return true;
}

export function watchLedger(run: { policy: PolicyView; state: FoldState; watch?: StaleWatch }): LedgerPolicy {
  return run.watch?.projection?.ledger ?? ledgerPolicy(run.policy, run.watch ? null : run.state);
}

export function watchChannels(run: { state: FoldState; watch?: StaleWatch } | null): Channels | null {
  if (!run) return null;
  if (run.watch) return run.watch.projection?.channels ?? null;
  return run.state.degraded === null ? run.state.witness_records.channels : null;
}

function addressFingerprints(state: FoldState): readonly string[] {
  return state.secret_records.stages
    .filter((stage) => stage.secret === "notify_address")
    .map((stage) => stage.fingerprint);
}

export function watchAddressFingerprints(run: { state: FoldState; watch?: StaleWatch }): readonly string[] {
  return run.watch ? (run.watch.projection?.notifyFingerprints ?? []) : addressFingerprints(run.state);
}

export function watchSigner(run: { state: FoldState; watch?: StaleWatch } | null): string | null {
  if (!run) return null;
  if (run.watch) return run.watch.projection?.signerFingerprint ?? null;
  return stagedSigningKeyFingerprint(run.state);
}

export function watchWithState(state: FoldState, watch: StaleWatch | undefined): FoldState {
  return watch ? Object.freeze({ ...state, stale_watch: watch }) : state;
}

export function watchScopeOf(state: FoldState): StaleWatch | undefined {
  return (state as FoldState & { stale_watch?: StaleWatch }).stale_watch;
}

function pageKey(key: string): string {
  return key
    .replace(/[0-9a-f]{32,}/gi, (hex) => (/^[0-9]{12}/.test(hex) ? "account..." : `${pageHashPrefix(hex)}...`))
    .replace(/[0-9]{12}/g, "account");
}

export function watchScopeWords(watch: StaleWatch | undefined, pager = false): string[] {
  if (!watch) return [];
  return [
    watch.projection
      ? `Watch coverage is stale, from record ${watch.projection.head.seq} (${pager ? pageHashPrefix(watch.projection.head.hash) : watch.projection.head.hash}) at ${new Date(watch.projection.verifiedAt).toISOString()}.`
      : "Detection is reduced to the core rules until the install can read its evidence.",
    ...(watch.projection
      ? watch.later === "unknown"
        ? ["Rows after the saved head could not be read, so the number of later scope changes is unknown."]
        : [`${watch.later} later scope changes are not applied.`]
      : ["A restarting service repeats this warning at its restart backoff."]),
    ...watch.evidence.map((gap) =>
      evidenceLine({
        ...gap,
        key: pager ? pageKey(gap.key) : gap.key,
      }),
    ),
  ];
}
