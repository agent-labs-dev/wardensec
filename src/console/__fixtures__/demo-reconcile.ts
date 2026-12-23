import { createHash } from "node:crypto";
import { inventoryPriceBasis } from "../../footprint/list-prices.js";
import type { InstallInventory } from "../../footprint/record.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { type Evidence, estate, type Feature, type Sentence, say } from "../model/cases.js";
import { installConfig } from "../pages/footprint.js";
import { advise, boardFeatureStates, featureStateCounts } from "../pages/insights.js";
import { configWords } from "../words/proactive.js";

import type { BigBoard } from "./big-board.js";

export type BoardRow = DashboardInput["findings"][number];

export const DEMO_CREATION_EVENTS: ReadonlySet<string> = new Set([
  "CreateUser",
  "CreateAccessKey",
  "CreateRole",
  "CreateFunction20150331",
  "RunInstances",
]);

export function demoCreationTimes(
  evidence: Iterable<Pick<Evidence, "name" | "at" | "fields">>,
  originMs = 0,
): number[] {
  const times: number[] = [];
  for (const e of evidence) {
    if (!DEMO_CREATION_EVENTS.has(e.name)) continue;
    if (e.fields.some((f) => f.field === "errorCode")) continue;
    times.push((Date.parse(e.at) - originMs) / 1000);
  }
  return times;
}

export interface PaceSummary {
  readonly intervals_s: readonly number[];
  readonly early_intervals_s: readonly number[];
  readonly min_s: number | null;
  readonly max_s: number | null;
  readonly sentence: string;
}

const everyWords = (lo: number, hi: number): string =>
  lo === hi ? `every ${lo} seconds` : `every ${lo} to ${hi} seconds`;

export function demoPaceIntervals(times: readonly number[]): PaceSummary {
  const sorted = [...times].sort((a, b) => a - b);
  const intervals: number[] = [];
  for (let i = 1; i < sorted.length; i++) {
    const gap = Math.round(((sorted[i] as number) - (sorted[i - 1] as number)) * 10) / 10;
    if (gap > 0) intervals.push(gap);
  }
  if (intervals.length === 0) {
    return {
      intervals_s: [],
      early_intervals_s: [],
      min_s: null,
      max_s: null,
      sentence: sorted.length === 0 ? "No creations were recorded." : "No interval between creations was recorded.",
    };
  }
  const early = intervals.slice(0, Math.min(5, intervals.length));
  const later = intervals.slice(early.length);
  const minS = Math.min(...intervals);
  const maxS = Math.max(...intervals);
  const earlyMin = Math.min(...early);
  const earlyMax = Math.max(...early);
  let sentence: string;
  if (later.length > 0) {
    const laterMin = Math.min(...later);
    const laterMax = Math.max(...later);
    sentence = `Recorded creations land ${everyWords(earlyMin, earlyMax)} in the opening burst, then ${everyWords(laterMin, laterMax)}.`;
  } else {
    const unit = intervals.length === 1 ? "observed interval" : "observed intervals";
    sentence = `Recorded creations land ${everyWords(earlyMin, earlyMax)} across the ${intervals.length} ${unit}.`;
  }
  return {
    intervals_s: intervals,
    early_intervals_s: early,
    min_s: minS,
    max_s: maxS,
    sentence,
  };
}

export function demoPaceOfEvidence(
  evidence: Iterable<Pick<Evidence, "name" | "at" | "fields">>,
  originMs = 0,
): PaceSummary {
  return demoPaceIntervals(demoCreationTimes(evidence, originMs));
}

export function demoPaceSentence(evidence: Iterable<Pick<Evidence, "name" | "at" | "fields">>, originMs = 0): Sentence {
  return [demoPaceOfEvidence(evidence, originMs).sentence];
}

export function demoCostBasis(inv: InstallInventory): string {
  return `${configWords(installConfig(inv, false))} ${inventoryPriceBasis(inv.totals.usd_month_usage_note)}`;
}

export function attackSeverityBecause(
  isContained: boolean,
  kmsHappens: boolean,
  readsHappened: boolean,
  bucket: string,
): Sentence {
  if (isContained) {
    if (readsHappened && kmsHappens) {
      return say`Leaked key contained; 38 objects read from ${estate(bucket)} and it could reach your signing key.`;
    }
    if (readsHappened) {
      return say`Leaked key contained; 38 objects read from ${estate(bucket)}.`;
    }
    return kmsHappens
      ? say`Leaked key contained; it could reach your signing key.`
      : say`Leaked key contained; it could reach customer data.`;
  }
  if (readsHappened && kmsHappens) {
    return say`Leaked key spreading; 38 objects read from ${estate(bucket)} and can reach your signing key.`;
  }
  if (readsHappened) {
    return say`Leaked key spreading; 38 objects read from ${estate(bucket)}.`;
  }
  return kmsHappens
    ? say`Leaked key spreading; can reach your signing key.`
    : say`Leaked key spreading; can reach customer data.`;
}

const DAY_MS = 86_400_000;

export function findingHistoryState(
  current: BoardRow["state"],
  runAtMs: number,
  firstSeenMs: number,
  latestRunMs: number,
  suppressedSinceMs?: number,
): BoardRow["state"] | null {
  if (!(firstSeenMs <= runAtMs)) return null;
  if (current === "NEW") return null;
  const isFirstDay = runAtMs - firstSeenMs < DAY_MS;
  const daysBeforeLatest = Math.round((latestRunMs - runAtMs) / DAY_MS);
  if (current === "SUPPRESSED") {
    if (suppressedSinceMs !== undefined && runAtMs < suppressedSinceMs) {
      return isFirstDay ? "NEW" : "PERSISTING";
    }
    return isFirstDay ? "NEW" : "SUPPRESSED";
  }
  if (current === "REOPENED" && daysBeforeLatest === 1 && !isFirstDay) {
    return "RESOLVED";
  }
  return isFirstDay ? "NEW" : "PERSISTING";
}

export interface FeatureSplit {
  readonly on: number;
  readonly partial: number;
  readonly off: number;
  readonly unknown: number;
  readonly items: readonly {
    readonly id: string;
    readonly title: string;
    readonly state: "on" | "partial" | "off" | "unknown";
  }[];
}

export function demoFeatureSplit(features: readonly Feature[], board: DashboardInput | null): FeatureSplit {
  const rows = advise(features, boardFeatureStates(board), false);
  const items = rows.map((r) => ({ id: r.id, title: r.title, state: r.state }));
  return { ...featureStateCounts(rows), items };
}

export interface CoverageProjection {
  readonly configured_reads: {
    readonly accounts: readonly [number, number];
    readonly regions: readonly [number, number];
    readonly clusters: readonly [number, number];
    readonly collectors: readonly [number, number];
  };
  readonly optional_gaps: readonly {
    readonly feature_id: string;
    readonly title: string;
    readonly state: Feature["state"];
    readonly detail: string;
  }[];
  readonly active_suppressions: number;
  readonly summary: string;
}

export function demoCoverageProjection(
  board: Pick<DashboardInput, "coverage">,
  features: readonly Feature[],
  activeSuppressions: number,
): CoverageProjection {
  const gaps = features
    .filter((f) => f.state !== "on" && !f.feature_id.startsWith("bedrock-"))
    .map((f) => ({
      feature_id: f.feature_id,
      title: f.title,
      state: f.state,
      detail: f.adds,
    }));
  const [acOk, acAll] = board.coverage.accounts;
  const [rgOk, rgAll] = board.coverage.regions;
  const [clOk, clAll] = board.coverage.clusters;
  const configuredComplete =
    [board.coverage.accounts, board.coverage.regions, board.coverage.clusters, board.coverage.collectors].every(
      ([read, configured]) => read === configured,
    ) && board.coverage.receipts.every((r) => r.status === "OK");
  const progress = configuredComplete ? "Every configured read completed" : "Some configured reads did not complete";
  return {
    configured_reads: {
      accounts: [acOk, acAll],
      regions: [rgOk, rgAll],
      clusters: [clOk, clAll],
      collectors: board.coverage.collectors,
    },
    optional_gaps: gaps,
    active_suppressions: activeSuppressions,
    summary: `Warden read ${acOk} accounts, ${rgOk} regions and ${clOk} clusters. ${progress} (${gaps.length} optional telemetry sources are off or partial; ${activeSuppressions} signed suppressions active).`,
  };
}

export function demoEvidenceId(seed: string): `e/${string}` {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const digest = createHash("sha256").update(`wardensec demo ev ${seed}`).digest();
  let body = "";
  for (let i = 0; i < 12; i++) body += alphabet[(digest[i] as number) % alphabet.length];
  return `e/${body}`;
}

export function caseFindingRecords(scan: BigBoard, findings: readonly string[], at: string): Evidence[] {
  const records = new Map(scan.evidence?.map((rec) => [rec.eid, rec]));
  return scan.bundle
    .filter((f) => findings.includes(f.finding_id))
    .flatMap((f) =>
      f.evidence.flatMap((citation) => {
        const rec = records.get(citation.ref);
        if (!rec || rec.ahash !== citation.ahash_at_eval) return [];
        return [
          {
            id: `ev/finding-${rec.eid.slice(2)}`,
            name: "FindingEvidence",
            source: "finding" as const,
            account: rec.source.account,
            region: rec.source.region,
            event_id: null,
            at,
            says: say`The scan cited this record for ${estate(f.title)}.`,
            fields: [
              { field: "finding", value: estate(f.finding_id) },
              { field: "record", value: estate(rec.eid) },
            ],
            actor_ids: [],
          },
        ];
      }),
    );
}
