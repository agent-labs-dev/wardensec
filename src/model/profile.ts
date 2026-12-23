import { z } from "zod";
import type { EvidenceKind } from "./evidence.js";
import type { FindingMode } from "./finding.js";
import type { CollectorId } from "./receipt.js";

// A run profile: what one scheduled run reads and what it keeps. `full` is the daily run as it has always been. `log`
// is the hourly companion: the log-shaped collectors only, the log-shaped findings only, its own state prefix and its
// own gate, beside the daily run and never instead of it.
export const RunProfile = z.enum(["full", "log"]);
export type RunProfile = z.infer<typeof RunProfile>;

// What a `log` run dials.
export const LOG_PROFILE_COLLECTORS: ReadonlySet<CollectorId> = new Set<CollectorId>([
  "cloudtrail-events",
  "cloudtrail-posture",
  "guardduty",
  "ec2",
  "eks-audit",
]);

// What a `log` run a tick started dials: the events cells alone, which it answers from the lane's objects the tick read
// (run/collect.ts laneEventsCell), never LookupEvents. The held snapshot and the ticks' refreshed records are laid over
// as for any log run; ec2, GuardDuty and the audit stream wait for the hourly check.
export const LANE_TRIGGERED_COLLECTORS: ReadonlySet<CollectorId> = new Set<CollectorId>(["cloudtrail-events"]);

export function profileReads(profile: RunProfile, collector: CollectorId, laneSourced = false): boolean {
  if (profile === "log" && laneSourced) return LANE_TRIGGERED_COLLECTORS.has(collector);
  return profile === "full" || LOG_PROFILE_COLLECTORS.has(collector);
}

// Where a `log` run reads only some of a collector's kinds: `eks-audit` sends its narrow hourly queries only, so the
// hourly run holds the stream probe and the four hourly slices and none of the daily classes.
export const LOG_PROFILE_KINDS: Readonly<Partial<Record<CollectorId, ReadonlySet<EvidenceKind>>>> = {
  "eks-audit": new Set<EvidenceKind>([
    "eksaudit.stream",
    "eksaudit.rbac_write",
    "eksaudit.awsauth_write",
    "eksaudit.anonymous",
    "eksaudit.self_admission",
  ]),
};

export function profileReadsKind(profile: RunProfile, collector: CollectorId, kind: EvidenceKind | null): boolean {
  if (!profileReads(profile, collector)) return false;
  if (profile === "full" || kind === null) return true;
  const only = LOG_PROFILE_KINDS[collector];
  return only === undefined || only.has(kind);
}

// What a `log` run keeps of what its rules emit.
export const LOG_PROFILE_MODES: ReadonlySet<FindingMode> = new Set<FindingMode>(["log", "behavioral", "meta"]);

export function profileKeeps(profile: RunProfile, mode: FindingMode): boolean {
  return profile === "full" || LOG_PROFILE_MODES.has(mode);
}
