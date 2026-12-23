// When a match closes. Only on positive evidence of the fix, from a source at least as strong as the one that raised
// it:

import type { ClosureBasis } from "../../collectors/aws/inspector2.js";
import type { Reporter } from "../inventory.js";

export const RAISED_BY = ["scanner", "package_list", "sbom", "digest", "ami", "version"] as const;
export type RaisedBy = (typeof RAISED_BY)[number];

export interface OpenMatch {
  resource: string;
  advisory: string;
  raised_by: RaisedBy;
  raised_at: string;
  last_seen_at: string;
  /** What ran when the match was raised. */
  digest?: string;
  ami?: string;
  version?: string;
}

export interface Observation {
  at: string;
  /** The run's matcher or scanner still reports this id on this resource. */
  matched: boolean;
  scanner?: {
    status: "ACTIVE" | "SUPPRESSED" | "CLOSED";
    closure?: ClosureBasis;
    covered: boolean;
    scanned_at?: string;
  };
  packageList?: {
    read: "complete" | "unfinished" | "denied" | "budget" | "stale";
    /** The fixed version is listed, or the package is gone. */
    shows_fix: boolean;
    reported_by: Reporter;
  };
  /** What runs now: a digest from the registry or workload, an AMI from EC2, a version from an API or a node. */
  now_runs?: { digest?: string; ami?: string; version?: string; reported_by?: Reporter };
  /** Sight lost: the resource fell to `none`, or its read did not finish. */
  sight?: "none" | "unfinished";
  disposition?: { reason: string; at: string };
  /** The advisory was withdrawn: its open findings stay open until a keeper closes them. */
  withdrawn?: { by: string; at: string };
}

export const LOST_SIGHT = ["coverage_lapsed", "no_knowledge", "read_unfinished", "not_seen"] as const;
export type LostSight = (typeof LOST_SIGHT)[number];

export type Resolution =
  | { state: "closed"; by: "scanner" | "package_list" | "new_digest" | "new_ami" | "new_version" }
  | { state: "closed"; by: "disposition"; reason: string }
  | { state: "open"; label: "affected" }
  | { state: "open"; label: "withdrawn_by_source"; since: string; by: string; at: string }
  | { state: "open"; label: "reported_fixed_by_instance" | "reported_fixed_by_node"; since: string }
  | { state: "open"; label: "last_seen_affected"; since: string; reason: LostSight };

// A package list is the instance's (or an SBOM's) own word; it closes only what a package list raised.
const LIST_RAISED: ReadonlySet<RaisedBy> = new Set(["package_list", "sbom"]);
const SELF: ReadonlySet<Reporter> = new Set(["instance", "node"]);

export function resolve(m: OpenMatch, o: Observation): Resolution {
  if (o.disposition !== undefined) return { state: "closed", by: "disposition", reason: o.disposition.reason };
  if (o.matched) return { state: "open", label: "affected" };
  const since = m.last_seen_at;
  // A withdrawal stops new matches; it never closes one by itself.
  if (o.withdrawn !== undefined) {
    return { state: "open", label: "withdrawn_by_source", since, by: o.withdrawn.by, at: o.withdrawn.at };
  }
  const s = o.scanner;
  if (
    s?.status === "CLOSED" &&
    s.closure === "rescanned" &&
    s.covered &&
    s.scanned_at !== undefined &&
    Date.parse(s.scanned_at) > Date.parse(m.last_seen_at)
  ) {
    return { state: "closed", by: "scanner" };
  }
  const run = o.now_runs;
  if (run !== undefined) {
    const self = run.reported_by !== undefined && SELF.has(run.reported_by);
    const changed: "new_digest" | "new_ami" | "new_version" | undefined =
      m.digest !== undefined && run.digest !== undefined && run.digest !== m.digest
        ? "new_digest"
        : m.ami !== undefined && run.ami !== undefined && run.ami !== m.ami
          ? "new_ami"
          : m.version !== undefined && run.version !== undefined && run.version !== m.version
            ? "new_version"
            : undefined;
    // A digest, AMI or version the host or node reports about itself never closes a match by itself.
    if (changed !== undefined && !self) return { state: "closed", by: changed };
    if (changed !== undefined) {
      return {
        state: "open",
        label: run.reported_by === "node" ? "reported_fixed_by_node" : "reported_fixed_by_instance",
        since,
      };
    }
  }
  const list = o.packageList;
  if (list !== undefined && list.read === "complete" && list.shows_fix) {
    if (LIST_RAISED.has(m.raised_by)) return { state: "closed", by: "package_list" };
    if (SELF.has(list.reported_by)) {
      return {
        state: "open",
        label: list.reported_by === "node" ? "reported_fixed_by_node" : "reported_fixed_by_instance",
        since,
      };
    }
  }
  const reason: LostSight =
    s?.status === "CLOSED" && (s.closure === "lapsed" || s.closure === "unknown" || !s.covered)
      ? "coverage_lapsed"
      : o.sight === "none"
        ? "no_knowledge"
        : o.sight === "unfinished" || (list !== undefined && list.read !== "complete")
          ? "read_unfinished"
          : "not_seen";
  return { state: "open", label: "last_seen_affected", since, reason };
}
