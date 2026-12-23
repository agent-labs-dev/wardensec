/** The actual stack name encodes its Region so a stored plan never resolves to the home endpoint by default. */
export const REGIONAL_AUDIT_STACK_PREFIX = "wardensec-member-audit-";
export const REGIONAL_AUDIT_TEMPLATE = "wardensec-member.yaml";
export const WATCH_RULES = {
  TrailForwarder: "wardensec-trail",
  TrailForwarderEcr: "wardensec-trail-ecr",
  TrailIntegrity: "wardensec-trail-integrity",
} as const;

export function regionalAuditChangesMatch(
  changes: readonly { logical_id: string; resource_type: string; action: string }[],
): boolean {
  const ids = new Set(Object.keys(WATCH_RULES));
  return (
    changes.length === ids.size &&
    changes.every(
      (row) => row.action === "Add" && row.resource_type === "AWS::Events::Rule" && ids.delete(row.logical_id),
    )
  );
}

/** A repair of an existing regional stack may only add or modify its three forwarding rules, nothing else. */
export function regionalAuditRepairChangesMatch(
  changes: readonly { logical_id: string; resource_type: string; action: string }[],
): boolean {
  const ids = new Set(Object.keys(WATCH_RULES));
  return (
    changes.length > 0 &&
    changes.length <= ids.size &&
    changes.every(
      (row) =>
        (row.action === "Add" || row.action === "Modify") &&
        row.resource_type === "AWS::Events::Rule" &&
        ids.delete(row.logical_id),
    )
  );
}

/** Member-template parameters the approved regional set does not name, at the values the template defaults to. */
export const REGIONAL_AUDIT_DEFAULT_PARAMETERS: Readonly<Record<string, string>> = Object.freeze({
  SpokeRoleName: "Wardensec-Spoke-ReadOnly",
  ManagedBy: "cloudformation",
  SbomExportAccount: "",
});

/**
 * A live regional stack holds the approved configuration only when every approved parameter is present with its
 * approved value and every other parameter sits at its template default. Missing, masked, duplicated or unknown
 * parameters are a different configuration, never a match.
 */
export function regionalAuditParametersMatch(
  live: readonly { readonly key: string; readonly value: string | null }[],
  approved: Readonly<Record<string, string>>,
): boolean {
  const seen = new Map<string, string>();
  for (const { key, value } of live) {
    if (value === null || seen.has(key)) return false;
    seen.set(key, value);
  }
  for (const [key, value] of Object.entries(approved)) {
    if (seen.get(key) !== value) return false;
    seen.delete(key);
  }
  for (const [key, value] of seen) {
    if (REGIONAL_AUDIT_DEFAULT_PARAMETERS[key] !== value) return false;
  }
  return true;
}

const REGION = /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/;

export function memberAuditName(region: string): string | null {
  return REGION.test(region) ? REGIONAL_AUDIT_STACK_PREFIX + region : null;
}

export function memberAuditRegion(name: string): string | null {
  if (!name.startsWith(REGIONAL_AUDIT_STACK_PREFIX)) return null;
  const region = name.slice(REGIONAL_AUDIT_STACK_PREFIX.length);
  return REGION.test(region) ? region : null;
}

export const REGIONAL_AUDIT_RECEIPTS = "gate/derived/regional-audit/";
export const REGIONAL_AUDIT_LAST_ATTEMPTS = "gate/derived/regional-audit-last-attempt/";

export interface RegionalAuditLastAttempt {
  readonly region: string;
  readonly at: string;
  readonly cause: string;
  readonly stack_id: string | null;
  readonly consecutive_failures: number;
}

export function readRegionalAuditLastAttempt(bytes: Uint8Array): RegionalAuditLastAttempt | null {
  try {
    const value = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
    if (
      value === null ||
      typeof value !== "object" ||
      Object.keys(value).length !== 5 ||
      typeof value.region !== "string" ||
      memberAuditName(value.region) === null ||
      typeof value.at !== "string" ||
      !Number.isFinite(Date.parse(value.at)) ||
      typeof value.cause !== "string" ||
      !/^[A-Z0-9_]{1,80}$/.test(value.cause) ||
      (value.stack_id !== null && (typeof value.stack_id !== "string" || value.stack_id.length > 256)) ||
      typeof value.consecutive_failures !== "number" ||
      !Number.isInteger(value.consecutive_failures) ||
      value.consecutive_failures < 0 ||
      value.consecutive_failures > 1_000_000
    )
      return null;
    return value as unknown as RegionalAuditLastAttempt;
  } catch {
    return null;
  }
}

export interface RegionalAuditReceipt {
  readonly region: string;
  readonly at: string;
  readonly state: "submitted" | "deployed" | "failed";
  readonly stack_id: string | null;
  readonly cause: string | null;
  readonly next_step: "inspect_stack_events" | "wait_for_event";
}

export function readRegionalAuditReceipt(bytes: Uint8Array): RegionalAuditReceipt | null {
  try {
    const value = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
    if (
      value === null ||
      typeof value !== "object" ||
      Object.keys(value).length !== 6 ||
      typeof value.region !== "string" ||
      memberAuditName(value.region) === null ||
      typeof value.at !== "string" ||
      !Number.isFinite(Date.parse(value.at)) ||
      (value.state !== "submitted" && value.state !== "deployed" && value.state !== "failed") ||
      (value.stack_id !== null && (typeof value.stack_id !== "string" || value.stack_id.length > 256)) ||
      (value.cause !== null && (typeof value.cause !== "string" || !/^[A-Z0-9_]{1,80}$/.test(value.cause))) ||
      (value.state === "deployed" && value.stack_id === null) ||
      (value.state === "failed" && value.cause === null) ||
      (value.next_step !== "inspect_stack_events" && value.next_step !== "wait_for_event")
    )
      return null;
    return value as unknown as RegionalAuditReceipt;
  } catch {
    return null;
  }
}

export function memberAuditNames(regions: string | null | undefined): string[] {
  return [
    ...new Set(
      (regions ?? "").split(",").flatMap((region) => {
        const name = memberAuditName(region);
        return name === null ? [] : [name];
      }),
    ),
  ].sort();
}

export function withAuditStacks(existing: readonly string[], table: object | undefined): string[] {
  const regional = Object.keys(table ?? {})
    .filter((name) => memberAuditRegion(name) !== null)
    .sort();
  return [...new Set([...regional, ...existing])];
}

/** Single copyable trigger for post-genesis regional forwarding reconciliation through the signed applier path. */
export const REGION_REPAIR_COMMAND = "warden refresh";
/** Pre-genesis resume trigger that finishes missing regional forwarders with no extra command. */
export const REGION_PRE_GENESIS_COMMAND = "warden setup go";

/** Actionable recovery step when CloudFormation change-set repair is refused (for example deleted rules or disallowed removals). */
export function regionRebuildAction(region: string): string {
  const stack = memberAuditName(region) ?? `${REGIONAL_AUDIT_STACK_PREFIX}${region}`;
  return `Delete the owned ${stack} stack in ${region}, then run ${REGION_REPAIR_COMMAND} so the install service recreates it.`;
}

/** Stored cause codes carried in RegionalAuditReceipt.cause (compatible with existing 6-field receipt format). */
export const REGIONAL_AUDIT_CAUSES = Object.freeze({
  absent: "REGION_STACK_ABSENT",
  reviewInProgress: "REGION_STACK_REVIEW_IN_PROGRESS",
  rulesMissing: "REGION_RULES_MISSING",
  drifted: "REGION_STACK_DRIFTED",
  repairRefused: "REGION_REPAIR_REFUSED",
  readFailed: "REGION_READ_FAILED",
  stackFailed: "STACK_FAILED",
  unverified: "REGION_STACK_UNVERIFIED",
} as const);

export type RegionalForwardingState = "receiving" | "deployed_quiet" | "not_deployed" | "opted_out" | "unread";
export type NotDeployedKind =
  | "absent"
  | "half_made"
  | "rules_missing"
  | "drifted"
  | "stack_failed"
  | "submitted"
  | "unverified";

export interface RegionForwardingInput {
  readonly region: string;
  readonly account?: string;
  readonly isHome: boolean;
  readonly optedOut: boolean;
  /** Most recent observed live input receipt timestamp (ISO) for this Region, or null when none observed. */
  readonly lastReceiptAt: string | null;
  /** Latest stack deployment receipt written by the install service, if any. */
  readonly deployment?: RegionalAuditReceipt;
  /** True when stack or receipt reads failed; never collapsed into absent or quiet. */
  readonly readFailed?: boolean;
  /** False when a stack exists but one or more required EventBridge forwarding rules are missing. */
  readonly rulesVerified?: boolean;
}

export interface RegionForwardingEntry {
  readonly region: string;
  readonly account?: string;
  readonly isHome: boolean;
  readonly state: RegionalForwardingState;
  readonly lastReceiptAt: string | null;
  readonly notDeployedKind?: NotDeployedKind;
  readonly cause: string | null;
  readonly stackId: string | null;
  readonly observedAt: string | null;
  readonly label: string;
  readonly blindGap: string | null;
  readonly action: string | null;
}

export interface RegionalCoverageSummary {
  readonly total: number;
  readonly covered: number;
  readonly receiving: readonly string[];
  readonly deployed_quiet: readonly string[];
  readonly not_deployed: readonly string[];
  readonly opted_out: readonly string[];
  readonly unread: readonly string[];
  readonly entries: readonly RegionForwardingEntry[];
  readonly summaryLine: string;
  readonly repairCommand: string | null;
}

/**
 * Classify one Region's live-event forwarding status from stack/rule verification and live receipt evidence.
 * Shared across setup, gate/applier reconciliation, and console Install/Health/Settings/Coverage pages.
 */
export function classifyRegionForwarding(
  input: RegionForwardingInput,
  repairCommand = REGION_REPAIR_COMMAND,
): RegionForwardingEntry {
  const base = {
    region: input.region,
    ...(input.account === undefined ? {} : { account: input.account }),
    isHome: input.isHome,
    lastReceiptAt: input.lastReceiptAt,
    stackId: input.deployment?.stack_id ?? null,
    observedAt: input.deployment?.at ?? null,
  };
  if (input.optedOut) {
    return {
      ...base,
      state: "opted_out",
      cause: null,
      label: "Opted out of forwarding",
      blindGap: null,
      action: null,
    };
  }
  if (input.readFailed === true || input.deployment?.cause === REGIONAL_AUDIT_CAUSES.readFailed) {
    return {
      ...base,
      state: "unread",
      cause: input.deployment?.cause ?? REGIONAL_AUDIT_CAUSES.readFailed,
      label: "Could not read forwarding status",
      blindGap: `Forwarding status in ${input.region} could not be read; live event coverage there is unproven.`,
      action: null,
    };
  }
  if (input.isHome) {
    if (input.rulesVerified === false) {
      return {
        ...base,
        state: "not_deployed",
        notDeployedKind: "rules_missing",
        cause: REGIONAL_AUDIT_CAUSES.rulesMissing,
        label: "Forwarding rules missing",
        blindGap: `Live CloudTrail detection is blind in ${input.region} (EventBridge forwarding rules missing).`,
        action: repairCommand,
      };
    }
    if (input.lastReceiptAt !== null) {
      return { ...base, state: "receiving", cause: null, label: "Receiving", blindGap: null, action: null };
    }
    return {
      ...base,
      state: "deployed_quiet",
      cause: null,
      label: "Forwarder on, no events yet",
      blindGap: null,
      action: null,
    };
  }
  const dep = input.deployment;
  if (dep?.state === "deployed") {
    if (input.rulesVerified === false) {
      return {
        ...base,
        state: "not_deployed",
        notDeployedKind: "rules_missing",
        cause: REGIONAL_AUDIT_CAUSES.rulesMissing,
        label: "Forwarding rules missing",
        blindGap: `Live CloudTrail detection is blind in ${input.region} (EventBridge forwarding rules missing).`,
        action: regionRebuildAction(input.region),
      };
    }
    if (input.lastReceiptAt !== null) {
      return { ...base, state: "receiving", cause: null, label: "Receiving", blindGap: null, action: null };
    }
    return {
      ...base,
      state: "deployed_quiet",
      cause: null,
      label: "Forwarder on, no events yet",
      blindGap: null,
      action: null,
    };
  }
  if (dep?.state === "submitted") {
    return {
      ...base,
      state: "not_deployed",
      notDeployedKind: "submitted",
      cause: null,
      label: "Forwarder creating",
      blindGap: `Live CloudTrail detection is blind in ${input.region} until forwarding finishes creating.`,
      action: repairCommand,
    };
  }
  if (dep?.state === "failed") {
    if (dep.cause === REGIONAL_AUDIT_CAUSES.reviewInProgress) {
      return {
        ...base,
        state: "not_deployed",
        notDeployedKind: "half_made",
        cause: dep.cause,
        label: "Half-made: change set not executed",
        blindGap: `Live CloudTrail detection is blind in ${input.region} (change set not executed).`,
        action: repairCommand,
      };
    }
    if (dep.cause === REGIONAL_AUDIT_CAUSES.rulesMissing) {
      return {
        ...base,
        state: "not_deployed",
        notDeployedKind: "rules_missing",
        cause: dep.cause,
        label: "Forwarding rules missing",
        blindGap: `Live CloudTrail detection is blind in ${input.region} (EventBridge forwarding rules missing).`,
        action: regionRebuildAction(input.region),
      };
    }
    if (dep.cause === REGIONAL_AUDIT_CAUSES.repairRefused) {
      return {
        ...base,
        state: "not_deployed",
        notDeployedKind: "drifted",
        cause: dep.cause,
        label: "Forwarder repair refused",
        blindGap: `Live CloudTrail detection is blind in ${input.region} (forwarding stack repair was refused).`,
        action: regionRebuildAction(input.region),
      };
    }
    if (dep.cause === REGIONAL_AUDIT_CAUSES.drifted) {
      return {
        ...base,
        state: "not_deployed",
        notDeployedKind: "drifted",
        cause: dep.cause,
        label: "Forwarder differs from the approved setup",
        blindGap: `Live CloudTrail detection is blind in ${input.region} (forwarding stack differs from the approved setup).`,
        action: repairCommand,
      };
    }
    if (dep.cause === REGIONAL_AUDIT_CAUSES.stackFailed) {
      return {
        ...base,
        state: "not_deployed",
        notDeployedKind: "stack_failed",
        cause: dep.cause,
        label: "Forwarder stack failed",
        blindGap: `Live CloudTrail detection is blind in ${input.region} (forwarding stack failed).`,
        action: repairCommand,
      };
    }
    if (dep.cause === REGIONAL_AUDIT_CAUSES.absent) {
      return {
        ...base,
        state: "not_deployed",
        notDeployedKind: "absent",
        cause: dep.cause,
        label: "No forwarder",
        blindGap: `Live CloudTrail detection is blind in ${input.region} (no forwarding stack).`,
        action: repairCommand,
      };
    }
    return {
      ...base,
      state: "not_deployed",
      notDeployedKind: dep.stack_id === null ? "absent" : "unverified",
      cause: dep.cause,
      label: "No forwarder",
      blindGap: `Live CloudTrail detection is blind in ${input.region} (no verified forwarding stack).`,
      action: repairCommand,
    };
  }
  return {
    ...base,
    state: "not_deployed",
    notDeployedKind: "absent",
    cause: null,
    label: "No forwarder",
    blindGap: `Live CloudTrail detection is blind in ${input.region} (no forwarding stack).`,
    action: repairCommand,
  };
}

export const regionalForwardingStatus = classifyRegionForwarding;

/** Summarize per-Region forwarding entries into exact counts, lists, and one repair trigger. */
export function summarizeRegionalCoverage(
  entries: readonly RegionForwardingEntry[],
  repairCommand = REGION_REPAIR_COMMAND,
): RegionalCoverageSummary {
  const sorted = [...entries].sort(
    (a, b) => a.region.localeCompare(b.region) || (a.account ?? "").localeCompare(b.account ?? ""),
  );
  const byState = (state: RegionalForwardingState) => [
    ...new Set(sorted.filter((row) => row.state === state).map((row) => row.region)),
  ];
  const receiving = byState("receiving");
  const deployed_quiet = byState("deployed_quiet");
  const not_deployed = byState("not_deployed");
  const opted_out = byState("opted_out");
  const unread = byState("unread");
  const inScope = sorted.filter((row) => row.state !== "opted_out");
  const total = inScope.length;
  const covered = inScope.filter((row) => row.state === "receiving" || row.state === "deployed_quiet").length;
  const parts = [`${covered} of ${total} ${total === 1 ? "Region" : "Regions"} covered`];
  if (not_deployed.length > 0) parts.push(`missing: ${not_deployed.join(", ")}`);
  if (unread.length > 0) parts.push(`unread: ${unread.join(", ")}`);
  return {
    total,
    covered,
    receiving,
    deployed_quiet,
    not_deployed,
    opted_out,
    unread,
    entries: sorted,
    summaryLine: `${parts.join("; ")}.`,
    repairCommand: sorted.some((row) => row.state === "not_deployed" && row.action === repairCommand)
      ? repairCommand
      : null,
  };
}
