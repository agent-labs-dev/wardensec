import { createHash } from "node:crypto";
import type { FoldState, InstallParamValue } from "../authority/kernel/fold.js";
import {
  EMPTY_VALUE_SHA256,
  type ParamChange,
  type ParamsManifest,
  STACK_TEMPLATES,
  type StackKey,
  TIME_BOXED_PARAMS,
} from "../authority/kernel/kinds/install-params.js";
import { isObject } from "../authority/kernel/kinds/read.js";
import { isConsoleIngressCidrs, isSignerIngressCidrs } from "./cidr-patterns.js";
import { validTrailGroup, validTrailLocation } from "./trail-group.js";

/** The keeper changes supported on an installed stack. Setup closes the bootstrap window before genesis. */
const changes = new Map<string, readonly string[] | null>([
  ["edge.AlertEmail", null],
  ["edge.ConsoleIngressCidrs", null],
  ["edge.SignerIngressCidrs", null],
  ["edge.PasskeySignIn", ["off", "on"]],
  ["edge.SessionHours", Array.from({ length: 24 }, (_, hour) => String(hour + 1))],
  ["gate.OwnerEmail", null],
  ["gate.PagerEmail", null],
  ["hub.AccessLogBucket", null],
  ["hub.AnalystRoleName", null],
  ["hub.ClusterAuditLogGroup", null],
  ["hub.CreateDashboard", ["true", "false"]],
  ["hub.CreateUnusedAccessAnalyzer", ["true", "false"]],
  ["hub.DnsAlarmsPage", ["false"]],
  ["hub.ExportEventBridge", ["no", "yes"]],
  ["hub.ExportSecurityHub", ["no", "yes"]],
  ["hub.FlowLogBucket", null],
  ["hub.NatEgressCidrs", null],
  ["hub.NoticeEmail", null],
  ["hub.OperatorRoleName", null],
  ["hub.OwnerEmail", null],
  ["hub.PagerEndpoint", null],
  ["hub.ReconEnabled", ["yes", "no"]],
  ["hub.SpoolExportDays", null],
  ["hub.SpoolOutboxDays", null],
  ["hub.SpoolTailDays", null],
  ["hub.StateRetentionDays", null],
  ["hub.TrailLogGroupName", null],
  ["hub.TrailLogGroupInAccount", ["true", "false"]],
]);

const stacks = new Set([...changes.keys()].map((key) => key.split(".")[0]));
export const isParameterStack = (stack: string): boolean => stacks.has(stack);

export function parameterTargets(stack: string, name: string): readonly string[] | null {
  return changes.get(`${stack}.${name}`) ?? null;
}

/** A trail location has its own signed hash but only the group form may change it. */
export function changedWith(stack: string, name: string): string | null {
  return stack === "hub" && name === "TrailLogGroupInAccount" ? "TrailLogGroupName" : null;
}

export function installedParameterControl(stack: string, name: string, batch: readonly ParamChange[] = []): boolean {
  const primary = changedWith(stack, name);
  return (
    changes.has(`${stack}.${name}`) && (primary === null || batch.some((c) => c.stack === stack && c.name === primary))
  );
}

/** Without a batch this lists standalone controls. A signed batch can also carry the group's location. */
export function listedParameter(
  manifest: ParamsManifest,
  stack: StackKey,
  name: string,
  batch: readonly ParamChange[] = [],
): boolean {
  const entry = manifest.templates.get(STACK_TEMPLATES[stack])?.get(name);
  return (
    installedParameterControl(stack, name, batch) &&
    entry?.class === "keeper" &&
    entry.public &&
    !TIME_BOXED_PARAMS.includes(name) &&
    !manifest.time_boxed.includes(name)
  );
}

export function supportsParameter(
  manifest: ParamsManifest,
  state: FoldState,
  ecs: boolean,
  stack: StackKey,
  name: string,
  batch: readonly ParamChange[] = [],
): boolean {
  if (!listedParameter(manifest, stack, name, batch)) return false;
  if (stack === "edge" && name === "ConsoleIngressCidrs") return ecs;
  if (name === "FlowLogBucket") {
    const sensor = state.policy["sensors.flowlogs"];
    return isObject(sensor) && sensor.on === true;
  }
  return name !== "ClusterAuditLogGroup" || !ecs;
}

/** A log group name never identifies its account. Only the signed flag may enable local filters. */
export function validTrailChange(batch: readonly ParamChange[], prior: string | null | undefined): boolean {
  const group = batch.find((c) => c.stack === "hub" && c.name === "TrailLogGroupName");
  const flag = batch.find((c) => c.stack === "hub" && c.name === "TrailLogGroupInAccount");
  if (!group) return !flag;
  return validTrailLocation(group.shown, flag ? flag.shown : prior);
}

/** Check both effective rows, including the original location when a name change kept it. */
export function changedTrailFlag(params: readonly InstallParamValue[]): "true" | "false" | null | undefined {
  const group = params.find((p) => p.stack === "hub" && p.name === "TrailLogGroupName");
  const flag = params.find((p) => p.stack === "hub" && p.name === "TrailLogGroupInAccount");
  if (group?.by == null && flag?.by == null) return undefined;
  const checked = (p: InstallParamValue | undefined) =>
    p?.shown != null && createHash("sha256").update(p.shown).digest("hex") === p.value_sha256 ? p.shown : null;
  const value = checked(flag);
  return validTrailLocation(checked(group), value) ? value : null;
}

export function supportsParameterValue(stack: string, name: string, value: string): boolean {
  if (stack === "hub" && name === "TrailLogGroupName") return validTrailGroup(value);
  if (stack === "hub" && name === "AuditorRoleName") return false;
  if (stack === "edge" && name === "ConsoleIngressCidrs") return isConsoleIngressCidrs(value);
  if (stack === "edge" && name === "SignerIngressCidrs") return isSignerIngressCidrs(value);
  return parameterTargets(stack, name)?.includes(value) ?? true;
}

// The global DNS watcher's pattern as EventBridge counts it, at the longest partition, Region, account and V2 deploy
// role suffix: its fixed part and each zone id with its quotes and comma (tools/alarms.test.ts holds this to the
// template's own rendering).
export const WATCHER_PATTERN_FIXED_CHARS = 480;
export const EVENT_PATTERN_MAX_CHARS = 2048;

export function watcherPatternChars(ids: readonly string[]): number {
  return WATCHER_PATTERN_FIXED_CHARS + ids.reduce((n, id) => n + id.length + 3, 0);
}

export function watcherZonesFit(list: string): boolean {
  return list === "" || watcherPatternChars(list.split(",")) <= EVENT_PATTERN_MAX_CHARS;
}

export function keepsWatcherZones(original: string, next: string): boolean {
  return (
    (next === "" || (watcherZonesFit(next) && next.split(",").every((id) => /^Z[A-Z0-9]{1,32}$/.test(id)))) &&
    (original === "" || next === original || next.startsWith(`${original},`))
  );
}

type Address = Pick<InstallParamValue, "value_sha256" | "shown">;
export function parameterAddressesConflict(notice: Address | undefined, owner: Address | undefined): boolean {
  if (!notice || !owner || notice.value_sha256 === EMPTY_VALUE_SHA256 || owner.value_sha256 === EMPTY_VALUE_SHA256)
    return false;
  return (
    notice.value_sha256 === owner.value_sha256 ||
    (notice.shown != null && owner.shown != null && notice.shown.toLowerCase() === owner.shown.toLowerCase())
  );
}
