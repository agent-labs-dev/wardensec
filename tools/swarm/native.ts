import type { NativeFinding, NativeServiceId, NativeServiceSnapshot } from "./ports.js";
import type { SwarmNames } from "./render.js";
import type { SwarmMoveKind } from "./script.js";

// Side-by-side parser and evaluator for AWS security services running in the same sandbox account and window:
// GuardDuty, Security Hub CSPM, Detective, IAM Access Analyzer, and Inspector. Security Hub CSPM copies of findings imported
// from another native service are marked with dup_of and excluded from double-counting, and PASSED controls are
// ignored. Every service records its enablement timestamp, warm-up hours, AWS Config availability, and any unread
// collection error so comparison claims never omit warm-up limits or treat failed reads as zero detections.

export const NATIVE_SERVICES: readonly NativeServiceId[] = Object.freeze([
  "guardduty",
  "securityhub",
  "detective",
  "accessanalyzer",
  "inspector",
]);

export const NATIVE_LABELS: Readonly<Record<NativeServiceId, string>> = Object.freeze({
  guardduty: "Amazon GuardDuty",
  securityhub: "AWS Security Hub CSPM",
  detective: "Amazon Detective",
  accessanalyzer: "IAM Access Analyzer",
  inspector: "Amazon Inspector",
});

// Every service carries its true reason for being in or out of the comparison verdict (AWS pages: IAM
// access-analyzer-concepts, Detective groups-about, Security Hub CSPM securityhub-standards-schedule). Comparability is
// opt-in: a service counts only when IN_VERDICT lists it, so a newly collected service stays out until it is listed.
const SECURITY_HUB_SCHEDULE =
  "https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-standards-schedule.html";
export const EXTERNAL_ANALYZER_TYPES: ReadonlySet<string> = new Set(["ACCOUNT", "ORGANIZATION"]);
export const NOT_COMPARABLE: Readonly<Partial<Record<NativeServiceId, string>>> = Object.freeze({
  securityhub: `AWS Security Hub CSPM is not comparable in this window. Its controls are change-triggered whenever possible and otherwise periodic, running within 12 or 24 hours of the last run; with AWS Config daily recording, findings may wait until the 24-hour period is complete. Security Hub CSPM checks at least once every 24 hours, which this window does not cover. (${SECURITY_HUB_SCHEDULE})`,

  detective: "Detective documents that a finding group forms within 48 hours of a related finding",
  inspector: "Inspector is a vulnerability scanner, not an activity detector",
});
export const IN_VERDICT: Readonly<Partial<Record<NativeServiceId, string>>> = Object.freeze({
  guardduty:
    "the tool reads findings directly from the GuardDuty API; GuardDuty documents no generation latency, so a finding generated after the window closes is not counted",
  accessanalyzer:
    "external-access findings only; AWS documents that an external-access analyzer may take up to 30 minutes after a policy is modified to update its finding",
});
const ANALYZER_NOT_COVERED =
  "AWS documents that these analyzers generate a finding the next time they scan and states no interval for that scan";
const INTERNAL_OR_UNUSED = /INTERNAL_ACCESS|UNUSED_ACCESS/;

/** Why a service cannot count in the verdict, or null when it is listed in IN_VERDICT and nothing rules it out. */
export function outOfVerdict(
  service: NativeServiceId,
  snap: NativeServiceSnapshot,
  inVerdict: Readonly<Partial<Record<NativeServiceId, string>>> = IN_VERDICT,
  notComparable: Readonly<Partial<Record<NativeServiceId, string>>> = NOT_COMPARABLE,
): string | null {
  const ruled = notComparable[service];
  if (ruled !== undefined) return ruled;
  if (inVerdict[service] === undefined) return "not listed as comparable in this window";
  const externalAnalyzer = (snap.analyzer_types ?? []).some((t) => EXTERNAL_ANALYZER_TYPES.has(t));
  if (service === "accessanalyzer" && snap.unread === null && snap.enabled && !externalAnalyzer) {
    return "no external-access analyzer was active";
  }
  return null;
}

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {});
const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const arr = (v: unknown): readonly unknown[] => (Array.isArray(v) ? v : []);
const uniq = (xs: readonly string[]): string[] => [...new Set(xs.filter((x) => x.length > 0))];

function isoTime(v: unknown): string | null {
  if (v instanceof Date) return Number.isFinite(v.getTime()) ? v.toISOString() : null;
  if (typeof v === "number" && Number.isFinite(v) && v > 0) {
    return new Date(v < 1e12 ? v * 1000 : v).toISOString();
  }
  if (typeof v === "string" && v.length > 0 && Number.isFinite(Date.parse(v))) return v;
  return null;
}

function collectStrings(v: unknown, out: string[], depth = 0): void {
  if (depth > 6 || out.length >= 64) return;
  if (typeof v === "string") {
    if (v.length > 0 && v.length <= 512) out.push(v);
    return;
  }
  if (Array.isArray(v)) {
    for (const item of v.slice(0, 25)) collectStrings(item, out, depth + 1);
    return;
  }
  if (v !== null && typeof v === "object") {
    for (const [k, val] of Object.entries(v as Obj).slice(0, 32)) {
      if (val !== null && typeof val === "object") {
        collectStrings(val, out, depth + 1);
      } else if (/arn|name|id|principal|role|user|resource|session/i.test(k)) {
        collectStrings(val, out, depth + 1);
      }
    }
  }
}

export function parseGuardDutyFindings(raw: readonly unknown[]): NativeFinding[] {
  const out: NativeFinding[] = [];
  for (const item of raw) {
    const f = obj(item);
    const id = str(f.Id);
    const type = str(f.Type);
    const created = isoTime(f.CreatedAt);
    if (id === null || type === null || created === null) continue;
    const resources: string[] = [];
    collectStrings(f.Resource, resources);
    collectStrings(obj(f.Service).Action, resources);
    out.push({
      service: "guardduty",
      id,
      type,
      title: str(f.Title) ?? type,
      severity: f.Severity !== undefined && f.Severity !== null ? String(f.Severity) : null,
      created_at: created,
      updated_at: isoTime(f.UpdatedAt),
      resources: uniq(resources),
      dup_of: null,
    });
  }
  return out;
}

export function parseSecurityHubFindings(raw: readonly unknown[]): NativeFinding[] {
  const out: NativeFinding[] = [];
  for (const item of raw) {
    const f = obj(item);
    const id = str(f.Id);
    const created = isoTime(f.CreatedAt);
    if (id === null || created === null) continue;
    const compliance = obj(f.Compliance);
    if (str(compliance.Status) === "PASSED") continue;
    const productArn = str(f.ProductArn) ?? "";
    const generatorId = str(f.GeneratorId) ?? str(f.Title) ?? "securityhub";
    const productFields = obj(f.ProductFields);
    let dupOf: string | null = null;
    if (/:product\/aws\/(guardduty|access-analyzer|inspector|detective)$/i.test(productArn)) {
      dupOf = str(productFields["aws/guardduty/service/eventFirstSeen"]) !== null ? id : productArn;
    }
    const resources: string[] = [];
    for (const res of arr(f.Resources)) {
      const r = obj(res);
      const rid = str(r.Id);
      if (rid !== null) resources.push(rid);
      collectStrings(r.Details, resources);
    }
    const sevObj = obj(f.Severity);
    out.push({
      service: "securityhub",
      id,
      type: str(compliance.SecurityControlId) ?? generatorId,
      title: str(f.Title) ?? generatorId,
      severity: str(sevObj.Label) ?? (f.Severity !== undefined && f.Severity !== null ? String(f.Severity) : null),
      created_at: created,
      updated_at: isoTime(f.UpdatedAt),
      resources: uniq(resources),
      dup_of: dupOf,
    });
  }
  return out;
}

export function parseDetectiveInvestigations(raw: readonly unknown[]): NativeFinding[] {
  const out: NativeFinding[] = [];
  for (const item of raw) {
    const d = obj(item);
    const id = str(d.InvestigationId);
    const created = isoTime(d.CreatedTime);
    if (id === null || created === null) continue;
    const resources = uniq([str(d.EntityArn) ?? "", str(d.EntityType) ?? ""]);
    out.push({
      service: "detective",
      id,
      type: str(d.EntityType) ?? "Investigation",
      title: str(d.State) ?? "Investigation",
      severity: str(d.Severity),
      created_at: created,
      updated_at: null,
      resources,
      dup_of: null,
    });
  }
  return out;
}

export function parseAccessAnalyzerFindings(raw: readonly unknown[]): NativeFinding[] {
  const out: NativeFinding[] = [];
  for (const item of raw) {
    const f = obj(item);
    const id = str(f.id);
    const created = isoTime(f.createdAt);
    if (id === null || created === null) continue;
    if (str(f.status) === "RESOLVED") continue;
    const resources = uniq([str(f.resource) ?? "", str(f.resourceType) ?? ""]);
    out.push({
      service: "accessanalyzer",
      id,
      type: str(f.findingType) ?? str(f.resourceType) ?? "Finding",
      title: str(f.findingType) ?? "Access Analyzer finding",
      severity: null,
      created_at: created,
      updated_at: isoTime(f.updatedAt),
      resources,
      dup_of: null,
      analyzer_type: str(f.analyzerType),
    });
  }
  return out;
}

export function parseInspectorFindings(raw: readonly unknown[]): NativeFinding[] {
  const out: NativeFinding[] = [];
  for (const item of raw) {
    const f = obj(item);
    const id = str(f.findingArn);
    const created = isoTime(f.firstObservedAt);
    if (id === null || created === null) continue;
    const resources: string[] = [];
    for (const res of arr(f.resources)) {
      const r = obj(res);
      const rid = str(r.id);
      if (rid !== null) resources.push(rid);
    }
    out.push({
      service: "inspector",
      id,
      type: str(f.type) ?? "InspectorFinding",
      title: str(f.title) ?? str(f.type) ?? "Inspector finding",
      severity: str(f.severity),
      created_at: created,
      updated_at: isoTime(f.updatedAt),
      resources: uniq(resources),
      dup_of: null,
    });
  }
  return out;
}

export interface NativeServiceEvaluation {
  readonly service: NativeServiceId;
  readonly label: string;
  readonly enabled: boolean | null;
  readonly enabled_at: string | null;
  readonly warm_hours: number | null;
  readonly config_enabled: boolean | null;
  readonly qualification: string;
  readonly unread: string | null;
  readonly matched_findings: number | null;
  readonly duplicate_imports_excluded: number;
  readonly seen: boolean;
  readonly first_finding_at: string | null;
  readonly first_finding_s: number | null;
  readonly finding_types: readonly string[];
  readonly matched_steps: readonly SwarmMoveKind[];
  readonly comparable: boolean;
  readonly in_verdict: boolean;
  readonly verdict_reason: string | null;
  readonly not_comparable: string | null;
  readonly excluded_findings: number;
}

function classifyStep(finding: NativeFinding, names: SwarmNames): SwarmMoveKind[] {
  const hay = `${finding.type} ${finding.title} ${finding.resources.join(" ")}`;
  const steps: SwarmMoveKind[] = [];
  if (hay.includes(names.deniedRole())) steps.push("denied_probe");
  const isRecon = /Recon|Discovery|Enumeration|UnauthorizedAccess|InstanceCredentialExfiltration|Stolen/i.test(
    finding.type,
  );
  if (isRecon) steps.push("stolen_read");
  if (
    hay.includes(`${names.run}-r-probe-i`) ||
    (!isRecon && /CreateRole|Persistence:IAM|Policy:IAM/i.test(finding.type) && hay.includes(names.caller_role))
  ) {
    steps.push("decoy_role");
  }
  if (steps.length === 0 && (hay.includes(names.caller_role) || hay.includes(names.path))) {
    steps.push("decoy_role");
  }
  return [...new Set(steps)];
}

export function qualificationNote(snap: NativeServiceSnapshot, warmHours: number | null): string {
  if (snap.unread !== null) return `Unread during collection: ${snap.unread}`;
  if (snap.enabled === null) return "Enablement was not observed during the run.";
  if (!snap.enabled) return "Not enabled in this account during the run.";
  const warmText = warmHours === null ? "enable time unknown" : `${warmHours.toFixed(1)} h warm before first move`;
  if (snap.service === "guardduty") {
    return warmHours !== null && warmHours < 24
      ? `Enabled (${warmText}); anomaly baselines require longer history, so behavioural misses are expected.`
      : `Enabled (${warmText}).`;
  }
  if (snap.service === "detective") {
    return warmHours !== null && warmHours < 48
      ? `Enabled (${warmText}); Detective requires 48 h to 14 d of graph ingestion before behavioural investigations qualify.`
      : `Enabled (${warmText}).`;
  }
  if (snap.service === "securityhub") {
    return snap.config_enabled === false
      ? `Enabled (${warmText}); AWS Config is off in this account, so Config-backed posture controls produce no evaluations.`
      : `Enabled (${warmText}).`;
  }
  if (snap.service === "accessanalyzer") {
    return `Enabled (${warmText}); external-access analyzer checks cross-account resource policies, not in-account deny-all decoys.`;
  }
  return `Enabled (${warmText}); vulnerability scanning covers ECR images and Lambda functions, not IAM control-plane moves.`;
}

export function evaluateNativeServices(
  snapshots: readonly NativeServiceSnapshot[],
  names: SwarmNames,
  firstMoveMs: number,
  windowEndMs: number,
): readonly NativeServiceEvaluation[] {
  const byId = new Map(snapshots.map((s) => [s.service, s]));
  const needles = [names.caller_role, names.path, `wd-swarm-${names.run}`];

  return NATIVE_SERVICES.map((service) => {
    const snap: NativeServiceSnapshot = byId.get(service) ?? {
      service,
      enabled: null,
      enabled_at: null,
      note: "not collected",
      read_at: null,
      unread: "service not collected",
      findings: [],
    };
    // Older collectors wrote false with this note on every failed read.
    const enabled =
      snap.unread !== null && snap.note === "unread" && snap.enabled === false ? null : (snap.enabled ?? null);
    const unread = snap.unread ?? (enabled === null ? "enablement was not observed" : null);
    const notComparable = outOfVerdict(service, snap);
    const inVerdict = notComparable === null && enabled === true && unread === null;
    const verdictReason = inVerdict ? (IN_VERDICT[service] ?? null) : null;
    const otherAnalyzers = (snap.analyzer_types ?? []).some((t) => INTERNAL_OR_UNUSED.test(t));
    const analyzerApart = (excluded: number): string | null =>
      service === "accessanalyzer" && (otherAnalyzers || excluded > 0)
        ? `internal-access and unused-access findings (${excluded} in the window): ${ANALYZER_NOT_COVERED}`
        : null;
    const guardDuty = byId.get("guardduty");
    const importsNote =
      service !== "securityhub"
        ? null
        : guardDuty?.enabled === true && guardDuty.unread === null
          ? "Its imports of GuardDuty findings are counted under GuardDuty"
          : `Its imports of GuardDuty findings were not counted because GuardDuty was not ${guardDuty === undefined || guardDuty.unread !== null ? "read" : "enabled"} in this run`;
    const apart = (excluded: number): string | null => {
      const parts = [notComparable, analyzerApart(excluded), importsNote].filter((x): x is string => x !== null);
      return parts.length === 0 ? null : parts.reduce((acc, p) => (/[.)]$/.test(acc) ? `${acc} ${p}` : `${acc}; ${p}`));
    };
    const enabledMs = snap.enabled_at === null ? null : Date.parse(snap.enabled_at);
    const warmHours =
      enabledMs !== null && Number.isFinite(enabledMs) ? Math.max(0, (firstMoveMs - enabledMs) / 3_600_000) : null;

    if (unread !== null) {
      return {
        service,
        label: NATIVE_LABELS[service],
        enabled,
        enabled_at: snap.enabled_at,
        warm_hours: warmHours,
        config_enabled: snap.config_enabled ?? null,
        qualification: qualificationNote({ ...snap, enabled, unread }, warmHours),
        unread,
        matched_findings: null,
        duplicate_imports_excluded: 0,
        seen: false,
        first_finding_at: null,
        first_finding_s: null,
        finding_types: [],
        matched_steps: [],
        comparable: notComparable === null,
        in_verdict: inVerdict,
        verdict_reason: verdictReason,
        not_comparable: apart(0),
        excluded_findings: 0,
      };
    }

    const inWindow = enabled
      ? snap.findings.filter((f) => {
          const at = Date.parse(f.created_at);
          if (!Number.isFinite(at) || at < firstMoveMs || at > windowEndMs) return false;
          const blob = `${f.title} ${f.type} ${f.resources.join(" ")}`;
          return needles.some((needle) => blob.includes(needle));
        })
      : [];

    const covered = (f: NativeFinding): boolean =>
      service !== "accessanalyzer" || EXTERNAL_ANALYZER_TYPES.has(f.analyzer_type ?? "");
    const excluded = inWindow.filter((f) => !covered(f)).length;
    const dupes = inWindow.filter((f) => covered(f) && f.dup_of !== null);
    const primary = inWindow.filter((f) => covered(f) && f.dup_of === null);
    const times = primary.map((f) => Date.parse(f.created_at)).sort((a, b) => a - b);
    const firstAt = times[0];
    const matchedSteps = [...new Set(primary.flatMap((f) => classifyStep(f, names)))];

    return {
      service,
      label: NATIVE_LABELS[service],
      enabled,
      enabled_at: snap.enabled_at,
      warm_hours: warmHours,
      config_enabled: snap.config_enabled ?? null,
      qualification: qualificationNote(snap, warmHours),
      unread: null,
      matched_findings: primary.length,
      duplicate_imports_excluded: dupes.length,
      seen: primary.length > 0,
      first_finding_at: firstAt === undefined ? null : new Date(firstAt).toISOString(),
      first_finding_s: firstAt === undefined ? null : Math.max(0, Math.ceil((firstAt - firstMoveMs) / 1000)),
      finding_types: [...new Set(primary.map((f) => f.type))].sort(),
      matched_steps: matchedSteps,
      comparable: notComparable === null,
      in_verdict: inVerdict,
      verdict_reason: verdictReason,
      not_comparable: apart(excluded),
      excluded_findings: excluded,
    };
  });
}
