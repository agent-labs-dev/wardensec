import { createHash } from "node:crypto";
import { parseAllDocuments } from "yaml";
import { canonicalJson, type Json, parseTemplateStrict } from "../canon.js";

// The detection derivation, moved from tools/detection-manifest.ts so
// the vendor build and the gate run the same code: every detector the release deploys, by name and content hash
// (CloudWatch alarms, metric filters and their patterns, EventBridge rules and their patterns, the admission policies
// and their bindings of the chart's render), every rule id with the hash of its module, the replay scoreboard, and the
// hash of each organisation-policy statement.

export const DETECTOR_TYPES = [
  "AWS::CloudWatch::Alarm",
  "AWS::CloudWatch::CompositeAlarm",
  "AWS::Events::Rule",
  "AWS::Logs::MetricFilter",
] as const;

export const ADMISSION_KINDS = ["ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"] as const;
export class DetectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DetectionError";
  }
}

export interface ReplayScores {
  date: string;
  basis: "simulated event time";
  scenarios: { id: string; outcome: "passed" | "failed"; span_ms: number; detected: number; expected: number }[];
  live: { id: string; outcome: "detected" | "missed"; first_hit_ms: number | null; score: 0 | 1 }[];
}

export type Named<B extends Uint8Array = Uint8Array> = { readonly name: string; readonly bytes: B };
export interface DetectionSources<B extends Uint8Array = Uint8Array> {
  readonly templates: readonly Named<B>[];
  readonly manifests: readonly Named<B>[];
  /** Rule modules as `src/rules/<pack>/<id>.ts`. */
  readonly rules: readonly { readonly id: string; readonly module: string; readonly bytes: B }[];
  readonly replay?: ReplayScores;
  /** Descriptive coverage only. Adoption compares customer fields independently. */
  readonly readiness?: {
    readonly rules: readonly { id: string; source: string; field: string; path: string; profile?: "full" | "log" }[];
    readonly unread: Readonly<Record<string, string>>;
  };
  readonly scoreboard: readonly string[];
  readonly orgPolicies: readonly Named<B>[];
  /**
   * The WDC1 field table: its rule-fields.json hash and one line per field and enum value (src/rules/custom/upgrade.ts
   * fieldLines). Absent for a derivation that does not read it.
   */
  readonly fields?: { readonly sha256: string; readonly lines: readonly string[] };
}

export const sha = (b: string | Uint8Array) => createHash("sha256").update(b).digest("hex");
export const hashJson = (v: unknown) => sha(canonicalJson(v as Json));
export const byteOrder = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export interface DetectionBody {
  v: 1;
  templates: { template: string; logical_id: string; type: string; sha256: string; pattern_sha256?: string }[];
  admission: { source: string; kind: string; name: string; sha256: string }[];
  rules: { id: string; module: string; sha256: string }[];
  replay?: ReplayScores;
  readiness?: NonNullable<DetectionSources["readiness"]>;
  scoreboard: string[];
  org_policies: { policy: string; sid: string; sha256: string }[];
  fields_sha256?: string;
  fields?: string[];
}

/** The exact bytes of detection.json for these sources. */
export function detectionJson(s: DetectionSources): Buffer {
  return Buffer.from(`${JSON.stringify(detectionBody(s), null, 1)}\n`, "utf8");
}

/** detection.json's body for these sources. */
export function detectionBody(s: DetectionSources): DetectionBody {
  const templates: { template: string; logical_id: string; type: string; sha256: string; pattern_sha256?: string }[] =
    [];
  for (const t of s.templates) {
    const doc = parseTemplateStrict(t.bytes) as { Resources?: Record<string, { Type?: string; Properties?: Json }> };
    for (const [id, r] of Object.entries(doc.Resources ?? {})) {
      if (!(DETECTOR_TYPES as readonly (string | undefined)[]).includes(r.Type)) continue;
      const props = (r.Properties ?? {}) as Record<string, Json>;
      const pattern =
        r.Type === "AWS::Logs::MetricFilter"
          ? props.FilterPattern
          : r.Type === "AWS::Events::Rule"
            ? props.EventPattern
            : undefined;
      // A scheduled rule (the notary's drain) matches no event: it is held by its properties' hash alone.
      const scheduled = r.Type === "AWS::Events::Rule" && props.ScheduleExpression !== undefined;
      if (
        (r.Type === "AWS::Logs::MetricFilter" || r.Type === "AWS::Events::Rule") &&
        pattern === undefined &&
        !scheduled
      ) {
        throw new DetectionError(`${t.name} ${id}: a ${r.Type} with no pattern`);
      }
      templates.push({
        template: t.name,
        logical_id: id,
        type: r.Type as string,
        sha256: hashJson(props),
        ...(pattern === undefined ? {} : { pattern_sha256: hashJson(pattern) }),
      });
    }
  }
  templates.sort((a, b) => byteOrder(a.template, b.template) || byteOrder(a.logical_id, b.logical_id));

  const admission: { source: string; kind: string; name: string; sha256: string }[] = [];
  for (const m of s.manifests) {
    for (const d of parseAllDocuments(Buffer.from(m.bytes).toString("utf8"))) {
      if (d.errors.length > 0) throw new DetectionError(`${m.name}: does not parse`);
      const o = d.toJS() as { kind?: unknown; metadata?: { name?: unknown }; spec?: unknown } | null;
      if (o === null || !(ADMISSION_KINDS as readonly unknown[]).includes(o.kind)) continue;
      if (typeof o.metadata?.name !== "string") throw new DetectionError(`${m.name}: ${String(o.kind)} has no name`);
      admission.push({
        source: m.name,
        kind: o.kind as string,
        name: o.metadata.name,
        sha256: hashJson(o.spec ?? null),
      });
    }
  }
  admission.sort((a, b) => byteOrder(a.kind, b.kind) || byteOrder(a.name, b.name));

  const rules = s.rules
    .map((r) => ({ id: r.id, module: r.module, sha256: sha(r.bytes) }))
    .sort((a, b) => byteOrder(a.id, b.id));

  const orgPolicies: { policy: string; sid: string; sha256: string }[] = [];
  for (const p of s.orgPolicies) {
    const doc = JSON.parse(Buffer.from(p.bytes).toString("utf8")) as { Statement?: { Sid?: unknown }[] };
    const sids = new Set<string>();
    for (const st of doc.Statement ?? []) {
      if (typeof st.Sid !== "string" || sids.has(st.Sid))
        throw new DetectionError(`${p.name}: every statement needs its own Sid`);
      sids.add(st.Sid);
      orgPolicies.push({ policy: p.name, sid: st.Sid, sha256: hashJson(st) });
    }
  }
  orgPolicies.sort((a, b) => byteOrder(a.policy, b.policy) || byteOrder(a.sid, b.sid));

  return {
    v: 1,
    templates,
    admission,
    rules,
    ...(s.replay ? { replay: s.replay } : {}),
    ...(s.readiness ? { readiness: s.readiness } : {}),
    scoreboard: [...s.scoreboard].sort(byteOrder),
    org_policies: orgPolicies,
    ...(s.fields === undefined
      ? {}
      : { fields_sha256: s.fields.sha256, fields: [...new Set(s.fields.lines)].sort(byteOrder) }),
  };
}
