import { type Evidence, estate } from "../console/model/cases.js";
import { CASE_AUDIT_WORDS as WORDS } from "../console/words/case-audit.js";
import { admitValue } from "../fieldpolicy/finding-value.js";
import type { EvidenceStore } from "../intel/store.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { type Eid, type FindingId, IsoDateTime, sha256Hex } from "../model/primitives.js";
import { auditTargetField } from "../normalise/eks-audit.js";
import type { Names } from "./case-names.js";

type AuditField = keyof typeof WORDS.fields;

export function isKubeAudit(row: EvidenceRecord): boolean {
  return (
    row.source.api === "logs:GetQueryResults" &&
    row.kind.startsWith("eksaudit.") &&
    row.kind !== "eksaudit.stream" &&
    row.kind !== "eksaudit.principal"
  );
}

function auditGroup(row: EvidenceRecord, names: Names): Evidence | null {
  const { material, volatile, untrusted } = row;
  const first = IsoDateTime.safeParse(volatile.first);
  const last = IsoDateTime.safeParse(volatile.last);
  const count = volatile.count;
  if (
    !first.success ||
    !last.success ||
    Date.parse(first.data) > Date.parse(last.data) ||
    Date.parse(last.data) > Date.parse(row.observed_at) ||
    typeof count !== "number" ||
    !Number.isSafeInteger(count) ||
    count < 1
  )
    return null;

  const field = (key: AuditField, value: unknown): Evidence["fields"] =>
    (typeof value === "string" && value !== "") || typeof value === "number"
      ? [{ field: key, value: estate(admitValue(String(value), key)) }]
      : [];
  // Names passed admission on the full value before the normalizer put them in the display side table.
  const name = (key: AuditField, path: string): Evidence["fields"] => {
    const ref = untrusted[path];
    const display = ref === undefined ? undefined : names.expand(ref)?.display;
    if (display === undefined) return [];
    const text = display.text.slice(0, 500);
    const clipped = text.length < display.text.length;
    return [{ field: key, value: estate(display.truncated || clipped ? `${text}...` : text) }];
  };
  const targetField = auditTargetField(material.apiGroup, material.resource);
  const pod = targetField === "pod";
  // The self-admission query groups by the exact object name. The other queries only name a unanimous group.
  const target = name(
    targetField ?? "object",
    row.kind === "eksaudit.self_admission" ? "material.name" : "volatile.workload_name",
  );
  const exec = pod && material.subresource === "exec";
  const group: Omit<Evidence, "id"> = {
    at: last.data,
    source: "k8s_audit",
    account: row.source.account,
    region: row.source.region,
    name: row.source.api,
    event_id: row.eid,
    says: [(exec ? WORDS.exec : WORDS.observed) + (pod && target.length === 0 ? WORDS.pod_unavailable : "")],
    fields: [
      ...name("actor", "material.username"),
      ...name("impersonated_user", "material.impersonated_user"),
      ...field("cluster", row.source.cluster),
      ...(material.namespace === undefined
        ? name("namespace", "material.namespace")
        : field("namespace", material.namespace)),
      ...target,
      ...field("resource", material.resource),
      ...field("action", material.subresource ?? material.verb),
      ...(material.subresource === undefined ? [] : field("verb", material.verb)),
      ...field("first", first.data),
      ...field("last", last.data),
      ...field("count", count),
      ...field("response", material.code),
    ],
    actor_ids: [],
  };
  // A later scan can reuse this record's eid for a different request window. A carried citation must still
  // resolve to the window it described. Neither collection time nor per-run display handles enter this id.
  const version = sha256Hex(JSON.stringify([row.ahash, row.vhash, group])).slice(0, 32);
  return { id: `ev/e-${row.eid.slice(2)}-${version}`, ...group };
}

export function citedAuditGroups(
  findings: readonly FindingId[],
  store: EvidenceStore,
  names: Names,
): ReadonlyMap<string, Evidence> {
  const groups = new Map<string, Evidence>();
  for (const id of findings) {
    const finding = store.findings.get(id);
    if (finding === undefined) continue;
    for (const citation of finding.evidence) {
      if (!citation.ref.startsWith("e/") || groups.has(citation.ref)) continue;
      const row = store.evidence.get(citation.ref as Eid);
      if (
        row === undefined ||
        !isKubeAudit(row) ||
        row.ahash !== citation.ahash_at_eval ||
        row.collector_run_id !== store.run_id ||
        Date.parse(row.observed_at) > Date.parse(finding.last_seen)
      )
        continue;
      const group = auditGroup(row, names);
      if (group !== null) groups.set(citation.ref, group);
    }
  }
  return groups;
}
