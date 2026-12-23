import type { Feature } from "../console/model/cases.js";
import { quarantineShown } from "../console/model/cases.js";
import { dateTimeWords } from "../console/words/when.js";
import type { EvidenceStore } from "../intel/store.js";
import type { JsonValue } from "../model/primitives.js";

function object(value: JsonValue | undefined) {
  return value === null || typeof value !== "object" || Array.isArray(value) ? undefined : value;
}

/** Settings read directly by this full scan. A log receipt alone does not say that logging is enabled. */
export function observedSettings(store: Pick<EvidenceStore, "profile" | "run_id" | "byKind" | "evidence">): Feature[] {
  if (store.profile !== "full") return [];
  const out: Feature[] = [];
  const observed = new Set<string>();
  for (const id of store.byKind.get("cloudtrail.trail") ?? []) {
    const row = store.evidence.get(id);
    const material = object(row?.material);
    if (
      row === undefined ||
      row.collector_run_id !== store.run_id ||
      material?.IsOrganizationTrail !== true ||
      material.IsMultiRegionTrail !== true ||
      object(material.Status)?.IsLogging !== true
    )
      continue;
    out.push({
      feature_id: "org-trail",
      title: "Multi-Region organization trail",
      state: "on",
      adds: `CloudTrail read ${dateTimeWords(Date.parse(row.observed_at))}.`,
      usd_month: null,
      price_basis: "",
      how: "",
    });
    break;
  }
  for (const id of store.byKind.get("eks.cluster") ?? []) {
    if (out.length === 20) break;
    const row = store.evidence.get(id);
    const cluster = row?.cluster_attribution?.cluster ?? row?.source.cluster;
    const logging = object(object(row?.material)?.logging)?.clusterLogging;
    if (row === undefined || row.collector_run_id !== store.run_id || cluster === undefined || !Array.isArray(logging))
      continue;
    const key = `${row.source.account}/${row.source.region}/${cluster}`;
    if (
      observed.has(key) ||
      !logging.every((group) => {
        const data = object(group);
        return typeof data?.enabled === "boolean" && Array.isArray(data.types);
      })
    )
      continue;
    observed.add(key);
    const on = logging.some((group) => {
      const data = object(group);
      return data?.enabled === true && Array.isArray(data.types) && data.types.includes("audit");
    });
    out.push({
      feature_id: `eks-audit-${out.length}`,
      title: `EKS audit logging: ${quarantineShown(cluster)}`,
      state: on ? "on" : "off",
      adds: `EKS read ${dateTimeWords(Date.parse(row.observed_at))} in ${row.source.region}, account ${row.source.account}.`,
      usd_month: null,
      price_basis: "",
      how: on ? "" : "Turn on audit logging for this cluster in the EKS console.",
    });
  }
  return out;
}
