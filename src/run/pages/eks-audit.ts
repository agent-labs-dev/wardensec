import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceKind, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// eks-audit pages → the per-kind items normalise/kinds.ts describes.

type Obj = Record<string, JsonValue>;

export const EKS_AUDIT_API_PREFIX = "logs:";

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function list(v: JsonValue | undefined): Obj[] {
  return Array.isArray(v) ? v.map(obj).filter((o): o is Obj => o !== undefined) : [];
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

const CLASS_KIND: Readonly<Record<string, EvidenceKind>> = {
  rbac_write: "eksaudit.rbac_write",
  awsauth_write: "eksaudit.awsauth_write",
  sensitive_verb: "eksaudit.sensitive_verb",
  anonymous: "eksaudit.anonymous",
  legacy_token: "eksaudit.legacy_token",
  denied: "eksaudit.denied",
  delete: "eksaudit.delete",
  workload_write: "eksaudit.workload_write",
  self_admission: "eksaudit.self_admission",
};

function item(kind: EvidenceKind, raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

export class EksAuditJoin {
  readonly unmapped: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined || page.source.api !== "logs:GetQueryResults") {
      this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
      return [];
    }
    const cluster = str(body.clusterName);
    if (cluster === undefined) return [];
    const stamp = (o: Obj): Obj => ({ clusterName: cluster, ...o });
    switch (str(body.query)) {
      case "probe":
        return list(body.streams).map((s) => item("eksaudit.stream", stamp(s), page));
      // The hourly slices carry the classes query's rows, each with its own class only.
      case "rbac_write":
      case "awsauth_write":
      case "anonymous":
      case "self_admission":
      case "audit_classes": {
        const out: KindItem[] = [];
        for (const row of list(body.rows)) {
          const { classes, ...rest } = row;
          for (const c of Array.isArray(classes) ? classes : []) {
            const kind = typeof c === "string" ? CLASS_KIND[c] : undefined;
            if (kind !== undefined) out.push(item(kind, stamp(rest), page));
          }
        }
        return out;
      }
      case "node_identity":
        return list(body.rows).map((r) => item("eksaudit.node_identity", stamp(r), page));
      case "rbac_use":
        return list(body.rows).map((r) => item("eksaudit.rbac_use", stamp(r), page));
      case "authenticator":
        return list(body.rows).map((r) => item("eksaudit.principal", stamp(r), page));
      default:
        this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
        return [];
    }
  }

  finish(): KindItem[] {
    return [];
  }
}
