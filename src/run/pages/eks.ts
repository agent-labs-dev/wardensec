import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceKind, EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";
import { canonicalOrder } from "./order.js";

// eks pages → the per-kind items normalise/kinds.ts describes (stage 2 → 3).

type Obj = Record<string, JsonValue>;

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

export const EKS_API_PREFIX = "eks:";

export function isEksPage(page: Pick<RawPage, "source">): boolean {
  return page.source.api.startsWith(EKS_API_PREFIX);
}

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function item(kind: EvidenceKind, raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

function one(kind: EvidenceKind, raw: Obj | undefined, page: RawPage): KindItem[] {
  return raw === undefined ? [] : [item(kind, raw, page)];
}

// ListAssociatedAccessPolicies answers by cluster × principal, never by access-entry ARN; the collector writes both
// into every page body (the eks scope is the region, so source.cluster is never set).
function entryKey(o: Obj): string | undefined {
  const cluster = str(o.clusterName);
  const principal = str(o.principalArn);
  return cluster === undefined || principal === undefined ? undefined : `${cluster}|${principal}`;
}

// One eks collector × scope: absorbs pages as they stream and joins what the kind specs expect.
export class EksJoin {
  // Pages that carry no kind (the name lists), counted per API.
  readonly unmapped: Record<string, number> = {};
  private readonly entries = new Map<string, Buffered>();
  private readonly policies = new Map<string, JsonValue[]>();

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    switch (page.source.api) {
      case "eks:DescribeCluster":
        return one("eks.cluster", obj(body.cluster), page);
      case "eks:DescribeNodegroup":
        return one("eks.nodegroup", obj(body.nodegroup), page);
      case "eks:DescribePodIdentityAssociation":
        return one("eks.pod_identity_assoc", obj(body.association), page);
      case "eks:DescribeAddon":
        return one("eks.addon", obj(body.addon), page);
      case "eks:DescribeAccessEntry": {
        const entry = obj(body.accessEntry);
        const key = entry === undefined ? undefined : entryKey(entry);
        if (entry !== undefined && key !== undefined) {
          this.entries.set(key, { raw: entry, source: page.source, observed_at: page.observed_at });
        }
        return [];
      }
      case "eks:ListAssociatedAccessPolicies": {
        const key = entryKey(body);
        if (key !== undefined && Array.isArray(body.associatedAccessPolicies)) {
          this.policies.set(key, [...(this.policies.get(key) ?? []), ...body.associatedAccessPolicies]);
        }
        return [];
      }
      default:
        this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
        return [];
    }
  }

  // Policies whose entry was never described have no identity to attach to; the receipt already names the denial. The
  // policy list is a set: sorted so page order never moves the hash.
  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const [key, e] of this.entries) {
      out.push(item("eks.access_entry", { ...e.raw, accessPolicies: canonicalOrder(this.policies.get(key) ?? []) }, e));
    }
    this.entries.clear();
    this.policies.clear();
    return out;
  }
}
