import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceKind, EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";
import { canonicalOrder } from "./order.js";

// guardduty pages → the two kinds normalise/kinds.ts describes (stage 2 → 3).

type Obj = Record<string, JsonValue>;

interface Detector {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
  administrator?: Obj;
  filters: Map<string, Obj>;
  ipSets: Map<string, Obj>;
  threatIntelSets: Map<string, Obj>;
  destinations: Map<string, Obj>;
}

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function list(v: JsonValue | undefined): Obj[] {
  if (!Array.isArray(v)) return [];
  return v.flatMap((x) => {
    const o = obj(x);
    return o === undefined ? [] : [o];
  });
}

function strings(v: JsonValue | undefined): string[] {
  if (!Array.isArray(v)) return [];
  return v.filter((x): x is string => typeof x === "string" && x !== "");
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function item(kind: EvidenceKind, raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

function merge(into: Map<string, Obj>, key: string, entry: Obj): void {
  into.set(key, { ...(into.get(key) ?? {}), ...entry });
}

function sorted(entries: Map<string, Obj>): Obj[] {
  return [...entries.keys()].sort().map((k) => entries.get(k) as Obj);
}

export class GuardDutyJoin {
  // Pages that carry no kind (the statistics, the finding-id list), counted per API.
  readonly unmapped: Record<string, number> = {};
  private readonly detectors = new Map<string, Detector>();

  private detector(id: string, page: RawPage): Detector {
    const existing = this.detectors.get(id);
    if (existing !== undefined) return existing;
    const d: Detector = {
      raw: { DetectorId: id },
      source: page.source,
      observed_at: page.observed_at,
      filters: new Map(),
      ipSets: new Map(),
      threatIntelSets: new Map(),
      destinations: new Map(),
    };
    this.detectors.set(id, d);
    return d;
  }

  private detectorOf(body: Obj, page: RawPage): Detector | undefined {
    const id = str(body.DetectorId);
    return id === undefined ? undefined : this.detector(id, page);
  }

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const { DetectorId: _detector, ...entry } = body;
    const d = page.source.api === "guardduty:ListDetectors" ? undefined : this.detectorOf(body, page);
    switch (page.source.api) {
      case "guardduty:ListDetectors":
        for (const id of strings(body.DetectorIds)) this.detector(id, page);
        return [];
      case "guardduty:GetDetector":
        if (d !== undefined) {
          d.raw = { ...d.raw, ...body };
          d.source = page.source;
          d.observed_at = page.observed_at;
        }
        return [];
      case "guardduty:GetAdministratorAccount": {
        const admin = obj(body.Administrator);
        if (d !== undefined && admin !== undefined) d.administrator = admin;
        return [];
      }
      case "guardduty:ListFilters":
        if (d !== undefined) for (const name of strings(body.FilterNames)) merge(d.filters, name, { Name: name });
        return [];
      case "guardduty:GetFilter": {
        const name = str(body.Name);
        if (d !== undefined && name !== undefined) merge(d.filters, name, entry);
        return [];
      }
      case "guardduty:ListIPSets":
        if (d !== undefined) for (const id of strings(body.IpSetIds)) merge(d.ipSets, id, { IpSetId: id });
        return [];
      case "guardduty:GetIPSet": {
        const id = str(body.IpSetId);
        if (d !== undefined && id !== undefined) merge(d.ipSets, id, entry);
        return [];
      }
      case "guardduty:ListThreatIntelSets":
        if (d !== undefined) {
          for (const id of strings(body.ThreatIntelSetIds)) merge(d.threatIntelSets, id, { ThreatIntelSetId: id });
        }
        return [];
      case "guardduty:GetThreatIntelSet": {
        const id = str(body.ThreatIntelSetId);
        if (d !== undefined && id !== undefined) merge(d.threatIntelSets, id, entry);
        return [];
      }
      case "guardduty:ListPublishingDestinations":
        if (d !== undefined) {
          for (const dest of list(body.Destinations)) {
            const id = str(dest.DestinationId);
            if (id !== undefined) merge(d.destinations, id, dest);
          }
        }
        return [];
      case "guardduty:DescribePublishingDestination": {
        // DestinationArn / KmsKeyArn sit under DestinationProperties; the kind spec reads them on the entry.
        const id = str(body.DestinationId);
        const { DestinationProperties, ...rest } = entry;
        if (d !== undefined && id !== undefined)
          merge(d.destinations, id, { ...rest, ...(obj(DestinationProperties) ?? {}) });
        return [];
      }
      case "guardduty:GetFindings":
        return list(body.Findings).map((f) => item("guardduty.finding", f, page));
      default:
        this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
        return [];
    }
  }

  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const d of this.detectors.values()) {
      const raw: Obj = {
        ...d.raw,
        Filters: sorted(d.filters),
        IPSets: sorted(d.ipSets),
        ThreatIntelSets: sorted(d.threatIntelSets),
        PublishingDestinations: sorted(d.destinations),
      };
      // Features and their additional configuration are sets: canonical order, not GetDetector's.
      if (Array.isArray(d.raw.Features)) {
        raw.Features = canonicalOrder(
          list(d.raw.Features).map((f) =>
            Array.isArray(f.AdditionalConfiguration)
              ? { ...f, AdditionalConfiguration: canonicalOrder(f.AdditionalConfiguration) }
              : f,
          ),
        );
      }
      if (d.administrator !== undefined) raw.Administrator = d.administrator;
      out.push(item("guardduty.detector", raw, d));
    }
    this.detectors.clear();
    return out;
  }
}
