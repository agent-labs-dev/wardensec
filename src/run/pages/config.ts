import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceKind, EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// config pages (collectors/aws/config.ts) → config.recorder and config.delivery items (stage 2 → 3).

type Obj = Record<string, JsonValue>;

const RECORDERS = "config:DescribeConfigurationRecorders";
const STATUS = "config:DescribeConfigurationRecorderStatus";
const DELIVERY = "config:DescribeDeliveryChannels";

export function isConfigPage(page: Pick<RawPage, "collector">): boolean {
  return page.collector === "config";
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

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

export class ConfigJoin {
  readonly unmapped: Record<string, number> = {};
  // Recorders that left without an item because their name was missing, counted per kind.
  readonly unjoined: Record<string, number> = {};
  private readonly recorders = new Map<string, Buffered>();
  private readonly statuses = new Map<string, Obj>();
  private listed: (Pick<RawPage, "source" | "observed_at"> & { count: number }) | undefined;

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    switch (api) {
      case RECORDERS:
        if (!Array.isArray(body.ConfigurationRecorders)) return [];
        this.listed = { source: page.source, observed_at: page.observed_at, count: body.ConfigurationRecorders.length };
        for (const r of list(body.ConfigurationRecorders)) {
          const name = str(r.name);
          if (name === undefined) this.unjoined["config.recorder"] = (this.unjoined["config.recorder"] ?? 0) + 1;
          else this.recorders.set(name, { raw: r, source: page.source, observed_at: page.observed_at });
        }
        return [];
      case STATUS:
        for (const s of list(body.ConfigurationRecordersStatus)) {
          const name = str(s.name);
          if (name === undefined) continue;
          const { name: _name, ...rest } = s;
          this.statuses.set(name, { ...rest, StatusRead: "present" });
        }
        return [];
      case DELIVERY:
        return list(body.DeliveryChannels).flatMap((c) =>
          str(c.name) === undefined ? [] : [item("config.delivery", c, page)],
        );
      default:
        this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
        return [];
    }
  }

  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const [name, r] of this.recorders) {
      out.push({
        kind: "config.recorder",
        raw: { ...r.raw, ...this.statuses.get(name) },
        source: r.source,
        observed_at: r.observed_at,
      });
    }
    if (this.listed !== undefined) {
      const { count } = this.listed;
      const states = [...this.recorders.keys()].map((name) => this.statuses.get(name)?.recording);
      const recording_state =
        count === 0
          ? "absent"
          : states.includes(true)
            ? "recording"
            : count === this.recorders.size && states.every((state) => state === false)
              ? "stopped"
              : "unread";
      out.push(item("config.region", { recording_state, recorders: count }, this.listed));
    }
    this.listed = undefined;
    this.recorders.clear();
    this.statuses.clear();
    return out;
  }
}

function item(kind: EvidenceKind, raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}
