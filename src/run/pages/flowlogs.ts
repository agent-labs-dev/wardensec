import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceKind, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// flowlogs pages → the three kinds normalise/kinds.ts describes (flowlogs row).

type Obj = Record<string, JsonValue>;

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

function list(v: JsonValue | undefined): Obj[] {
  return Array.isArray(v) ? v.map(obj).filter((o): o is Obj => o !== undefined) : [];
}

function str(v: JsonValue | undefined): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

const QUERY_KIND: Readonly<Record<string, EvidenceKind>> = {
  inbound_port: "flow.inbound_port",
  source: "flow.source",
  egress_peer: "flow.egress_peer",
};

function item(kind: EvidenceKind, raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

export class FlowLogsJoin {
  readonly unmapped: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined || page.source.api !== "athena:GetQueryResults") {
      this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
      return [];
    }
    const kind = QUERY_KIND[str(body.query) ?? ""];
    if (kind === undefined) {
      this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
      return [];
    }
    return list(body.rows).map((r) => item(kind, r, page));
  }

  finish(): KindItem[] {
    return [];
  }
}
