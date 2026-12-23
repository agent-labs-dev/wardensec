import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// ai-surface pages (collectors/aws/ai-surface.ts) → ai.endpoint items (stage 2 → 3).

type Obj = Record<string, JsonValue>;

const URLS = "lambda:ListFunctionUrlConfigs";

export function isAiSurfacePage(page: Pick<RawPage, "collector">): boolean {
  return page.collector === "ai-surface";
}

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

export class AiSurfaceJoin {
  readonly unmapped: Record<string, number> = {};
  readonly unjoined: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    if (page.source.api !== URLS) {
      this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
      return [];
    }
    const tooling = typeof body.Tooling === "string" ? body.Tooling : undefined;
    const endpoints = Array.isArray(body.Endpoints) ? body.Endpoints : [];
    const out: KindItem[] = [];
    for (const e of endpoints) {
      const o = obj(e);
      const arn = o === undefined ? undefined : o.FunctionArn;
      if (o === undefined || typeof arn !== "string" || tooling === undefined) {
        this.unjoined["ai.endpoint"] = (this.unjoined["ai.endpoint"] ?? 0) + 1;
        continue;
      }
      out.push(item({ Arn: arn, Tooling: tooling, AuthType: o.AuthType ?? null, CorsOpen: o.CorsOpen ?? null }, page));
    }
    return out;
  }

  finish(): KindItem[] {
    return [];
  }
}

function item(raw: Obj, page: { source: EvidenceSource; observed_at: IsoDateTime }): KindItem {
  return { kind: "ai.endpoint", raw, source: page.source, observed_at: page.observed_at };
}
