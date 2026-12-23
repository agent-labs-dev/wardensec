import type { RawPage } from "../../collectors/aws/types.js";
import type { JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// apigateway pages (collectors/aws/apigateway.ts) → apigw.api items (stage 2 → 3). The page is already a closed
// projection, one entry per API; an entry without its key cannot be an item (the key is the stable id) and is counted in
// `unjoined`, never invented.

type Obj = Record<string, JsonValue>;

const LISTING = "apigateway:GetRestApis";

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

export class ApiGatewayJoin {
  readonly unmapped: Record<string, number> = {};
  readonly unjoined: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    if (api !== LISTING) {
      this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
      return [];
    }
    const out: KindItem[] = [];
    for (const x of Array.isArray(body.apis) ? body.apis : []) {
      const raw = obj(x);
      if (raw === undefined) continue;
      if (typeof raw.key !== "string" || raw.key === "") {
        this.unjoined["apigw.api"] = (this.unjoined["apigw.api"] ?? 0) + 1;
        continue;
      }
      out.push({ kind: "apigw.api", raw, source: page.source, observed_at: page.observed_at });
    }
    return out;
  }

  finish(): KindItem[] {
    return [];
  }
}
