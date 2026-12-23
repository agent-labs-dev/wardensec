import type { RawPage } from "../../collectors/aws/types.js";
import type { JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// cognito pages (collectors/aws/cognito-pools.ts) → cognito.pool items (stage 2 → 3).

type Obj = Record<string, JsonValue>;

const POOL = "cognito-idp:DescribeUserPool";
const CLIENT = "cognito-idp:DescribeUserPoolClient";

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

interface Buffered {
  raw: Obj;
  source: KindItem["source"];
  observed_at: KindItem["observed_at"];
}

export class CognitoJoin {
  readonly unmapped: Record<string, number> = {};
  readonly unjoined: Record<string, number> = {};
  private readonly pools = new Map<string, Buffered>();
  private readonly clients = new Map<string, Obj[]>();

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    if (api === POOL) {
      const arn = body.arn;
      if (typeof arn !== "string" || arn === "")
        this.unjoined["cognito.pool"] = (this.unjoined["cognito.pool"] ?? 0) + 1;
      else this.pools.set(arn, { raw: body, source: page.source, observed_at: page.observed_at });
      return [];
    }
    if (api === CLIENT) {
      const pool = body.poolArn;
      const client = obj(body.client);
      if (typeof pool !== "string" || client === undefined) {
        this.unjoined["cognito.client"] = (this.unjoined["cognito.client"] ?? 0) + 1;
        return [];
      }
      this.clients.set(pool, [...(this.clients.get(pool) ?? []), client]);
      return [];
    }
    this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
    return [];
  }

  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const [arn, p] of this.pools) {
      out.push({
        kind: "cognito.pool",
        raw: p.raw.clientsRead === true ? { ...p.raw, clients: this.clients.get(arn) ?? [] } : p.raw,
        source: p.source,
        observed_at: p.observed_at,
      });
    }
    for (const arn of this.clients.keys()) {
      if (!this.pools.has(arn)) this.unjoined["cognito.client"] = (this.unjoined["cognito.client"] ?? 0) + 1;
    }
    this.pools.clear();
    this.clients.clear();
    return out;
  }
}
