import type { RawPage } from "../../collectors/aws/types.js";
import type { JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// elb pages (collectors/aws/elb.ts) → elb.load_balancer items (stage 2 → 3). The page is already a closed projection, one
// entry per load balancer; an entry without its ARN cannot be an item (the ARN is the stable id) and is counted in
// `unjoined`, never invented.

type Obj = Record<string, JsonValue>;

const DESCRIBE = "elasticloadbalancing:DescribeLoadBalancers";

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

export class ElbJoin {
  readonly unmapped: Record<string, number> = {};
  readonly unjoined: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    if (api !== DESCRIBE) {
      this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
      return [];
    }
    const out: KindItem[] = [];
    for (const x of Array.isArray(body.loadBalancers) ? body.loadBalancers : []) {
      const raw = obj(x);
      if (raw === undefined) continue;
      if (typeof raw.arn !== "string" || raw.arn === "") {
        this.unjoined["elb.load_balancer"] = (this.unjoined["elb.load_balancer"] ?? 0) + 1;
        continue;
      }
      out.push({ kind: "elb.load_balancer", raw, source: page.source, observed_at: page.observed_at });
    }
    return out;
  }

  finish(): KindItem[] {
    return [];
  }
}
