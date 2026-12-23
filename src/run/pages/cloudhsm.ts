import type { RawPage } from "../../collectors/aws/types.js";
import type { JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// cloudhsm pages (collectors/aws/cloudhsm.ts) → cloudhsm.cluster items (stage 2 → 3). The page is already a closed
// projection, one entry per cluster; an entry without its ARN cannot be an item (the ARN is the stable id) and is
// counted in `unjoined`, never invented.

type Obj = Record<string, JsonValue>;

const DESCRIBE = "cloudhsm:DescribeClusters";

function obj(v: JsonValue | undefined): Obj | undefined {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? v : undefined;
}

export class CloudHsmJoin {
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
    for (const x of Array.isArray(body.clusters) ? body.clusters : []) {
      const raw = obj(x);
      if (raw === undefined) continue;
      if (typeof raw.arn !== "string" || raw.arn === "") {
        this.unjoined["cloudhsm.cluster"] = (this.unjoined["cloudhsm.cluster"] ?? 0) + 1;
        continue;
      }
      out.push({ kind: "cloudhsm.cluster", raw, source: page.source, observed_at: page.observed_at });
    }
    return out;
  }

  finish(): KindItem[] {
    return [];
  }
}
