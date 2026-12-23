import type { RawPage } from "../../collectors/aws/types.js";
import type { JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// ssm-parameters pages (collectors/aws/secrets.ts) → ssm.parameter items (stage 2 → 3). The page is already a closed
// projection, one entry per parameter; an entry without its ARN cannot be an item (the ARN is the stable id) and is
// counted in `unjoined`, never invented.

type Obj = Record<string, JsonValue>;

const DESCRIBE = "ssm:DescribeParameters";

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

export class SsmParametersJoin {
  readonly unmapped: Record<string, number> = {};
  readonly unjoined: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    if (api === DESCRIBE) return this.items("ssm.parameter", list(body.Parameters), page);
    this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
    return [];
  }

  finish(): KindItem[] {
    return [];
  }

  private items(kind: KindItem["kind"], raws: Obj[], page: Pick<RawPage, "source" | "observed_at">): KindItem[] {
    const out: KindItem[] = [];
    for (const raw of raws) {
      if (typeof raw.Arn !== "string" || raw.Arn === "") {
        this.unjoined[kind] = (this.unjoined[kind] ?? 0) + 1;
        continue;
      }
      out.push({ kind, raw, source: page.source, observed_at: page.observed_at });
    }
    return out;
  }
}
