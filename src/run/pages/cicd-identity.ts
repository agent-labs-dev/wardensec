import type { RawPage } from "../../collectors/aws/types.js";
import type { JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// cicd-identity pages (collectors/aws/cicd-identity.ts) → cicd.project and cicd.source_credential items (stage 2 → 3).
// Both pages are already a closed projection, one entry per item; an entry without its ARN cannot be an item (the ARN
// is the stable id) and is counted in `unjoined`, never invented.

type Obj = Record<string, JsonValue>;

const BATCH = "codebuild:BatchGetProjects";
const CREDENTIALS = "codebuild:ListSourceCredentials";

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

export class CicdJoin {
  readonly unmapped: Record<string, number> = {};
  readonly unjoined: Record<string, number> = {};

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    const api = page.source.api;
    if (api === BATCH) return this.items("cicd.project", list(body.projects), page);
    if (api === CREDENTIALS) return this.items("cicd.source_credential", list(body.sourceCredentials), page);
    this.unmapped[api] = (this.unmapped[api] ?? 0) + 1;
    return [];
  }

  finish(): KindItem[] {
    return [];
  }

  private items(kind: KindItem["kind"], raws: Obj[], page: Pick<RawPage, "source" | "observed_at">): KindItem[] {
    const out: KindItem[] = [];
    for (const raw of raws) {
      if (typeof raw.arn !== "string" || raw.arn === "") {
        this.unjoined[kind] = (this.unjoined[kind] ?? 0) + 1;
        continue;
      }
      out.push({ kind, raw, source: page.source, observed_at: page.observed_at });
    }
    return out;
  }
}
