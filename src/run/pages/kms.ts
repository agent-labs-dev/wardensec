import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";

// kms pages → the kms.key / kms.alias / kms.grant items normalise/kinds.ts describes (stage 2 → 3).

type Obj = Record<string, JsonValue>;

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

export function isKmsApi(api: string): boolean {
  return api.startsWith("kms:");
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

function item(kind: KindItem["kind"], raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

// KMS tags are {TagKey, TagValue}; the kind spec's tag reader (normalise/evidence.ts tagEntries) reads {Key, Value}.
export function awsTags(raw: Obj[]): Obj[] {
  return raw.flatMap((t) => {
    const key = str(t.TagKey);
    if (key === undefined) return [];
    const value = t.TagValue;
    return [{ Key: key, ...(typeof value === "string" ? { Value: value } : {}) }];
  });
}

export class KmsJoin {
  // kms pages that carry no kind, counted per API.
  readonly unmapped: Record<string, number> = {};
  private readonly listed = new Set<string>();
  private readonly keys = new Map<string, Buffered>();
  private readonly policies = new Map<string, string>();
  private readonly rotation = new Map<string, boolean>();
  private readonly tags = new Map<string, Obj[]>();

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    switch (page.source.api) {
      case "kms:ListKeys": {
        for (const k of list(body.Keys)) {
          const id = str(k.KeyId);
          if (id !== undefined) this.listed.add(id);
        }
        return [];
      }
      case "kms:DescribeKey": {
        const metadata = obj(body.KeyMetadata);
        const id = str(metadata?.KeyId);
        if (metadata !== undefined && id !== undefined) {
          this.keys.set(id, { raw: metadata, source: page.source, observed_at: page.observed_at });
        }
        return [];
      }
      case "kms:GetKeyPolicy": {
        const id = str(body.KeyId);
        const policy = str(body.Policy);
        if (id !== undefined && policy !== undefined) this.policies.set(id, policy);
        return [];
      }
      case "kms:GetKeyRotationStatus": {
        const id = str(body.KeyId);
        if (id !== undefined && typeof body.KeyRotationEnabled === "boolean") {
          this.rotation.set(id, body.KeyRotationEnabled);
        }
        return [];
      }
      case "kms:ListResourceTags": {
        const id = str(body.KeyId);
        if (id !== undefined) this.tags.set(id, [...(this.tags.get(id) ?? []), ...awsTags(list(body.Tags))]);
        return [];
      }
      case "kms:ListGrants": {
        // A grant names its key by ARN; the page's KeyId is the id the key record is keyed on, so a rule can join.
        const id = str(body.KeyId);
        return list(body.Grants).map((g) => item("kms.grant", id === undefined ? g : { ...g, KeyId: id }, page));
      }
      case "kms:ListAliases":
        return list(body.Aliases).map((a) => item("kms.alias", a, page));
      default:
        this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
        return [];
    }
  }

  // Keys ListKeys named that no DescribeKey page followed: never emitted, explained by the receipt.
  get undescribed(): number {
    let n = 0;
    for (const id of this.listed) if (!this.keys.has(id)) n += 1;
    return n;
  }

  // The arm surface (run/pages.ts): the undescribed keys, under the kind they would have become.
  get unjoined(): Record<string, number> {
    const n = this.undescribed;
    return n === 0 ? {} : { "kms.key": n };
  }

  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const [id, k] of this.keys) {
      const raw: Obj = { ...k.raw };
      const policy = this.policies.get(id);
      if (policy !== undefined) raw.Policy = policy;
      const rotation = this.rotation.get(id);
      if (rotation !== undefined) raw.RotationEnabled = rotation;
      const tags = this.tags.get(id);
      if (tags !== undefined) raw.Tags = tags;
      out.push(item("kms.key", raw, k));
    }
    this.listed.clear();
    this.keys.clear();
    this.policies.clear();
    this.rotation.clear();
    this.tags.clear();
    return out;
  }
}
