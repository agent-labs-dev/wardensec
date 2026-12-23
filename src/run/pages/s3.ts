import { S3_APIS } from "../../collectors/aws/s3.js";
import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceSource, IsoDateTime, JsonValue } from "../../model/index.js";
import type { KindItem } from "../pages.js";
import { canonicalOrder } from "./order.js";

// s3 pages → the items normalise/kinds.ts describes (stage 2 → 3): `s3.account_pab` leaves on its page; every listed
// bucket leaves at finish as `s3.bucket` with name, ARN + region, the trail bucket with its M1 slice merged in
// (PublicAccessBlockConfiguration, PolicyStatus, Policy, Ownership, Acl, Versioning, Location).

type Obj = Record<string, JsonValue>;

interface Buffered {
  raw: Obj;
  source: EvidenceSource;
  observed_at: IsoDateTime;
}

// An absence the API answered is the AWS default, spelled out so a rule never reads "unknown" as "unblocked": no public
// access block blocks nothing; no ownership controls is the legacy ObjectWriter (ACLs live); no bucket policy is not
// public by policy and carries no document.
const PAB_NONE: Obj = {
  BlockPublicAcls: false,
  IgnorePublicAcls: false,
  BlockPublicPolicy: false,
  RestrictPublicBuckets: false,
};
const OWNERSHIP_LEGACY_DEFAULT = "ObjectWriter";

// The per-bucket detail reads, named as the collector's `TrailBucketRead` names them.
const READS = [
  "location",
  "public_access_block",
  "policy_status",
  "policy",
  "ownership_controls",
  "acl",
  "versioning",
  "logging",
  "lifecycle",
] as const;
type ReadName = (typeof READS)[number];

function readsOf(answered: ReadonlySet<ReadName> | undefined): Obj {
  const out: Obj = {};
  for (const r of READS) out[r] = answered?.has(r) ?? false;
  return out;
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

export function bucketArn(name: string): string {
  return `arn:aws:s3:::${name}`;
}

function item(kind: KindItem["kind"], raw: Obj, page: Pick<RawPage, "source" | "observed_at">): KindItem {
  return { kind, raw, source: page.source, observed_at: page.observed_at };
}

function buffered(raw: Obj, page: Pick<RawPage, "source" | "observed_at">): Buffered {
  return { raw, source: page.source, observed_at: page.observed_at };
}

function pabOf(body: Obj): Obj {
  return body.Exists === false ? { ...PAB_NONE } : (obj(body.PublicAccessBlockConfiguration) ?? {});
}

function ownershipOf(body: Obj): string | undefined {
  if (body.Exists === false) return OWNERSHIP_LEGACY_DEFAULT;
  return str(list(obj(body.OwnershipControls)?.Rules)[0]?.ObjectOwnership);
}

export function isS3Page(page: Pick<RawPage, "collector">): boolean {
  return page.collector === "s3";
}

export class S3Join {
  // Pages that carry no kind, counted per API.
  readonly unmapped: Record<string, number> = {};
  private readonly listed = new Map<string, Buffered>();
  // Per-bucket merged sub-objects; the source is the first detail page's.
  private readonly detail = new Map<string, Buffered>();
  // Per-bucket detail reads a page arrived for, whether or not it carried a field to merge.
  private readonly answered = new Map<string, Set<ReadName>>();

  absorb(page: RawPage): KindItem[] {
    const body = obj(page.body);
    if (body === undefined) return [];
    switch (page.source.api) {
      case S3_APIS.list: {
        for (const b of list(body.Buckets)) {
          const name = str(b.Name);
          if (name !== undefined) this.listed.set(name, buffered(b, page));
        }
        return [];
      }
      case S3_APIS.accountPab:
        return [item("s3.account_pab", { PublicAccessBlockConfiguration: pabOf(body) }, page)];
      case S3_APIS.location: {
        this.answer(body, "location", page);
        const region = str(body.Region);
        if (region !== undefined) this.merge(body, page, { Location: region });
        return [];
      }
      case S3_APIS.pab:
        this.answer(body, "public_access_block", page);
        this.merge(body, page, { PublicAccessBlockConfiguration: pabOf(body) });
        return [];
      case S3_APIS.policyStatus: {
        this.answer(body, "policy_status", page);
        const status = body.Exists === false ? { IsPublic: false } : obj(body.PolicyStatus);
        if (status !== undefined) this.merge(body, page, { PolicyStatus: status });
        return [];
      }
      case S3_APIS.policy: {
        // An answered absence carries no document: `Reads.policy` is what says the read was made.
        this.answer(body, "policy", page);
        const policy = str(body.Policy);
        if (policy !== undefined) this.merge(body, page, { Policy: policy });
        return [];
      }
      case S3_APIS.ownership: {
        this.answer(body, "ownership_controls", page);
        const ownership = ownershipOf(body);
        if (ownership !== undefined) this.merge(body, page, { Ownership: ownership });
        return [];
      }
      case S3_APIS.acl:
        this.answer(body, "acl", page);
        // Grants are a set: sorted so ACL order never moves the hash.
        this.merge(body, page, { Acl: { Grants: canonicalOrder(list(body.Grants)) } });
        return [];
      case S3_APIS.versioning: {
        // A never-versioned bucket answers with an empty body: the read was made, there is no status to merge.
        this.answer(body, "versioning", page);
        const versioning: Obj = {};
        const status = str(body.Status);
        if (status !== undefined) versioning.Status = status;
        const mfa = str(body.MFADelete);
        if (mfa !== undefined) versioning.MFADelete = mfa;
        if (Object.keys(versioning).length > 0) this.merge(body, page, { Versioning: versioning });
        return [];
      }
      case S3_APIS.logging: {
        // Logging off is an empty answer, not a missing one: `Enabled: false` is what the API said.
        this.answer(body, "logging", page);
        const enabled = typeof body.LoggingEnabled === "object" && body.LoggingEnabled !== null;
        const target = enabled ? str((body.LoggingEnabled as Obj).TargetBucket) : undefined;
        this.merge(body, page, {
          Logging: { Enabled: enabled, ...(target === undefined ? {} : { TargetBucket: target }) },
        });
        return [];
      }
      case S3_APIS.lifecycle:
        // No lifecycle configuration (the answered absence) is an empty rule list: nothing expires anything.
        this.answer(body, "lifecycle", page);
        this.merge(body, page, { Lifecycle: { Rules: list(body.Rules) } });
        return [];
      default:
        this.unmapped[page.source.api] = (this.unmapped[page.source.api] ?? 0) + 1;
        return [];
    }
  }

  // An answered read is evidence of the bucket even when it merged no field (an absent policy, an empty versioning
  // body) and the listing never reached it: the entry is opened here so `finish` emits the bucket.
  private answer(body: Obj, read: ReadName, page: Pick<RawPage, "source" | "observed_at">): void {
    const name = str(body.Bucket);
    if (name === undefined) return;
    const set = this.answered.get(name);
    if (set !== undefined) set.add(read);
    else this.answered.set(name, new Set([read]));
    if (!this.detail.has(name)) this.detail.set(name, buffered({}, page));
  }

  private merge(body: Obj, page: Pick<RawPage, "source" | "observed_at">, fields: Obj): void {
    const name = str(body.Bucket);
    if (name === undefined) return;
    const current = this.detail.get(name);
    if (current !== undefined) Object.assign(current.raw, fields);
    else this.detail.set(name, buffered({ ...fields }, page));
  }

  finish(): KindItem[] {
    const out: KindItem[] = [];
    for (const [name, b] of this.listed) {
      const raw: Obj = { Name: name, Arn: bucketArn(name) };
      if (typeof b.raw.CreationDate === "string") raw.CreationDate = b.raw.CreationDate;
      const region = str(b.raw.BucketRegion);
      if (region !== undefined) raw.Location = region;
      const d = this.detail.get(name);
      if (d !== undefined) Object.assign(raw, d.raw);
      raw.Reads = readsOf(this.answered.get(name));
      out.push(item("s3.bucket", raw, b));
      this.detail.delete(name);
    }
    // A bucket whose listing page was never reached (the listing was cut) still leaves from its own pages.
    for (const [name, d] of this.detail) {
      out.push(
        item("s3.bucket", { Name: name, Arn: bucketArn(name), ...d.raw, Reads: readsOf(this.answered.get(name)) }, d),
      );
    }
    this.listed.clear();
    this.detail.clear();
    this.answered.clear();
    return out;
  }
}
