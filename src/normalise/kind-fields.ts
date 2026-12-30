// Field descriptors for the evidence normaliser.

export type TrustedSpec =
  | { t: "bool" }
  | { t: "int" }
  | { t: "number" }
  | { t: "timestamp"; completeIso?: true; notApplicable?: true }
  | { t: "enum"; values: readonly string[] }
  | { t: "token"; trailSelector?: true }
  | { t: "account" }
  // Format-validated identifier: keyed hash at <path>_h, the value itself never stored.
  | { t: "id"; re?: RegExp }
  // ARN: AWS-owned (`::aws:`) ARNs are a fixed vocabulary and stay literal; every other ARN is keyed-hashed at
  // <path>_h. ARN path parts are never stored.
  | { t: "arn"; re?: RegExp }
  // World ranges and security-group half ranges stay literal. Other addresses are keyed at <path>_h.
  | { t: "cidr" }
  // Literal when the value is in the reserved vocabulary (system:masters, default, cluster-admin), otherwise a keyed
  // hash at <path>_h plus an untrusted handle at <path>.
  | { t: "reserved"; re: RegExp }
  // A name a rule joins on but never reads: keyed hash at <path>_h plus an untrusted handle at <path>.
  | { t: "named" }
  | { t: "policy" }
  // Text whose drift matters but whose content is never stored: sha256 at <path>_sha256.
  | { t: "digest" }
  | { t: "shape" };

export type Extractor = (raw: Record<string, unknown>) => unknown;

export type FieldSpec =
  | { path: string; cls: "material" | "volatile"; spec: TrustedSpec; from?: Extractor }
  // A string → STR handle recorded under untrusted["material.<path>"].
  | { path: string; cls: "untrusted"; from?: Extractor }
  // [{Key, Value}] | [{key, value}] | {k: v} → entries sorted by key; keys and values are untrusted handles.
  | { path: string; cls: "tags"; from?: Extractor }
  // Content-bearing value → field-policy detectors → fingerprints["material.<path>"]; never stored otherwise.
  | { path: string; cls: "content"; from?: Extractor };

export interface KindSpec {
  type: string;
  stableId: Extractor;
  arn?: Extractor;
  tags?: Extractor;
  keyUsage?: Extractor;
  fields: readonly FieldSpec[];
}

export const B: TrustedSpec = { t: "bool" };
export const I: TrustedSpec = { t: "int" };
export const N: TrustedSpec = { t: "number" };
export const TS: TrustedSpec = { t: "timestamp" };
export const TOK: TrustedSpec = { t: "token" };
export const ACCT: TrustedSpec = { t: "account" };
export const ID: TrustedSpec = { t: "id" };
export const ARN: TrustedSpec = { t: "arn" };
export const CIDR: TrustedSpec = { t: "cidr" };
export const NAMED: TrustedSpec = { t: "named" };
export const POLICY: TrustedSpec = { t: "policy" };
export const DIGEST: TrustedSpec = { t: "digest" };
export const SHAPE: TrustedSpec = { t: "shape" };
export const E = (...values: string[]): TrustedSpec => ({ t: "enum", values });

export const m = (path: string, spec: TrustedSpec, from?: Extractor): FieldSpec =>
  from === undefined ? { path, cls: "material", spec } : { path, cls: "material", spec, from };
export const v = (path: string, spec: TrustedSpec, from?: Extractor): FieldSpec =>
  from === undefined ? { path, cls: "volatile", spec } : { path, cls: "volatile", spec, from };
export const u = (path: string): FieldSpec => ({ path, cls: "untrusted" });
export const tags = (path = "Tags"): FieldSpec => ({ path, cls: "tags" });
export const content = (path: string): FieldSpec => ({ path, cls: "content" });
