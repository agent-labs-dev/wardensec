// Inventory records.

import type { IsoDateTime, Sha256Hex } from "../model/index.js";
import { sha256Hex } from "../model/index.js";
import { canonicalJson } from "../normalise/canonical.js";
import { type Ecosystem, nameKey, PURL_VERSION_MAX, type PurlIdentity, purlIdentity } from "./purl.js";

function isBoundedText(s: unknown, max: number): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length > max) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return false;
  }
  return true;
}

export const PACKAGE_SOURCES = ["inspector", "ecr_basic", "ssm", "sbom", "declared"] as const;
export type PackageSource = (typeof PACKAGE_SOURCES)[number];

// Who vouches for a value: the instance (SSM inventory), the node (kubelet-written node status), AWS (an AWS API's own
// field) or a scanner (Inspector, ECR scanning, an SBOM export). Self-reports never close a match alone.
export const PACKAGE_REPORTERS = ["instance", "node", "aws", "scanner"] as const;
export type Reporter = (typeof PACKAGE_REPORTERS)[number];

export const PLATFORM_IDENTITY_CLASSES = ["k8s", "aws_engine", "cpe", "distro_kernel", "os", "ami"] as const;
export type PlatformIdentityClass = (typeof PLATFORM_IDENTITY_CLASSES)[number];

// Where an image lives (fills it from the registry host and DescribePullThroughCacheRules): this account's ECR, another
// account's ECR, a pull-through cache in this account, a public registry, or a registry nothing vouches for.
export const IMAGE_REGISTRY_CLASSES = [
  "ecr_private",
  "ecr_other_account",
  "ecr_pull_through",
  "ecr_public",
  "public_other",
  "unknown",
] as const;
export type RegistryClass = (typeof IMAGE_REGISTRY_CLASSES)[number];

const has = <T extends string>(list: readonly T[], v: unknown): v is T =>
  typeof v === "string" && (list as readonly string[]).includes(v);

// ---- sw.package ----

export interface PackageRow {
  // The running resource the list belongs to (an instance id, an image digest, a function ARN). Untrusted: the
  // normaliser keys and handles it.
  resource: string;
  ecosystem: Ecosystem;
  distro?: string | undefined;
  name: string;
  version: string;
  repository_url?: string | undefined;
  file_owner?: string | undefined;
  // The version a scanner says repairs the flaw (Inspector fixedInVersion). Untrusted: a handle, never compared here.
  fixed_version?: string | undefined;
  source: PackageSource;
  captured_at: IsoDateTime;
  reported_by: Reporter;
}

export interface PackageRaw {
  resource: string;
  key: string;
  purl: {
    ecosystem: Ecosystem;
    distro?: string;
    name: string;
    version: string;
    repository_url?: string;
    file_owner?: string;
  };
  /** Where a language package is installed, when a distro installs that directory. Never part of the key. */
  path?: string;
  fixed_version?: string;
  lambda_modified_at?: IsoDateTime;
  source: PackageSource;
  captured_at: IsoDateTime;
  reported_by: Reporter;
}

export function packageRaw(row: PackageRow): PackageRaw | null {
  if (!has(PACKAGE_SOURCES, row.source) || !has(PACKAGE_REPORTERS, row.reported_by)) return null;
  if (typeof row.resource !== "string" || row.resource === "") return null;
  const p = purlIdentity(row);
  if (p === null) return null;
  if (row.fixed_version !== undefined && !isBoundedText(row.fixed_version, PURL_VERSION_MAX)) return null;
  return {
    resource: row.resource,
    // The stable id: one record per resource and package name (a second version of one name is a second record).
    key: `${row.resource}\u0000${nameKey(p)}\u0000${p.version}`,
    purl: { ...p },
    ...(row.fixed_version === undefined ? {} : { fixed_version: row.fixed_version }),
    source: row.source,
    captured_at: row.captured_at,
    reported_by: row.reported_by,
  };
}

// ---- sw.platform ----

export const AWS_VERSION_MAX = 64;

function isAlnum(c: number): boolean {
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}

// The strict grammar for a version an AWS API returns ("16.4", "8.0.mysql_aurora.3.05.2", "python3.12", "eks.12",
// "OpenSearch_2.11"): alphanumeric segments joined by single ".", "_" or "-", at least one digit, at most 64 chars.
export function isStrictAwsVersion(s: unknown): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length > AWS_VERSION_MAX) return false;
  let digit = false;
  let prevSep = true;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (isAlnum(c)) {
      if (c >= 0x30 && c <= 0x39) digit = true;
      prevSep = false;
    } else if (c === 0x2e || c === 0x5f || c === 0x2d) {
      if (prevSep) return false;
      prevSep = true;
    } else return false;
  }
  return digit && !prevSep;
}

// A platform or identity name the collector writes from code ("rds/postgres", "ubuntu/linux-aws", "k8s/kubelet"):
// lower-case token characters only.
function isNameToken(s: unknown): s is string {
  if (typeof s !== "string" || s.length === 0 || s.length > 64) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ok =
      (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x30 && c <= 0x39) ||
      c === 0x2e ||
      c === 0x5f ||
      c === 0x2d ||
      c === 0x2f ||
      c === 0x3a;
    if (!ok) return false;
  }
  return true;
}

export interface PlatformRow {
  resource: string;
  identity_class: PlatformIdentityClass;
  name: string;
  version: string;
  reported_by: Reporter;
}

export interface PlatformRaw {
  resource: string;
  identity_class: PlatformIdentityClass;
  name: string;
  // Present only when AWS reported it and it passed the strict grammar: a token, shown and keyed.
  version?: string;
  // Every other version: untrusted, a handle.
  version_reported?: string;
  reported_by: Reporter;
}

/** The key a platform row's record is found by: the three fields its stable id is made of (normalise/kinds.ts). */
export function platformKey(p: Pick<PlatformRaw, "resource" | "identity_class" | "name">): string {
  return `${p.resource}\u0000${p.identity_class}\u0000${p.name}`;
}

export function platformRaw(row: PlatformRow): PlatformRaw | null {
  if (!has(PLATFORM_IDENTITY_CLASSES, row.identity_class) || !has(PACKAGE_REPORTERS, row.reported_by)) return null;
  if (typeof row.resource !== "string" || row.resource === "" || !isNameToken(row.name)) return null;
  if (typeof row.version !== "string" || row.version === "" || row.version.length > 128) return null;
  const trusted = row.reported_by === "aws" && isStrictAwsVersion(row.version);
  return {
    resource: row.resource,
    identity_class: row.identity_class,
    name: row.name,
    ...(trusted ? { version: row.version } : { version_reported: row.version }),
    reported_by: row.reported_by,
  };
}

// ---- sw.image ----

// "sha256:" and 64 lower-case hex digits; the only form a digest takes as a trusted value.
export function isImageDigest(s: unknown): s is string {
  if (typeof s !== "string" || s.length !== 71 || !s.startsWith("sha256:")) return false;
  for (let i = 7; i < 71; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66))) return false;
  }
  return true;
}

export interface ImageRow {
  digest: string;
  ref: string;
  registry_class: RegistryClass;
  pushed_at?: IsoDateTime | undefined;
  last_pull?: IsoDateTime | undefined;
  // ECR's or Inspector's scan status enum (COMPLETE, ACTIVE, FAILED, ...): kept when token-shaped.
  scan_status?: string | undefined;
  scan_completed_at?: IsoDateTime | undefined;
  // Workloads, tasks or nodes the digest runs in: untrusted references, each a keyed hash.
  running_in: readonly string[];
}

export interface ImageRaw extends Omit<ImageRow, "running_in"> {
  running_in: string[];
}

export function imageRaw(row: ImageRow): ImageRaw | null {
  if (!isImageDigest(row.digest) || !has(IMAGE_REGISTRY_CLASSES, row.registry_class)) return null;
  const running = [...new Set(row.running_in.filter((r) => typeof r === "string" && r !== ""))].sort();
  return { ...row, running_in: running };
}

// ---- One package list per content hash ----

// sha256 over the sorted (name key, version) pairs: what the list says, not who said it or when.
export function contentHash(rows: readonly PackageRow[]): Sha256Hex {
  const pairs: string[] = [];
  for (const r of rows) {
    const p = purlIdentity(r);
    if (p !== null) pairs.push(`${nameKey(p)}\u0000${p.version}`);
  }
  pairs.sort();
  return sha256Hex(canonicalJson(pairs));
}

export class InventoryStore {
  readonly #lists = new Map<Sha256Hex, readonly PurlIdentity[]>();
  readonly #byResource = new Map<string, Sha256Hex>();

  // Records a resource's list; the rows are stored only when no resource has reported the same list before.
  add(resource: string, rows: readonly PackageRow[]): Sha256Hex {
    const hash = contentHash(rows);
    if (!this.#lists.has(hash)) {
      const ids = rows.map((r) => purlIdentity(r)).filter((p): p is PurlIdentity => p !== null);
      this.#lists.set(hash, ids);
    }
    this.#byResource.set(resource, hash);
    return hash;
  }

  hashOf(resource: string): Sha256Hex | undefined {
    return this.#byResource.get(resource);
  }

  rowsFor(resource: string): readonly PurlIdentity[] | undefined {
    const h = this.#byResource.get(resource);
    return h === undefined ? undefined : this.#lists.get(h);
  }

  get listCount(): number {
    return this.#lists.size;
  }

  get rowsStored(): number {
    let n = 0;
    for (const l of this.#lists.values()) n += l.length;
    return n;
  }
}
