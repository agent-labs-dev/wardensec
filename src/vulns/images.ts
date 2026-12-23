// Images. An image reference, a tag and a repository name are written by a
// third party, so every rule here is a loop over code units: no regular expression or substring search runs over them
// From the references the collectors read this module derives
//   - the registry class (this account's ECR, another account's ECR, a pull-through cache, a public registry, unknown);
//   - for curated official images only, a declared version from the image map's exact tag grammar, confidence
//     `likely`; a tag outside the grammar, an unknown image or a look-alike gives none, never a guess;
//   - whether a basic scan's silence counts for an advisory (only when the scan finished after the advisory appeared).
// and joins ECR's images to the ECS tasks running them, per digest, into the rows `sw.image` takes.

import { IsoDateTime } from "../model/primitives.js";
import { type ImageRaw, type ImageRow, imageRaw, isImageDigest, type RegistryClass } from "./inventory.js";

export const IMAGE_REF_MAX = 512;
export const IMAGE_TAG_MAX = 128;

export interface ParsedRef {
  host: string;
  // Repository path, lower case, "library/" added for a one-segment Docker Hub name.
  path: string;
  tag?: string;
  digest?: string;
}

const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39;
const isLower = (c: number): boolean => c >= 0x61 && c <= 0x7a;
const isUpper = (c: number): boolean => c >= 0x41 && c <= 0x5a;
const isAlnumLower = (c: number): boolean => isDigit(c) || isLower(c);

function allowedRefChar(c: number): boolean {
  return (
    isDigit(c) ||
    isLower(c) ||
    isUpper(c) ||
    c === 0x2e ||
    c === 0x5f ||
    c === 0x2d ||
    c === 0x3a ||
    c === 0x2f ||
    c === 0x40
  );
}

// A path segment: lower-case alphanumerics joined by ".", "_" or "-" runs, starting and ending alphanumeric.
function isPathSegment(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (isAlnumLower(c)) continue;
    if ((c === 0x2e || c === 0x5f || c === 0x2d) && i > 0 && i < s.length - 1) continue;
    return false;
  }
  return true;
}

function isHostName(s: string): boolean {
  if (s.length === 0 || s.length > 255) return false;
  let prevDot = true;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (isAlnumLower(c)) prevDot = false;
    else if (c === 0x2d && !prevDot) prevDot = false;
    else if (c === 0x2e && !prevDot) prevDot = true;
    else if (c === 0x3a && i > 0 && !prevDot && i < s.length - 1) {
      for (let j = i + 1; j < s.length; j++) if (!isDigit(s.charCodeAt(j))) return false;
      return true;
    } else return false;
  }
  return !prevDot;
}

function isTagToken(s: string): boolean {
  if (s.length === 0 || s.length > IMAGE_TAG_MAX) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const word = isAlnumLower(c) || isUpper(c) || c === 0x5f;
    if (word) continue;
    if ((c === 0x2e || c === 0x2d) && i > 0) continue;
    return false;
  }
  return true;
}

const DOCKER_HUB_HOSTS: ReadonlySet<string> = new Set(["docker.io", "index.docker.io", "registry-1.docker.io"]);
const normaliseHub = (h: string): string => (DOCKER_HUB_HOSTS.has(h) ? "docker.io" : h);

// Public registries a team may pull from without an account; every other non-ECR host is `unknown`.
const PUBLIC_REGISTRIES: ReadonlySet<string> = new Set([
  "docker.io",
  "ghcr.io",
  "quay.io",
  "gcr.io",
  "registry.k8s.io",
  "k8s.gcr.io",
  "mcr.microsoft.com",
  "docker.elastic.co",
]);

export function parseImageRef(ref: unknown): ParsedRef | null {
  if (typeof ref !== "string" || ref.length === 0 || ref.length > IMAGE_REF_MAX) return null;
  for (let i = 0; i < ref.length; i++) if (!allowedRefChar(ref.charCodeAt(i))) return null;
  const at = ref.indexOf("@");
  let digest: string | undefined;
  let rest = ref;
  if (at >= 0) {
    digest = ref.slice(at + 1);
    rest = ref.slice(0, at);
    if (!isImageDigest(digest)) return null;
  }
  const slash = rest.lastIndexOf("/");
  const colon = rest.indexOf(":", slash + 1);
  let tag: string | undefined;
  let name = rest;
  if (colon >= 0) {
    tag = rest.slice(colon + 1);
    name = rest.slice(0, colon);
    if (!isTagToken(tag)) return null;
  }
  const segs = name.split("/");
  let host = "docker.io";
  const first = segs[0] ?? "";
  if (segs.length > 1 && (first.includes(".") || first.includes(":") || first === "localhost")) {
    host = first;
    segs.shift();
    if (!isHostName(host)) return null;
  }
  for (const s of segs) if (!isPathSegment(s)) return null;
  host = normaliseHub(host);
  if (host === "docker.io" && segs.length === 1) segs.unshift("library");
  return {
    host,
    path: segs.join("/"),
    ...(tag !== undefined ? { tag } : {}),
    ...(digest !== undefined ? { digest } : {}),
  };
}

// ---- registry class ----

export interface PullThroughRule {
  // ecrRepositoryPrefix of the rule: repositories under it are cached from `upstream`.
  prefix: string;
  upstream: string;
}

export interface RegistryContext {
  // The account whose registry the collectors read.
  account: string;
  // The region `ptc` was read in.
  region: string;
  ptc: readonly PullThroughRule[];
}

interface EcrHost {
  account: string;
  region: string;
}

// <12 digits>.dkr.ecr.<region>.amazonaws.com (or .com.cn), compared label by label.
function ecrHost(host: string): EcrHost | null {
  const l = host.split(".");
  if (l.length !== 6 && l.length !== 7) return null;
  const [acct, dkr, ecr, region, aws, com, cn] = l as [string, string, string, string, string, string, string?];
  if (dkr !== "dkr" || ecr !== "ecr" || aws !== "amazonaws" || com !== "com") return null;
  if (l.length === 7 && cn !== "cn") return null;
  if (acct.length !== 12) return null;
  for (let i = 0; i < 12; i++) if (!isDigit(acct.charCodeAt(i))) return null;
  if (region.length === 0 || region.length > 25) return null;
  for (let i = 0; i < region.length; i++) {
    const c = region.charCodeAt(i);
    if (!isAlnumLower(c) && c !== 0x2d) return null;
  }
  return { account: acct, region };
}

function underPrefix(path: string, prefix: string): string | null {
  if (prefix === "") return null;
  if (path.startsWith(`${prefix}/`)) return path.slice(prefix.length + 1);
  return null;
}

export function inRegionalRegistry(p: ParsedRef | null, account: string, region: string): boolean {
  const e = p === null ? null : ecrHost(p.host);
  return e !== null && e.account === account && e.region === region;
}

function ptcRule(p: ParsedRef, ctx: RegistryContext): { rule: PullThroughRule; rest: string } | null {
  if (!inRegionalRegistry(p, ctx.account, ctx.region)) return null;
  for (const rule of ctx.ptc) {
    const rest = underPrefix(p.path, rule.prefix);
    if (rest !== null && rest !== "") return { rule, rest };
  }
  return null;
}

export function registryClass(p: ParsedRef, ctx: RegistryContext): RegistryClass {
  const e = ecrHost(p.host);
  if (e !== null) {
    if (e.account !== ctx.account) return "ecr_other_account";
    return ptcRule(p, ctx) !== null ? "ecr_pull_through" : "ecr_private";
  }
  if (p.host === "public.ecr.aws") return "ecr_public";
  if (PUBLIC_REGISTRIES.has(p.host)) return "public_other";
  return "unknown";
}

// ---- the image map and declared versions ----

// The exact tag grammar of one curated official image: `parts` decimal components (1 to 4 digits, no leading zero)
// joined by ".", then optionally "-" and one variant from the closed list.
export interface TagGrammar {
  parts: 2 | 3;
  variants?: readonly string[];
}

export interface ImageMapEntry {
  // Canonical name: host and path, e.g. "docker.io/library/php".
  image: string;
  // The product's CPE vendor:product, the identity the matcher joins on.
  cpe: string;
  grammar: TagGrammar;
}

export interface DeclaredVersion {
  image: string;
  cpe: string;
  version: string;
  variant?: string;
  confidence: "likely";
  source: "declared";
}

export function parseTag(tag: string, grammar: TagGrammar): { version: string; variant?: string } | null {
  if (typeof tag !== "string" || tag.length === 0 || tag.length > IMAGE_TAG_MAX) return null;
  const dash = tag.indexOf("-");
  const base = dash >= 0 ? tag.slice(0, dash) : tag;
  const variant = dash >= 0 ? tag.slice(dash + 1) : undefined;
  const nums = base.split(".");
  if (nums.length !== grammar.parts) return null;
  for (const n of nums) {
    if (n.length === 0 || n.length > 4) return null;
    for (let i = 0; i < n.length; i++) if (!isDigit(n.charCodeAt(i))) return null;
    if (n.length > 1 && n.charCodeAt(0) === 0x30) return null;
  }
  if (variant === undefined) return { version: base };
  if (grammar.variants === undefined || !grammar.variants.includes(variant)) return null;
  return { version: base, variant };
}

// The curated image a reference names, canonicalised: Docker Hub names as written, a pull-through cache of an upstream
// registry as that upstream's name.
function canonicalImage(p: ParsedRef, ctx: RegistryContext): string | null {
  const e = ecrHost(p.host);
  if (e !== null) {
    const hit = ptcRule(p, ctx);
    return hit === null ? null : `${normaliseHub(hit.rule.upstream)}/${hit.rest}`;
  }
  return PUBLIC_REGISTRIES.has(p.host) ? `${p.host}/${p.path}` : null;
}

// A digest-only reference, an out-of-grammar tag or an image outside the map gives none.
export function declaredVersion(
  p: ParsedRef,
  ctx: RegistryContext,
  map: readonly ImageMapEntry[],
): DeclaredVersion | null {
  if (p.tag === undefined) return null;
  const name = canonicalImage(p, ctx);
  if (name === null) return null;
  const entry = map.find((m) => m.image === name);
  if (entry === undefined) return null;
  const t = parseTag(p.tag, entry.grammar);
  if (t === null) return null;
  return {
    image: entry.image,
    cpe: entry.cpe,
    version: t.version,
    ...(t.variant !== undefined ? { variant: t.variant } : {}),
    confidence: "likely",
    source: "declared",
  };
}

// ---- scan silence ----

export type SilenceReason = "no_scan" | "scan_not_complete" | "bad_time" | "scanned_before_advisory";
export type Silence = { counts: true } | { counts: false; reason: SilenceReason };

// "Scanner reports none": ECR basic scanning runs on push or by hand, so its silence covers only advisories that were
// already in the feed when the scan completed.
export function scanSilence(
  scan: { status?: string | undefined; completedAt?: string | undefined } | undefined,
  advisoryFirstInFeed: string,
): Silence {
  if (scan === undefined || scan.status === undefined) return { counts: false, reason: "no_scan" };
  if (scan.status !== "COMPLETE") return { counts: false, reason: "scan_not_complete" };
  if (scan.completedAt === undefined) return { counts: false, reason: "no_scan" };
  if (!IsoDateTime.safeParse(scan.completedAt).success || !IsoDateTime.safeParse(advisoryFirstInFeed).success)
    return { counts: false, reason: "bad_time" };
  return Date.parse(scan.completedAt) > Date.parse(advisoryFirstInFeed)
    ? { counts: true }
    : { counts: false, reason: "scanned_before_advisory" };
}

// ---- joining ECR and ECS per digest ----

export interface EcrImageInput {
  repository: string;
  registryId: string;
  digest: string;
  // Untrusted; the first (sorted) one names the reference.
  tags: readonly string[];
  pushedAt?: string | undefined;
  lastPull?: string | undefined;
  scanStatus?: string | undefined;
  scanCompletedAt?: string | undefined;
  // Whether the registry (enhanced) or the repository (scan on push) scans this image.
  scanning?: boolean | undefined;
}

export interface EcsTaskInput {
  task: string;
  cluster: string;
  containers: readonly { image: string; digest?: string | undefined }[];
}

// One workload group's running digests, as the cluster collector reports them (k8s.pod `running_digests`).
export interface PodDigestInput {
  // The group's stable id: an untrusted reference, keyed and handled downstream.
  workload: string;
  digests: readonly { digest: string; pods: number; nodes: number; image?: string | undefined }[];
}

// What a record counts of the places its digest runs: pods in the cluster, ECS tasks, and the workload groups.
export interface RunningCounts {
  pods: number;
  tasks: number;
  workloads: number;
}

export interface ImageRecord {
  row: ImageRaw;
  registry_scanning?: boolean;
  declared: DeclaredVersion | null;
  running: RunningCounts;
}

// The part of a cluster collector item this module reads (collectors/k8s/types.ts K8sItem), stated here because the
// layers keep the two apart.
export interface PodItemLike {
  kind: string;
  stable_id: string;
  volatile: Readonly<Record<string, unknown>>;
  untrusted: Readonly<Record<string, string>>;
}

const count = (v: unknown): number | undefined =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : undefined;

// k8s.pod items to per-digest inputs: every digest of every group, never the first pod's.
export function podDigestInputs(items: Iterable<PodItemLike>): PodDigestInput[] {
  const out: PodDigestInput[] = [];
  for (const it of items) {
    if (it.kind !== "k8s.pod" || !Array.isArray(it.volatile.running_digests)) continue;
    const digests: PodDigestInput["digests"][number][] = [];
    (it.volatile.running_digests as unknown[]).forEach((e, i) => {
      if (typeof e !== "object" || e === null) return;
      const { digest, pods, nodes } = e as Record<string, unknown>;
      const p = count(pods);
      const n = count(nodes);
      if (!isImageDigest(digest) || p === undefined || n === undefined) return;
      const image = it.untrusted[`volatile.running_digests[${i}].image`];
      digests.push({ digest, pods: p, nodes: n, ...(image !== undefined ? { image } : {}) });
    });
    if (digests.length > 0) out.push({ workload: it.stable_id, digests });
  }
  return out;
}

export interface BuildImagesInput {
  account: string;
  region: string;
  ptc: readonly PullThroughRule[];
  map: readonly ImageMapEntry[];
  ecr: readonly EcrImageInput[];
  tasks: readonly EcsTaskInput[];
  // Cluster workload groups (podDigestInputs). Each digest joins to its image on its own.
  pods?: readonly PodDigestInput[];
}

export interface BuiltImages {
  records: ImageRecord[];
  skipped: Record<string, number>;
}

const later = (a: string | undefined, b: string | undefined): boolean =>
  b !== undefined && (a === undefined || Date.parse(b) > Date.parse(a));

export function buildImageRecords(input: BuildImagesInput): BuiltImages {
  const ctx: RegistryContext = { account: input.account, region: input.region, ptc: input.ptc };
  const running = new Map<string, Set<string>>();
  const runningRefs = new Map<string, Set<string>>();
  const skipped: Record<string, number> = {};
  for (const t of input.tasks) {
    for (const c of t.containers) {
      if (!isImageDigest(c.digest)) {
        skipped.no_digest = (skipped.no_digest ?? 0) + 1;
        continue;
      }
      (running.get(c.digest) ?? running.set(c.digest, new Set()).get(c.digest))?.add(`ecs:${t.task}`);
      (runningRefs.get(c.digest) ?? runningRefs.set(c.digest, new Set()).get(c.digest))?.add(c.image);
    }
  }
  const podCount = new Map<string, number>();
  const taskCount = new Map<string, number>();
  for (const [digest, set] of running) taskCount.set(digest, set.size);
  const groupCount = new Map<string, number>();
  for (const g of input.pods ?? []) {
    for (const d of g.digests) {
      if (!isImageDigest(d.digest)) continue;
      (running.get(d.digest) ?? running.set(d.digest, new Set()).get(d.digest))?.add(`k8s:${g.workload}`);
      if (d.image !== undefined)
        (runningRefs.get(d.digest) ?? runningRefs.set(d.digest, new Set()).get(d.digest))?.add(d.image);
      podCount.set(d.digest, (podCount.get(d.digest) ?? 0) + d.pods);
      groupCount.set(d.digest, (groupCount.get(d.digest) ?? 0) + 1);
    }
  }
  const held = new Map<string, EcrImageInput>();
  for (const e of input.ecr) {
    if (!isImageDigest(e.digest)) continue;
    const cur = held.get(e.digest);
    if (cur === undefined || later(cur.scanCompletedAt, e.scanCompletedAt)) held.set(e.digest, e);
  }
  const digests = [...new Set([...held.keys(), ...running.keys()])].sort();
  const records: ImageRecord[] = [];
  for (const digest of digests) {
    const e = held.get(digest);
    const refs: string[] = [];
    if (e !== undefined) {
      const tag = [...e.tags].sort()[0];
      const host = `${e.registryId}.dkr.ecr.${input.region}.amazonaws.com`;
      refs.push(tag !== undefined ? `${host}/${e.repository}:${tag}` : `${host}/${e.repository}@${digest}`);
    }
    refs.push(...[...(runningRefs.get(digest) ?? [])].sort());
    const ref = refs[0] ?? `@${digest}`;
    const first = parseImageRef(ref);
    let declared: DeclaredVersion | null = null;
    for (const r of refs) {
      const p = parseImageRef(r);
      declared = p === null ? null : declaredVersion(p, ctx, input.map);
      if (declared !== null) break;
    }
    const row: ImageRow = {
      digest,
      ref,
      registry_class: first === null ? "unknown" : registryClass(first, ctx),
      ...(e?.pushedAt !== undefined ? { pushed_at: e.pushedAt } : {}),
      ...(e?.lastPull !== undefined ? { last_pull: e.lastPull } : {}),
      ...(e?.scanStatus !== undefined ? { scan_status: e.scanStatus } : {}),
      ...(e?.scanCompletedAt !== undefined ? { scan_completed_at: e.scanCompletedAt } : {}),
      running_in: [...(running.get(digest) ?? [])],
    };
    const raw = imageRaw(row);
    if (raw === null) {
      skipped.unusable = (skipped.unusable ?? 0) + 1;
      continue;
    }
    records.push({
      row: raw,
      ...(e?.scanning !== undefined ? { registry_scanning: e.scanning } : {}),
      declared,
      running: {
        pods: podCount.get(digest) ?? 0,
        tasks: taskCount.get(digest) ?? 0,
        workloads: groupCount.get(digest) ?? 0,
      },
    });
  }
  return { records, skipped };
}
