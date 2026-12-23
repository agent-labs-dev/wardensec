// AWS engines, Kubernetes components and declared images. AWS's own record for the same flaw always decides over the
// upstream range. Versions compare with the CPE order, and a major.minor version ("7.1") cannot decide a patch-level
// bound.

import type { DeclaredVersion } from "../images.js";
import type { PlatformRaw } from "../inventory.js";
import type { Comparison } from "../versions/common.js";
import { ENGINE_ORDER } from "./cpe.js";
import type { Ctx } from "./index.js";
import { evaluateAll, type Order } from "./osv.js";

export interface EngineUpstream {
  /** The upstream product's CPE `vendor:product`. */
  cpe: string;
  /** AWS builds this engine itself: an upstream range on it is unconfirmed. */
  aws_built: boolean;
}

/** The closed table of engines with an upstream product, by AWS-engine identity name (collectors/aws/*). */
export const ENGINE_UPSTREAM: Readonly<Record<string, EngineUpstream>> = {
  "rds/postgres": { cpe: "postgresql:postgresql", aws_built: false },
  "rds/mysql": { cpe: "oracle:mysql", aws_built: false },
  "rds/mariadb": { cpe: "mariadb:mariadb", aws_built: false },
  "rds/aurora-postgresql": { cpe: "postgresql:postgresql", aws_built: true },
  "rds/aurora-mysql": { cpe: "oracle:mysql", aws_built: true },
  "elasticache/redis": { cpe: "redis:redis", aws_built: false },
  "elasticache/valkey": { cpe: "lfprojects:valkey", aws_built: false },
  "elasticache/memcached": { cpe: "memcached:memcached", aws_built: false },
  "memorydb/redis": { cpe: "redis:redis", aws_built: true },
  "memorydb/valkey": { cpe: "lfprojects:valkey", aws_built: true },
  "opensearch/opensearch": { cpe: "amazon:opensearch", aws_built: true },
  "opensearch/elasticsearch": { cpe: "elastic:elasticsearch", aws_built: true },
  "msk/kafka": { cpe: "apache:kafka", aws_built: false },
  "mq/activemq": { cpe: "apache:activemq", aws_built: false },
  "mq/rabbitmq": { cpe: "vmware:rabbitmq", aws_built: false },
};

const own = (name: string) => `aws_engine:${name}`;

export function matchEngine(ctx: Ctx, p: PlatformRaw): void {
  const version = p.version ?? p.version_reported;
  if (version === undefined) return;
  const identity = own(p.name);
  const installed = ENGINE_ORDER.canonical(version);
  const common = { target: "engine" as const, installed, reported_by: p.reported_by, source: "platform" as const };
  for (const record of ctx.index.records(identity)) {
    if (record.advisory.kind !== "vuln") continue;
    const verdict = evaluateAll(ENGINE_ORDER, version, record.advisory.affects);
    ctx.hit({ ...common, identity, record, basis: "aws_engine_advisory", verdict });
  }
  const up = Object.hasOwn(ENGINE_UPSTREAM, p.name) ? ENGINE_UPSTREAM[p.name] : undefined;
  if (up === undefined) return;
  const upstream = `cpe:${up.cpe}`;
  for (const record of ctx.index.records(upstream)) {
    if (record.advisory.kind !== "vuln" || ctx.index.publishes(identity, record.advisory)) continue;
    const verdict = evaluateAll(ENGINE_ORDER, version, record.advisory.affects);
    const basis = up.aws_built ? "aws_built_upstream" : "engine_upstream";
    ctx.hit({ ...common, identity: upstream, record, basis, verdict, printFixed: !up.aws_built });
  }
}

export function engineWants(p: PlatformRaw, out: Set<string>): void {
  out.add(own(p.name));
  const up = Object.hasOwn(ENGINE_UPSTREAM, p.name) ? ENGINE_UPSTREAM[p.name] : undefined;
  if (up !== undefined) out.add(`cpe:${up.cpe}`);
}

// ---------------------------------------------------------------------------------------------------- Kubernetes

/** A Kubernetes release: "v1.28.3", "1.30", or with a vendor build suffix ("v1.28.3-eks-abc", "v1.11.4-eksbuild.1"). */
export interface K8sVersion {
  parts: readonly number[];
  vendorBuild: boolean;
}

export function parseK8sVersion(s: string): K8sVersion | null {
  if (s.length === 0 || s.length > 128) return null;
  let i = s.charCodeAt(0) === 0x76 ? 1 : 0;
  const parts: number[] = [];
  let cur = "";
  for (; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0x30 && c <= 0x39) {
      if (cur.length >= 6) return null;
      cur += s[i];
    } else if (c === 0x2e) {
      if (cur === "") return null;
      parts.push(Number(cur));
      cur = "";
    } else break;
  }
  if (cur === "") return null;
  parts.push(Number(cur));
  if (parts.length < 2 || parts.length > 3) return null;
  if (i === s.length) return { parts, vendorBuild: false };
  // A suffix: "-" and printable ASCII; it marks a vendor build and takes no part in the order.
  if (s.charCodeAt(i) !== 0x2d || i + 1 === s.length) return null;
  for (let j = i + 1; j < s.length; j++) {
    const c = s.charCodeAt(j);
    if (c <= 0x20 || c >= 0x7f) return null;
  }
  return { parts, vendorBuild: true };
}

function k8sCoarse(a: K8sVersion, b: K8sVersion): boolean {
  if (a.parts.length >= b.parts.length) return false;
  return a.parts.every((x, i) => x === b.parts[i]);
}

export const K8S_ORDER: Order = {
  canonical(s) {
    const v = parseK8sVersion(s);
    return v === null ? null : v.parts.join(".");
  },
  compare(a, b): Comparison {
    const x = parseK8sVersion(a);
    const y = parseK8sVersion(b);
    if (x === null || y === null || k8sCoarse(x, y)) return "unknown";
    for (let i = 0; i < Math.max(x.parts.length, y.parts.length); i++) {
      const d = (x.parts[i] ?? 0) - (y.parts[i] ?? 0);
      if (d !== 0) return d < 0 ? -1 : 1;
    }
    return 0;
  },
  coarse(installed, bound) {
    const x = parseK8sVersion(installed);
    const y = parseK8sVersion(bound);
    return x !== null && y !== null && k8sCoarse(x, y);
  },
};

const K8S_NAME = /^[a-z0-9][a-z0-9.-]{0,62}$/;

/** The Kubernetes advisory identities a platform row stands for. Names are collector-written tokens. */
export function k8sIdentities(name: string): string[] {
  if (name === "k8s/control-plane") return ["k8s:kube-apiserver", "k8s:kube-controller-manager", "k8s:kube-scheduler"];
  const tail = name.startsWith("k8s/addon/") ? name.slice(10) : name.startsWith("k8s/") ? name.slice(4) : null;
  return tail !== null && K8S_NAME.test(tail) ? [`k8s:${tail}`] : [];
}

export function matchK8s(ctx: Ctx, p: PlatformRaw): void {
  const version = p.version ?? p.version_reported;
  if (version === undefined) return;
  const parsed = parseK8sVersion(version);
  // AWS reports the managed control plane and add-ons it builds; a suffix marks any vendor build.
  const vendorBuild = p.reported_by === "aws" || parsed?.vendorBuild === true;
  const installed = K8S_ORDER.canonical(version);
  for (const identity of k8sIdentities(p.name)) {
    for (const record of ctx.index.records(identity)) {
      if (record.advisory.kind !== "vuln") continue;
      const awsOwn = record.advisory.source === "aws_bulletin";
      const basis = vendorBuild && !awsOwn ? "aws_built_upstream" : "k8s_advisory";
      const verdict = evaluateAll(K8S_ORDER, version, record.advisory.affects);
      ctx.hit({
        record,
        identity,
        target: "k8s",
        basis,
        verdict,
        installed,
        reported_by: p.reported_by,
        source: "platform",
      });
    }
  }
}

export function k8sWants(p: PlatformRaw, out: Set<string>): void {
  for (const id of k8sIdentities(p.name)) out.add(id);
}

// ------------------------------------------------------------------------------------------------ declared images

export function matchDeclared(ctx: Ctx, d: DeclaredVersion): void {
  const identity = `cpe:${d.cpe}`;
  for (const record of ctx.index.records(identity)) {
    if (record.advisory.kind !== "vuln") continue;
    ctx.hit({
      record,
      identity,
      target: "image",
      basis: "declared_image",
      verdict: evaluateAll(ENGINE_ORDER, d.version, record.advisory.affects),
      installed: ENGINE_ORDER.canonical(d.version),
      reported_by: "tag",
      source: "declared",
    });
  }
}
