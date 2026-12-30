// "Are we affected?".

import type { PlatformIdentityClass } from "../inventory.js";
import type { Knowledge, NoneReason, ResourceReads } from "../knowledge.js";
import { authoritativeFor } from "../knowledge.js";
import { type Ecosystem, isEcosystem, isOsEcosystem } from "../purl.js";
import { type Basis, CONFIDENCES, type Confidence } from "./confidence.js";
import { packageIdentity } from "./distro.js";
import { osReleasesCovered } from "./distro-release.js";
import { ENGINE_UPSTREAM, k8sIdentities } from "./engines.js";
import type { ResourceInventory, VulnMatch } from "./index.js";
import { UPSTREAM_KERNEL } from "./kernel.js";
import { type FeedRecord, matchKey } from "./osv.js";

export const ANSWER_REASONS = [
  "nothing_read",
  "ecosystem_not_listed",
  "version_not_understood",
  "version_too_coarse",
  "scanned_before_advisory",
  "read_unfinished",
  "curated_only",
] as const;
export type AnswerReason = (typeof ANSWER_REASONS)[number];

export type Answer =
  | { answer: "affected"; by: "scanner"; confidence: "confirmed" }
  | { answer: "affected"; by: "match"; confidence: Confidence; basis: Basis }
  | { answer: "not_affected"; by: "version" | "absence" | "distro"; narrowed?: { by: string; at: string } }
  | { answer: "scanner_reports_none"; source: "inspector" | "ecr_basic" | "sbom" }
  | { answer: "could_not_tell"; reason: AnswerReason };

export interface AnswerInput {
  resource: ResourceInventory;
  knowledge: Knowledge;
  reads: ResourceReads;
  /** This resource's matches (the matcher's output for it). */
  matches: readonly VulnMatch[];
  /** Advisory ids a scanner reports on this resource (active or suppressed). */
  findings: ReadonlySet<string>;
  /** Every feed record of the advisory id. */
  records: readonly FeedRecord[];
}

type AuthorityClass = Ecosystem | PlatformIdentityClass | "binary" | "declared";

/** Each identity this resource holds, with the class whose authority decides it. */
export function presentIdentities(res: ResourceInventory): Map<string, AuthorityClass> {
  const out = new Map<string, AuthorityClass>();
  const add = (id: string, c: AuthorityClass) => {
    if (!out.has(matchKey(id))) out.set(matchKey(id), c);
  };
  for (const c of res.packages) {
    if (c.kind === "binary") add(`cpe:${c.cpe}`, "binary");
    else {
      const id = packageIdentity(c.purl);
      if (id !== null) add(id, c.purl.ecosystem);
    }
  }
  for (const p of res.platforms) {
    if (p.identity_class === "distro_kernel") {
      add(`distro_kernel:${p.name}`, "distro_kernel");
      add(UPSTREAM_KERNEL, "distro_kernel");
    } else if (p.identity_class === "aws_engine") {
      add(`aws_engine:${p.name}`, "aws_engine");
      const up = Object.hasOwn(ENGINE_UPSTREAM, p.name) ? ENGINE_UPSTREAM[p.name] : undefined;
      if (up !== undefined) add(`cpe:${up.cpe}`, "aws_engine");
    } else if (p.identity_class === "k8s") {
      for (const id of k8sIdentities(p.name)) add(id, "k8s");
    } else if (p.identity_class === "cpe") add(`cpe:${p.name}`, "cpe");
  }
  if (res.packages.length === 0) for (const d of res.declared ?? []) add(`cpe:${d.cpe}`, "declared");
  return out;
}

const packageRows = (res: ResourceInventory) => res.packages.filter((c) => c.kind === "package");

/** The class an advisory identity belongs to when the resource does not hold it. */
function classOf(identity: string): AuthorityClass | null {
  if (identity.startsWith("purl:pkg:")) {
    const slash = identity.indexOf("/");
    const t = slash === -1 ? "" : identity.slice(9, slash);
    return isEcosystem(t) ? t : null;
  }
  for (const c of ["aws_engine", "k8s", "distro_kernel", "cpe", "os", "ami"] as const) {
    if (identity.startsWith(`${c}:`)) return c;
  }
  return null;
}

function authoritative(k: Knowledge, res: ResourceInventory, c: AuthorityClass | null): boolean {
  if (c === null || c === "binary" || c === "declared") return false;
  if (isEcosystem(c)) {
    if (!authoritativeFor(k, c)) return false;
    // A complete list says nothing about a flaw where the feed does not publish the host's release.
    return !isOsEcosystem(c) || osReleasesCovered(packageRows(res).filter((p) => p.purl.ecosystem === c));
  }
  return k.authoritative.platforms.includes(c);
}

const rank = (c: Confidence) => CONFIDENCES.indexOf(c);
const UNFINISHED: ReadonlySet<NoneReason> = new Set(["read_unfinished", "budget"]);

export function answerFor(id: string, input: AnswerInput): Answer {
  if (input.findings.has(id)) return { answer: "affected", by: "scanner", confidence: "confirmed" };
  const mine = input.matches.filter((m) => m.advisory === id && m.resource === input.resource.resource);
  const hits = mine.filter((m) => m.status === "affected" || m.status === "will_not_fix");
  if (hits.length > 0) {
    const best = hits.reduce((a, b) => (rank(b.confidence) < rank(a.confidence) ? b : a));
    return { answer: "affected", by: "match", confidence: best.confidence, basis: best.basis };
  }
  const narrowed = input.records
    .map((r) => r.advisory.narrowed)
    .filter((n): n is NonNullable<typeof n> => n !== undefined)
    .sort((a, b) => (a.at < b.at ? 1 : a.at > b.at ? -1 : 0))[0];
  const notAffected = (by: "version" | "absence" | "distro"): Answer =>
    narrowed === undefined ? { answer: "not_affected", by } : { answer: "not_affected", by, narrowed };
  // A could-not-tell match wins over another identity's distro statement: one identity's "not affected" never answers
  // for an identity the resource cannot decide.
  const unknown = mine.find((m) => m.status === "could_not_tell");
  if (unknown !== undefined) return { answer: "could_not_tell", reason: unknown.reason ?? "version_not_understood" };
  const byDistro = new Set(mine.filter((m) => m.status === "not_affected").map((m) => matchKey(m.identity)));

  const curatedOnly = input.records.length > 0 && input.records.every((r) => r.advisory.source === "curated");
  if ((byDistro.size > 0 || !curatedOnly) && input.records.length > 0) {
    const present = presentIdentities(input.resource);
    let decided = true;
    let byVersion = false;
    for (const r of input.records) {
      const key = matchKey(r.identity);
      if (byDistro.has(key)) continue;
      const held = present.get(key);
      if (!authoritative(input.knowledge, input.resource, held ?? classOf(key))) decided = false;
      if (held !== undefined) byVersion = true;
    }
    if (decided) return notAffected(byDistro.size > 0 ? "distro" : byVersion ? "version" : "absence");
  }

  const first = input.records
    .map((r) => r.advisory.first_in_feed)
    .sort()
    .at(0);
  const after = (t: string | undefined) => t !== undefined && first !== undefined && Date.parse(t) > Date.parse(first);
  for (const s of input.reads.scanners ?? []) {
    if (s.read === "complete" && s.status === "ACTIVE" && after(s.last_scanned_at)) {
      return { answer: "scanner_reports_none", source: s.source };
    }
  }
  if (input.reads.sbom?.read === "complete" && after(input.reads.sbom.exported_at)) {
    return { answer: "scanner_reports_none", source: "sbom" };
  }

  const reason = ((): AnswerReason => {
    if (curatedOnly) return "curated_only";
    const k = input.knowledge;
    if (k.state === "none")
      return k.reason !== undefined && UNFINISHED.has(k.reason) ? "read_unfinished" : "nothing_read";
    const scanners = input.reads.scanners ?? [];
    if (scanners.some((s) => s.read === "unfinished" || s.read === "budget")) return "read_unfinished";
    if (scanners.some((s) => s.read === "complete" && s.status === "ACTIVE")) return "scanned_before_advisory";
    if (input.reads.sbom?.read === "complete") return "scanned_before_advisory";
    if (k.authoritative.ecosystems.length > 0 || k.authoritative.platforms.length > 0) return "ecosystem_not_listed";
    return "nothing_read";
  })();
  return { answer: "could_not_tell", reason };
}

export function answerCounts(answers: Iterable<Answer>): Record<Answer["answer"], number> {
  const c = { affected: 0, not_affected: 0, scanner_reports_none: 0, could_not_tell: 0 };
  for (const a of answers) c[a.answer]++;
  return c;
}
