import { createHash } from "node:crypto";
import { HEAD_LIFETIME_MS } from "../advisories/format.js";
import { STALE_AFTER } from "../advisories/stale.js";
import type {
  AcceptedRow,
  EcosystemRow,
  EnableRow,
  LongTailKind,
  LongTailRow,
  UnitMatchView,
  VulnPageModel,
  VulnUnitView,
  WhyFact,
} from "../console/model/vulns.js";
import type { AdvisoriesFetchMode } from "../model/config.js";
import type { KnowledgeRecord } from "../model/knowledge.js";
import type { Facts } from "./facts.js";
import { osReleasesCovered } from "./match/distro-release.js";
import { type NewTodayRow, newToday } from "./newtoday.js";
import type { OpenState } from "./open.js";
import { BANDS, type Band, rank } from "./rank.js";
import type { VulnInventoryDoc, VulnViewDoc } from "./read.js";
import type { VulnReceipt } from "./receipts.js";
import { type FixUnit, fixUnits, type UnitMatch } from "./units.js";
import { factsOfView, lifecycleOf, type VulnItem } from "./view.js";

// The Vulnerabilities page's model from what the run persisted: the run's view (the items the rules read), the
// inventory object's receipts, the open matches and the knowledge the run's manifest recorded.

export interface PageInput {
  view: VulnViewDoc;
  inventory: VulnInventoryDoc | null;
  open: OpenState | null;
  knowledge: KnowledgeRecord | undefined;
  mode: AdvisoriesFetchMode;
  now_ms: number;
  findings?: ReadonlyMap<VulnItem["match"], string | null>;
  accepted?: readonly AcceptedRow[];
  exceptions_unread?: boolean;
  /** The match was made by a check after the scan (run/first-match.ts), so no finding is filed for it yet. */
  first_match?: boolean;
  /** The scan's check sentence for each unit by card id. */
  checks?: ReadonlyMap<string, string>;
}

const hash8 = (s: string) => createHash("sha256").update(s).digest("hex").slice(0, 8);

const QUIET: Omit<Facts, "exploited" | "strength" | "exposure" | "power" | "impact" | "running" | "network_vector"> = {
  power_reach: 0,
  av: null,
  epss: 0,
  cvss: 0,
  malicious: null,
  here: [],
};

function factsOf(i: VulnItem): Facts {
  const f = i.facts;
  return {
    ...QUIET,
    exploited: f.exploited,
    strength: f.strength,
    exposure: f.exposure,
    ...(f.exposure_reason === undefined ? {} : { exposure_reason: f.exposure_reason }),
    power: f.power,
    impact: f.impact,
    running: f.running,
    network_vector: f.network_vector,
    epss: f.epss / 1000,
    malicious: f.malicious,
  } as Facts;
}

function unitMatchOf(i: VulnItem, firstSeen: ReadonlyMap<string, string>): UnitMatch {
  const ranked = rank(factsOfView(i.facts), i.match, lifecycleOf(i.life));
  return {
    match: i.match,
    facts: factsOf(i),
    ranked,
    first_seen: firstSeen.get(`${i.match.resource}\u0000${i.match.advisory}`) ?? i.first_in_feed,
  };
}

function whyOf(u: FixUnit): WhyFact[] {
  const out: WhyFact[] = [];
  const f = u.matches[0]?.facts;
  if (f === undefined) return out;
  if (f.exploited === "here") out.push({ kind: "here" });
  if (f.strength === "kev") out.push({ kind: "kev", since: "" });
  else if (f.exploited === "wild") out.push({ kind: "wild" });
  if (f.malicious === "artefact") out.push({ kind: "malicious_artefact" });
  if (f.exploited === "public") out.push({ kind: "public_exploit" });
  if (f.exposure === "internet")
    out.push({ kind: "internet", via: "", ...(f.exposure_reason === undefined ? {} : { version_unread: true }) });
  if (f.exposure === "unknown") out.push({ kind: "exposure_unknown", reason: f.exposure_reason ?? "graph_incomplete" });
  return out.slice(0, 3);
}

function unitView(
  u: FixUnit,
  items: ReadonlyMap<VulnItem["match"], VulnItem>,
  { findings, first_match }: PageInput,
  checks: ReadonlyMap<string, string> | undefined,
): VulnUnitView {
  const resources = new Set(u.matches.map((m) => m.match.resource));
  const head = u.matches[0]?.match;
  const matches: UnitMatchView[] = u.matches.map((m) => ({
    advisory: m.match.advisory,
    handle: items.get(m.match)?.eid ?? "",
    group: items.get(m.match)?.group,
    name: m.match.resource,
    confidence: m.match.confidence,
    finding: findings?.get(m.match),
    ...(first_match === true ? { finding_next_scan: true as const } : {}),
  }));
  return {
    id: hash8(u.key),
    band: u.band,
    severity: u.severity,
    kind: u.kind,
    subject: head?.resource ?? "",
    running: u.running,
    fixes: u.fixes,
    exploited: u.exploited,
    why: whyOf(u),
    fix: { to_version: u.to_version ?? null, single_source: null, age_hours: null },
    closes: { advisories: u.fixes, resources: resources.size },
    signs_of_use: checks?.get(hash8(u.key)) ?? null,
    matches,
  };
}

// An ARN's region, or "" for a resource that is not one.
export function regionOf(resource: string): string {
  const p = resource.split(":");
  return p[0] === "arn" && p.length > 4 ? (p[3] ?? "") : "";
}

export function kindOfResource(resource: string, target: string | undefined, hasDigest: boolean): LongTailKind {
  if (target === "engine") return "database";
  if (target === "k8s") return "cluster";
  if (hasDigest || target === "image") return "image";
  const service = resource.split(":")[2];
  if (service === "lambda") return "function";
  if (service === "ecs") return "container";
  if (isInstanceId(resource) || service === "ec2") return "instance";
  return "package";
}

export function kindOf(i: VulnItem): LongTailKind {
  return kindOfResource(i.match.resource, i.match.target, i.match.digest !== undefined);
}

// An EC2 instance id, i- and hex digits. No pattern: nothing in this directory matches text with one (inventory.test.ts).
function isInstanceId(resource: string): boolean {
  if (!resource.startsWith("i-") || resource.length < 3) return false;
  for (const ch of resource.slice(2)) if (!"0123456789abcdef".includes(ch)) return false;
  return true;
}

interface InventoryAccount {
  readonly handle: string;
  readonly label: string;
}

/** Inventory ARNs identify their account. For bare ids only a single recorded scope is unambiguous. */
export function inventoryAccounts(doc: VulnInventoryDoc | null): Map<string, InventoryAccount> {
  const accounts = new Map<string, InventoryAccount>();
  const byId = new Map<string, InventoryAccount>();
  const handles = new Set<string>();
  let ordinal = 0;
  if (!doc) return accounts;
  const scopes = new Set(doc.receipts?.run_id === doc.run_id ? doc.receipts.receipts.map((r) => r.scope.account) : []);
  const [sole] = scopes;
  for (const { resource } of doc.inventory) {
    const account = resource.startsWith("arn:") ? resource.split(":")[4] : scopes.size === 1 ? sole : undefined;
    if (account?.length !== 12 || ![...account].every((c) => "0123456789".includes(c))) continue;
    let entry = byId.get(account);
    if (!entry) {
      // Downloads and URLs carry a scan-local handle derived from inventory order, never from the account number.
      let handle: string;
      do {
        handle = `acct-${hash8(`${doc.run_id}:${ordinal++}`)}`;
      } while (handles.has(handle));
      handles.add(handle);
      entry = { handle, label: `${account.slice(0, 4)}…${account.slice(-4)} (${handle})` };
      byId.set(account, entry);
    }
    accounts.set(resource, entry);
  }
  return accounts;
}

function longTailRow(i: VulnItem, band: Band, accounts: ReadonlyMap<string, InventoryAccount>): LongTailRow {
  const account = accounts.get(i.match.resource);
  return {
    band,
    advisory: i.match.advisory,
    source: i.match.source,
    group: i.group,
    account: account?.handle ?? "",
    account_label: account?.label,
    region: regionOf(i.match.resource),
    kind: kindOf(i),
    handle: i.eid,
    name: i.match.resource,
    exploited: i.facts.exploited,
    internet: i.facts.exposure === "internet",
    confidence: i.match.confidence,
    fix_available: i.fix_available,
  };
}

/** Whether the feed publishes the release of every OS package list the hosts sent. A receipt does not name a release. */
function hostListsCovered(doc: VulnInventoryDoc | null): boolean {
  if (doc === null) return false;
  const listed = doc.inventory.flatMap((r) => r.packages).filter((p) => p.kind === "package");
  return osReleasesCovered(listed.filter((p) => p.source === "ssm"));
}

function runsOf(receipts: readonly VulnReceipt[], osCovered: boolean): EcosystemRow[] {
  const by = new Map<string, { ecosystem: string; source: string; read: number; total: number }>();
  for (const r of receipts) {
    for (const [eco, n] of Object.entries(r.resources_with_list)) {
      const ecosystem = r.source === "ssm" ? "os" : eco;
      const k = `${ecosystem}\u0000${r.source}`;
      const row = by.get(k) ?? { ecosystem, source: r.source, read: 0, total: 0 };
      row.read += n ?? 0;
      row.total += r.resources_seen;
      by.set(k, row);
    }
  }
  return [...by.values()]
    .sort((a, b) => (a.ecosystem + a.source < b.ecosystem + b.source ? -1 : 1))
    .map((r) => ({ ...r, total: Math.max(r.total, r.read), authoritative: r.source === "ssm" && osCovered }));
}

function enableOf(receipts: readonly VulnReceipt[]): EnableRow[] {
  const out: EnableRow[] = [];
  const seen = (source: VulnReceipt["source"], account: string, region: string) =>
    receipts.find(
      (r) => r.source === source && r.scope.account === account && "region" in r.scope && r.scope.region === region,
    )?.resources_seen ?? 0;
  for (const r of receipts) {
    if (!("region" in r.scope)) continue;
    const { account, region } = r.scope;
    const gap = (reason: string) => r.gaps.find((g) => g.reason === reason)?.count ?? 0;
    if (r.source === "inspector" && r.state === "not_enabled") {
      out.push({ option: "inspector_ec2", account, region, covers: seen("ssm", account, region), running: null });
      out.push({ option: "inspector_ecr", account, region, covers: seen("ecr", account, region), running: null });
      out.push({ option: "inspector_lambda", account, region, covers: seen("lambda", account, region), running: null });
    }
    if (r.source === "ecr" && gap("registry_unscanned") > 0) {
      out.push({ option: "ecr_basic", account, region, covers: gap("registry_unscanned"), running: null });
    }
    if (r.source === "ssm" && gap("ssm_unmanaged") > 0) {
      out.push({ option: "ssm_dhmc", account, region, covers: gap("ssm_unmanaged"), running: null });
    }
  }
  return out;
}

/** The view's units above the long tail in fixUnits' total order, and the long-tail items, ranked as the page ranks them. */
export function rankedUnits(
  items: readonly VulnItem[],
  open: OpenState | null,
): { units: FixUnit[]; long_tail: VulnItem[] } {
  const firstSeen = new Map<string, string>();
  for (const o of open?.open ?? []) firstSeen.set(`${o.resource}\u0000${o.advisory}`, o.raised_at);
  const ranked = items.map((it) => ({ it, u: unitMatchOf(it, firstSeen) }));
  return {
    units: fixUnits(ranked.filter((r) => r.u.ranked.band !== "long_tail").map((r) => r.u)),
    long_tail: ranked.filter((r) => r.u.ranked.band === "long_tail").map((r) => r.it),
  };
}

/** A unit's card id: eight hex digits of its key's hash (console/pages/vulns.ts unitIdOf). */
export const unitCardId = hash8;

/** New today: each advisory group of the view that first reached the feed in the last 24 hours, by what it matches. */
export function newTodayOf(items: readonly VulnItem[], now_ms: number): NewTodayRow[] {
  return newToday(
    items.map((it) => ({ group: it.group, first_in_feed: it.first_in_feed, kev_added: null, curated_published: null })),
    items.map((it) => ({ group: it.group, resource: it.eid, answer: "affected" as const })),
    now_ms,
  );
}

/** The page's model. Every count is one the run persisted; a section with no producer is empty, never invented. */
export function vulnPageModel(i: PageInput): VulnPageModel {
  const items = new Map(i.view.view.items.map((it) => [it.match, it]));
  const accounts = inventoryAccounts(i.inventory);
  const r = rankedUnits(i.view.view.items, i.open);
  const units = r.units.map((u) => unitView(u, items, i, i.checks));
  const long_tail = r.long_tail.map((it) => longTailRow(it, "long_tail", accounts));
  const receipts = i.inventory?.receipts?.receipts ?? [];
  const resources = i.inventory?.inventory.length ?? 0;
  const unread = receipts.reduce((n, r) => n + r.gaps.reduce((m, g) => m + g.count, 0), 0);
  const w = i.knowledge?.watermark ?? null;
  const issued = w === null ? null : Date.parse(w.issued);
  const asOf = issued === null || Number.isNaN(issued) ? null : issued;
  // A feed head expires a fixed lifetime after its issue (advisories/format.ts): past it, the list is out of date.
  const expires = asOf === null || w?.source !== "feed" ? null : asOf + HEAD_LIFETIME_MS;
  return {
    observed_at: i.view.at,
    at_ms: i.now_ms,
    knowledge: {
      as_of_ms: asOf,
      stale: asOf === null || i.now_ms - asOf >= STALE_AFTER[i.mode].medium,
      expired_since_ms: expires !== null && expires < i.now_ms ? expires : null,
    },
    read: { n: resources, m: resources + unread },
    units: units.sort((a, b) => BANDS.indexOf(a.band) - BANDS.indexOf(b.band)),
    new_today: newTodayOf(i.view.view.items, i.now_ms),
    long_tail,
    accepted: i.accepted ?? [],
    exceptions_unread: i.exceptions_unread ?? i.accepted === undefined,
    runs: runsOf(receipts, hostListsCovered(i.inventory)),
    enable: enableOf(receipts),
  };
}
