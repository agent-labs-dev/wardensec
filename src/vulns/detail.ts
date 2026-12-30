// The resource, advisory and "Where do we run...?" models from what the newest run persisted.

import { createHash } from "node:crypto";
import type {
  AdvisoryPageModel,
  ProductEntry,
  ResourceHistoryRow,
  ResourceKnowledge,
  ResourceLifeRow,
  ResourcePageModel,
  ResourceUpdateRow,
  WhereAnswer,
  WhereRow,
} from "../console/model/vuln-detail.js";
import type { AcceptedRow } from "../console/model/vulns.js";
import { osReleasesCovered } from "./match/distro-release.js";
import type { OpenState } from "./open.js";
import { inventoryAccounts, kindOf, kindOfResource, rankedUnits, regionOf, unitCardId } from "./page-model.js";
import { HOURS_PER_MONTH, VULN_PRICES } from "./prices.js";
import { BANDS, type Band } from "./rank.js";
import type { VulnInventoryDoc, VulnViewDoc } from "./read.js";
import type { VulnItem, VulnUpdate } from "./view.js";

export interface DetailInput {
  readonly view: VulnViewDoc;
  readonly inventory: VulnInventoryDoc | null;
  readonly open: OpenState | null;
  readonly now_ms: number;
  /** Exceptions in force, by handle, where a producer exists. */
  readonly exceptions_unread?: boolean;
  readonly accepted?: readonly AcceptedRow[];
}

/** A product's key: 128 bits of SHA-256 over its identity, which an image's own package names can steer. */
export const productKeyOf = (identity: string): string =>
  `p-${createHash("sha256").update(identity).digest("hex").slice(0, 32)}`;
const ms = (iso: string): number | null => {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? null : t;
};
const EXPLOIT_ORDER = ["here", "wild", "public", "none"] as const;
const PRODUCT_PICKER_MAX = 500;

// ---- advisory ----

export function advisoryModelFromRun(id: string, i: DetailInput): AdvisoryPageModel | null {
  const items = i.view.view.items;
  const rows = items.filter((it) => it.match.advisory === id);
  if (rows.length === 0) return null;
  const groups = new Set(rows.map((r) => r.group));
  const aliases = [...new Set(items.filter((it) => groups.has(it.group)).map((it) => it.match.advisory))]
    .filter((a) => a !== id)
    .sort()
    .map((a) => ({ id: a, edge: null }));
  const firstFeed = rows.map((r) => r.first_in_feed).sort()[0] ?? null;
  const epss = Math.max(0, ...rows.map((r) => r.facts.epss));
  const strongest = EXPLOIT_ORDER.find((e) => rows.some((r) => r.facts.exploited === e)) ?? "none";
  const fixed = new Map<string, { identity: string; version: string }>();
  for (const r of rows) {
    if (r.match.fixed === undefined) continue;
    fixed.set(`${r.match.identity}\u0000${r.match.fixed}`, { identity: r.match.identity, version: r.match.fixed });
  }
  const raised = (i.open?.open ?? [])
    .filter((o) => o.advisory === id)
    .map((o) => ms(o.raised_at))
    .filter((t): t is number => t !== null);
  const closedRaised = (i.open?.closed ?? [])
    .filter((o) => o.advisory === id)
    .map((o) => ms(o.raised_at))
    .filter((t): t is number => t !== null);
  const first = [...raised, ...closedRaised].sort((a, b) => a - b)[0] ?? null;
  return {
    id,
    observed_at: i.view.at,
    aliases,
    title: null,
    published: null,
    first_in_feed: firstFeed,
    kev: rows.some((r) => r.facts.strength === "kev") ? { added: null, ransomware: null } : null,
    epss: epss > 0 ? { score: epss, percentile: null, date: null } : null,
    exploited: strongest,
    exploit_refs: [],
    fixed: [...fixed.values()]
      .sort((a, b) => (a.identity + a.version < b.identity + b.version ? -1 : 1))
      .map((f) => ({ ...f, sources: [] })),
    answers: {
      state: "matches_only",
      affected: rows
        .map((r) => ({
          handle: r.eid,
          name: r.match.resource,
          kind: kindOf(r),
          why: { kind: "affected" as const, by: "match" as const, confidence: r.match.confidence },
        }))
        .sort((a, b) => (a.handle < b.handle ? -1 : a.handle > b.handle ? 1 : 0)),
    },
    learned_ms: firstFeed === null ? null : ms(firstFeed),
    first_matched_ms: first,
    demo: false,
  };
}

// ---- resource ----

function knowledgeOf(name: string, handle: string, i: DetailInput): ResourceKnowledge {
  const blind = (i.view.view.blind ?? []).find((b) => b.eid === handle && b.row === "none");
  if (blind !== undefined && blind.row === "none") {
    return { state: "none", source: null, as_of_ms: null, reason: blind.reason, reported_by: null };
  }
  const row = i.inventory?.inventory.find((r) => r.resource === name);
  if (row === undefined) return { state: "unknown", source: null, as_of_ms: null, reason: null, reported_by: null };
  const sources = new Set(row.packages.map((p) => p.source));
  const pick = sources.has("ssm")
    ? ("ssm" as const)
    : sources.has("sbom")
      ? ("sbom" as const)
      : sources.has("inspector")
        ? ("inspector" as const)
        : sources.has("ecr_basic")
          ? ("ecr_basic" as const)
          : null;
  const region = regionOf(name);
  const receipt = (i.inventory?.receipts?.receipts ?? []).find(
    (r) =>
      r.source === (pick === "ecr_basic" ? "ecr" : pick) &&
      "region" in r.scope &&
      (region === "" || r.scope.region === region),
  );
  const asOf = receipt?.oldest_scan === undefined ? null : ms(receipt.oldest_scan);
  if (pick === "ssm") {
    const instance = row.packages.some((p) => p.source === "ssm" && p.reported_by === "instance");
    return {
      state: "packages",
      source: "ssm",
      as_of_ms: asOf,
      reason: null,
      reported_by: instance ? "instance" : null,
    };
  }
  if (pick === "sbom") return { state: "sbom", source: "sbom", as_of_ms: asOf, reason: null, reported_by: null };
  if (pick !== null) return { state: "scanner", source: pick, as_of_ms: asOf, reason: null, reported_by: null };
  if (row.packages.some((p) => p.source === "declared")) {
    return { state: "declared", source: "declared", as_of_ms: null, reason: null, reported_by: null };
  }
  if (row.platforms.length > 0) {
    const node = row.platforms.some((p) => p.reported_by === "node");
    const instance = row.platforms.some((p) => p.reported_by === "instance");
    return {
      state: "versions",
      source: null,
      as_of_ms: null,
      reason: null,
      reported_by: node ? "node" : instance ? "instance" : null,
    };
  }
  return { state: "unknown", source: null, as_of_ms: null, reason: null, reported_by: null };
}

function canAnswerOf(name: string, i: DetailInput): ResourcePageModel["can_answer"] {
  const row = i.inventory?.inventory.find((r) => r.resource === name);
  if (row === undefined) return [];
  const packages = row.packages.filter((p) => p.kind === "package");
  const out = new Map<string, boolean>();
  for (const eco of new Set(packages.map((p) => p.purl.ecosystem))) {
    out.set(eco, osReleasesCovered(packages.filter((p) => p.source === "ssm" && p.purl.ecosystem === eco)));
  }
  if (row.platforms.some((p) => p.reported_by === "aws")) out.set("platform", true);
  return [...out]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([ecosystem, authoritative]) => ({ ecosystem, authoritative }));
}

function updateRowOf(u: VulnUpdate): ResourceUpdateRow {
  switch (u.check) {
    case "CACHE_SECURITY_UPDATE":
      return { check: u.check, by: u.recommended_apply_by, patches: null };
    case "DB_MAINTENANCE_PENDING":
      return { check: u.check, by: u.forced_apply_date, patches: null };
    case "SEARCH_SOFTWARE_UPDATE":
      return { check: u.check, by: u.automated_update_date, patches: null };
    case "PATCHES_MISSING":
      return { check: u.check, by: null, patches: u.patches };
  }
}

export function resourceModelFromRun(handle: string, i: DetailInput): ResourcePageModel | null {
  const v = i.view.view;
  const items = v.items.filter((it) => it.eid === handle);
  const code = v.code.filter((c) => c.eid === handle);
  const life = (v.lifecycle ?? []).filter((l) => l.eid === handle);
  const updates = (v.updates ?? []).filter((u) => u.eid === handle);
  const blind = (v.blind ?? []).filter((b) => b.eid === handle);
  if (items.length + code.length + life.length + updates.length + blind.length === 0) return null;
  const head = items[0];
  const name = head?.match.resource ?? handle;
  const kind = head === undefined ? kindOfResource(name, undefined, false) : kindOf(head);
  const facts = head?.facts ?? code[0]?.facts ?? null;
  const ranked = rankedUnits(v.items, i.open);
  const bandOf = new Map<string, Band>();
  for (const u of ranked.units)
    for (const m of u.matches) bandOf.set(`${m.match.resource}\u0000${m.match.advisory}`, u.band);
  const units = ranked.units
    .filter((u) => u.matches.some((m) => items.some((it) => it.match.resource === m.match.resource)))
    .map((u) => ({ id: unitCardId(u.key), band: u.band, severity: u.severity }));
  const matches = items
    .map((it) => ({
      advisory: it.match.advisory,
      confidence: it.match.confidence,
      band: bandOf.get(`${it.match.resource}\u0000${it.match.advisory}`) ?? ("long_tail" as Band),
      installed: it.match.installed ?? null,
      fixed: it.match.fixed ?? null,
      exploited: it.facts.exploited,
    }))
    .sort((a, b) => BANDS.indexOf(a.band) - BANDS.indexOf(b.band) || (a.advisory < b.advisory ? -1 : 1));
  const lifecycle: ResourceLifeRow[] = life.map((l) => ({
    check: l.check,
    product: l.product,
    source: l.source,
    support_ends: l.support_ends ?? null,
    extended_ends: l.extended_ends ?? null,
    in_extended: l.in_extended === true,
    deprecated: l.deprecated === true,
    extra_monthly_usd:
      l.check === "EKS_SUPPORT" && l.in_extended === true
        ? Math.round(
            (VULN_PRICES.eksExtendedSupportHour - VULN_PRICES.eksStandardSupportHour) * HOURS_PER_MONTH * 100,
          ) / 100
        : null,
  }));
  const pending = updates.map(updateRowOf);
  const history: ResourceHistoryRow[] = [];
  for (const o of i.open?.open ?? []) {
    if (o.resource !== name) continue;
    const affected = o.label === "affected";
    history.push({
      advisory: o.advisory,
      first_seen: o.raised_at,
      last_seen_affected: affected ? null : o.last_seen_at,
      state: affected ? "open" : "lost_sight",
      lost_reason: affected ? null : (o.reason ?? o.label),
      closed: null,
    });
  }
  for (const c of i.open?.closed ?? []) {
    if (c.resource !== name) continue;
    history.push({
      advisory: c.advisory,
      first_seen: c.raised_at,
      last_seen_affected: c.raised_at,
      state: "closed",
      lost_reason: null,
      closed: { at: c.closed_at, by: c.by, was: c.was, now_runs: c.now_runs ?? null },
    });
  }
  history.sort((a, b) =>
    a.first_seen < b.first_seen ? 1 : a.first_seen > b.first_seen ? -1 : a.advisory < b.advisory ? -1 : 1,
  );
  return {
    handle,
    name,
    kind,
    account: inventoryAccounts(i.inventory).get(name)?.label ?? "",
    region: regionOf(name),
    knowledge: knowledgeOf(name, handle, i),
    can_answer: canAnswerOf(name, i),
    exposure: facts === null ? null : { kind: facts.exposure, reason: facts.exposure_reason ?? null },
    power: facts?.power ?? null,
    graph: [...new Set(items.flatMap((it) => it.facts.path))].sort(),
    units,
    matches,
    lifecycle,
    updates: pending,
    history,
    exceptions_unread: i.exceptions_unread ?? i.accepted === undefined,
    exceptions: (i.accepted ?? []).filter((a) => a.handle === handle),
  };
}

// ---- products and "Where do we run ...?" ----

interface ProductSeen {
  key: string;
  identity: string;
  label: string;
  ecosystem: string;
  rows: Map<string, { version: string; reported_by: string }>;
}

/**
 * The inventory's products by key. Two identities on one key are never merged: the key answers for neither, so no
 * product is shown under another's label and no resource is said to run what it does not.
 */
export function productsOf(inv: VulnInventoryDoc, keyOf = productKeyOf): Map<string, ProductSeen> {
  const out = new Map<string, ProductSeen>();
  const clashed = new Set<string>();
  const add = (identity: string, label: string, ecosystem: string, resource: string, version: string, by: string) => {
    const key = keyOf(identity);
    if (clashed.has(key)) return;
    const p = out.get(key) ?? { key, identity, label, ecosystem, rows: new Map() };
    if (p.identity !== identity) {
      clashed.add(key);
      out.delete(key);
      return;
    }
    if (!p.rows.has(resource)) p.rows.set(resource, { version, reported_by: by });
    out.set(key, p);
  };
  for (const r of inv.inventory) {
    for (const p of r.packages) {
      if (p.kind === "binary") add(`cpe:${p.cpe}`, p.cpe, "binary", r.resource, p.version, p.source);
      else
        add(
          `purl:${p.purl.ecosystem}:${p.purl.name}`,
          p.purl.name,
          p.purl.ecosystem,
          r.resource,
          p.purl.version,
          p.source,
        );
    }
    for (const p of r.platforms) {
      add(
        `platform:${p.identity_class}:${p.name}`,
        p.name,
        "platform",
        r.resource,
        p.version ?? p.version_reported ?? "",
        p.reported_by,
      );
    }
  }
  return out;
}

/** The picker: the products the inventory holds, most widely run first, at most `PRODUCT_PICKER_MAX`. */
export function productsFromRun(inv: VulnInventoryDoc | null): ProductEntry[] | null {
  if (inv === null) return null;
  return [...productsOf(inv).values()]
    .map((p) => ({ key: p.key, label: p.label, ecosystem: p.ecosystem, resources: p.rows.size }))
    .sort(
      (a, b) => b.resources - a.resources || (a.label < b.label ? -1 : a.label > b.label ? 1 : a.key < b.key ? -1 : 1),
    )
    .slice(0, PRODUCT_PICKER_MAX);
}

export function whereFromRun(key: string, i: DetailInput): WhereAnswer | null {
  if (i.inventory === null) return null;
  const p = productsOf(i.inventory).get(key);
  if (p === undefined) return null;
  const handleOf = new Map<string, string>();
  const matched = new Map<string, number>();
  for (const it of i.view.view.items as readonly VulnItem[]) {
    handleOf.set(it.match.resource, it.eid);
    matched.set(it.match.resource, (matched.get(it.match.resource) ?? 0) + 1);
  }
  const rows: WhereRow[] = [...p.rows]
    .map(([resource, r]) => ({
      handle: handleOf.get(resource) ?? null,
      name: resource,
      kind: kindOfResource(resource, undefined, false),
      version: r.version,
      reported_by: r.reported_by,
      matched: matched.get(resource) ?? 0,
    }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const unread = (i.inventory.receipts?.receipts ?? []).reduce(
    (n, r) => n + r.gaps.reduce((m, g) => m + g.count, 0),
    0,
  );
  return { product: { key: p.key, label: p.label, ecosystem: p.ecosystem, resources: p.rows.size }, rows, unread };
}
