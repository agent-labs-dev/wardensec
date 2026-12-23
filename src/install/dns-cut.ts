import { z } from "zod";
import { sameNameServerSet } from "../model/hostnames.js";
import { loadPinnedPsl } from "../model/psl.js";

export interface AccountHostedZone {
  readonly id: string;
  readonly name: string;
  readonly privateZone?: boolean | undefined;
  readonly nameServers?: readonly string[] | undefined;
  /** True when this zone is the install's own created zone for an `elsewhere` setup. */
  readonly ownCreated?: boolean | undefined;
}

export type AccountZonesInput =
  | readonly AccountHostedZone[]
  | { readonly ok: true; readonly zones: readonly AccountHostedZone[]; readonly truncated?: boolean | undefined }
  | { readonly ok: false; readonly why: string };

export interface AuthoritativeZoneRecord {
  readonly Name: string;
  readonly Type: string;
  readonly TTL?: number | undefined;
  readonly ResourceRecords?: readonly { readonly Value: string }[] | undefined;
}

export type AuthoritativeCutRead =
  | {
      readonly ok: true;
      readonly records: readonly AuthoritativeZoneRecord[];
      readonly truncated?: boolean | undefined;
    }
  | { readonly ok: false; readonly why: string };

export type AuthoritativeCutReads =
  | ReadonlyMap<string, AuthoritativeCutRead>
  | Readonly<Record<string, AuthoritativeCutRead>>;

export type DelegationState = "in-account" | "delegated-elsewhere" | "outside-account";

export interface ParentZoneRef {
  readonly id: string;
  readonly name: string;
}

export type ClosestPublicZoneCut =
  | {
      readonly classification: "route53";
      readonly whereDnsLives: "route53-here";
      readonly domain: string;
      readonly zoneId: string;
      readonly zoneName: string;
      readonly matchingZoneIds: readonly string[];
      readonly cutZone: string;
      readonly parentZone: ParentZoneRef | null;
      readonly delegationState: "in-account";
      readonly nameServers: readonly string[];
      readonly observedTtl: number | null;
      readonly ownZoneId: string | null;
    }
  | {
      readonly classification: "elsewhere";
      readonly whereDnsLives: "elsewhere";
      readonly domain: string;
      readonly zoneId: null;
      readonly zoneName: null;
      readonly cutZone: string;
      readonly parentZone: ParentZoneRef | null;
      readonly delegationState: "delegated-elsewhere" | "outside-account";
      readonly nameServers: readonly string[];
      readonly observedTtl: number | null;
      readonly ownZoneId: string | null;
    }
  | {
      readonly classification: "unread";
      readonly whereDnsLives: null;
      readonly domain: string;
      readonly why: string;
    };

export const DnsCutEvidence = z.strictObject({
  v: z.literal(1),
  domain: z.string().min(1),
  classification: z.enum(["route53", "elsewhere"]),
  cutZone: z.string().min(1),
  delegationState: z.enum(["in-account", "delegated-elsewhere", "outside-account"]),
  parentZoneId: z.string().nullable(),
  parentZoneName: z.string().nullable(),
  zoneId: z.string().nullable(),
  zoneName: z.string().nullable(),
  nameServers: z.array(z.string()),
  observedTtl: z.number().int().nonnegative().nullable(),
  recordedAt: z.string().optional(),
});

export type DnsCutEvidence = z.infer<typeof DnsCutEvidence>;

export type DnsLocationAnswer = "route53-here" | "elsewhere" | "route53" | "external";

export interface DnsAnswerExpectation {
  readonly whereDnsLives?: DnsLocationAnswer | undefined;
  readonly dnsLocation?: DnsLocationAnswer | undefined;
  readonly hostedZoneId?: string | undefined;
}

export type DnsAnswerCheckResult =
  | { readonly status: "ok"; readonly cut: Exclude<ClosestPublicZoneCut, { classification: "unread" }> }
  | {
      readonly status: "conflict";
      readonly cut: Exclude<ClosestPublicZoneCut, { classification: "unread" }>;
      readonly sentence: string;
      readonly command: string;
    }
  | { readonly status: "unread"; readonly cut: Extract<ClosestPublicZoneCut, { classification: "unread" }> };

const normaliseDnsName = (name: string): string => name.trim().toLowerCase().replace(/\.$/, "");
const stripZonePrefix = (id: string): string => id.trim().replace(/^\/hostedzone\//, "");

interface NormalisedZone {
  readonly id: string;
  readonly name: string;
  readonly nameServers: readonly string[];
}

/** Labels from the target FQDN up to the registrable domain, stopping before any public suffix. */
export function domainLabelChain(domain: string): string[] {
  const target = normaliseDnsName(domain);
  if (target === "" || !target.includes(".")) return [];
  const psl = loadPinnedPsl();
  const labels = target.split(".");
  if (labels.some((label) => label === "")) return [];
  const chain: string[] = [];
  for (let i = 0; i < labels.length - 1; i++) {
    const candidate = labels.slice(i).join(".");
    if (psl.isPublicSuffix(candidate)) break;
    chain.push(candidate);
  }
  return chain;
}

function readFor(reads: AuthoritativeCutReads, zoneId: string): AuthoritativeCutRead | undefined {
  const raw = `/hostedzone/${zoneId}`;
  if (reads instanceof Map) return reads.get(zoneId) ?? reads.get(raw);
  const record = reads as Readonly<Record<string, AuthoritativeCutRead>>;
  if (Object.hasOwn(record, zoneId)) return record[zoneId];
  if (Object.hasOwn(record, raw)) return record[raw];
  return undefined;
}

function nsAtLabel(
  records: readonly AuthoritativeZoneRecord[],
  label: string,
): { readonly nameServers: string[]; readonly ttl: number | null } | null {
  const matching = records.filter((r) => r.Type === "NS" && normaliseDnsName(r.Name) === label);
  if (matching.length === 0) return null;
  const servers: string[] = [];
  let ttl: number | null = null;
  for (const r of matching) {
    if (typeof r.TTL === "number" && Number.isSafeInteger(r.TTL) && r.TTL >= 0) {
      ttl = ttl === null ? r.TTL : Math.max(ttl, r.TTL);
    }
    for (const rr of r.ResourceRecords ?? []) {
      const value = normaliseDnsName(rr.Value);
      if (value !== "") servers.push(value);
    }
  }
  const unique = [...new Set(servers)].sort();
  return unique.length === 0 ? null : { nameServers: unique, ttl };
}

function apexTtlOf(read: Extract<AuthoritativeCutRead, { ok: true }> | undefined, zoneName: string): number | null {
  if (!read) return null;
  const matching = read.records.filter((r) => r.Type === "NS" && normaliseDnsName(r.Name) === zoneName);
  let ttl: number | null = null;
  for (const r of matching) {
    if (typeof r.TTL === "number" && Number.isSafeInteger(r.TTL) && r.TTL >= 0) {
      ttl = ttl === null ? r.TTL : Math.max(ttl, r.TTL);
    }
  }
  return ttl;
}

function ownNameServersOf(
  zone: NormalisedZone,
  read: Extract<AuthoritativeCutRead, { ok: true }> | undefined,
): readonly string[] {
  if (zone.nameServers.length > 0) return zone.nameServers;
  return read ? (nsAtLabel(read.records, zone.name)?.nameServers ?? []) : [];
}

/**
 * Pure closest-public-zone-cut classifier. Walks labels from the target domain up to the registrable apex,
 * inspecting both the account's public Route 53 hosted zones and authoritative NS delegation cuts inside any
 * matching in-account parent zone. Private zones are ignored; failed or truncated reads always return `unread`.
 */
export function resolveClosestPublicZoneCut(
  domain: string,
  accountPublicZones: AccountZonesInput,
  authoritativeCutReads: AuthoritativeCutReads,
): ClosestPublicZoneCut {
  const target = normaliseDnsName(domain);
  const chain = domainLabelChain(target);
  if (chain.length === 0) {
    return {
      classification: "unread",
      whereDnsLives: null,
      domain: target,
      why: `Target domain "${domain}" is not a valid public DNS name.`,
    };
  }
  if (!Array.isArray(accountPublicZones)) {
    const wrapped = accountPublicZones as
      | { readonly ok: true; readonly zones: readonly AccountHostedZone[]; readonly truncated?: boolean | undefined }
      | { readonly ok: false; readonly why: string };
    if (!wrapped.ok) {
      return { classification: "unread", whereDnsLives: null, domain: target, why: wrapped.why };
    }
    if (wrapped.truncated === true) {
      return {
        classification: "unread",
        whereDnsLives: null,
        domain: target,
        why: "Route 53 ListHostedZones response was truncated before all pages were read.",
      };
    }
  }
  const rawZones: readonly AccountHostedZone[] = Array.isArray(accountPublicZones)
    ? accountPublicZones
    : (accountPublicZones as { readonly ok: true; readonly zones: readonly AccountHostedZone[] }).zones;
  const psl = loadPinnedPsl();
  let ownZoneId: string | null = null;
  const byName = new Map<string, NormalisedZone[]>();
  const chainSet = new Set(chain);

  for (const raw of rawZones) {
    if (raw.privateZone === true) continue;
    const name = normaliseDnsName(raw.name);
    const id = stripZonePrefix(raw.id);
    if (name === "" || id === "" || psl.isPublicSuffix(name)) continue;
    if (raw.ownCreated === true) {
      if (name === target) ownZoneId = id;
      continue;
    }
    if (!chainSet.has(name)) continue;
    const nameServers = [...new Set((raw.nameServers ?? []).map(normaliseDnsName).filter((ns) => ns !== ""))].sort();
    const list = byName.get(name) ?? [];
    list.push({ id, name, nameServers });
    byName.set(name, list);
  }

  if (byName.size === 0) {
    return {
      classification: "elsewhere",
      whereDnsLives: "elsewhere",
      domain: target,
      zoneId: null,
      zoneName: null,
      cutZone: chain[1] ?? target,
      parentZone: null,
      delegationState: "outside-account",
      nameServers: [],
      observedTtl: null,
      ownZoneId,
    };
  }

  // Validate every required authoritative record read before classifying; never guess on a missing, failed or truncated read.
  const okReads = new Map<string, Extract<AuthoritativeCutRead, { ok: true }>>();
  for (const [zoneName, zones] of byName) {
    const isStrictAncestor = zoneName !== target;
    for (const z of zones) {
      const read = readFor(authoritativeCutReads, z.id);
      if (read === undefined) {
        if (isStrictAncestor) {
          return {
            classification: "unread",
            whereDnsLives: null,
            domain: target,
            why: `Route 53 ListResourceRecordSets was not read for hosted zone ${z.name} (${z.id}).`,
          };
        }
        continue;
      }
      if (!read.ok) {
        return { classification: "unread", whereDnsLives: null, domain: target, why: read.why };
      }
      if (read.truncated === true) {
        return {
          classification: "unread",
          whereDnsLives: null,
          domain: target,
          why: `Route 53 ListResourceRecordSets response was truncated for hosted zone ${z.name} (${z.id}).`,
        };
      }
      okReads.set(z.id, read);
    }
  }

  // Walk from the target domain up toward the apex (index 0 is target, last index is registrable apex).
  for (let i = 0; i < chain.length; i++) {
    const label = chain[i];
    if (label === undefined) continue;
    const zonesAtLabel = byName.get(label);
    const firstAtLabel = zonesAtLabel?.[0];
    if (!zonesAtLabel || firstAtLabel === undefined) continue;

    // Check whether the nearest in-account ancestor above `label` explicitly delegates `label` elsewhere.
    let chosen: NormalisedZone = firstAtLabel;
    let matchingIds: string[] = zonesAtLabel.map((z) => z.id);
    let parentZone: ParentZoneRef | null = null;
    for (let j = i + 1; j < chain.length; j++) {
      const ancLabel = chain[j];
      if (ancLabel === undefined) continue;
      const ancZones = byName.get(ancLabel);
      const anc = ancZones?.[0];
      if (anc === undefined) continue;
      const ancRead = okReads.get(anc.id);
      const delegation = ancRead ? nsAtLabel(ancRead.records, label) : null;
      if (delegation !== null) {
        const matched = zonesAtLabel.find((z) => {
          const ns = ownNameServersOf(z, okReads.get(z.id));
          return ns.length > 0 && sameNameServerSet(ns, delegation.nameServers);
        });
        if (!matched) {
          return {
            classification: "elsewhere",
            whereDnsLives: "elsewhere",
            domain: target,
            zoneId: null,
            zoneName: null,
            cutZone: label,
            parentZone: { id: anc.id, name: anc.name },
            delegationState: "delegated-elsewhere",
            nameServers: delegation.nameServers,
            observedTtl: delegation.ttl,
            ownZoneId,
          };
        }
        chosen = matched;
        matchingIds = [matched.id];
        parentZone = { id: anc.id, name: anc.name };
      } else {
        parentZone = { id: anc.id, name: anc.name };
      }
      break;
    }

    // Now inspect `chosen` for any intermediate NS delegation cut strictly below `chosen.name` down to `target`.
    if (i > 0) {
      const chosenRead = okReads.get(chosen.id);
      if (chosenRead === undefined) {
        return {
          classification: "unread",
          whereDnsLives: null,
          domain: target,
          why: `Route 53 ListResourceRecordSets was not read for hosted zone ${chosen.name} (${chosen.id}).`,
        };
      }
      for (let k = i - 1; k >= 0; k--) {
        const childLabel = chain[k];
        if (childLabel === undefined) continue;
        const delegation = nsAtLabel(chosenRead.records, childLabel);
        if (delegation !== null) {
          return {
            classification: "elsewhere",
            whereDnsLives: "elsewhere",
            domain: target,
            zoneId: null,
            zoneName: null,
            cutZone: childLabel,
            parentZone: { id: chosen.id, name: chosen.name },
            delegationState: "delegated-elsewhere",
            nameServers: delegation.nameServers,
            observedTtl: delegation.ttl,
            ownZoneId,
          };
        }
      }
    }

    const chosenRead = okReads.get(chosen.id);
    return {
      classification: "route53",
      whereDnsLives: "route53-here",
      domain: target,
      zoneId: chosen.id,
      zoneName: chosen.name,
      matchingZoneIds: matchingIds,
      cutZone: chosen.name,
      parentZone,
      delegationState: "in-account",
      nameServers: ownNameServersOf(chosen, chosenRead),
      observedTtl: apexTtlOf(chosenRead, chosen.name),
      ownZoneId,
    };
  }

  return {
    classification: "elsewhere",
    whereDnsLives: "elsewhere",
    domain: target,
    zoneId: null,
    zoneName: null,
    cutZone: chain[1] ?? target,
    parentZone: null,
    delegationState: "outside-account",
    nameServers: [],
    observedTtl: null,
    ownZoneId,
  };
}

function normaliseWhere(value: DnsLocationAnswer | undefined): "route53-here" | "elsewhere" | undefined {
  if (value === "route53-here" || value === "route53") return "route53-here";
  if (value === "elsewhere" || value === "external") return "elsewhere";
  return undefined;
}

/** Compare customer DNS answers (`whereDnsLives`/`dnsLocation` and optional `hostedZoneId`) against the resolved cut. */
export function checkDnsAnswerConflict(cut: ClosestPublicZoneCut, answer: DnsAnswerExpectation): DnsAnswerCheckResult {
  if (cut.classification === "unread") return { status: "unread", cut };
  const where = normaliseWhere(answer.whereDnsLives ?? answer.dnsLocation);
  const suppliedZoneId = answer.hostedZoneId ? stripZonePrefix(answer.hostedZoneId) : "";

  if (where === "route53-here" && cut.classification === "elsewhere") {
    const command = "warden setup answers --expert --where-dns-lives elsewhere";
    const why =
      cut.delegationState === "delegated-elsewhere" && cut.parentZone !== null
        ? `Route 53 zone ${cut.parentZone.name} (${cut.parentZone.id}) delegates ${cut.cutZone} outside this account (${cut.nameServers.slice(0, 4).join(", ")})`
        : `no public Route 53 hosted zone in this account serves ${cut.domain}`;
    return {
      status: "conflict",
      cut,
      sentence: `DNS answers say route53-here for ${cut.domain}, but ${why}. Switch to external DNS and run setup again.`,
      command,
    };
  }

  if (where === "elsewhere" && cut.classification === "route53") {
    const command = "warden setup answers --expert --where-dns-lives route53-here";
    const exact = cut.zoneName === cut.domain;
    if (exact) {
      return {
        status: "conflict",
        cut,
        sentence: `A public Route 53 zone for ${cut.zoneName} already exists in this account (${cut.matchingZoneIds.join(", ")}); Warden can use it. Switch to Route 53 and run setup again.`,
        command,
      };
    }
    return {
      status: "conflict",
      cut,
      sentence: `DNS answers say elsewhere for ${cut.domain}, but Route 53 hosted zone ${cut.zoneName} (${cut.zoneId}) in this account already serves it with no external delegation cut. Switch to Route 53 and run setup again.`,
      command,
    };
  }

  if (suppliedZoneId !== "") {
    if (cut.classification === "elsewhere") {
      if (cut.ownZoneId === null || suppliedZoneId !== cut.ownZoneId) {
        const command = "warden setup answers --expert --where-dns-lives elsewhere";
        return {
          status: "conflict",
          cut,
          sentence: `Hosted zone ${suppliedZoneId} does not serve ${cut.domain}: the closest public zone cut (${cut.cutZone}) is delegated outside this account. Remove the hosted zone override and switch to external DNS.`,
          command,
        };
      }
    } else if (!cut.matchingZoneIds.includes(suppliedZoneId)) {
      const command = "warden setup go";
      return {
        status: "conflict",
        cut,
        sentence: `Hosted zone ${suppliedZoneId} is not the closest public Route 53 zone cut for ${cut.domain}; the closest cut is ${cut.zoneName} (${cut.zoneId}). Remove the conflicting hosted zone override and run setup again.`,
        command,
      };
    }
  }

  return { status: "ok", cut };
}

/** Build a persisted cut-provenance record for the setup plan and journal. */
export function dnsCutEvidenceOf(
  cut: Exclude<ClosestPublicZoneCut, { classification: "unread" }>,
  opts?: { readonly observedTtl?: number | null | undefined; readonly recordedAt?: string | undefined },
): DnsCutEvidence {
  const ttl =
    opts?.observedTtl !== undefined &&
    opts.observedTtl !== null &&
    Number.isSafeInteger(opts.observedTtl) &&
    opts.observedTtl >= 0
      ? opts.observedTtl
      : cut.observedTtl;
  return {
    v: 1,
    domain: cut.domain,
    classification: cut.classification,
    cutZone: cut.cutZone,
    delegationState: cut.delegationState,
    parentZoneId: cut.parentZone?.id ?? null,
    parentZoneName: cut.parentZone?.name ?? null,
    zoneId: cut.zoneId,
    zoneName: cut.zoneName,
    nameServers: [...cut.nameServers],
    observedTtl: ttl,
    ...(opts?.recordedAt === undefined ? {} : { recordedAt: opts.recordedAt }),
  };
}

/**
 * The exact enclosing parent zone name that delegated `zone`, derived from persisted cut provenance without guessing
 * from an ancestor zone. Returns null when no persisted provenance constrains the parent name.
 */
export function expectedParentZoneForRemoval(
  zone: string,
  cut: Pick<DnsCutEvidence, "cutZone" | "parentZoneName"> | null | undefined,
): string | null {
  if (!cut) return null;
  const target = normaliseDnsName(zone);
  const cutZone = normaliseDnsName(cut.cutZone);
  if (cutZone !== "" && cutZone !== target && target.endsWith(`.${cutZone}`)) return cutZone;
  const parentName = cut.parentZoneName ? normaliseDnsName(cut.parentZoneName) : "";
  if (parentName !== "" && parentName !== target && target.endsWith(`.${parentName}`)) return parentName;
  return null;
}

/** Effective cache lifetime in seconds, preserving the larger of the zone's apex NS TTL and the observed parent TTL. */
export function effectiveCacheTtlSeconds(
  zoneNsTtl: number | undefined,
  cut: Pick<DnsCutEvidence, "observedTtl"> | null | undefined,
): number | undefined {
  const observed = cut?.observedTtl;
  const hasZone = zoneNsTtl !== undefined && Number.isSafeInteger(zoneNsTtl) && zoneNsTtl >= 0;
  const hasObserved = observed !== undefined && observed !== null && Number.isSafeInteger(observed) && observed >= 0;
  if (hasZone && hasObserved) return Math.max(zoneNsTtl, observed);
  if (hasZone) return zoneNsTtl;
  if (hasObserved) return observed;
  return undefined;
}
