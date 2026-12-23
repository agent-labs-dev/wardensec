import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, Finding, KeyedHash, SourceRef } from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, ruleMajor } from "../../model/index.js";
import { inCidr, isPrivateAddress, parseCidr, parseIp } from "../../normalise/ipclass.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import type { Rule, RuleCtx } from "../types.js";

// V-021 Network-position trust (row V-021; aws NW-04). An allowlist that admits a caller because of
// the address it comes from authorises a place, not a party.
//   - OWN_EGRESS_TRUSTED: a security group rule, a load balancer's source ranges or an ingress controller's
//     source-range annotation admit one of the estate's own public egress addresses (an Elastic IP or a NAT
//     gateway's address). Everything that leaves through that address passes: every pod and instance behind the
//     NAT, and anything that can make them send a request (an SSRF). A signing service that trusted its own NAT
//     address is the case this check is named for.
//   - PINNED_THIRD_PARTY: a load balancer or an ingress admits public single addresses that are neither the
//     estate's egress nor inside the organization's declared egress ranges (policy.network.org_egress_cidrs): a
//     third party pinned by address, which trusts whoever holds that address tomorrow and breaks silently when the
//     third party moves.
// The egress join is by keyed hash only: a security group range is `CidrIp_h` (keyed "a.b.c.d/32") with its prefix
// length beside it, an egress address `EgressHost_h` / `EgressHosts_h[]` keyed the same way
// (normalise/kinds.ts hostRange), an edge allowlist's pins `*_hosts_h` (collectors/k8s/network.ts sourceHosts). The
// edge pins also travel literal, as the k8s collector keeps every validated range: they are tested against the
// operator's own declared ranges and the private ranges, never used as a label or a key. No name, tag or other
// annotation is read (I5). The security group half rides the ec2 receipt; the edge half rides each cluster's k8s
// receipt, as V-014b's does. A record new or changed since the baseline is reported in diff mode.
const RULE_ID = "V-021";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws NW-04", "aws CS-10"];

export const TITLES = {
  OWN_EGRESS_TRUSTED: "Allowlist admits the environment's own egress address, trusting everything behind it",
  PINNED_THIRD_PARTY: "Edge allowlist admits third-party addresses pinned one by one",
} as const;
type Code = keyof typeof TITLES;

const SG_FIELDS: FieldPath[] = ["material.IpPermissions"];
const LB_FIELDS: FieldPath[] = ["material.type", "material.lb_source_hosts", "material.lb_source_hosts_h"];
const INGRESS_FIELDS: FieldPath[] = ["material.source_ranges", "material.source_hosts", "material.source_hosts_h"];
const EIP_FIELDS: FieldPath[] = ["material.EgressHost_h"];
const NAT_FIELDS: FieldPath[] = ["material.EgressHosts_h"];

const Range = z.looseObject({
  CidrIp_h: KeyedHashSchema.optional(),
  CidrIp_v4prefixlen: z.number().optional(),
});
const GroupMaterial = z.looseObject({
  IpPermissions: z.array(z.looseObject({ IpRanges: z.array(Range).default([]) })).default([]),
});
const ServiceMaterial = z.looseObject({
  type: z.string().optional(),
  lb_source_ranges: z.array(z.string()).default([]),
  lb_source_hosts: z.array(z.string()).default([]),
  lb_source_hosts_h: z.array(KeyedHashSchema).default([]),
});
const IngressMaterial = z.looseObject({
  source_ranges: z.array(z.string()).default([]),
  source_hosts: z.array(z.string()).default([]),
  source_hosts_h: z.array(KeyedHashSchema).default([]),
});
const EipMaterial = z.looseObject({ EgressHost_h: KeyedHashSchema.optional() });
const NatMaterial = z.looseObject({
  State: z.string().optional(),
  EgressHosts_h: z.array(z.unknown()).default([]),
});

const isHash = (v: unknown): v is KeyedHash => KeyedHashSchema.safeParse(v).success;

// The estate's own egress across every scoped account: each keyed host range with the record that holds it.
function egressIndex(ctx: RuleCtx): Map<KeyedHash, EvidenceRecord> {
  const out = new Map<KeyedHash, EvidenceRecord>();
  const add = (record: EvidenceRecord, h: KeyedHash): void => {
    if (!out.has(h)) out.set(h, record);
  };
  for (const record of ctx.snapshot.byKind("ec2.address")) {
    const m = EipMaterial.safeParse(record.material);
    if (m.success && m.data.EgressHost_h !== undefined) add(record, m.data.EgressHost_h);
  }
  for (const record of ctx.snapshot.byKind("ec2.nat_gateway")) {
    const m = NatMaterial.safeParse(record.material);
    if (!m.success || (m.data.State !== undefined && m.data.State !== "available")) continue;
    for (const h of m.data.EgressHosts_h) if (isHash(h)) add(record, h);
  }
  return out;
}

interface Hosts {
  // Single-host ranges (/32, /128) as keyed hashes; wider ranges only counted.
  hosts: KeyedHash[];
  ranges: number;
}

function groupHosts(record: EvidenceRecord): Hosts | null {
  const m = GroupMaterial.safeParse(record.material);
  if (!m.success) return null;
  const out: Hosts = { hosts: [], ranges: 0 };
  for (const p of m.data.IpPermissions) {
    for (const r of p.IpRanges) {
      out.ranges += 1;
      if (r.CidrIp_v4prefixlen === 32 && r.CidrIp_h !== undefined) out.hosts.push(r.CidrIp_h);
    }
  }
  return out;
}

interface EdgeHosts {
  // Single-host ranges, literal (tested against the organization's declared egress) beside their keyed hashes (joined
  // to the estate's own egress); the two lists are aligned by the collector (k8s/network.ts sourceHosts).
  hosts: { range: string; h: KeyedHash }[];
  ranges: number;
  // Every source range the allowlist admits, literal: what a lowering must prove lies inside the declared egress.
  all: readonly string[];
}

function edgeHosts(
  ranges: readonly string[],
  hosts: readonly string[],
  hashes: readonly KeyedHash[],
): EdgeHosts | null {
  if (hosts.length === 0 || hosts.length !== hashes.length) return null;
  return {
    hosts: hosts.map((range, i) => ({ range, h: hashes[i] as KeyedHash })),
    ranges: ranges.length,
    all: ranges,
  };
}

function serviceHosts(record: EvidenceRecord): EdgeHosts | null {
  const m = ServiceMaterial.safeParse(record.material);
  if (!m.success || m.data.type !== "LoadBalancer") return null;
  return edgeHosts(m.data.lb_source_ranges, m.data.lb_source_hosts, m.data.lb_source_hosts_h);
}

function ingressHosts(record: EvidenceRecord): EdgeHosts | null {
  const m = IngressMaterial.safeParse(record.material);
  if (!m.success) return null;
  return edgeHosts(m.data.source_ranges, m.data.source_hosts, m.data.source_hosts_h);
}

// A pinned address the organization declared as its own egress, or a private one, is nobody else's.
function orgOwned(range: string, org: readonly NonNullable<ReturnType<typeof parseCidr>>[]): boolean {
  const ip = parseIp(range.slice(0, range.indexOf("/")));
  if (ip === null) return true;
  if (isPrivateAddress(range.slice(0, range.indexOf("/")))) return true;
  return org.some((c) => inCidr(ip, c));
}

// A source range wholly inside one of the egress ranges the owner declared (policy.network.org_egress_cidrs, Known
// good's own outbound address ranges): the input that lowers an own-egress allowlist. A wider range, or one that only
// overlaps, is not inside.
function declaredEgress(range: string, org: readonly NonNullable<ReturnType<typeof parseCidr>>[]): boolean {
  const r = parseCidr(range);
  return r !== null && org.some((c) => r.v === c.v && r.bits >= c.bits && inCidr({ v: r.v, n: r.n }, c));
}

function modeOf(ctx: RuleCtx, record: EvidenceRecord): "state" | "diff" {
  const change = ctx.diff.byEid(record.eid)?.kind;
  return change === "NEW" || change === "CHANGED" ? "diff" : "state";
}

function finding(
  rule: Rule,
  ctx: RuleCtx,
  code: Code,
  record: EvidenceRecord,
  fields: FieldPath[],
  facts: Facts,
  joined: readonly EvidenceRecord[],
  declared = false,
): Finding {
  const egressCites = [...new Map(joined.map((r) => [r.eid, r])).values()].map((r) =>
    cite(r, r.kind === "ec2.address" ? EIP_FIELDS : NAT_FIELDS),
  );
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: declared ? "medium" : "high",
    ceiling: declared ? "medium" : "high",
    band: rule.band,
    internet: ctx.facts.reach.internet(true, record.kind, record.observed_at, [record.eid]),
    externalPrincipal: ctx.facts.reach.externalPrincipal(
      code === "PINNED_THIRD_PARTY",
      record.kind,
      record.observed_at,
      [record.eid],
    ),
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [code, record.eid],
    mode: modeOf(ctx, record),
    title: TITLES[code],
    account: record.source.account,
    ...(record.source.cluster !== undefined
      ? { cluster: record.source.cluster }
      : record.source.region !== undefined
        ? { region: record.source.region }
        : {}),
    resources: [resourceOf(record)],
    evidence: [cite(record, fields), ...egressCites],
    facts: { code, ...facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

export const V021: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Network-position trust",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state", "diff"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: ["ec2.security_group", "ec2.address", "ec2.nat_gateway"],
  remediation: "R-13",
  fixtures: {
    positive: [
      "fixtures/rules/V-021/pos/own-nat-address-allowlisted.json",
      "fixtures/rules/V-021/pos/third-party-addresses-pinned.json",
    ],
    negative: ["fixtures/rules/V-021/neg/office-ranges-and-org-egress.json"],
    empty: ["fixtures/rules/V-021/empty/ec2-receipt-failed.json"],
  },
  evaluate(ctx) {
    const out: Finding[] = [];
    const egress = egressIndex(ctx);
    const org = ctx.policy.policy.network.org_egress_cidrs.flatMap((c) => {
      const parsed = parseCidr(c);
      return parsed === null ? [] : [parsed];
    });
    const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);
    for (const record of [...ctx.snapshot.byKind("ec2.security_group")].sort(byEid)) {
      const h = groupHosts(record);
      if (h === null) continue;
      const own = egress;
      const hits = h.hosts.filter((x) => own.has(x));
      if (hits.length === 0) continue;
      out.push(
        finding(
          V021,
          ctx,
          "OWN_EGRESS_TRUSTED",
          record,
          SG_FIELDS,
          {
            allowlist: "security_group",
            own_egress_ranges: hits.length,
            ranges: h.ranges,
          },
          hits.map((x) => own.get(x) as EvidenceRecord),
        ),
      );
    }
    const edges: { record: EvidenceRecord; hosts: EdgeHosts; allowlist: string; fields: FieldPath[] }[] = [];
    for (const record of [...ctx.snapshot.byKind("k8s.service")].sort(byEid)) {
      const hosts = serviceHosts(record);
      if (hosts !== null) edges.push({ record, hosts, allowlist: "load_balancer", fields: LB_FIELDS });
    }
    for (const record of [...ctx.snapshot.byKind("k8s.ingress")].sort(byEid)) {
      const hosts = ingressHosts(record);
      if (hosts !== null) edges.push({ record, hosts, allowlist: "ingress", fields: INGRESS_FIELDS });
    }
    for (const { record, hosts, allowlist, fields } of edges) {
      const own = egress;
      const mine = hosts.hosts.filter((x) => own.has(x.h));
      const third = hosts.hosts.filter((x) => !own.has(x.h) && !orgOwned(x.range, org));
      if (mine.length > 0) {
        const joined = mine.map((x) => own.get(x.h) as EvidenceRecord);
        // Every source range the allowlist admits lies inside the egress the owner declared in Known good, not only
        // the own-egress hosts: graded one lower, named. One range outside, wider or third party keeps it High.
        const declared = org.length > 0 && hosts.all.every((range) => declaredEgress(range, org));
        const facts = {
          allowlist,
          own_egress_ranges: mine.length,
          ranges: hosts.ranges,
          ...(declared ? { lowered_by: "declared_egress" } : {}),
        };
        out.push(finding(V021, ctx, "OWN_EGRESS_TRUSTED", record, fields, facts, joined, declared));
      }
      if (third.length > 0) {
        const facts = { allowlist, pinned_hosts: third.length, ranges: hosts.ranges };
        out.push(finding(V021, ctx, "PINNED_THIRD_PARTY", record, fields, facts, []));
      }
    }
    return out;
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.code), f.evidence[0]?.ref ?? ""]);
  },
};
