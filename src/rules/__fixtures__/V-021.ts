// V-021 scenarios for src/rules/core/V-021.test.ts and the generated fixtures/rules/V-021/* files. Records are shaped
// as the ec2 normaliser (normalise/kinds.ts: a range is `CidrIp_h` + `CidrIp_v4prefixlen`, an egress address
// `EgressHost_h` / `EgressHosts_h[]`) and the k8s collector (collectors/k8s: literal ranges, `*_hosts` beside
// `*_hosts_h`) emit them; the keyed hash is a stand-in derived from the label. Every address is a documentation range;
// nothing here names a real estate.
import type { z } from "zod";
import type { EvidenceKind, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  CLUSTER,
  healthyReceipts,
  NOW,
  nextHandle,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";

export const keyed = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);

export const NAT_IP = "198.51.100.10";
export const EIP_IP = "198.51.100.20";
export const VENDOR_IPS = ["203.0.113.7", "203.0.113.8"];
export const OFFICE_RANGE = "192.0.2.0/24";
export const OFFICE_IP = "192.0.2.15";

const TYPE: Partial<Record<EvidenceKind, string>> = {
  "ec2.security_group": "AWS::EC2::SecurityGroup",
  "ec2.address": "AWS::EC2::EIP",
  "ec2.nat_gateway": "AWS::EC2::NatGateway",
  "k8s.service": "K8s::Service",
  "k8s.ingress": "K8s::Ingress",
};

export function record(kind: EvidenceKind, id: string, material: Record<string, JsonValue>): EvidenceRecord {
  const k8s = kind.startsWith("k8s.");
  return {
    eid: eidFor(kind, ACCOUNT, k8s ? REGION2 : REGION, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind,
    source: {
      api: `fixture:${kind}`,
      account: ACCOUNT,
      region: k8s ? REGION2 : REGION,
      ...(k8s ? { cluster: CLUSTER } : {}),
      page: 1,
      response_sha256: sha256Hex(`page|${id}`),
      request: {},
    },
    resource: { type: TYPE[kind] ?? "Unknown", stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: k8s ? "sensitive_origin" : "none",
    collector_run_id: RUN_ID,
  };
}

const host = (ip: string): string => `${ip}/32`;

// The same record held in another account of the estate (a central network account, say).
export function inAccount(r: EvidenceRecord, account: string): EvidenceRecord {
  return {
    ...r,
    eid: eidFor(r.kind, account, r.source.region, `${account}|${r.eid}`),
    source: { ...r.source, account },
  };
}

// A security group whose port 443 rule admits these ranges ("a.b.c.d/32" or wider).
export function groupRecord(name: string, ranges: readonly string[]): EvidenceRecord {
  return record("ec2.security_group", `sg|${name}`, {
    GroupId_h: keyed(`sg|${name}`),
    IpPermissions: [
      {
        IpProtocol: "tcp",
        FromPort: 443,
        ToPort: 443,
        IpRanges: ranges.map((r) => ({ CidrIp_h: keyed(r), CidrIp_v4prefixlen: Number(r.split("/")[1]) })),
        Ipv6Ranges: [],
      },
    ],
  });
}

export function eipRecord(ip: string): EvidenceRecord {
  return record("ec2.address", `eip|${ip}`, { PublicIp_h: keyed(ip), EgressHost_h: keyed(host(ip)), Domain: "vpc" });
}

export function natRecord(ips: readonly string[], state = "available"): EvidenceRecord {
  return record("ec2.nat_gateway", `nat|${ips.join(",")}`, {
    State: state,
    ConnectivityType: "public",
    EgressHosts_h: ips.map((ip) => keyed(host(ip))),
  });
}

function hostsOf(ranges: readonly string[]): { hosts: string[]; hashes: KeyedHash[] } {
  const hosts = ranges.filter((r) => r.endsWith("/32")).sort();
  return { hosts, hashes: hosts.map(keyed) };
}

export function lbRecord(name: string, ranges: readonly string[], type = "LoadBalancer"): EvidenceRecord {
  const { hosts, hashes } = hostsOf(ranges);
  return record("k8s.service", `${CLUSTER}:service|default|${name}`, {
    type,
    lb_source_ranges: [...ranges].sort(),
    ...(hosts.length > 0 ? { lb_source_hosts: hosts, lb_source_hosts_h: hashes } : {}),
    lb_scheme: "internet-facing",
  });
}

export function ingressRecord(name: string, ranges: readonly string[]): EvidenceRecord {
  const { hosts, hashes } = hostsOf(ranges);
  return record("k8s.ingress", `${CLUSTER}:ingress|default|${name}`, {
    tls: true,
    alb_scheme: "internet-facing",
    source_ranges: [...ranges].sort(),
    source_hosts: hosts,
    source_hosts_h: hashes,
  });
}

export function ownEgressEstate(): EvidenceRecord[] {
  return [
    natRecord([NAT_IP]),
    eipRecord(EIP_IP),
    groupRecord("signer", [host(NAT_IP), "10.0.0.0/16"]),
    ingressRecord("signer", [host(EIP_IP)]),
  ];
}

export function vendorEstate(): EvidenceRecord[] {
  return [
    natRecord([NAT_IP]),
    lbRecord("webhook", VENDOR_IPS.map(host)),
    ingressRecord("callbacks", [host(VENDOR_IPS[0] ?? "")]),
  ];
}

export function quietEstate(): EvidenceRecord[] {
  return [
    natRecord([NAT_IP]),
    // An office range, an office address inside the declared egress, a private address, and a wide vendor range.
    groupRecord("admin", [OFFICE_RANGE, "203.0.113.0/24"]),
    lbRecord("internal-api", [host(OFFICE_IP), "10.1.2.3/32", "203.0.113.0/24"]),
    // A ClusterIP service carries no load balancer allowlist.
    lbRecord("cache", [host(VENDOR_IPS[0] ?? "")], "ClusterIP"),
    // A NAT gateway being deleted owns no egress.
    natRecord(["198.51.100.99"], "deleted"),
    groupRecord("old-nat", [host("198.51.100.99")]),
  ];
}

export const ORG_POLICY = { network: { org_egress_cidrs: [OFFICE_RANGE] } };

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export function v021Fixtures(): NamedFixture[] {
  return [
    {
      path: "fixtures/rules/V-021/pos/own-nat-address-allowlisted.json",
      fixture: {
        name: "a security group admits the NAT gateway's address and an ingress admits the environment's Elastic IP",
        rule_id: "V-021",
        kind: "positive",
        input: baseInput({ evidence: ownEgressEstate() }),
        expect: {
          findings: 2,
          codes: ["OWN_EGRESS_TRUSTED"],
          severities: { OWN_EGRESS_TRUSTED: "high" },
          titles: ["Allowlist admits the environment's own egress address, trusting everything behind it"],
          unobserved: false,
        },
      },
    },
    {
      path: "fixtures/rules/V-021/pos/third-party-addresses-pinned.json",
      fixture: {
        name: "a load balancer and an ingress admit a vendor's addresses one by one",
        rule_id: "V-021",
        kind: "positive",
        input: baseInput({ evidence: vendorEstate() }),
        expect: {
          findings: 2,
          codes: ["PINNED_THIRD_PARTY"],
          severities: { PINNED_THIRD_PARTY: "high" },
          facts: [{ code: "PINNED_THIRD_PARTY", allowlist: "load_balancer", pinned_hosts: 2, ranges: 2 }],
          unobserved: false,
        },
      },
    },
    {
      path: "fixtures/rules/V-021/neg/office-ranges-and-org-egress.json",
      fixture: {
        name: "office and private ranges, a wide vendor range, a ClusterIP service and a deleted NAT gateway",
        rule_id: "V-021",
        kind: "negative",
        input: baseInput({ evidence: quietEstate(), policy: { policy: ORG_POLICY } }),
        expect: { findings: 0, unobserved: false },
      },
    },
    {
      path: "fixtures/rules/V-021/empty/ec2-receipt-failed.json",
      fixture: {
        name: "the ec2 receipt failed",
        rule_id: "V-021",
        kind: "empty",
        input: baseInput({
          evidence: ownEgressEstate(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "ec2"),
            receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true },
      },
    },
  ];
}
