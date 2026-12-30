import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { type DnsCutEvidence, dnsCutEvidenceOf } from "../install/dns-cut.js";
import { DnsChangeUnverified } from "../install/dns-records.js";
import type { DnsAnswer, DnsEnv, DnsRcode, DnsRecord } from "../launch/dns.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { readFoundationTargets } from "./a02.js";
import { addressReader, keptZoneStop, readClosestPublicZoneCut, verifyDnsAnswersBeforeApproval } from "./address.js";
import type { SetupAws } from "./aws.js";
import { dnsChangeJournal, readDnsCutEvidence, recordResolvedDnsCut } from "./dns-change-journal.js";
import { approvalPreflight, preflightScreen, readParentZone, readPreflight } from "./preflight.js";
import { discoverSetupDns } from "./resolve.js";
import { delegationWithdrawn } from "./uninstall/parent-dns.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const R53_ROOT_NS = ["ns-1.awsdns-01.com", "ns-2.awsdns-02.net", "ns-3.awsdns-03.org", "ns-4.awsdns-04.co.uk"];
const R53_SUB_NS = ["ns-5.awsdns-05.com", "ns-6.awsdns-06.net", "ns-7.awsdns-07.org", "ns-8.awsdns-08.co.uk"];
const EXTERNAL_NS = ["ns1.external.test", "ns2.external.test"];

const nsRecord = (name: string, servers: readonly string[], ttl = 300) => ({
  Name: name.endsWith(".") ? name : `${name}.`,
  Type: "NS",
  TTL: ttl,
  ResourceRecords: servers.map((Value) => ({ Value: Value.endsWith(".") ? Value : `${Value}.` })),
});

function fakeRoute53(handlers: Record<string, (input: Record<string, unknown>) => unknown>): SetupAws & AwsCaller {
  return {
    call: (
      service: string,
      action: string,
      input: Record<string, unknown>,
      output: { parse: (v: unknown) => unknown },
    ) => {
      const fn = handlers[`${service}:${action}`];
      if (!fn) {
        return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
      }
      try {
        return Promise.resolve(output.parse(fn(input)));
      } catch (e) {
        return Promise.reject(e);
      }
    },
  } as unknown as SetupAws & AwsCaller;
}

describe("Wardensec-Installer DNS after A02", () => {
  const zone = "warden.sub.example.com";
  const account = "111122223333";
  const region = "us-east-1";
  const cluster = "warden";
  const output = (OutputKey: string, OutputValue: string) => ({ OutputKey, OutputValue });

  function fixture(
    whereDnsLives: "route53-here" | "elsewhere",
    options: { admin?: boolean; conflicting?: boolean; delegatedInsideApprovedZone?: boolean } = {},
  ) {
    const external = whereDnsLives === "elsewhere";
    const id = external ? "ZCREATED" : "ZSUB";
    const name = external ? zone : "sub.example.com";
    const base = {
      StackName: "wardensec-base",
      StackId: `arn:aws:cloudformation:${region}:${account}:stack/wardensec-base/fixture`,
      StackStatus: "CREATE_COMPLETE",
      CreationTime: new Date("2026-12-01T00:00:00Z"),
      Parameters: [{ ParameterKey: "ConsoleHostname", ParameterValue: `console.${zone}` }],
      Outputs: [
        output("ApprovedPublicZoneId", id),
        output("ExistingPublicZoneId", external ? "" : id),
        output("PublicZoneName", external ? zone : ""),
        ...(external ? [output("CreatedPublicZoneId", id)] : []),
      ],
    };
    const zones = [
      { Id: "ZROOT", Name: "example.com." },
      ...(options.admin && external ? [] : [{ Id: id, Name: `${name}.` }]),
      ...(options.conflicting ? [{ Id: "ZKEPT", Name: `${zone}.` }] : []),
      { Id: "ZPRIVATE", Name: "example.com.", Config: { PrivateZone: true } },
    ];
    const recordReads: unknown[] = [];
    const aws = fakeRoute53({
      "sts:GetCallerIdentity": () => ({
        Account: account,
        Arn: `arn:aws:sts::${account}:assumed-role/${options.admin ? "Admin" : "Wardensec-Installer"}/setup`,
      }),
      "cloudformation:DescribeStacks": ({ StackName }) => {
        if (!options.admin && StackName === base.StackName) return { Stacks: [base] };
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
      },
      "route53:ListHostedZones": () => ({ HostedZones: zones, IsTruncated: false }),
      "route53:ListHostedZonesByName": () => ({ HostedZones: zones, IsTruncated: false }),
      "route53:GetHostedZone": ({ Id }) => {
        if (Id !== id) throw new AwsCallError("route53", "GetHostedZone", "AccessDenied", 403);
        return { HostedZone: { Id, Name: name }, DelegationSet: { NameServers: R53_SUB_NS } };
      },
      "route53:ListResourceRecordSets": ({ HostedZoneId, StartRecordName }) => {
        recordReads.push(HostedZoneId);
        if (options.admin && HostedZoneId === "ZROOT") {
          return {
            ResourceRecordSets: [
              nsRecord("example.com", R53_ROOT_NS),
              nsRecord("sub.example.com", external ? EXTERNAL_NS : R53_SUB_NS, 900),
            ],
            IsTruncated: false,
          };
        }
        if (HostedZoneId !== id) throw new AwsCallError("route53", "ListResourceRecordSets", "AccessDenied", 403);
        return {
          ResourceRecordSets:
            StartRecordName === undefined
              ? [
                  nsRecord(name, R53_SUB_NS),
                  ...(options.delegatedInsideApprovedZone ? [nsRecord(zone, EXTERNAL_NS)] : []),
                ]
              : [],
          IsTruncated: false,
        };
      },
    });
    const dns: DnsEnv = {
      via: "https",
      resolvers: [{ host: "resolver.example" }],
      client: {
        query(name, type) {
          const ns = name === "example.com" ? R53_ROOT_NS : external ? EXTERNAL_NS : R53_SUB_NS;
          const answers =
            name === "aws.amazon.com" && type === "A"
              ? [{ name, type, data: "192.0.2.1", ttl: 300 }]
              : type === "NS" && (name === "example.com" || name === "sub.example.com")
                ? ns.map((data) => ({ name, type, data, ttl: 300 }))
                : [];
          return Promise.resolve({ rcode: "NOERROR", authoritative: false, answers, authority: [] });
        },
      },
    };
    const scope = { scopedInstaller: true };
    const deps = { aws, account, region, dns, zoneOnly: true as const, ...scope };
    return { aws, deps, recordReads, scope, question: { zone, whereDnsLives, cluster } };
  }

  it.each(["route53-here", "elsewhere"] as const)(
    "uses the base-bound zone for %s with an in-account ancestor outside the installer boundary",
    async (where) => {
      const { aws, deps, recordReads, scope, question } = fixture(where);
      const reused = where === "route53-here";
      const admin = fixture(where, { admin: true });
      const recorded: DnsCutEvidence[] = [];
      const approved = await readPreflight(admin.aws, {
        ...question,
        region,
        hosting: "ecs",
        recordDnsCut: (cut) => recorded.push(cut),
      });
      expect(admin.recordReads).toContain("ZROOT");
      expect(recorded).toHaveLength(1);
      const preflight = await readPreflight(aws, {
        ...question,
        region,
        hosting: "ecs",
        recordDnsCut: (cut) => recorded.push(cut),
        readDnsCut: (domain) => recorded.find((cut) => cut.domain === domain) ?? null,
      });
      expect(preflight).toMatchObject({
        parentZoneHere: reused,
        dnsCut: {
          classification: reused ? "route53" : "elsewhere",
          ...(reused ? { zoneId: "ZSUB" } : { cutZone: "sub.example.com", parentZone: { id: "ZROOT" } }),
        },
      });
      const screen = preflightScreen(preflight);
      expect(screen.rows.find(({ id }) => id === "PARENT_ZONE")?.status).toBe(reused ? "ok" : "posture");
      // The approval binds one public zone. A private zone that hides the names is still named.
      expect(screen.rows.find(({ id }) => id === "PRIVATE_ZONE_SHADOW")?.sentence).toContain("(ZPRIVATE)");
      expect(approvalPreflight(screen).PARENT_ZONE).toBe(approvalPreflight(preflightScreen(approved)).PARENT_ZONE);
      expect(recorded).toHaveLength(1);
      expect(await readParentZone(aws, zone, scope)).toBe(reused);
      expect(await keptZoneStop(deps, zone, question)).toBeNull();

      const facts = await addressReader(deps).facts(question);
      expect(facts).toMatchObject({ ok: true, value: { ExistingZoneId: reused ? "ZSUB" : "", dnsUnread: null } });
      if (facts.ok) expect(facts.value.failed).toBeUndefined();
      const unavailable: DnsEnv = {
        ...deps.dns,
        client: { query: async () => ({ rcode: "TIMEOUT", authoritative: false, answers: [], authority: [] }) },
      };
      const fallback = await addressReader({ ...deps, dns: unavailable }).facts(question);
      expect(fallback).toMatchObject({
        ok: true,
        value: { ExistingZoneId: reused ? "ZSUB" : "", dnsUnread: expect.any(String) },
      });
      if (fallback.ok) expect(fallback.value.failed).toBeUndefined();
      expect(recordReads.length).toBeGreaterThan(0);
      expect(new Set(recordReads)).toEqual(new Set([reused ? "ZSUB" : "ZCREATED"]));

      expect(await verifyDnsAnswersBeforeApproval({ aws }, question)).toMatchObject({ ok: false, unread: true });
      expect(recordReads).toContain("ZROOT");
    },
  );

  it("still refuses a delegation added inside the approved Route 53 zone", async () => {
    const { aws, deps, scope, question, recordReads } = fixture("route53-here", { delegatedInsideApprovedZone: true });
    expect(await readParentZone(aws, zone, scope)).toBe(false);
    expect(await addressReader(deps).facts(question)).toMatchObject({
      ok: false,
      refused: true,
      why: expect.stringContaining("delegates warden.sub.example.com outside this account"),
    });
    expect(new Set(recordReads)).toEqual(new Set(["ZSUB"]));
  });

  it("names a conflicting exact zone even when the installer cannot get its name servers", async () => {
    const { deps, question, recordReads } = fixture("elsewhere", { conflicting: true });
    expect(await keptZoneStop(deps, zone, question)).toContain("(ZKEPT)");
    expect(await addressReader(deps).facts(question)).toMatchObject({
      ok: false,
      refused: true,
      why: expect.stringContaining("(ZKEPT)"),
    });
    expect(recordReads).toEqual([]);
  });
});

describe("DNS-CUT integration across preflight, discovery, A02, and pre-approval checks", () => {
  it("classifies ancestor-with-external-delegation as elsewhere across every caller", async () => {
    const aws = fakeRoute53({
      "route53:ListHostedZones": ({ Marker }) =>
        Marker === undefined
          ? {
              HostedZones: [{ Id: "/hostedzone/ZOTHER", Name: "other.test.", Config: { PrivateZone: false } }],
              IsTruncated: true,
              NextMarker: "page-2",
            }
          : {
              HostedZones: [
                { Id: "/hostedzone/ZROOT", Name: "example.com.", Config: { PrivateZone: false } },
                { Id: "/hostedzone/ZPRIV", Name: "sub.example.com.", Config: { PrivateZone: true } },
              ],
              IsTruncated: false,
            },
      "route53:ListResourceRecordSets": ({ HostedZoneId, StartRecordName }) => {
        if (HostedZoneId !== "ZROOT") return { ResourceRecordSets: [], IsTruncated: false };
        if (StartRecordName === undefined) {
          return {
            ResourceRecordSets: [nsRecord("example.com", R53_ROOT_NS, 172800)],
            IsTruncated: true,
            NextRecordName: "sub.example.com.",
            NextRecordType: "NS",
          };
        }
        return {
          ResourceRecordSets: [nsRecord("sub.example.com", EXTERNAL_NS, 900)],
          IsTruncated: false,
        };
      },
      "cloudtrail:DescribeTrails": () => ({ trailList: [] }),
    });

    const cut = await readClosestPublicZoneCut(aws, "warden.sub.example.com");
    expect(cut).toMatchObject({
      classification: "elsewhere",
      cutZone: "sub.example.com",
      parentZone: { id: "ZROOT", name: "example.com" },
      delegationState: "delegated-elsewhere",
      observedTtl: 900,
    });

    expect(await readParentZone(aws, "warden.sub.example.com")).toBe(false);

    const discovered = await discoverSetupDns(aws, "warden.sub.example.com");
    expect(discovered).toMatchObject({ ok: true, whereDnsLives: "elsewhere" });

    const a02 = await readFoundationTargets(
      { aws, answers: { zone: "warden.sub.example.com", whereDnsLives: "route53-here" }, region: "us-east-1" },
      "111122223333",
      "",
    );
    expect(a02.ok).toBe(false);
    if (!a02.ok) expect(a02.unread).toContain("delegates sub.example.com outside this account");
  });

  it("refuses conflicting DNS answers before approval in preflight and address checks with exact next step", async () => {
    const externalCutAws = fakeRoute53({
      "route53:ListHostedZones": () => ({
        HostedZones: [{ Id: "/hostedzone/ZROOT", Name: "example.com.", Config: { PrivateZone: false } }],
        IsTruncated: false,
      }),
      "route53:ListResourceRecordSets": () => ({
        ResourceRecordSets: [
          nsRecord("example.com", R53_ROOT_NS, 172800),
          nsRecord("sub.example.com", EXTERNAL_NS, 600),
        ],
        IsTruncated: false,
      }),
      "sts:GetCallerIdentity": () => ({ Account: "111122223333", Arn: "arn:aws:iam::111122223333:role/Admin" }),
      "cloudformation:DescribeStacks": () => {
        throw new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist");
      },
      "organizations:DescribeOrganization": () => {
        throw new AwsCallError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException", 400);
      },
      "logs:DescribeResourcePolicies": () => ({ resourcePolicies: [] }),
      "lambda:GetAccountSettings": () => ({
        AccountLimit: { ConcurrentExecutions: 1000, UnreservedConcurrentExecutions: 900 },
      }),
      "ec2:DescribeVpcs": () => ({ Vpcs: [] }),
      "ec2:DescribeAddresses": () => ({ Addresses: [] }),
      "ec2:DescribeAccountAttributes": () => ({
        AccountAttributes: [{ AttributeName: "vpc-max-elastic-ips", AttributeValues: [{ AttributeValue: "5" }] }],
      }),
    });

    // Answering route53-here when the closest cut delegates sub.example.com externally -> DNS_ANSWER_CONFLICT.
    const facts = await readPreflight(externalCutAws, {
      region: "us-east-1",
      cluster: "",
      hosting: "ecs",
      zone: "warden.sub.example.com",
      whereDnsLives: "route53-here",
    });
    const screen = preflightScreen(facts);
    expect(screen.verdict).toBe("refused");
    expect(screen.refusal).toBe("DNS_ANSWER_CONFLICT");
    const row = screen.rows.find((r) => r.id === "DNS_ANSWER_CONFLICT");
    expect(row).toMatchObject({
      status: "refuse",
      command: "warden setup answers --expert --where-dns-lives elsewhere",
    });
    expect(row?.sentence).toContain("delegates sub.example.com outside this account");

    const preCheck = await verifyDnsAnswersBeforeApproval(
      { aws: externalCutAws },
      { zone: "warden.sub.example.com", dnsLocation: "route53" },
    );
    expect(preCheck).toMatchObject({
      ok: false,
      unread: false,
      code: "DNS_ANSWER_CONFLICT",
      command: "warden setup answers --expert --where-dns-lives elsewhere",
    });

    // Wrong hostedZoneId (ancestor ZROOT when closer child ZSUB serves the domain) -> DNS_ANSWER_CONFLICT.
    const childZoneAws = fakeRoute53({
      "route53:ListHostedZones": () => ({
        HostedZones: [
          { Id: "/hostedzone/ZROOT", Name: "example.com.", Config: { PrivateZone: false } },
          { Id: "/hostedzone/ZSUB", Name: "sub.example.com.", Config: { PrivateZone: false } },
        ],
        IsTruncated: false,
      }),
      "route53:ListResourceRecordSets": ({ HostedZoneId }) => ({
        ResourceRecordSets:
          HostedZoneId === "ZROOT"
            ? [nsRecord("example.com", R53_ROOT_NS, 172800), nsRecord("sub.example.com", R53_SUB_NS, 300)]
            : [nsRecord("sub.example.com", R53_SUB_NS, 172800)],
        IsTruncated: false,
      }),
    });
    const wrongZoneCheck = await verifyDnsAnswersBeforeApproval(
      { aws: childZoneAws },
      { zone: "warden.sub.example.com", whereDnsLives: "route53-here", hostedZoneId: "ZROOT" },
    );
    expect(wrongZoneCheck).toMatchObject({
      ok: false,
      unread: false,
      code: "DNS_ANSWER_CONFLICT",
      sentence: expect.stringContaining("ZSUB"),
    });

    // Answering elsewhere when in-account child zone serves the name with no external cut -> refused before approval.
    const elsewhereConflict = await keptZoneStop({ aws: childZoneAws }, "warden.sub.example.com", {
      whereDnsLives: "elsewhere",
    });
    expect(elsewhereConflict).toContain("Switch to Route 53");
    expect(elsewhereConflict).toContain("ZSUB");
  });

  it("one failure at every step: pagination failure, denial, throttling, or truncation returns unread", async () => {
    // 1. ListHostedZones page 2 fails
    const zonesPage2Fails = fakeRoute53({
      "route53:ListHostedZones": ({ Marker }) => {
        if (Marker === undefined) {
          return {
            HostedZones: [{ Id: "/hostedzone/ZROOT", Name: "example.com.", Config: { PrivateZone: false } }],
            IsTruncated: true,
            NextMarker: "page-2",
          };
        }
        throw new AwsCallError("route53", "ListHostedZones", "Throttling", 429);
      },
    });
    expect(await readClosestPublicZoneCut(zonesPage2Fails, "warden.sub.example.com")).toMatchObject({
      classification: "unread",
      why: expect.stringContaining("Throttling"),
    });
    expect(await readParentZone(zonesPage2Fails, "warden.sub.example.com")).toBeNull();

    // 2. ListHostedZones truncated without NextMarker
    const zonesTruncated = fakeRoute53({
      "route53:ListHostedZones": () => ({
        HostedZones: [{ Id: "/hostedzone/ZROOT", Name: "example.com.", Config: { PrivateZone: false } }],
        IsTruncated: true,
      }),
    });
    expect(await readClosestPublicZoneCut(zonesTruncated, "warden.sub.example.com")).toMatchObject({
      classification: "unread",
    });

    // 3. ListResourceRecordSets denied
    const rrDenied = fakeRoute53({
      "route53:ListHostedZones": () => ({
        HostedZones: [{ Id: "/hostedzone/ZROOT", Name: "example.com.", Config: { PrivateZone: false } }],
        IsTruncated: false,
      }),
      "route53:ListResourceRecordSets": () => {
        throw new AwsCallError("route53", "ListResourceRecordSets", "AccessDenied", 403);
      },
    });
    expect(await readClosestPublicZoneCut(rrDenied, "warden.sub.example.com")).toMatchObject({
      classification: "unread",
      why: expect.stringContaining("AccessDenied"),
    });

    // 4. ListResourceRecordSets page 2 fails (throttled)
    const rrPage2Fails = fakeRoute53({
      "route53:ListHostedZones": () => ({
        HostedZones: [{ Id: "/hostedzone/ZROOT", Name: "example.com.", Config: { PrivateZone: false } }],
        IsTruncated: false,
      }),
      "route53:ListResourceRecordSets": ({ StartRecordName }) => {
        if (StartRecordName === undefined) {
          return {
            ResourceRecordSets: [nsRecord("example.com", R53_ROOT_NS, 172800)],
            IsTruncated: true,
            NextRecordName: "sub.example.com.",
            NextRecordType: "NS",
          };
        }
        throw new AwsCallError("route53", "ListResourceRecordSets", "Throttling", 429);
      },
    });
    expect(await readClosestPublicZoneCut(rrPage2Fails, "warden.sub.example.com")).toMatchObject({
      classification: "unread",
      why: expect.stringContaining("Throttling"),
    });

    // 5. ListResourceRecordSets IsTruncated: true without continuation marker
    const rrTruncated = fakeRoute53({
      "route53:ListHostedZones": () => ({
        HostedZones: [{ Id: "/hostedzone/ZROOT", Name: "example.com.", Config: { PrivateZone: false } }],
        IsTruncated: false,
      }),
      "route53:ListResourceRecordSets": () => ({
        ResourceRecordSets: [nsRecord("example.com", R53_ROOT_NS, 172800)],
        IsTruncated: true,
      }),
    });
    expect(await readClosestPublicZoneCut(rrTruncated, "warden.sub.example.com")).toMatchObject({
      classification: "unread",
    });
  });

  it("persists cut provenance across restarts/resumes and enforces exact parent cut during removal", async () => {
    const dir = makeTempDir("dns-cut-journal-");
    const first = recordResolvedDnsCut(
      dir,
      "warden.sub.example.com",
      [{ id: "ZROOT", name: "example.com" }],
      { ZROOT: { ok: true, records: [nsRecord("sub.example.com", EXTERNAL_NS, 900)] } },
      { recordedAt: "2026-12-08T00:00:00Z" },
    );
    expect(first.evidence).toMatchObject({
      domain: "warden.sub.example.com",
      classification: "elsewhere",
      cutZone: "sub.example.com",
      delegationState: "delegated-elsewhere",
      parentZoneId: "ZROOT",
      parentZoneName: "example.com",
      observedTtl: 900,
    });

    // Restart/resume reads back the exact persisted cut decision and merges a higher observed TTL from A09.
    const reloaded = readDnsCutEvidence(dir, "WARDEN.SUB.EXAMPLE.COM.");
    expect(reloaded).toEqual(first.evidence);
    const journal = dnsChangeJournal(dir);
    if (first.cut.classification === "unread") throw new Error("expected cut");
    journal.recordCut(dnsCutEvidenceOf(first.cut, { observedTtl: 3600 }));
    expect(journal.readCut("warden.sub.example.com")?.observedTtl).toBe(3600);
    // Re-recording a shorter TTL never loses the longer observed TTL.
    journal.recordCut(dnsCutEvidenceOf(first.cut, { observedTtl: 300 }));
    expect(journal.readCut("warden.sub.example.com")?.observedTtl).toBe(3600);

    // Removal path (parent-dns.ts) refuses an ancestor SOA when persisted cut provenance names sub.example.com.
    const zone = "warden.sub.example.com";
    const mkAnswer = (
      rcode: DnsRcode,
      answers: DnsRecord[] = [],
      authority: DnsRecord[] = [],
      aa = false,
    ): DnsAnswer => ({
      rcode,
      authoritative: aa,
      answers,
      authority,
    });
    const mkEnv = (enclosingParent: string): DnsEnv => {
      const soa: DnsRecord = {
        name: enclosingParent,
        type: "SOA",
        ttl: 60,
        data: "ns1.external.test hostmaster.external.test 1 60 60 60 60",
      };
      return {
        resolvers: [{ host: "192.0.2.1" }],
        client: {
          query(name, type, _server, opts) {
            if (name === enclosingParent && type === "NS") {
              return Promise.resolve(
                mkAnswer(
                  "NOERROR",
                  EXTERNAL_NS.map((data) => ({ name: enclosingParent, type: "NS", ttl: 300, data })),
                ),
              );
            }
            if (name !== enclosingParent && type === "NS" && name !== zone) {
              return Promise.resolve(mkAnswer("NXDOMAIN", [], [soa]));
            }
            if (EXTERNAL_NS.includes(name) && type === "A") {
              return Promise.resolve(mkAnswer("NOERROR", [{ name, type: "A", ttl: 300, data: "192.0.2.10" }]));
            }
            if (name === zone && type === "NS") {
              return Promise.resolve(mkAnswer("NXDOMAIN", [], [soa], !opts.recursive));
            }
            return Promise.resolve(mkAnswer("NXDOMAIN", [], [soa]));
          },
        },
      };
    };

    const saved = journal.readCut(zone);
    // Ancestor example.com answering negative does NOT satisfy cut provenance naming sub.example.com:
    await expect(delegationWithdrawn(zone, mkEnv("example.com"), saved)).resolves.toEqual({ state: "unread_dns" });
    // The exact closest cut sub.example.com answering authoritative negative DOES satisfy withdrawal:
    await expect(delegationWithdrawn(zone, mkEnv("sub.example.com"), saved)).resolves.toEqual({ state: "withdrawn" });

    // Corrupted journal evidence fails closed.
    const corrupt = dnsChangeJournal(dir, {
      mkdir: () => undefined,
      write: () => undefined,
      rename: () => undefined,
      read: () => "{not-valid-json",
      dirs: () => [],
    });
    expect(() => corrupt.readCut(zone)).toThrow(DnsChangeUnverified);
  });
});

function walkTs(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith("__")) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkTs(full));
    else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) out.push(full);
  }
  return out;
}

describe("source-walking guard: single closest-public-zone-cut classifier", () => {
  const ALLOWED_LIST_HOSTED_ZONES = new Set([
    "src/install/aws-call.ts",
    "src/install/contract.ts",
    "src/launch/address.ts",
    "src/setup/actions.ts",
    "src/setup/approved-reads.ts",
    "src/setup/preflight.ts",
  ]);

  it("ensures no duplicate longest-suffix public-zone classifier exists outside resolveClosestPublicZoneCut", () => {
    const files = [
      ...walkTs(join(ROOT, "src/setup")),
      ...walkTs(join(ROOT, "src/install")),
      ...walkTs(join(ROOT, "src/launch")),
    ];
    const offenders: string[] = [];
    for (const file of files) {
      const rel = relative(ROOT, file).replaceAll("\\", "/");
      const text = readFileSync(file, "utf8");
      if (rel !== "src/install/dns-cut.ts") {
        // No file outside dns-cut.ts may match hosted zones by longest-suffix sort without NS delegation cut resolution.
        if (/\.endsWith\(\s*`\.\$\{[^}]+\.name\}`\s*\)/.test(text) && /\.name\.length/.test(text)) {
          offenders.push(`${rel}: duplicate longest-suffix hosted zone matcher`);
        }
        // No file outside the allow-listed door/reader files may call ListHostedZones or ListHostedZonesByName.
        if (
          /\b(?:aws|deps\.aws|ctx\.aws|d\.aws)\.call\(\s*"route53"\s*,\s*"ListHostedZones(?:ByName)?"/.test(text) ||
          /callAll(?:Listed|Pages)\([^)]*"route53"\s*,\s*"ListHostedZones(?:ByName)?"/.test(text)
        ) {
          if (!ALLOWED_LIST_HOSTED_ZONES.has(rel)) {
            offenders.push(`${rel}: direct Route 53 hosted-zone listing outside readAccountZoneCut`);
          }
          // Direct unpaginated ListHostedZonesByName calls (outside callAllListed) must not classify zones.
          if (
            /\b(?:aws|deps\.aws|ctx\.aws|d\.aws)\.call\(\s*"route53"\s*,\s*"ListHostedZonesByName"/.test(text) &&
            !rel.endsWith("actions.ts") &&
            !rel.endsWith("approved-reads.ts") &&
            !rel.endsWith("aws-call.ts") &&
            !rel.endsWith("preflight.ts")
          ) {
            offenders.push(`${rel}: direct unpaginated ListHostedZonesByName call`);
          }
        }
      }
    }
    expect(offenders).toEqual([]);

    // Confirm every designated caller wires through resolveClosestPublicZoneCut / readClosestPublicZoneCut.
    for (const [rel, pattern] of [
      ["src/launch/address.ts", /\bresolveClosestPublicZoneCut\(/],
      ["src/setup/address.ts", /\bresolveClosestPublicZoneCut\b/],
      ["src/setup/preflight.ts", /\breadPreflightDns\(/],
      ["src/setup/dns-change-journal.ts", /\bresolveClosestPublicZoneCut\(/],
      ["src/setup/a02.ts", /\breadClosestPublicZoneCut\(/],
      ["src/setup/resolve.ts", /\breadClosestPublicZoneCut\(/],
    ] as const) {
      const content = readFileSync(join(ROOT, rel), "utf8");
      expect(content, rel).toMatch(pattern);
    }
  });
});
