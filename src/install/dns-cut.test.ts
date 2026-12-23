import { describe, expect, it } from "vitest";
import {
  type AccountHostedZone,
  type AuthoritativeCutRead,
  checkDnsAnswerConflict,
  dnsCutEvidenceOf,
  domainLabelChain,
  effectiveCacheTtlSeconds,
  expectedParentZoneForRemoval,
  resolveClosestPublicZoneCut,
} from "./dns-cut.js";

const R53_ROOT_NS = ["ns-1.awsdns-01.com", "ns-2.awsdns-02.net", "ns-3.awsdns-03.org", "ns-4.awsdns-04.co.uk"];
const R53_SUB_NS = ["ns-5.awsdns-05.com", "ns-6.awsdns-06.net", "ns-7.awsdns-07.org", "ns-8.awsdns-08.co.uk"];
const EXTERNAL_NS = ["anna.ns.external.test", "bob.ns.external.test"];

const nsRecord = (name: string, servers: readonly string[], ttl = 300) => ({
  Name: name.endsWith(".") ? name : `${name}.`,
  Type: "NS",
  TTL: ttl,
  ResourceRecords: servers.map((Value) => ({ Value: Value.endsWith(".") ? Value : `${Value}.` })),
});

describe("domainLabelChain", () => {
  it("walks from target up to registrable domain and stops before public suffixes", () => {
    expect(domainLabelChain("warden.sub.example.com.")).toEqual([
      "warden.sub.example.com",
      "sub.example.com",
      "example.com",
    ]);
    expect(domainLabelChain("example.com")).toEqual(["example.com"]);
    expect(domainLabelChain("warden.sub.example.co.uk")).toEqual([
      "warden.sub.example.co.uk",
      "sub.example.co.uk",
      "example.co.uk",
    ]);
    expect(domainLabelChain("co.uk")).toEqual([]);
  });
});

describe("resolveClosestPublicZoneCut — ancestor vs closest cut matrix", () => {
  it("(a) classifies as elsewhere when an in-account ancestor delegates an intermediate label externally", () => {
    const zones: AccountHostedZone[] = [{ id: "/hostedzone/ZROOT", name: "example.com.", nameServers: R53_ROOT_NS }];
    const reads = new Map<string, AuthoritativeCutRead>([
      [
        "ZROOT",
        {
          ok: true,
          truncated: false,
          records: [nsRecord("example.com", R53_ROOT_NS, 172800), nsRecord("sub.example.com", EXTERNAL_NS, 900)],
        },
      ],
    ]);

    const cut = resolveClosestPublicZoneCut("warden.sub.example.com", zones, reads);
    expect(cut).toEqual({
      classification: "elsewhere",
      whereDnsLives: "elsewhere",
      domain: "warden.sub.example.com",
      zoneId: null,
      zoneName: null,
      cutZone: "sub.example.com",
      parentZone: { id: "ZROOT", name: "example.com" },
      delegationState: "delegated-elsewhere",
      nameServers: EXTERNAL_NS,
      observedTtl: 900,
      ownZoneId: null,
    });
  });

  it("(a2) classifies as elsewhere when an in-account parent delegates the exact target FQDN externally", () => {
    const zones: AccountHostedZone[] = [{ id: "ZROOT", name: "example.com" }];
    const reads = {
      ZROOT: {
        ok: true as const,
        truncated: false,
        records: [nsRecord("example.com", R53_ROOT_NS, 172800), nsRecord("warden.sub.example.com", EXTERNAL_NS, 600)],
      },
    };
    const cut = resolveClosestPublicZoneCut("warden.sub.example.com", zones, reads);
    expect(cut).toMatchObject({
      classification: "elsewhere",
      cutZone: "warden.sub.example.com",
      parentZone: { id: "ZROOT", name: "example.com" },
      delegationState: "delegated-elsewhere",
      observedTtl: 600,
    });
  });

  it("(b) classifies as route53 with the child zone ID when the parent delegates to the in-account child zone", () => {
    const zones: AccountHostedZone[] = [
      { id: "ZROOT", name: "example.com", nameServers: R53_ROOT_NS },
      { id: "ZSUB", name: "sub.example.com", nameServers: R53_SUB_NS },
    ];
    const reads = new Map<string, AuthoritativeCutRead>([
      [
        "ZROOT",
        {
          ok: true,
          truncated: false,
          records: [nsRecord("example.com", R53_ROOT_NS, 172800), nsRecord("sub.example.com", R53_SUB_NS, 300)],
        },
      ],
      [
        "ZSUB",
        {
          ok: true,
          truncated: false,
          records: [nsRecord("sub.example.com", R53_SUB_NS, 172800)],
        },
      ],
    ]);

    const cut = resolveClosestPublicZoneCut("warden.sub.example.com", zones, reads);
    expect(cut).toEqual({
      classification: "route53",
      whereDnsLives: "route53-here",
      domain: "warden.sub.example.com",
      zoneId: "ZSUB",
      zoneName: "sub.example.com",
      matchingZoneIds: ["ZSUB"],
      cutZone: "sub.example.com",
      parentZone: { id: "ZROOT", name: "example.com" },
      delegationState: "in-account",
      nameServers: R53_SUB_NS,
      observedTtl: 172800,
      ownZoneId: null,
    });
  });

  it("(b2) classifies as elsewhere when parent delegates to external NS despite a stale in-account child zone", () => {
    const zones: AccountHostedZone[] = [
      { id: "ZROOT", name: "example.com", nameServers: R53_ROOT_NS },
      { id: "ZSTALE", name: "sub.example.com", nameServers: R53_SUB_NS },
    ];
    const reads = new Map<string, AuthoritativeCutRead>([
      [
        "ZROOT",
        {
          ok: true,
          truncated: false,
          records: [nsRecord("example.com", R53_ROOT_NS, 172800), nsRecord("sub.example.com", EXTERNAL_NS, 1800)],
        },
      ],
      ["ZSTALE", { ok: true, truncated: false, records: [nsRecord("sub.example.com", R53_SUB_NS, 172800)] }],
    ]);

    const cut = resolveClosestPublicZoneCut("warden.sub.example.com", zones, reads);
    expect(cut).toMatchObject({
      classification: "elsewhere",
      cutZone: "sub.example.com",
      parentZone: { id: "ZROOT", name: "example.com" },
      delegationState: "delegated-elsewhere",
      observedTtl: 1800,
    });
  });

  it("(c) ignores private hosted zones when computing the public zone cut", () => {
    const withPublicParent: AccountHostedZone[] = [
      { id: "ZROOT", name: "example.com", privateZone: false, nameServers: R53_ROOT_NS },
      { id: "ZPRIV", name: "sub.example.com", privateZone: true, nameServers: R53_SUB_NS },
    ];
    const reads = new Map<string, AuthoritativeCutRead>([
      ["ZROOT", { ok: true, truncated: false, records: [nsRecord("example.com", R53_ROOT_NS, 172800)] }],
    ]);

    const underParent = resolveClosestPublicZoneCut("warden.sub.example.com", withPublicParent, reads);
    expect(underParent).toMatchObject({
      classification: "route53",
      zoneId: "ZROOT",
      zoneName: "example.com",
    });

    const readsWithExternalCut = new Map<string, AuthoritativeCutRead>([
      [
        "ZROOT",
        {
          ok: true,
          truncated: false,
          records: [nsRecord("example.com", R53_ROOT_NS, 172800), nsRecord("sub.example.com", EXTERNAL_NS, 300)],
        },
      ],
    ]);
    const cutByExternal = resolveClosestPublicZoneCut("warden.sub.example.com", withPublicParent, readsWithExternalCut);
    expect(cutByExternal).toMatchObject({
      classification: "elsewhere",
      cutZone: "sub.example.com",
      delegationState: "delegated-elsewhere",
    });

    const privateOnly = resolveClosestPublicZoneCut(
      "warden.sub.example.com",
      [{ id: "ZPRIV", name: "example.com", privateZone: true }],
      new Map(),
    );
    expect(privateOnly).toMatchObject({
      classification: "elsewhere",
      delegationState: "outside-account",
      zoneId: null,
    });
  });

  it("(d) handles exact apex match vs subdomain match cleanly without treating apex NS as a child cut", () => {
    const zones: AccountHostedZone[] = [{ id: "ZROOT", name: "example.com", nameServers: R53_ROOT_NS }];
    const reads = new Map<string, AuthoritativeCutRead>([
      ["ZROOT", { ok: true, truncated: false, records: [nsRecord("example.com", R53_ROOT_NS, 172800)] }],
    ]);

    const apex = resolveClosestPublicZoneCut("example.com", zones, reads);
    expect(apex).toMatchObject({
      classification: "route53",
      zoneId: "ZROOT",
      zoneName: "example.com",
      observedTtl: 172800,
    });

    const subdomain = resolveClosestPublicZoneCut("warden.example.com", zones, reads);
    expect(subdomain).toMatchObject({
      classification: "route53",
      zoneId: "ZROOT",
      zoneName: "example.com",
    });

    const delegatedSubdomain = resolveClosestPublicZoneCut("warden.example.com", zones, {
      ZROOT: {
        ok: true,
        truncated: false,
        records: [nsRecord("example.com", R53_ROOT_NS, 172800), nsRecord("warden.example.com", EXTERNAL_NS, 300)],
      },
    });
    expect(delegatedSubdomain).toMatchObject({
      classification: "elsewhere",
      cutZone: "warden.example.com",
      delegationState: "delegated-elsewhere",
    });
  });

  it("never guesses on failed, missing, or truncated Route 53 reads", () => {
    const zones: AccountHostedZone[] = [{ id: "ZROOT", name: "example.com" }];

    expect(
      resolveClosestPublicZoneCut("warden.example.com", { ok: false, why: "route53:ListHostedZones AccessDenied" }, {}),
    ).toMatchObject({ classification: "unread", why: expect.stringContaining("AccessDenied") });

    expect(resolveClosestPublicZoneCut("warden.example.com", { ok: true, zones, truncated: true }, {})).toMatchObject({
      classification: "unread",
      why: expect.stringContaining("truncated"),
    });

    expect(resolveClosestPublicZoneCut("warden.example.com", zones, {})).toMatchObject({
      classification: "unread",
      why: expect.stringContaining("ListResourceRecordSets was not read"),
    });

    expect(
      resolveClosestPublicZoneCut("warden.example.com", zones, {
        ZROOT: { ok: false, why: "route53:ListResourceRecordSets Throttling" },
      }),
    ).toMatchObject({ classification: "unread", why: expect.stringContaining("Throttling") });

    expect(
      resolveClosestPublicZoneCut("warden.example.com", zones, {
        ZROOT: { ok: true, records: [], truncated: true },
      }),
    ).toMatchObject({ classification: "unread", why: expect.stringContaining("truncated") });
  });
});

describe("checkDnsAnswerConflict and removal provenance helpers", () => {
  it("refuses conflicting dnsLocation or wrong hostedZoneId and accepts matching answers", () => {
    const elsewhereCut = resolveClosestPublicZoneCut("warden.sub.example.com", [{ id: "ZROOT", name: "example.com" }], {
      ZROOT: { ok: true, records: [nsRecord("sub.example.com", EXTERNAL_NS, 600)] },
    });
    expect(checkDnsAnswerConflict(elsewhereCut, { dnsLocation: "route53" })).toMatchObject({
      status: "conflict",
      command: "warden setup answers --expert --where-dns-lives elsewhere",
    });
    expect(checkDnsAnswerConflict(elsewhereCut, { whereDnsLives: "elsewhere", hostedZoneId: "ZROOT" })).toMatchObject({
      status: "conflict",
    });
    expect(checkDnsAnswerConflict(elsewhereCut, { whereDnsLives: "elsewhere" })).toMatchObject({ status: "ok" });

    const childCut = resolveClosestPublicZoneCut(
      "warden.sub.example.com",
      [
        { id: "ZROOT", name: "example.com", nameServers: R53_ROOT_NS },
        { id: "ZSUB", name: "sub.example.com", nameServers: R53_SUB_NS },
      ],
      {
        ZROOT: { ok: true, records: [nsRecord("sub.example.com", R53_SUB_NS, 300)] },
        ZSUB: { ok: true, records: [nsRecord("sub.example.com", R53_SUB_NS, 300)] },
      },
    );
    expect(checkDnsAnswerConflict(childCut, { whereDnsLives: "elsewhere" })).toMatchObject({
      status: "conflict",
      command: "warden setup answers --expert --where-dns-lives route53-here",
    });
    expect(checkDnsAnswerConflict(childCut, { whereDnsLives: "route53-here", hostedZoneId: "ZROOT" })).toMatchObject({
      status: "conflict",
      sentence: expect.stringContaining("ZSUB"),
    });
    expect(checkDnsAnswerConflict(childCut, { whereDnsLives: "route53-here", hostedZoneId: "ZSUB" })).toMatchObject({
      status: "ok",
    });
  });

  it("derives exact removal parent zone and effective cache TTL from cut evidence", () => {
    const cut = resolveClosestPublicZoneCut("warden.sub.example.com", [{ id: "ZROOT", name: "example.com" }], {
      ZROOT: { ok: true, records: [nsRecord("sub.example.com", EXTERNAL_NS, 900)] },
    });
    if (cut.classification === "unread") throw new Error("expected cut");
    const evidence = dnsCutEvidenceOf(cut, { observedTtl: 1800, recordedAt: "2026-12-08T00:00:00Z" });
    expect(expectedParentZoneForRemoval("warden.sub.example.com", evidence)).toBe("sub.example.com");
    expect(effectiveCacheTtlSeconds(300, evidence)).toBe(1800);
    expect(effectiveCacheTtlSeconds(3600, evidence)).toBe(3600);
  });
});
