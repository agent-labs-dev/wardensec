import { describe, expect, it } from "vitest";
import { caseSeverity } from "../../intel/severity.js";
import type { StatusResult } from "../../intel/status.js";
import { EVENT_FAMILIES, type EvidenceRecord, eidFor, KeyedHash, sha256Hex } from "../../model/index.js";
import {
  ACCOUNT,
  accessKeyRecord,
  baseInput,
  event,
  healthyReceipts,
  KEY_H,
  NOW,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "../__fixtures__/estate.js";
import { warmSigners } from "../__fixtures__/V-005.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { gradeFromFacts } from "./grade.js";
import {
  caseJewelReach,
  isUnknown,
  isVerified,
  isVerifiedFalse,
  isVerifiedTrue,
  unknown,
  verified,
  verifiedValue,
} from "./index.js";
import { createFactRecorder } from "./types.js";

function ctxWith(overrides: Parameters<typeof baseInput>[0] = {}) {
  return buildRuleCtx(RuleCtxInput.parse(baseInput(overrides)), undefined, createFactRecorder());
}

function evidenceRec(
  kind: "orgs.organization" | "orgs.account" | "ec2.instance" | "ec2.volume" | "rds.instance" | "kms.key",
  api: string,
  material: EvidenceRecord["material"],
  opts: { account?: string; region?: string; stable?: string } = {},
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const stable = opts.stable ?? KEY_H;
  return {
    eid: eidFor(kind, account, region, stable),
    kind,
    observed_at: NOW,
    collector_run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
    source: { account, region, api, page: 1, response_sha256: "c".repeat(64), request: {} },
    resource: { handle: "res-1", type: kind, stable_id_h: stable },
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    ahash: "a".repeat(64),
    vhash: "b".repeat(64),
  };
}

describe("facts layer provenance and unknown semantics", () => {
  it("ownership.accountMembership stays unknown when org directory is unobserved and verifies org/known_external/external", () => {
    const noOrgs = ctxWith({ receipts: healthyReceipts().filter((r) => r.collector !== "orgs") });
    const unk = noOrgs.facts.ownership.accountMembership(OTHER_ACCOUNT, ACCOUNT);
    expect(isUnknown(unk)).toBe(true);
    expect(unk.provenance.source).toBe("orgs.receipt");
    expect(unk.provenance.observed_at).toBeNull();

    const selfMember = noOrgs.facts.ownership.accountMembership(ACCOUNT, ACCOUNT);
    expect(isVerified(selfMember)).toBe(true);
    expect(verifiedValue(selfMember)).toBe("org");

    const orgCtx = ctxWith({
      receipts: [...healthyReceipts().filter((r) => r.collector !== "orgs"), receipt("orgs", { region: "global" })],
      evidence: [
        evidenceRec(
          "orgs.organization",
          "organizations:DescribeOrganization",
          { MasterAccountId: ACCOUNT, Id_h: KEY_H },
          { region: "global", stable: "1".repeat(32) },
        ),
        evidenceRec(
          "orgs.account",
          "organizations:ListAccounts",
          { Id: ACCOUNT },
          { region: "global", stable: "2".repeat(32) },
        ),
        evidenceRec(
          "orgs.account",
          "organizations:ListAccounts",
          { Id: OTHER_ACCOUNT },
          { region: "global", stable: "3".repeat(32) },
        ),
      ],
    });
    const inOrg = orgCtx.facts.ownership.accountMembership(OTHER_ACCOUNT, ACCOUNT);
    expect(isVerified(inOrg) && inOrg.value).toBe("org");
    expect(inOrg.provenance.source).toBe("orgs.account");
    expect(inOrg.provenance.observed_at).toBe(NOW);

    const ext = orgCtx.facts.ownership.accountMembership("999999999999", ACCOUNT);
    expect(isVerified(ext) && ext.value).toBe("external");
    expect(ext.provenance.source).toBe("orgs.directory");

    const allowedCtx = ctxWith({
      receipts: healthyReceipts().filter((r) => r.collector !== "orgs"),
      policy: {
        allowlists: {
          known_external_accounts: [{ id: "999999999999", reason: "partner", expires: "2027-01-01" }],
        },
      },
    });
    const knownExt = allowedCtx.facts.ownership.accountMembership("999999999999", ACCOUNT);
    expect(isVerified(knownExt) && knownExt.value).toBe("known_external");
    expect(knownExt.provenance.source).toBe("allowlists.known_external_accounts");
  });

  it("ownership.orgSet places an account known only by its hash as it places the account itself", () => {
    const keyed = (v: string) => KeyedHash.parse(sha256Hex(`k|${v}`).slice(0, 32));
    const at = (
      kind: "orgs.organization" | "orgs.account",
      api: string,
      material: EvidenceRecord["material"],
      n: string,
    ) => evidenceRec(kind, api, material, { region: "global", stable: n.repeat(32) });
    const MANAGEMENT = "777777777777";
    const PARTNER = "555555555555";
    const LAPSED = "666666666666";
    const evidence = [
      at("orgs.organization", "organizations:DescribeOrganization", { MasterAccountId: MANAGEMENT, Id_h: KEY_H }, "1"),
      at("orgs.account", "organizations:ListAccounts", { Id: ACCOUNT }, "2"),
      at("orgs.account", "organizations:ListAccounts", { Id: OTHER_ACCOUNT }, "3"),
    ];
    const receipts = [
      ...healthyReceipts().filter((r) => r.collector !== "orgs"),
      receipt("orgs", { region: "global" }),
    ];
    const policy = {
      allowlists: {
        known_external_accounts: [
          { id: PARTNER, reason: "partner", expires: "2027-01-01" },
          { id: LAPSED, reason: "partner", expires: "2026-01-01" },
        ],
      },
    };
    const read = ctxWith({ receipts, evidence, policy }).facts.ownership.orgSet();
    const place = (org: typeof read, id: string) => org.classifyHash(keyed(id), ACCOUNT, keyed);
    for (const id of [ACCOUNT, OTHER_ACCOUNT, MANAGEMENT]) expect(place(read, id), id).toBe("org");
    expect(place(read, PARTNER)).toBe("known_external");
    for (const id of [LAPSED, "999999999999"]) expect(place(read, id), id).toBe("external");

    const unread = ctxWith({ receipts: healthyReceipts().filter((r) => r.collector !== "orgs"), policy });
    const org = unread.facts.ownership.orgSet();
    expect(place(org, ACCOUNT)).toBe("org");
    expect(place(org, PARTNER)).toBe("known_external");
    for (const id of [LAPSED, "999999999999"]) expect(place(org, id), id).toBe("unknown");
  });

  it("ownership.orgSet hashes an organization's directory once, however many of its accounts ask", () => {
    const at = (
      kind: "orgs.organization" | "orgs.account",
      api: string,
      material: EvidenceRecord["material"],
      n: number,
    ) => evidenceRec(kind, api, material, { region: "global", stable: n.toString(16).padStart(32, "0") });
    const members = [ACCOUNT, ...Array.from({ length: 40 }, (_, i) => String(i + 1).padStart(12, "0"))];
    const evidence = [
      at("orgs.organization", "organizations:DescribeOrganization", { MasterAccountId: ACCOUNT, Id_h: KEY_H }, 1),
      ...members.map((Id, i) => at("orgs.account", "organizations:ListAccounts", { Id }, i + 2)),
    ];
    const receipts = [
      ...healthyReceipts().filter((r) => r.collector !== "orgs"),
      receipt("orgs", { region: "global" }),
    ];
    const org = ctxWith({ receipts, evidence }).facts.ownership.orgSet();
    const counting = (salt: string) => {
      const hashed: string[] = [];
      const keyed = (v: string) => {
        hashed.push(v);
        return KeyedHash.parse(sha256Hex(`${salt}|${v}`).slice(0, 32));
      };
      return { hashed, keyed };
    };
    const first = counting("a");
    const peer = KeyedHash.parse(sha256Hex(`a|${members[7]}`).slice(0, 32));
    const stranger = KeyedHash.parse(sha256Hex("a|999999999999").slice(0, 32));
    for (const local of members) {
      expect(org.classifyHash(peer, local, first.keyed), local).toBe("org");
      expect(org.classifyHash(stranger, local, first.keyed), local).toBe("external");
    }
    // Once per account, give or take the hub and management account being listed again: never once per asking account.
    expect(new Set(first.hashed)).toEqual(new Set(members));
    expect(first.hashed.length).toBeLessThan(members.length * 2);
    // Another hasher spells the same accounts differently, so it has a table of its own.
    const second = counting("b");
    expect(org.classifyHash(peer, ACCOUNT, second.keyed)).toBe("external");
    expect(org.classifyHash(second.keyed(members[7] as string), ACCOUNT, second.keyed)).toBe("org");
  });

  it("ownership.callerOutsideOrg is unknown when org_membership_unknown is set and never treated as true", () => {
    const ctx = ctxWith();
    const baseEv = event({
      name: "CreateAccessKey",
      type: "AssumedRole",
      principal_h: KEY_H,
      principal_account: OTHER_ACCOUNT,
      in_org: false,
      is_deployer: false,
    });
    const unkEvent = { ...baseEv, principal: { ...baseEv.principal, org_membership_unknown: true as const } };
    const f = ctx.facts.ownership.callerOutsideOrg(unkEvent);
    expect(isUnknown(f)).toBe(true);
    expect(isVerifiedTrue(f)).toBe(false);
    expect(f.provenance.observed_at).toBe(unkEvent.time);
    expect(f.provenance.refs).toEqual([unkEvent.tid]);

    const extEvent = event({
      name: "CreateAccessKey",
      type: "AssumedRole",
      principal_h: KEY_H,
      principal_account: OTHER_ACCOUNT,
      in_org: false,
      is_deployer: false,
    });
    const verifiedExt = ctx.facts.ownership.callerOutsideOrg(extEvent);
    expect(isVerifiedTrue(verifiedExt)).toBe(true);
  });

  it("ownership.publicByDesign is unknown when entries are not keyed, never assumed true", () => {
    const rec = evidenceRec("ec2.instance", "ec2:DescribeInstances", { State: { Name: "running" } });
    const unkeyed = ctxWith({
      policy: {
        policy: { assets: { public_by_design: ["i-1234567890abcdef0"] } },
        public_by_design_h: [],
      },
    });
    const unk = unkeyed.facts.ownership.publicByDesign(rec);
    expect(isUnknown(unk)).toBe(true);
    expect(isVerifiedTrue(unk)).toBe(false);

    const keyed = ctxWith({
      policy: {
        policy: { assets: { public_by_design: ["i-1234567890abcdef0"] } },
        public_by_design_h: [rec.resource.stable_id_h],
      },
    });
    const hit = keyed.facts.ownership.publicByDesign(rec);
    expect(isVerifiedTrue(hit)).toBe(true);
    expect(hit.provenance.source).toBe("policy.assets.public_by_design");
  });

  it.each([
    { account: OTHER_ACCOUNT, region: REGION },
    { account: ACCOUNT, region: REGION2 },
  ])("keeps storage use and funds classification in the record's own scope ($account, $region)", (scope) => {
    const ctx = ctxWith({
      evidence: [
        evidenceRec("ec2.volume", "ec2:DescribeVolumes", { KmsKeyId_h: KEY_H }, scope),
        evidenceRec("kms.key", "kms:DescribeKey", { Arn_h: KEY_H, KeySpec: "ECC_SECG_P256K1" }, scope),
      ],
    });
    expect(isVerifiedTrue(ctx.facts.reach.isFundsKey(KEY_H, ACCOUNT, REGION))).toBe(false);
    expect(isVerifiedTrue(ctx.facts.use.kmsKeyInUseByStorage(KEY_H, ACCOUNT, REGION))).toBe(false);
  });

  it("environment facts distinguish verified presence, verified absence, and unknown receipt gaps", () => {
    const failed = ctxWith({
      receipts: [...healthyReceipts().filter((r) => r.collector !== "ec2"), receipt("ec2", { status: "FAILED" })],
    });
    const unkCount = failed.facts.environment.liveInstanceCount(ACCOUNT, REGION);
    expect(isUnknown(unkCount)).toBe(true);
    expect(verifiedValue(unkCount)).toBeUndefined();
    expect(isUnknown(failed.facts.environment.regionalPresence("ec2.instance", ACCOUNT, REGION))).toBe(true);

    const cleanEmpty = ctxWith({ receipts: healthyReceipts(), evidence: [] });
    const zeroCount = cleanEmpty.facts.environment.liveInstanceCount(ACCOUNT, REGION);
    expect(isVerified(zeroCount) && zeroCount.value).toBe(0);
    expect(isVerifiedFalse(cleanEmpty.facts.environment.regionalPresence("ec2.instance", ACCOUNT, REGION))).toBe(true);

    const populated = ctxWith({
      receipts: healthyReceipts(),
      evidence: [evidenceRec("ec2.instance", "ec2:DescribeInstances", { State: { Name: "running" } })],
    });
    const oneCount = populated.facts.environment.liveInstanceCount(ACCOUNT, REGION);
    expect(isVerified(oneCount) && oneCount.value).toBe(1);
    expect(isVerifiedTrue(populated.facts.environment.regionalPresence("ec2.instance", ACCOUNT, REGION))).toBe(true);

    const noTrailStream = ctxWith({ receipts: healthyReceipts().filter((r) => r.collector !== "trail-stream") });
    expect(isUnknown(noTrailStream.facts.environment.s3DataEventsRead(ACCOUNT))).toBe(true);
    expect(isVerifiedTrue(noTrailStream.facts.environment.s3DataEventsRead(ACCOUNT))).toBe(false);
  });

  it("use facts return unknown when backing inventory or baseline is incomplete", () => {
    const incomplete = ctxWith({
      receipts: healthyReceipts().filter((r) => r.collector !== "rds" && r.collector !== "ec2"),
    });
    const unread = incomplete.facts.use.kmsKeyInUseByStorage(KEY_H, ACCOUNT, REGION);
    expect(isUnknown(unread)).toBe(true);
    expect(unread.noRegionalReferences).toBeUndefined();
    expect(isUnknown(incomplete.facts.use.securityGroupUsers(ACCOUNT, REGION, KEY_H))).toBe(true);
    expect(isUnknown(incomplete.facts.use.kmsKeySignedRecently(KEY_H, ACCOUNT, REGION))).toBe(true);

    const withDb = ctxWith({
      receipts: healthyReceipts(),
      evidence: [evidenceRec("rds.instance", "rds:DescribeDBInstances", { KmsKeyId_h: KEY_H })],
    });
    const inUse = withDb.facts.use.kmsKeyInUseByStorage(KEY_H, ACCOUNT, REGION);
    expect(isVerifiedTrue(inUse)).toBe(true);
    expect(inUse.noRegionalReferences).toBeUndefined();
    expect(inUse.provenance.source).toBe("rds.instance");
    expect(inUse.provenance.observed_at).toBe(NOW);

    const unproven = withDb.facts.use.kmsKeyInUseByStorage("b".repeat(32), ACCOUNT, REGION);
    expect(unproven).toMatchObject({ status: "unknown", reason: "storage_reference_unproven" });
    expect(unproven.noRegionalReferences).toMatchObject({
      status: "verified",
      fact: "no_regional_storage_references",
      value: true,
      provenance: { kind: "receipt", source: "receipt:rds.instance+ec2.volume" },
    });
    expect(withDb.facts.use.kmsKeyInUseByStorage(undefined, ACCOUNT, REGION).noRegionalReferences).toBeUndefined();
  });

  it("gradeFromFacts never escalates, lowers, or marks exposure from unknown facts", () => {
    const rec = createFactRecorder();
    const prov = { source: "test", kind: "evidence" as const, observed_at: NOW };
    const unkEscalation = unknown("reach", "caller_outside_org", "org_membership_unknown", prov);
    const unkLower = unknown("ownership", "known_external", "allowlist_unverified", prov);
    const unkInternet = unknown("reach", "internet", "sg_missing", prov);
    const unkExternal = unknown("reach", "external_principal", "org_membership_unknown", prov);

    const held = gradeFromFacts(rec, {
      ruleId: "V-001",
      base: "high",
      ceiling: "critical",
      band: ["low", "critical"],
      escalate: [{ when: unkEscalation, to: "critical" }],
      lower: [
        { when: unkLower, to: "low" },
        { when: unkLower, step: 1 },
      ],
      internet: unkInternet,
      externalPrincipal: unkExternal,
    });
    expect(held.floor).toBe("high");
    expect(held.exposure.internet).toBe(false);
    expect(held.exposure.external_principal).toBe(false);

    const lowered = gradeFromFacts(rec, {
      ruleId: "V-001",
      base: "high",
      ceiling: "critical",
      band: ["low", "critical"],
      lower: [{ when: verified("ownership", "known_external", true, prov), to: "medium" }],
    });
    expect(lowered.floor).toBe("medium");

    const escalated = gradeFromFacts(rec, {
      ruleId: "V-001",
      base: "high",
      ceiling: "critical",
      band: ["medium", "critical"],
      escalate: [{ when: verified("reach", "caller_outside_org", true, prov), to: "critical" }],
      internet: verified("reach", "internet", true, prov),
      externalPrincipal: verified("reach", "external_principal", true, prov),
    });
    expect(escalated.floor).toBe("critical");
    expect(escalated.exposure.internet).toBe(true);
    expect(escalated.exposure.external_principal).toBe(true);
    expect(rec.grades().some((g) => g.rule_id === "V-001" && g.floor === "critical")).toBe(true);
    expect(rec.reads().length).toBeGreaterThanOrEqual(4);
  });

  it("ownership.accountMembership treats watched accounts in regions_by_account as in-estate even with NoOrganization", () => {
    const standaloneMulti = ctxWith({
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "orgs"),
        receipt("orgs", { status: "SKIPPED", reason: "NoOrganization", region: "global" }),
      ],
      regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] },
    });
    const peer = standaloneMulti.facts.ownership.accountMembership(OTHER_ACCOUNT, ACCOUNT);
    expect(isVerified(peer) && peer.value).toBe("org");
    const outsider = standaloneMulti.facts.ownership.accountMembership("999999999999", ACCOUNT);
    expect(isVerified(outsider) && outsider.value).toBe("external");
    // orgOnly mode still distinguishes AWS Organization membership from standalone watched peers.
    const peerOrgOnly = standaloneMulti.facts.ownership.accountMembership(OTHER_ACCOUNT, ACCOUNT, { orgOnly: true });
    expect(isVerified(peerOrgOnly) && peerOrgOnly.value).toBe("external");
  });

  it("securityGroupUsers requires complete EC2 and RDS receipts in the group's scope", () => {
    const partialEc2 = ctxWith({
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "ec2"),
        receipt("ec2", { status: "PARTIAL", reason: "Throttled" }),
      ],
    });
    expect(isUnknown(partialEc2.facts.use.securityGroupUsers(ACCOUNT, REGION, KEY_H))).toBe(true);

    const declaredEc2 = ctxWith({
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "ec2"),
        {
          ...receipt("ec2", { status: "OK" }),
          declared: [
            { code: "CapReached", subject: "ec2_instances", counted: 10, total: 12, members_hash: "a".repeat(64) },
          ],
        },
      ],
    });
    expect(isUnknown(declaredEc2.facts.use.securityGroupUsers(ACCOUNT, REGION, KEY_H))).toBe(true);

    const failedRds = ctxWith({
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "rds"),
        receipt("rds", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(isUnknown(failedRds.facts.use.securityGroupUsers(ACCOUNT, REGION, KEY_H))).toBe(true);

    const healthySg = ctxWith({ receipts: healthyReceipts() });
    expect(isVerified(healthySg.facts.use.securityGroupUsers(ACCOUNT, REGION, KEY_H))).toBe(true);
  });

  it("counts behavioral baseline days for the exact account, Region and family", () => {
    const history = warmSigners(3);
    const ctx = ctxWith({ aggregates: history, scoped_history: { [`${ACCOUNT}|${REGION}`]: history } });
    expect(
      isUnknown(ctxWith({ aggregates: history }).facts.use.behavioralBaselineDays(ACCOUNT, REGION, "compute")),
    ).toBe(true);
    expect(verifiedValue(ctx.facts.use.behavioralBaselineDays(ACCOUNT, REGION, "sign"))).toBe(3);
    expect(verifiedValue(ctx.facts.use.behavioralBaselineDays(ACCOUNT, REGION2, "sign"))).toBe(0);
    expect(verifiedValue(ctx.facts.use.behavioralBaselineDays(OTHER_ACCOUNT, REGION, "sign"))).toBe(0);
    expect(verifiedValue(ctx.facts.use.behavioralBaselineDays(ACCOUNT, REGION, "compute"))).toBe(0);
  });

  it("reads active IAM key evidence only in the workload account", () => {
    const ctx = ctxWith({ evidence: [accessKeyRecord("key", KEY_H, "Active", OTHER_ACCOUNT)] });
    expect(isVerifiedFalse(ctx.facts.use.activeAccessKey(KEY_H, ACCOUNT))).toBe(true);
    expect(isVerifiedTrue(ctx.facts.use.activeAccessKey(KEY_H, OTHER_ACCOUNT))).toBe(true);
  });

  it("activeAccessKey scopes absence checks to the queried account", () => {
    const multiIam = ctxWith({
      receipts: [
        ...healthyReceipts(),
        receipt("iam", { account: OTHER_ACCOUNT, region: "global", status: "FAILED", reason: "AccessDenied" }),
      ],
      regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] },
    });
    expect(isVerifiedFalse(multiIam.facts.use.activeAccessKey(KEY_H, ACCOUNT))).toBe(true);
    expect(isUnknown(multiIam.facts.use.activeAccessKey(KEY_H, OTHER_ACCOUNT))).toBe(true);
  });

  it("s3DataEventsRead requires the queried account’s object data coverage", () => {
    const okNames = EVENT_FAMILIES.object_data.map((name) => ({ name, exhausted: true, rows: 0, pages: 1 }));
    const multiStream = ctxWith({
      receipts: [...healthyReceipts(), receipt("trail-stream", { account: ACCOUNT, region: REGION, status: "OK" })],
      event_families: [
        { account: ACCOUNT, region: REGION, families: [{ family: "object_data", status: "OK", names: okNames }] },
      ],
    });
    expect(isVerifiedTrue(multiStream.facts.environment.s3DataEventsRead(ACCOUNT))).toBe(true);
    expect(isUnknown(multiStream.facts.environment.s3DataEventsRead(OTHER_ACCOUNT))).toBe(true);

    const failedOtherStream = ctxWith({
      receipts: [
        ...healthyReceipts(),
        receipt("trail-stream", { account: ACCOUNT, region: REGION, status: "OK" }),
        receipt("trail-stream", { account: OTHER_ACCOUNT, region: REGION, status: "FAILED", reason: "AccessDenied" }),
      ],
      event_families: [
        { account: ACCOUNT, region: REGION, families: [{ family: "object_data", status: "OK", names: okNames }] },
        { account: OTHER_ACCOUNT, region: REGION, families: [] },
      ],
    });
    expect(isUnknown(failedOtherStream.facts.environment.s3DataEventsRead(OTHER_ACCOUNT))).toBe(true);

    // The hub's stream receipt still needs the member's own successful scope read.
    const memberData = {
      account: OTHER_ACCOUNT,
      region: REGION,
      families: [{ family: "object_data" as const, status: "OK" as const, names: okNames }],
    };
    const memberStream = (status: "OK" | "FAILED") =>
      ctxWith({
        receipts: [
          ...healthyReceipts(),
          receipt("trail-stream"),
          receipt("cloudtrail-events", {
            account: OTHER_ACCOUNT,
            ...(status === "OK" ? { status } : { status, reason: "AccessDenied" }),
          }),
        ],
        event_families: [memberData],
      });
    expect(isVerifiedTrue(memberStream("OK").facts.environment.s3DataEventsRead(OTHER_ACCOUNT))).toBe(true);
    expect(isUnknown(memberStream("FAILED").facts.environment.s3DataEventsRead(OTHER_ACCOUNT))).toBe(true);
  });

  it("vouches across Regions only for the account and source that drained object data", () => {
    const names = EVENT_FAMILIES.object_data.map((name) => ({ name, exhausted: true, rows: 0, pages: 1 }));
    const regionRead = receipt("cloudtrail-events", { account: OTHER_ACCOUNT, region: REGION2 });
    const group = receipt("trail-stream");
    const capped = receipt("trail-stream", { status: "PARTIAL", reason: "PaginationIncomplete" });
    const gap = { code: "ReadFailed", subject: "object_data", counted: 1, total: 1, members_hash: "a".repeat(64) };
    const check = (
      source: "cwlogs" | "mixed" | "lookup" | "lane",
      stream = group,
      events = [regionRead],
      drained = true,
    ) => {
      const ctx = ctxWith({
        run: {
          ...baseInput().run,
          event_windows: [{ account: OTHER_ACCOUNT, region: REGION2, source, from: "2026-09-07T00:00:00Z", to: NOW }],
        },
        regions_by_account: { [OTHER_ACCOUNT]: [REGION, REGION2] },
        receipts: [stream, receipt("cloudtrail-events", { account: OTHER_ACCOUNT }), ...events],
        event_families: [
          { account: OTHER_ACCOUNT, region: REGION, families: [{ family: "object_data", status: "OK", names }] },
          {
            account: OTHER_ACCOUNT,
            region: REGION2,
            families: drained ? [{ family: "object_data", status: "OK", names }] : [],
          },
        ],
      });
      return ctx.facts.environment.s3DataEventsRead(OTHER_ACCOUNT, REGION2);
    };
    expect(isVerifiedTrue(check("cwlogs"))).toBe(true);
    expect(isVerifiedTrue(check("mixed", capped))).toBe(true);
    for (const read of [
      check("cwlogs", capped),
      check("mixed", receipt("trail-stream", { status: "FAILED" })),
      check("mixed", { ...capped, declared: [gap] }),
      check("lookup"),
      check("lane"),
      check("cwlogs", group, []),
      check("cwlogs", group, [{ ...regionRead, account: ACCOUNT }]),
      check("cwlogs", group, [{ ...regionRead, declared: [gap] }]),
      check("cwlogs", group, [
        receipt("cloudtrail-events", { account: OTHER_ACCOUNT, region: REGION2, status: "FAILED" }),
      ]),
      check("mixed", capped, [regionRead], false),
    ])
      expect(isUnknown(read)).toBe(true);
  });

  it("volumeAttached distinguishes a missing attachment list from an empty one", () => {
    const missingAttach = evidenceRec("ec2.volume", "ec2:DescribeVolumes", { Encrypted: false });
    const emptyAttach = evidenceRec("ec2.volume", "ec2:DescribeVolumes", { Encrypted: false, Attachments: [] });
    const volCtx = ctxWith({ receipts: healthyReceipts() });
    expect(isUnknown(volCtx.facts.use.volumeAttached(missingAttach))).toBe(true);
    expect(isVerifiedFalse(volCtx.facts.use.volumeAttached(emptyAttach))).toBe(true);
  });

  it("fundsKeys preserves unknown on failed KMS receipts and reads held keys on hourly runs", () => {
    const failedKms = ctxWith({
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "kms"),
        receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    expect(isUnknown(failedKms.facts.reach.isFundsKey(KEY_H, ACCOUNT, REGION))).toBe(true);
    const kmsRead = failedKms.facts.reads().find((r) => r.fact === "is_funds_key");
    expect(kmsRead?.status).toBe("unknown");

    const heldKey = evidenceRec("kms.key", "kms:DescribeKey", { Arn_h: KEY_H, KeySpec: "ECC_SECG_P256K1" });
    const hourlyCtx = ctxWith({
      run: { ...baseInput().run, profile: "log" },
      evidence: [],
      held: {
        status: "read",
        run_id: RUN_ID,
        age_hours: 1,
        evidence: [heldKey],
        receipts: healthyReceipts(),
        regions_by_account: { [ACCOUNT]: [REGION] },
        clusters: [],
      },
    });
    expect(isVerifiedTrue(hourlyCtx.facts.reach.isFundsKey(KEY_H, ACCOUNT, REGION))).toBe(true);
  });

  it("caseJewelReach treats null and possible as unknown so caseSeverity only raises on verified allowed reach", () => {
    const activeStatus: StatusResult = {
      status: "active_attack",
      open_status: "active_attack",
      basis: "anchor",
      quiet_since: null,
    };
    const suspectedStatus: StatusResult = {
      status: "suspected",
      open_status: "suspected",
      basis: "suspected",
      quiet_since: null,
    };

    const nullReach = caseJewelReach(null, NOW);
    expect(isUnknown(nullReach)).toBe(true);
    expect(nullReach.provenance.source).toBe("intel.blast_radius");
    expect(nullReach.provenance.observed_at).toBe(NOW);

    const possibleReach = caseJewelReach({ jewels: [{ certainty: "possible" }] }, NOW);
    expect(isUnknown(possibleReach)).toBe(true);

    const allowedReach = caseJewelReach({ jewels: [{ certainty: "allowed" }] }, NOW);
    expect(isVerifiedTrue(allowedReach)).toBe(true);

    const noneReach = caseJewelReach({ jewels: [] }, NOW);
    expect(isVerifiedFalse(noneReach)).toBe(true);

    const base = { phase: "quiet" as const, signals: [], findings: [] };
    expect(caseSeverity({ ...base, status: activeStatus, reach: possibleReach }).severity).toBe("high");
    expect(caseSeverity({ ...base, status: activeStatus, reach: allowedReach }).severity).toBe("critical");
    expect(caseSeverity({ ...base, status: suspectedStatus, reach: nullReach }).severity).toBe("medium");
    expect(caseSeverity({ ...base, status: suspectedStatus, reach: possibleReach }).severity).toBe("medium");
    expect(caseSeverity({ ...base, status: suspectedStatus, reach: allowedReach }).severity).toBe("high");
  });
});
