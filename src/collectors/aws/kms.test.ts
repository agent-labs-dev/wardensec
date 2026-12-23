import {
  DescribeKeyCommand,
  GetKeyPolicyCommand,
  GetKeyRotationStatusCommand,
  KMSClient,
  ListAliasesCommand,
  ListGrantsCommand,
  ListKeysCommand,
  ListResourceTagsCommand,
} from "@aws-sdk/client-kms";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx, notFound, throttled } from "./__fixtures__/context.js";
import {
  AWS_KEY_ID,
  CUSTOMER_KEY_ID,
  keyArn,
  mockKmsEstate,
  offlineKmsClients,
  SIGNING_KEY_ID,
  signingKeyMetadata,
} from "./__fixtures__/kms.js";
import {
  collectKms,
  LIST_ALIASES_LIMIT,
  LIST_GRANTS_LIMIT,
  LIST_KEYS_LIMIT,
  LIST_TAGS_LIMIT,
  rotationReadable,
} from "./kms.js";
import { ApiCallBudget, type RawPage } from "./types.js";

const kms = mockClient(KMSClient);
const R = HOME_REGION;
const KEYED = keyedHasher();
const DEPS = { clients: offlineKmsClients(), keyed: KEYED };
const KEYED_DEPS = DEPS;
const refusedBy = (
  layer: "resource-based policy" | "service control policy" | "VPC endpoint policy",
  action: string,
) =>
  layer === "service control policy"
    ? accessDenied("AccessDeniedException", `with an explicit deny in a service control policy for ${action}`)
    : layer === "VPC endpoint policy"
      ? accessDenied("AccessDeniedException", `with an explicit deny in a VPC endpoint policy for ${action}`)
      : accessDenied("AccessDeniedException", `because no resource-based policy allows the ${action} action`);

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

function body<T>(pages: RawPage[], api: string, n = 0): T {
  return pages.filter((p) => p.source.api === api)[n]?.body as T;
}

const ALL_OK = { describe: "ok", policy: "ok", grants: "ok", tags: "ok", rotation: "ok" };
const ALL_UNREAD = { describe: "unread", policy: "unread", grants: "unread", tags: "unread", rotation: "unread" };

describe("kms collector", () => {
  beforeEach(() => kms.reset());
  afterEach(() => kms.reset());

  type MarkerPage = { Truncated: boolean; NextMarker?: string };
  const pages = {
    ListKeys: (page: MarkerPage) => kms.on(ListKeysCommand).resolves(page),
    ListAliases: (page: MarkerPage) => kms.on(ListAliasesCommand).resolves(page),
    ListGrants: (page: MarkerPage) => kms.on(ListGrantsCommand).resolves(page),
    ListResourceTags: (page: MarkerPage) => kms.on(ListResourceTagsCommand).resolves(page),
  };
  for (const [api, respond] of Object.entries(pages)) {
    it.each([
      { Truncated: true },
      { Truncated: true, NextMarker: "" },
      { Truncated: true, NextMarker: " " },
      { Truncated: false, NextMarker: "unexpected" },
      { Truncated: true, NextMarker: "repeated" },
    ])(`${api} leaves inconsistent pagination incomplete for %j`, async (page) => {
      mockKmsEstate(kms, R);
      respond(page);
      const { ctx, sink } = makeCtx({ region: R });
      const { receipt } = await collectKms(ctx, DEPS, sink);
      expect(receipt.status).not.toBe("OK");
      expect(receipt.next_token_exhausted).toBe(false);
      expect(receipt.errors).toContainEqual(
        expect.objectContaining({
          api: `kms:${api}`,
          code: page.NextMarker === "repeated" ? "RepeatedPageToken" : "InvalidPageToken",
        }),
      );
    });
  }

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectKms(ctx, DEPS, sink)).rejects.toThrow(/per region/);
  });

  it("lists keys and aliases, fans out per customer key, describes AWS-managed keys only, and drains every page", async () => {
    mockKmsEstate(kms, R);
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "kms",
      region: R,
      status: "OK",
      next_token_exhausted: true,
      errors: [],
      expected_actions_denied: [],
      // 2 ListKeys + 1 ListAliases + 3 DescribeKey + 2 GetKeyPolicy + 3 ListGrants + 2 ListResourceTags + 1 rotation
      api_calls: 14,
      pages: 14,
      // 3 keys + 3 aliases + 2 grants: per-key reads add no item of their own.
      items: 8,
    });
    expect(r.counts).toEqual({ keys: 3, keys_described: 3, aliases: 3, grants: 2, tags: 1 });
    expect(r.keys).toEqual([
      {
        key_id: CUSTOMER_KEY_ID,
        arn: keyArn(R, CUSTOMER_KEY_ID),
        key_manager: "CUSTOMER",
        key_usage: "ENCRYPT_DECRYPT",
        key_state: "Enabled",
        reads: ALL_OK,
      },
      {
        key_id: SIGNING_KEY_ID,
        arn: keyArn(R, SIGNING_KEY_ID),
        key_manager: "CUSTOMER",
        key_usage: "SIGN_VERIFY",
        key_state: "Enabled",
        reads: { ...ALL_OK, rotation: "not_applicable" },
      },
      {
        key_id: AWS_KEY_ID,
        arn: keyArn(R, AWS_KEY_ID),
        key_manager: "AWS",
        key_usage: "ENCRYPT_DECRYPT",
        key_state: "Enabled",
        reads: {
          describe: "ok",
          policy: "not_applicable",
          grants: "not_applicable",
          tags: "not_applicable",
          rotation: "not_applicable",
        },
      },
    ]);

    expect(apisOf(pages)).toEqual([
      "kms:ListKeys",
      "kms:ListKeys",
      "kms:ListAliases",
      "kms:DescribeKey",
      "kms:GetKeyPolicy",
      "kms:ListGrants",
      "kms:ListGrants",
      "kms:ListResourceTags",
      "kms:GetKeyRotationStatus",
      "kms:DescribeKey",
      "kms:GetKeyPolicy",
      "kms:ListGrants",
      "kms:ListResourceTags",
      "kms:DescribeKey",
    ]);
    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.collector).toBe("kms");
      expect(p.source.region).toBe(R);
      expect(p.source.account).toBe(ACCOUNT);
    }
    // Pages are numbered per API within the scope.
    expect(pages.filter((p) => p.source.api === "kms:DescribeKey").map((p) => p.source.page)).toEqual([1, 2, 3]);
    expect(pages.filter((p) => p.source.api === "kms:ListGrants").map((p) => p.source.page)).toEqual([1, 2, 3]);
    expect(pages[0]?.source.request).toEqual({ Limit: LIST_KEYS_LIMIT });
    expect(pages[2]?.source.request).toEqual({ Limit: LIST_ALIASES_LIMIT });
    expect(pages[3]?.source.request).toEqual({});
    expect(pages[5]?.source.request).toEqual({ Limit: LIST_GRANTS_LIMIT });
    expect(pages[7]?.source.request).toEqual({ Limit: LIST_TAGS_LIMIT });

    // Bodies carry the key they belong to, so the page join can merge them.
    expect(body<{ KeyMetadata: { KeyUsage: string } }>(pages, "kms:DescribeKey", 1).KeyMetadata.KeyUsage).toBe(
      "SIGN_VERIFY",
    );
    const policy = body<{ KeyId: string; Policy: string; PolicyName: string }>(pages, "kms:GetKeyPolicy");
    expect(policy).toMatchObject({ KeyId: CUSTOMER_KEY_ID, PolicyName: "default" });
    expect(JSON.parse(policy.Policy)).toMatchObject({ Statement: [{ Action: "kms:*" }] });
    expect(body<{ KeyId: string; Grants: unknown[] }>(pages, "kms:ListGrants", 1)).toMatchObject({
      KeyId: CUSTOMER_KEY_ID,
      Grants: [{ Name: "external" }],
    });
    expect(body<{ KeyId: string; Tags: unknown[] }>(pages, "kms:ListResourceTags")).toEqual({
      KeyId: CUSTOMER_KEY_ID,
      Tags: [{ TagKey: "purpose", TagValue: "trail" }],
      Truncated: false,
    });
    // The rotation response names the key by ARN; the page names it by the id every other page uses.
    expect(body<{ KeyId: string; KeyRotationEnabled: boolean }>(pages, "kms:GetKeyRotationStatus")).toMatchObject({
      KeyId: CUSTOMER_KEY_ID,
      KeyRotationEnabled: true,
    });

    expect(kms.commandCalls(ListKeysCommand).map((c) => c.args[0].input)).toEqual([
      { Limit: LIST_KEYS_LIMIT, Marker: undefined },
      { Limit: LIST_KEYS_LIMIT, Marker: "m2" },
    ]);
    expect(kms.commandCalls(GetKeyPolicyCommand).map((c) => c.args[0].input)).toEqual([
      { KeyId: CUSTOMER_KEY_ID, PolicyName: "default" },
      { KeyId: SIGNING_KEY_ID, PolicyName: "default" },
    ]);
    expect(kms.commandCalls(ListGrantsCommand).map((c) => c.args[0].input.KeyId)).toEqual([
      CUSTOMER_KEY_ID,
      CUSTOMER_KEY_ID,
      SIGNING_KEY_ID,
    ]);
    expect(kms.commandCalls(ListResourceTagsCommand).map((c) => c.args[0].input.KeyId)).toEqual([
      CUSTOMER_KEY_ID,
      SIGNING_KEY_ID,
    ]);
    expect(kms.commandCalls(GetKeyRotationStatusCommand).map((c) => c.args[0].input.KeyId)).toEqual([CUSTOMER_KEY_ID]);
    // One bucket per (account, region), on the default service rate.
    expect(ctx.limiters.snapshot()).toEqual({ [`kms/${ACCOUNT}/${R}`]: 5 });
  });

  it("a region without keys or aliases is OK with two empty pages", async () => {
    kms.on(ListKeysCommand).resolves({ Keys: [], Truncated: false });
    kms.on(ListAliasesCommand).resolves({ Aliases: [], Truncated: false });
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({ status: "OK", pages: 2, items: 0, api_calls: 2 });
    expect(r.keys).toEqual([]);
    expect(apisOf(pages)).toEqual(["kms:ListKeys", "kms:ListAliases"]);
  });

  it("an SCP's explicit deny on ListKeys is FAILED(AccessDenied) that names no action to widen", async () => {
    mockKmsEstate(kms, R);
    kms.on(ListKeysCommand).rejects(refusedBy("service control policy", "kms:ListKeys"));
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    // The scope is unread and the receipt says so; the fix is not a wider role, so the action is not asked for,
    // and the layer AWS named rides the error so the digest can say which policy to amend.
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      expected_actions_denied: [],
      errors: [{ api: "kms:ListKeys", code: "AccessDeniedException", count: 1, cause: "ScpDeny" }],
    });
    expect(pages).toHaveLength(0);
    expect(kms.commandCalls(ListAliasesCommand)).toHaveLength(0);
  });

  it("a VPC endpoint policy's deny on ListKeys is FAILED(AccessDenied) that names no action to widen", async () => {
    mockKmsEstate(kms, R);
    kms.on(ListKeysCommand).rejects(refusedBy("VPC endpoint policy", "kms:ListKeys"));
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    // The install's own network layer refused the read: no role change lifts it, so R-14 is not prescribed.
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      expected_actions_denied: [],
      errors: [{ api: "kms:ListKeys", code: "AccessDeniedException", count: 1, cause: "VpceDeny" }],
    });
    expect(r.receipt.declared ?? []).toEqual([]);
    expect(pages).toHaveLength(0);
  });

  it("FAILS with AccessDenied when ListKeys is denied and calls nothing else", async () => {
    mockKmsEstate(kms, R);
    kms.on(ListKeysCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      api_calls: 1,
      next_token_exhausted: false,
      expected_actions_denied: ["kms:ListKeys"],
      errors: [{ api: "kms:ListKeys", code: "AccessDeniedException", count: 1 }],
    });
    expect(r.keys).toEqual([]);
    expect(r.counts.keys).toBe(0);
    expect(pages).toHaveLength(0);
    expect(kms.commandCalls(ListAliasesCommand)).toHaveLength(0);
    expect(kms.commandCalls(DescribeKeyCommand)).toHaveLength(0);
  });

  it("a denied GetKeyPolicy on one key is PARTIAL(AccessDenied) with that key marked, no expected action; every other read still runs", async () => {
    mockKmsEstate(kms, R);
    kms.on(GetKeyPolicyCommand, { KeyId: SIGNING_KEY_ID }).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    // The other customer key answered the same read: this is that key's policy, not the role's allow set.
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      // A one-shot read has no pagination to leave undrained.
      next_token_exhausted: true,
      api_calls: 14,
      pages: 13,
      expected_actions_denied: [],
      errors: [{ api: "kms:GetKeyPolicy", code: "AccessDeniedException", count: 1 }],
    });
    expect(r.keys.map((k) => k.reads)).toEqual([
      ALL_OK,
      { describe: "ok", policy: "denied", grants: "ok", tags: "ok", rotation: "not_applicable" },
      expect.objectContaining({ describe: "ok" }),
    ]);
    expect(r.counts.keys_described).toBe(3);
    expect(pages.filter((p) => p.source.api === "kms:GetKeyPolicy")).toHaveLength(1);
    expect(kms.commandCalls(ListGrantsCommand).map((c) => c.args[0].input.KeyId)).toContain(SIGNING_KEY_ID);
  });

  // A denial AWS did not attribute to any layer reports as Warden's: PARTIAL(AccessDenied), no declared gap.
  it("a DescribeKey denial with no named layer stays PARTIAL(AccessDenied); the key's other reads not attempted", async () => {
    mockKmsEstate(kms, R);
    kms.on(DescribeKeyCommand, { KeyId: SIGNING_KEY_ID }).rejects(accessDenied("AccessDeniedException"));
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: [],
      errors: [{ api: "kms:DescribeKey", code: "AccessDeniedException", count: 1 }],
    });
    expect(r.receipt.declared).toBeUndefined();
    expect(r.keys[1]).toMatchObject({
      key_id: SIGNING_KEY_ID,
      key_manager: null,
      reads: { ...ALL_UNREAD, describe: "denied" },
    });
    expect(r.keys[0]?.reads).toEqual(ALL_OK);
    expect(r.keys[2]?.reads.describe).toBe("ok");
    expect(r.counts.keys_described).toBe(2);
    expect(kms.commandCalls(GetKeyPolicyCommand).map((c) => c.args[0].input.KeyId)).toEqual([CUSTOMER_KEY_ID]);
    expect(apisOf(pages).filter((a) => a === "kms:DescribeKey")).toHaveLength(2);
  });

  // What AWS says refused the read decides what it means. A key policy refusing everyone is the estate being
  // itself: the read drained, so the receipt is OK with a declared gap — a counted denominator, no action to
  // widen, no finding, and no PARTIAL to freeze the region's other findings. A missing identity permission is
  // Warden's own allow set falling short, and still names the action.
  it("a key policy refusing every asked key is a declared gap on an OK receipt, not a missing permission", async () => {
    mockKmsEstate(kms, R);
    kms.on(GetKeyPolicyCommand).rejects(refusedBy("resource-based policy", "kms:GetKeyPolicy"));
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      status: "OK",
      expected_actions_denied: [],
      next_token_exhausted: true,
      errors: [{ api: "kms:GetKeyPolicy", code: "AccessDeniedException", count: 2 }],
    });
    expect(r.receipt.reason).toBeUndefined();
    // The gap names the refused keys as the differ knows them: only those two are held, the third resolves.
    expect(r.receipt.declared).toEqual([
      {
        code: "KeyPolicyRefusedRead",
        subject: "keys",
        counted: 2,
        total: 3,
        members_hash: expect.stringMatching(/^[0-9a-f]{64}$/),
        members: [KEYED(CUSTOMER_KEY_ID), KEYED(SIGNING_KEY_ID)],
      },
    ]);
    expect(r.keys.map((k) => k.reads.policy)).toEqual(["denied", "denied", "not_applicable"]);
  });

  it("a key whose policy refuses DescribeKey is OK with that key a declared member; the fan-out reads every other key", async () => {
    mockKmsEstate(kms, R);
    kms
      .on(DescribeKeyCommand, { KeyId: SIGNING_KEY_ID })
      .rejects(refusedBy("resource-based policy", "kms:DescribeKey"));
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, KEYED_DEPS, sink);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      expected_actions_denied: [],
      errors: [{ api: "kms:DescribeKey", code: "AccessDeniedException", count: 1 }],
      declared: [
        {
          code: "KeyPolicyRefusedRead",
          subject: "keys",
          counted: 1,
          total: 3,
          members: [KEYED(SIGNING_KEY_ID)],
        },
      ],
    });
    expect(r.receipt.reason).toBeUndefined();
    // The refused key produces no DescribeKey page, so no kms.key record: unread, never absent.
    expect(r.keys[1]).toMatchObject({ key_id: SIGNING_KEY_ID, reads: { ...ALL_UNREAD, describe: "denied" } });
    expect(r.keys[0]?.reads).toEqual(ALL_OK);
    expect(r.keys[2]?.reads.describe).toBe("ok");
    expect(r.counts.keys_described).toBe(2);
    expect(apisOf(pages).filter((a) => a === "kms:DescribeKey")).toHaveLength(2);
  });

  it("an SCP refusing one key's reads is the same declared gap; members are keyed and sorted by key id", async () => {
    mockKmsEstate(kms, R);
    kms
      .on(GetKeyPolicyCommand, { KeyId: CUSTOMER_KEY_ID })
      .rejects(refusedBy("service control policy", "kms:GetKeyPolicy"));
    kms.on(ListGrantsCommand, { KeyId: SIGNING_KEY_ID }).rejects(refusedBy("resource-based policy", "kms:ListGrants"));
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, KEYED_DEPS, sink);
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true, expected_actions_denied: [] });
    expect(r.receipt.declared?.[0]).toMatchObject({
      counted: 2,
      total: 3,
      members: [CUSTOMER_KEY_ID, SIGNING_KEY_ID].sort().map((id) => KEYED(id)),
    });
  });

  it("a declared gap never masks a halt: a throttle after a refused key still leaves the scope PARTIAL and undrained", async () => {
    mockKmsEstate(kms, R);
    kms
      .on(GetKeyPolicyCommand, { KeyId: CUSTOMER_KEY_ID })
      .rejects(refusedBy("resource-based policy", "kms:GetKeyPolicy"));
    kms.on(DescribeKeyCommand, { KeyId: SIGNING_KEY_ID }).rejects(throttled());
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, KEYED_DEPS, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
      declared: [{ code: "KeyPolicyRefusedRead", counted: 1, total: 3, members: [KEYED(CUSTOMER_KEY_ID)] }],
    });
    expect(r.keys.map((k) => k.reads.describe)).toEqual(["ok", "failed", "unread"]);
  });

  it("an identity-policy denial still names the action, even on one key of many", async () => {
    mockKmsEstate(kms, R);
    kms
      .on(GetKeyPolicyCommand, { KeyId: SIGNING_KEY_ID })
      .rejects(
        accessDenied("AccessDeniedException", "because no identity-based policy allows the kms:GetKeyPolicy action"),
      );
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "AccessDenied" });
    expect(r.receipt.expected_actions_denied).toEqual(["kms:GetKeyPolicy"]);
    expect(r.receipt.declared).toBeUndefined();
  });

  it("a read every asked key denies is the role's: PARTIAL(AccessDenied) naming the action", async () => {
    mockKmsEstate(kms, R);
    kms.on(GetKeyPolicyCommand).rejects(accessDenied());
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["kms:GetKeyPolicy"],
      errors: [{ api: "kms:GetKeyPolicy", code: "AccessDeniedException", count: 2 }],
    });
    expect(r.keys.map((k) => k.reads.policy)).toEqual(["denied", "denied", "not_applicable"]);
    expect(r.counts).toMatchObject({ keys_described: 3, grants: 2, tags: 1 });
  });

  it("a denied ListAliases is PARTIAL(AccessDenied) and does not stop the key fan-out", async () => {
    mockKmsEstate(kms, R);
    kms.on(ListAliasesCommand).rejects(accessDenied());
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      expected_actions_denied: ["kms:ListAliases"],
    });
    expect(r.counts).toEqual({ keys: 3, keys_described: 3, aliases: 0, grants: 2, tags: 1 });
  });

  it("a key that vanished between ListKeys and DescribeKey is an error on an otherwise OK receipt", async () => {
    mockKmsEstate(kms, R);
    kms.on(DescribeKeyCommand, { KeyId: SIGNING_KEY_ID }).rejects(notFound("NotFoundException"));
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      errors: [{ api: "kms:DescribeKey", code: "NotFoundException", count: 1 }],
      expected_actions_denied: [],
    });
    expect(r.keys[1]?.reads).toEqual({ ...ALL_UNREAD, describe: "not_found" });
    expect(r.counts.keys_described).toBe(2);
  });

  it("a throttle that clears is retried with backoff and slows the bucket; a persistent one halts the fan-out", async () => {
    mockKmsEstate(kms, R);
    kms
      .on(DescribeKeyCommand, { KeyId: SIGNING_KEY_ID })
      .rejectsOnce(throttled())
      .resolves({ KeyMetadata: signingKeyMetadata(R) });
    const recovered = makeCtx({ region: R });
    const ok = await collectKms(recovered.ctx, DEPS, recovered.sink);
    expect(ok.receipt).toMatchObject({
      status: "OK",
      api_calls: 15,
      pages: 14,
      errors: [{ api: "kms:DescribeKey", code: "ThrottlingException", count: 1 }],
    });
    expect(recovered.clock.sleeps).toContain(100);
    expect(recovered.ctx.limiters.bucket(`kms/${ACCOUNT}/${R}`).currentRate).toBe(2.5);

    kms.reset();
    mockKmsEstate(kms, R);
    kms.on(DescribeKeyCommand, { KeyId: SIGNING_KEY_ID }).rejects(throttled());
    const { ctx, sink, clock } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
      errors: [{ api: "kms:DescribeKey", code: "ThrottlingException", count: 3 }],
      expected_actions_denied: [],
    });
    expect(r.keys.map((k) => k.reads)).toEqual([ALL_OK, { ...ALL_UNREAD, describe: "failed" }, ALL_UNREAD]);
    expect(r.counts.keys_described).toBe(1);
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    // Three throttles halve 5 rps three times: 5 → 2.5 → 1.25 → 0.625, the floor.
    expect(ctx.limiters.bucket(`kms/${ACCOUNT}/${R}`).currentRate).toBe(0.625);
    expect(kms.commandCalls(DescribeKeyCommand).map((c) => c.args[0].input.KeyId)).not.toContain(AWS_KEY_ID);
  });

  it("a throttled ListKeys page halts before the aliases and leaves the listed keys unread", async () => {
    mockKmsEstate(kms, R);
    kms.on(ListKeysCommand, { Marker: "m2" }).rejects(throttled());
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", pages: 1, api_calls: 4 });
    expect(r.counts).toEqual({ keys: 2, keys_described: 0, aliases: 0, grants: 0, tags: 0 });
    expect(r.keys.map((k) => k.reads)).toEqual([ALL_UNREAD, ALL_UNREAD]);
    expect(kms.commandCalls(ListAliasesCommand)).toHaveLength(0);
  });

  it("stops with BudgetExhausted when the account's call budget runs out, before or inside the fan-out", async () => {
    mockKmsEstate(kms, R);
    const before = makeCtx({ region: R, budget: { api_calls: new ApiCallBudget(3) } });
    const cut = await collectKms(before.ctx, DEPS, before.sink);
    expect(cut.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "BudgetExhausted",
      api_calls: 3,
      next_token_exhausted: false,
    });
    expect(cut.counts).toEqual({ keys: 3, keys_described: 0, aliases: 3, grants: 0, tags: 0 });
    expect(cut.keys.map((k) => k.reads)).toEqual([ALL_UNREAD, ALL_UNREAD, ALL_UNREAD]);

    kms.reset();
    mockKmsEstate(kms, R);
    const inside = makeCtx({ region: R, budget: { api_calls: new ApiCallBudget(5) } });
    const r = await collectKms(inside.ctx, DEPS, inside.sink);
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted", api_calls: 5, pages: 5 });
    expect(r.counts).toEqual({ keys: 3, keys_described: 1, aliases: 3, grants: 0, tags: 0 });
    expect(r.keys.map((k) => k.reads)).toEqual([
      { describe: "ok", policy: "ok", grants: "failed", tags: "unread", rotation: "unread" },
      ALL_UNREAD,
      ALL_UNREAD,
    ]);
  });

  it("a persistent server error on one key's grants is PARTIAL(PaginationIncomplete); the fan-out continues", async () => {
    mockKmsEstate(kms, R);
    const e = new Error("try later");
    e.name = "InternalFailure";
    Object.assign(e, { $metadata: { httpStatusCode: 500 }, $fault: "server" });
    kms.on(ListGrantsCommand, { KeyId: CUSTOMER_KEY_ID, Marker: "g2" }).rejects(e);
    const { ctx, sink } = makeCtx({ region: R });
    const r = await collectKms(ctx, DEPS, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "ReadFailed",
      next_token_exhausted: false,
      errors: [{ api: "kms:ListGrants", code: "InternalFailure", count: 3 }],
    });
    expect(r.keys[0]?.reads).toEqual({ ...ALL_OK, grants: "failed" });
    expect(r.keys[1]?.reads).toEqual({ ...ALL_OK, rotation: "not_applicable" });
    expect(r.counts.grants).toBe(1);
  });
});

describe("rotationReadable", () => {
  it("is true only for customer symmetric keys with KMS-generated material outside a custom key store", () => {
    const base = { KeyManager: "CUSTOMER", KeySpec: "SYMMETRIC_DEFAULT", Origin: "AWS_KMS" };
    expect(rotationReadable(base)).toBe(true);
    expect(rotationReadable({ ...base, KeyManager: "AWS" })).toBe(false);
    expect(rotationReadable({ ...base, KeySpec: "ECC_SECG_P256K1" })).toBe(false);
    expect(rotationReadable({ ...base, KeySpec: "HMAC_256" })).toBe(false);
    expect(rotationReadable({ ...base, Origin: "EXTERNAL" })).toBe(false);
    expect(rotationReadable({ ...base, CustomKeyStoreId: "cks-1234567890abcdef0" })).toBe(false);
    expect(rotationReadable({})).toBe(false);
  });
});
