import { DescribeKeyCommand, KMSClient } from "@aws-sdk/client-kms";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx } from "../../collectors/aws/__fixtures__/context.js";
import {
  APP_ROLE_ARN,
  AWS_KEY_ID,
  CUSTOMER_KEY_ID,
  GRANT_ID_A,
  GRANT_ID_B,
  keyArn,
  mockKmsEstate,
  offlineKmsClients,
  SIGNING_KEY_ID,
} from "../../collectors/aws/__fixtures__/kms.js";
import { collectKms } from "../../collectors/aws/kms.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { type EvidenceRecord, EvidenceRecord as EvidenceRecordSchema, type EvidenceSource } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { AssetClassifier } from "../../normalise/assets.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import type { KindItem } from "../pages.js";
import { awsTags, isKmsApi, KmsJoin } from "./kms.js";

const SHA = "a".repeat(64);
const AT = "2026-09-08T06:00:00.000Z";
const R = HOME_REGION;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;

function page(api: string, body: RawPage["body"], region: EvidenceSource["region"] = R): RawPage {
  return {
    collector: "kms",
    source: { api, account: ACCOUNT, region, page: 1, response_sha256: SHA, request: {} },
    observed_at: AT,
    items: 1,
    body,
  };
}

describe("KmsJoin", () => {
  it("merges policy, rotation and tags onto the described key; grants and aliases leave at once", () => {
    const join = new KmsJoin();
    expect(
      join.absorb(
        page("kms:ListKeys", {
          Keys: [
            { KeyId: CUSTOMER_KEY_ID, KeyArn: keyArn(R, CUSTOMER_KEY_ID) },
            { KeyId: SIGNING_KEY_ID, KeyArn: keyArn(R, SIGNING_KEY_ID) },
          ],
        }),
      ),
    ).toEqual([]);
    expect(
      join.absorb(
        page("kms:DescribeKey", {
          KeyMetadata: { KeyId: CUSTOMER_KEY_ID, Arn: keyArn(R, CUSTOMER_KEY_ID), KeyUsage: "ENCRYPT_DECRYPT" },
        }),
      ),
    ).toEqual([]);
    join.absorb(page("kms:GetKeyPolicy", { KeyId: CUSTOMER_KEY_ID, Policy: "{}", PolicyName: "default" }));
    join.absorb(page("kms:GetKeyRotationStatus", { KeyId: CUSTOMER_KEY_ID, KeyRotationEnabled: false }));
    join.absorb(
      page("kms:ListResourceTags", {
        KeyId: CUSTOMER_KEY_ID,
        Tags: [{ TagKey: "purpose", TagValue: "trail" }],
        Truncated: true,
        NextMarker: "t2",
      }),
    );
    join.absorb(page("kms:ListResourceTags", { KeyId: CUSTOMER_KEY_ID, Tags: [{ TagKey: "owner" }] }));
    const grants = join.absorb(
      page("kms:ListGrants", {
        KeyId: CUSTOMER_KEY_ID,
        Grants: [{ GrantId: GRANT_ID_A, KeyId: keyArn(R, CUSTOMER_KEY_ID), GranteePrincipal: APP_ROLE_ARN }],
      }),
    );
    expect(grants).toEqual([
      expect.objectContaining({
        kind: "kms.grant",
        raw: { GrantId: GRANT_ID_A, KeyId: CUSTOMER_KEY_ID, GranteePrincipal: APP_ROLE_ARN },
      }),
    ]);
    expect(
      join.absorb(page("kms:ListAliases", { Aliases: [{ AliasName: "alias/a", TargetKeyId: CUSTOMER_KEY_ID }] })),
    ).toEqual([
      expect.objectContaining({ kind: "kms.alias", raw: { AliasName: "alias/a", TargetKeyId: CUSTOMER_KEY_ID } }),
    ]);
    expect(join.absorb(page("kms:ListRetirableGrants", { Grants: [] }))).toEqual([]);
    expect(join.unmapped).toEqual({ "kms:ListRetirableGrants": 1 });
    // The signing key was listed but never described.
    expect(join.undescribed).toBe(1);
    expect(join.unjoined).toEqual({ "kms.key": 1 });

    const joined = join.finish();
    expect(joined).toEqual([
      expect.objectContaining({
        kind: "kms.key",
        raw: {
          KeyId: CUSTOMER_KEY_ID,
          Arn: keyArn(R, CUSTOMER_KEY_ID),
          KeyUsage: "ENCRYPT_DECRYPT",
          Policy: "{}",
          RotationEnabled: false,
          Tags: [{ Key: "purpose", Value: "trail" }, { Key: "owner" }],
        },
      }),
    ]);
    expect(joined[0]?.source.api).toBe("kms:DescribeKey");
    // A second finish is empty: the joined items left exactly once.
    expect(join.finish()).toEqual([]);
    expect(join.undescribed).toBe(0);
  });

  it("a described key without policy, rotation or tags pages leaves with the metadata alone", () => {
    const join = new KmsJoin();
    join.absorb(page("kms:DescribeKey", { KeyMetadata: { KeyId: AWS_KEY_ID, KeyManager: "AWS" } }));
    expect(join.finish()).toEqual([
      expect.objectContaining({ kind: "kms.key", raw: { KeyId: AWS_KEY_ID, KeyManager: "AWS" } }),
    ]);
  });

  it("ignores pages without a body or a key id and grants without a page key", () => {
    const join = new KmsJoin();
    expect(join.absorb(page("kms:DescribeKey", null))).toEqual([]);
    expect(join.absorb(page("kms:DescribeKey", { KeyMetadata: { Arn: "x" } }))).toEqual([]);
    expect(join.absorb(page("kms:GetKeyPolicy", { Policy: "{}" }))).toEqual([]);
    expect(join.absorb(page("kms:ListGrants", { Grants: [{ GrantId: GRANT_ID_B, KeyId: "k" }] }))).toEqual([
      expect.objectContaining({ kind: "kms.grant", raw: { GrantId: GRANT_ID_B, KeyId: "k" } }),
    ]);
    expect(join.finish()).toEqual([]);
  });

  it("helpers: kms api prefix; TagKey/TagValue → Key/Value, malformed entries dropped", () => {
    expect(isKmsApi("kms:ListKeys")).toBe(true);
    expect(isKmsApi("iam:ListUsers")).toBe(false);
    expect(awsTags([{ TagKey: "a", TagValue: "1" }, { TagKey: "b" }, { TagValue: "orphan" }, { TagKey: "" }])).toEqual([
      { Key: "a", Value: "1" },
      { Key: "b" },
    ]);
  });
});

// The collector's pages through the join and the normaliser: the kind specs get the material they name.
describe("kms pages → evidence", () => {
  const kms = mockClient(KMSClient);
  beforeEach(() => kms.reset());
  afterEach(() => kms.reset());

  const keyed = keyedHasher();
  function nctx(item: KindItem): NormaliseContext {
    return {
      run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
      account: item.source.account,
      region: item.source.region,
      observed_at: item.observed_at,
      source: {
        api: item.source.api,
        page: item.source.page,
        response_sha256: item.source.response_sha256,
        request: item.source.request,
      },
      keyed,
      handles: new HandleTable({ rng: seededRng(7) }),
      assets: new AssetClassifier(),
    };
  }

  it("normalises keys, grants and aliases to the kind specs with join-able hashes and no raw identifier", async () => {
    mockKmsEstate(kms, R);
    const { ctx, sink, pages } = makeCtx({ region: R });
    const r = await collectKms(ctx, { clients: offlineKmsClients(), keyed }, sink);
    expect(r.receipt.status).toBe("OK");
    const join = new KmsJoin();
    const items = pages.flatMap((p) => join.absorb(p));
    expect(join.undescribed).toBe(0);
    items.push(...join.finish());
    expect(items.map((i) => i.kind)).toEqual([
      "kms.alias",
      "kms.alias",
      "kms.alias",
      "kms.grant",
      "kms.grant",
      "kms.key",
      "kms.key",
      "kms.key",
    ]);
    const records: EvidenceRecord[] = [];
    for (const item of items) {
      const out = normaliseEvidence(item.kind, item.raw, nctx(item));
      expect(out.ok).toBe(true);
      if (out.ok) {
        expect(EvidenceRecordSchema.parse(out.record)).toEqual(out.record);
        records.push(out.record);
      }
    }
    const byId = (h: string): EvidenceRecord | undefined => records.find((x) => x.resource.stable_id_h === h);
    const customer = byId(keyed(CUSTOMER_KEY_ID));
    const signing = byId(keyed(SIGNING_KEY_ID));
    const aws = byId(keyed(AWS_KEY_ID));
    expect(customer?.kind).toBe("kms.key");
    expect(customer?.asset_class).toBe("none");
    expect(customer?.material).toMatchObject({
      Arn_h: keyed(keyArn(R, CUSTOMER_KEY_ID)),
      KeyUsage: "ENCRYPT_DECRYPT",
      KeySpec: "SYMMETRIC_DEFAULT",
      KeyState: "Enabled",
      Enabled: true,
      KeyManager: "CUSTOMER",
      Origin: "AWS_KMS",
      MultiRegion: false,
      CreationDate: "2025-03-01T00:00:00.000Z",
      RotationEnabled: true,
      AWSAccountId: ACCOUNT,
      Policy: { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: ["kms:*"] }] },
    });
    expect(customer?.untrusted["material.Tags[0].Key"]).toMatch(/^STR#/);
    expect(customer?.untrusted["material.Tags[0].Value"]).toMatch(/^STR#/);
    expect(customer?.untrusted["material.Description"]).toMatch(/^STR#/);
    expect(customer?.untrusted["material.Policy.Statement[0].Sid"]).toMatch(/^STR#/);

    expect(signing?.asset_class).toBe("signing_key");
    expect(signing?.material).toMatchObject({ KeyUsage: "SIGN_VERIFY", KeySpec: "ECC_SECG_P256K1" });
    expect(signing?.material.RotationEnabled).toBeUndefined();
    expect(signing?.untrusted["material.Tags[0].Key"]).toBeUndefined();

    expect(aws?.material).toMatchObject({ KeyManager: "AWS", Enabled: true });
    expect(aws?.material.Policy).toBeUndefined();
    expect(aws?.material.RotationEnabled).toBeUndefined();

    const grants = records.filter((x) => x.kind === "kms.grant");
    expect(grants).toHaveLength(2);
    for (const g of grants) {
      // The grant hashes the key id the key record is keyed on: a rule can join grant → key.
      expect(g.material.KeyId_h).toBe(customer?.resource.stable_id_h);
      expect(g.material.GranteePrincipal_h).toMatch(HEX32);
      expect(g.material.IssuingAccount_h).toMatch(HEX32);
      expect(g.material.Operations).toEqual(["Decrypt", "GenerateDataKey"]);
      expect(
        (g.material.Constraints as { EncryptionContextSubset_sha256: string }).EncryptionContextSubset_sha256,
      ).toMatch(HEX64);
      expect(g.untrusted["material.Name"]).toMatch(/^STR#/);
    }
    expect(grants.map((g) => g.material.GranteePrincipal_h)).toContain(keyed(APP_ROLE_ARN));

    const aliases = records.filter((x) => x.kind === "kms.alias");
    expect(aliases).toHaveLength(3);
    const trail = aliases.find((a) => a.material.TargetKeyId_h === keyed(CUSTOMER_KEY_ID));
    expect(trail?.untrusted["material.AliasName"]).toMatch(/^STR#/);
    expect(trail?.material.CreationDate).toBe("2025-03-01T00:00:00.000Z");
    expect(aliases.filter((a) => a.material.TargetKeyId_h === undefined)).toHaveLength(1);

    // Nothing that names a key, a principal or a policy statement survives in the clear.
    const serialised = JSON.stringify(records);
    for (const secret of [
      CUSTOMER_KEY_ID,
      SIGNING_KEY_ID,
      AWS_KEY_ID,
      "example-app",
      "Enable IAM User Permissions",
      "alias/trail-logs",
    ]) {
      expect(serialised).not.toContain(secret);
    }
    expect(new Set(records.map((x) => x.eid)).size).toBe(records.length);
  });

  // The declared gap and the differ meet on `stable_id_h`: the member the collector keys is the id the normaliser
  // keys for the same key's record, so a refused key is held and every other key resolves.
  it("a refused key's declared member is the stable_id_h its own record carried when it was readable", async () => {
    mockKmsEstate(kms, R);
    const readable = makeCtx({ region: R });
    await collectKms(readable.ctx, { clients: offlineKmsClients(), keyed }, readable.sink);
    const join = new KmsJoin();
    const items = readable.pages.flatMap((p) => join.absorb(p));
    items.push(...join.finish());
    const signing = items
      .map((item) => normaliseEvidence(item.kind, item.raw, nctx(item)))
      .flatMap((out) => (out.ok && out.record.kind === "kms.key" ? [out.record] : []))
      .find((r) => r.material.KeyUsage === "SIGN_VERIFY");
    expect(signing).toBeDefined();

    kms
      .on(DescribeKeyCommand, { KeyId: SIGNING_KEY_ID })
      .rejects(
        accessDenied("AccessDeniedException", "because no resource-based policy allows the kms:DescribeKey action"),
      );
    const refused = makeCtx({ region: R });
    const r = await collectKms(refused.ctx, { clients: offlineKmsClients(), keyed }, refused.sink);
    expect(r.receipt.status).toBe("OK");
    expect(r.receipt.declared?.[0]?.members).toEqual([signing?.resource.stable_id_h]);
  });
});
