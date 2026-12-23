import { describe, expect, it } from "vitest";
import { nodeIdOf } from "../graph/types.js";
import type { AssetClass, EvidenceRecord, JsonValue } from "../model/index.js";
import { eidFor, sha256Hex } from "../model/index.js";
import { ACCOUNT, ahashOf, NOW, nextHandle, REGION, RUN_ID } from "../rules/__fixtures__/estate.js";
import { EC2_TRUST, READ_ONLY_DOC, roleRecord, WILDCARD_ADMIN_DOC } from "../rules/__fixtures__/V-010.js";
import { graphJewelsOf, JEWELS_MAX } from "./jewels.js";

// The crown jewels a run hands the attack graph, from what the estate already marks: the install's own state bucket and
// the key that seals it, signing keys and audit logs by code, buckets the signed policy classes, and the keys that
// guard a jewel store. Tags never make one (the class does).

const keyed = (v: string): string => sha256Hex(v).slice(0, 32);
const STATE = "wardensec-state-123456789012-ab12cd34ef56";
const KEY_ARN = (id: string): string => `arn:aws:kms:${REGION}:${ACCOUNT}:key/${id}`;

function record(
  kind: string,
  id: string,
  material: Record<string, JsonValue>,
  asset_class: AssetClass = "none",
): EvidenceRecord {
  return {
    eid: eidFor(kind as never, ACCOUNT, REGION, id),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${id}`),
    kind,
    source: {
      api: "test:Read",
      account: ACCOUNT,
      region: REGION,
      page: 1,
      response_sha256: sha256Hex(`p|${id}`),
      request: {},
    },
    resource: { type: "Test::Resource", stable_id_h: keyed(id), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class,
    collector_run_id: RUN_ID,
  } as EvidenceRecord;
}

const bucket = (name: string, class_: AssetClass = "none", key?: string) =>
  record(
    "s3.bucket",
    name,
    key === undefined
      ? {}
      : {
          Encryption: {
            Rules: [{ ApplyServerSideEncryptionByDefault: { SSEAlgorithm: "aws:kms", KMSMasterKeyID_h: keyed(key) } }],
          },
        },
    class_,
  );
const kmsKey = (id: string, usage = "ENCRYPT_DECRYPT", class_: AssetClass = "none") =>
  record("kms.key", id, { Arn_h: keyed(KEY_ARN(id)), KeyUsage: usage }, class_);

function jewels(evidence: EvidenceRecord[], over: { stateBucket?: string } = {}) {
  return graphJewelsOf({ evidence, keyed, stateBucket: over.stateBucket ?? STATE });
}
const resource = (r: EvidenceRecord) => nodeIdOf("resource", r.resource.stable_id_h);

describe("the jewels of a run", () => {
  it("are none for an estate that marks none", () => {
    expect(
      jewels([bucket("plain"), kmsKey("k1"), roleRecord("reader", { trust: EC2_TRUST, inline: [READ_ONLY_DOC] })]),
    ).toEqual([]);
  });

  it("include the install's own state bucket as a self jewel, and the key that seals it", () => {
    const state = bucket(STATE, "none", "state-key");
    const sealing = kmsKey("state-key");
    const out = jewels([state, sealing, bucket("other"), kmsKey("other-key")]);
    expect(out).toEqual(
      [
        { node: resource(state), type: "s3_bucket", basis: "self", asset_class: "audit_log" },
        { node: resource(sealing), type: "kms_key", basis: "self", asset_class: "audit_log" },
      ].sort((a, b) => (a.node < b.node ? -1 : 1)),
    );
  });

  it("include signing keys and audit-log buckets by code, and the buckets the signed policy classes as data", () => {
    const signing = kmsKey("sign", "SIGN_VERIFY", "signing_key");
    const trail = bucket("trail", "audit_log");
    const customers = bucket("customers", "sensitive_origin");
    const db = bucket("db-dumps", "prod_db");
    const out = jewels([signing, trail, customers, db, bucket("scratch")]);
    expect(out).toEqual([
      { node: resource(signing), type: "kms_key", basis: "code_default", asset_class: "signing_key" },
      { node: resource(trail), type: "s3_bucket", basis: "code_default", asset_class: "audit_log" },
      ...[customers, db]
        .map((r) => ({
          node: resource(r),
          type: "s3_bucket" as const,
          basis: "keeper" as const,
          asset_class: r.asset_class,
        }))
        .sort((a, b) => (a.node < b.node ? -1 : 1)),
    ]);
  });

  it("include the key that encrypts a jewel store, with the store's class", () => {
    const customers = bucket("customers", "sensitive_origin", "data-key");
    const sealing = kmsKey("data-key");
    const out = jewels([customers, sealing]);
    expect(out).toContainEqual({
      node: resource(sealing),
      type: "kms_key",
      basis: "keeper",
      asset_class: "sensitive_origin",
    });
    expect(out).toHaveLength(2);
  });

  it("leave out principals, even administrators: their power is counted as the power a workload holds", () => {
    const admin = roleRecord("deploy", { trust: EC2_TRUST, inline: [WILDCARD_ADMIN_DOC] });
    expect(jewels([admin])).toEqual([]);
  });

  it("name a jewel once, under the strongest basis, and in a fixed order", () => {
    const state = bucket(STATE, "sensitive_origin");
    const signing = kmsKey("sign", "SIGN_VERIFY", "signing_key");
    const customers = bucket("customers", "sensitive_origin");
    const out = jewels([customers, signing, state]);
    expect(out.map((j) => j.basis)).toEqual(["self", "code_default", "keeper"]);
    expect(out[0]?.node).toBe(resource(state));
    expect(jewels([state, signing, customers])).toEqual(out);
  });

  it("are bounded, the weaker bases giving way", () => {
    const many = Array.from({ length: JEWELS_MAX + 10 }, (_, i) => bucket(`data-${i}`, "sensitive_origin"));
    const state = bucket(STATE);
    const out = jewels([...many, state]);
    expect(out).toHaveLength(JEWELS_MAX);
    expect(out[0]?.basis).toBe("self");
  });

  it("find the state bucket only by the exact name the install was configured with", () => {
    expect(jewels([bucket(`${STATE}-x`)])).toEqual([]);
    expect(jewels([bucket(STATE)], { stateBucket: "other" })).toEqual([]);
  });
});
