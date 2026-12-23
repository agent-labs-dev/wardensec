import { describe, expect, it } from "vitest";
import { AssetClassRule } from "../model/index.js";
import { AssetClassifier, deriveAssetClass, globToRegExp } from "./assets.js";

describe("deriveAssetClass", () => {
  it("derives the asset classes: SIGN_VERIFY keys, trails, secret stores, principals", () => {
    expect(deriveAssetClass({ kind: "kms.key", keyUsage: "SIGN_VERIFY" })).toBe("signing_key");
    expect(deriveAssetClass({ kind: "kms.key", keyUsage: "ENCRYPT_DECRYPT" })).toBe("none");
    expect(deriveAssetClass({ kind: "cloudtrail.trail" })).toBe("audit_log");
    expect(deriveAssetClass({ kind: "cloudtrail.trail_bucket" })).toBe("audit_log");
    expect(deriveAssetClass({ kind: "sm.resource_policy" })).toBe("secret_store");
    expect(deriveAssetClass({ kind: "ssm.parameter" })).toBe("secret_store");
    expect(deriveAssetClass({ kind: "iam.user" })).toBe("identity");
    expect(deriveAssetClass({ kind: "iam.role" })).toBe("identity");
  });

  it("leaves everything else none: prod_db, registry and sensitive_origin come only from the overlay", () => {
    expect(deriveAssetClass({ kind: "rds.instance" })).toBe("none");
    expect(deriveAssetClass({ kind: "ec2.instance" })).toBe("none");
    expect(deriveAssetClass({ kind: "s3.bucket" })).toBe("none");
  });
});

describe("AssetClassifier overlay", () => {
  const rules = [
    { match: { arn_pattern: "arn:aws:rds:us-west-2:123456789012:db:prod-*" }, class: "prod_db" },
    { match: { tag: "data=customer" }, class: "sensitive_origin" },
    { match: { tag: "registry=" }, class: "registry" },
    { match: { arn_pattern: "arn:aws:kms:us-east-1:*:key/*", tag: "purpose=hsm" }, class: "signing_key" },
  ].map((r) => AssetClassRule.parse(r));
  const c = new AssetClassifier(rules);

  it("overlays by ARN pattern, tag key=value, tag key alone, and both together", () => {
    expect(c.classify({ kind: "rds.instance", arn: "arn:aws:rds:us-west-2:123456789012:db:prod-main" })).toBe(
      "prod_db",
    );
    expect(c.classify({ kind: "rds.instance", arn: "arn:aws:rds:us-west-2:123456789012:db:staging" })).toBe("none");
    expect(c.classify({ kind: "s3.bucket", tags: [{ key: "data", value: "customer" }] })).toBe("sensitive_origin");
    expect(c.classify({ kind: "s3.bucket", tags: [{ key: "data", value: "public" }] })).toBe("none");
    expect(c.classify({ kind: "s3.bucket", tags: [{ key: "registry", value: "anything" }] })).toBe("registry");
    expect(
      c.classify({
        kind: "kms.key",
        arn: "arn:aws:kms:us-east-1:123456789012:key/abc",
        tags: [{ key: "purpose", value: "hsm" }],
        keyUsage: "ENCRYPT_DECRYPT",
      }),
    ).toBe("signing_key");
    // Both conditions must hold.
    expect(
      c.classify({ kind: "kms.key", arn: "arn:aws:kms:us-east-1:123456789012:key/abc", keyUsage: "ENCRYPT_DECRYPT" }),
    ).toBe("none");
  });

  it("the overlay names and raises; a structural class is a floor no tag rule can lower", () => {
    const override = new AssetClassifier([
      AssetClassRule.parse({ match: { tag: "role=identity" }, class: "identity" }),
      AssetClassRule.parse({ match: { tag: "role=audit" }, class: "audit_log" }),
    ]);
    // Tags are writable by whoever can tag the trail: the audit_log floor holds.
    expect(override.classify({ kind: "cloudtrail.trail", tags: [{ key: "role", value: "identity" }] })).toBe(
      "audit_log",
    );
    expect(
      override.classify({ kind: "kms.key", keyUsage: "SIGN_VERIFY", tags: [{ key: "role", value: "identity" }] }),
    ).toBe("signing_key");
    expect(override.classify({ kind: "ssm.parameter", tags: [{ key: "role", value: "identity" }] })).toBe(
      "secret_store",
    );
    // Derived identity/none yield to the overlay in both directions.
    expect(override.classify({ kind: "iam.role", tags: [{ key: "role", value: "audit" }] })).toBe("audit_log");
    expect(override.classify({ kind: "s3.bucket", tags: [{ key: "role", value: "identity" }] })).toBe("identity");
    expect(override.classify({ kind: "cloudtrail.trail" })).toBe("audit_log");
    expect(new AssetClassifier().classify({ kind: "iam.access_key" })).toBe("identity");
  });

  it("glob escapes regex metacharacters", () => {
    expect(globToRegExp("a.b*").test("a.bxyz")).toBe(true);
    expect(globToRegExp("a.b*").test("aXbxyz")).toBe(false);
    expect(globToRegExp("k?y").test("key")).toBe(true);
  });
});
