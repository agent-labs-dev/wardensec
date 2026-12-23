import { describe, expect, it } from "vitest";
import { HMAC_KEY_B64 } from "../model/__fixtures__/samples.js";
import { Fingerprint, type LoadedConfig, PolicyFile, SecretMissingError, WardenConfig } from "../model/index.js";
import { PUBLISHED_CERT } from "./__fixtures__/certificate.js";
import type { Detector } from "./detectors.js";
import { Keyring, keyedHash } from "./hmac.js";
import { FieldPolicy, FieldPolicyError, MAX_SCAN_CHARS } from "./policy.js";

const KEY = Buffer.alloc(32, 7);
const ring = new Keyring(KEY);

// Synthetic, never live.
const PLANTED = {
  AWS_ACCESS_KEY_ID: "AKIAIOSFODNN7EXAMPLE",
  AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  DATABASE_URL: "postgres://app:s3cr3t@db.internal:5432/app",
};

function loaded(policyYaml: Record<string, unknown> = {}, withSecrets = true): LoadedConfig {
  const config = WardenConfig.parse({
    state: { bucket: "wardensec-state-123456789012-abcdefgh" },
    admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
  });
  const base: LoadedConfig = {
    config,
    policy: PolicyFile.parse(policyYaml),
    allowlists: {
      deployer_principals: [],
      known_external_accounts: [],
      intentionally_public_buckets: [],
      weak_imds_asgs: [],
      image_registries: [],
      dormant_by_design: [],
      cluster_admins: [],
      cdn_provider: "none",
    },
    suppressions: [],
    invalid_suppressions: [],
    hashes: { config_hash: "a".repeat(64), suppressions_hash: "b".repeat(64), allowlists_hash: "c".repeat(64) },
    warnings: [],
  };
  return withSecrets ? { ...base, secrets: { fingerprint_hmac_key: HMAC_KEY_B64 } } : base;
}

describe("FieldPolicy.scan", () => {
  const policy = new FieldPolicy({ keyring: ring });

  it("reduces a planted credential to {detector, hmac} and keeps every raw byte out of the result", () => {
    const fp = policy.scan("material.containers[0].env[0].value", PLANTED.AWS_ACCESS_KEY_ID, "AWS_ACCESS_KEY_ID");
    expect(fp).toEqual({ detector: "aws_access_key_id", hmac: keyedHash(KEY, PLANTED.AWS_ACCESS_KEY_ID) });
    expect(Fingerprint.safeParse(fp).success).toBe(true);
    expect(JSON.stringify(fp)).not.toContain(PLANTED.AWS_ACCESS_KEY_ID);
    expect(JSON.stringify(fp)).not.toContain("AKIA");
  });

  it("yields exactly one fingerprint per planted value across a mixed field set, none for benign values", () => {
    const out = policy.scanAll([
      { field: "material.env[0].value", value: PLANTED.AWS_ACCESS_KEY_ID, hint: "AWS_ACCESS_KEY_ID" },
      { field: "material.env[1].value", value: PLANTED.AWS_SECRET_ACCESS_KEY, hint: "AWS_SECRET_ACCESS_KEY" },
      { field: "material.env[2].value", value: PLANTED.DATABASE_URL, hint: "DATABASE_URL" },
      { field: "material.env[3].value", value: "info", hint: "LOG_LEVEL" },
      { field: "material.env[4].value", value: "8080", hint: "PORT" },
      { field: "material.env[5].value", value: 42, hint: "REPLICAS" },
      { field: "material.env[6].value", value: "", hint: "EMPTY" },
    ]);
    expect(Object.keys(out)).toEqual(["material.env[0].value", "material.env[1].value", "material.env[2].value"]);
    expect(out["material.env[0].value"]?.detector).toBe("aws_access_key_id");
    expect(out["material.env[1].value"]?.detector).toBe("aws_secret_key");
    expect(out["material.env[2].value"]?.detector).toBe("url_userinfo");
    const serialised = JSON.stringify(out);
    for (const raw of Object.values(PLANTED)) expect(serialised).not.toContain(raw);
    expect(serialised).not.toContain("s3cr3t");
  });

  it("hashes the whole value for content-shaped detectors and the token for identifier-shaped ones", () => {
    const url = policy.scan("material.f", `prefix ${PLANTED.DATABASE_URL}`, undefined);
    expect(url?.hmac).toBe(keyedHash(KEY, `prefix ${PLANTED.DATABASE_URL}`));
    const key = policy.scan("material.f", `export K=${PLANTED.AWS_ACCESS_KEY_ID}`, undefined);
    expect(key?.hmac).toBe(keyedHash(KEY, PLANTED.AWS_ACCESS_KEY_ID));
  });

  it("is stable across instances sharing a key and differs across keys", () => {
    const other = new FieldPolicy({ keyring: new Keyring(Buffer.alloc(32, 9)) });
    const a = policy.scan("material.f", PLANTED.AWS_ACCESS_KEY_ID);
    expect(new FieldPolicy({ keyring: new Keyring(KEY) }).scan("material.f", PLANTED.AWS_ACCESS_KEY_ID)).toEqual(a);
    expect(other.scan("material.f", PLANTED.AWS_ACCESS_KEY_ID)?.hmac).not.toBe(a?.hmac);
  });

  it("scans at most MAX_SCAN_CHARS of a value", () => {
    const big = `${"x".repeat(MAX_SCAN_CHARS)}${PLANTED.AWS_ACCESS_KEY_ID}`;
    expect(policy.scan("material.f", big)).toBeUndefined();
    expect(policy.scan("material.f", `${PLANTED.AWS_ACCESS_KEY_ID} ${"x".repeat(MAX_SCAN_CHARS)}`)).toBeDefined();
  });

  it("enables crypto detectors only with the crypto pack", () => {
    const hex = "ab".repeat(32);
    expect(policy.scan("material.f", hex)).toBeUndefined();
    const crypto = new FieldPolicy({ keyring: ring, packs: ["core", "crypto"] });
    expect(crypto.scan("material.f", hex)?.detector).toBe("hex64");
  });

  it("wraps a detector exception as FieldPolicyError naming the field and never returns a value", () => {
    const broken: Detector = {
      id: "email",
      pack: "core",
      kind: "credential",
      hashScope: "match",
      match: () => {
        throw new RangeError("boom");
      },
    };
    const p = new FieldPolicy({ keyring: ring, detectors: [broken] });
    let err: unknown;
    try {
      p.scan("material.data[0]", "value");
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(FieldPolicyError);
    expect((err as FieldPolicyError).field).toBe("material.data[0]");
    expect((err as FieldPolicyError).code).toBe("FIELD_POLICY");
    expect(String((err as FieldPolicyError).message)).not.toContain("value");
  });
});

describe("FieldPolicy.configMap", () => {
  const data = { "config.yaml": "log: info", LOG_LEVEL: "debug", TOKEN: PLANTED.AWS_ACCESS_KEY_ID };

  it("scan-values: sorted keys plus fingerprints at data[i], values absent", () => {
    const r = new FieldPolicy({ keyring: ring, configmapValues: "scan-values" }).configMap(data, {
      "cert.pem": Buffer.from(PUBLISHED_CERT).toString("base64"),
    });
    expect(r.mode).toBe("scan-values");
    expect(r.keys).toEqual(["LOG_LEVEL", "TOKEN", "config.yaml"]);
    expect(r.binary_keys).toEqual(["cert.pem"]);
    expect(r.key_count).toBe(3);
    expect(Object.keys(r.fingerprints)).toEqual(["material.data[1]", "material.binary_data[0]"]);
    expect(r.fingerprints["material.data[1]"]?.detector).toBe("aws_access_key_id");
    // A certificate is measured like any other value now; only a ConfigMap entry that IS the mounted cluster CA
    // is ever declined, and that decision belongs to the collector, not to a detector.
    expect(r.fingerprints["material.binary_data[0]"]?.detector).toBe("high_entropy");
    expect(JSON.stringify(r)).not.toContain("AKIA");
    expect(JSON.stringify(r)).not.toContain("debug");
  });

  it("names-only: keys and counts, no fingerprints", () => {
    const r = new FieldPolicy({ keyring: ring, configmapValues: "names-only" }).configMap(data);
    expect(r.keys).toEqual(["LOG_LEVEL", "TOKEN", "config.yaml"]);
    expect(r.fingerprints).toEqual({});
  });

  it("off: counts only", () => {
    const r = new FieldPolicy({ keyring: ring, configmapValues: "off" }).configMap(data);
    expect(r).toEqual({ mode: "off", keys: [], binary_keys: [], key_count: 3, binary_key_count: 0, fingerprints: {} });
  });

  it("handles a ConfigMap without data", () => {
    const r = new FieldPolicy({ keyring: ring }).configMap(undefined);
    expect(r.key_count).toBe(0);
    expect(r.fingerprints).toEqual({});
  });
});

describe("FieldPolicy.fromLoaded", () => {
  it("wires the key, packs and ConfigMap mode from the loaded configuration", () => {
    const p = FieldPolicy.fromLoaded(
      loaded({ detectors: { packs: ["core", "crypto"] }, kubernetes: { configmap_values: "names-only" } }),
    );
    expect(p.packs).toEqual(["core", "crypto"]);
    expect(p.configmapValues).toBe("names-only");
    expect(p.detectors.some((d) => d.id === "bip39")).toBe(true);
    expect(p.scan("material.f", PLANTED.AWS_ACCESS_KEY_ID)?.hmac).toBe(
      keyedHash(Buffer.from(HMAC_KEY_B64, "base64"), PLANTED.AWS_ACCESS_KEY_ID),
    );
  });

  it("refuses to run without the fingerprint key (exit 64)", () => {
    expect(() => FieldPolicy.fromLoaded(loaded({}, false))).toThrow(SecretMissingError);
  });
});
