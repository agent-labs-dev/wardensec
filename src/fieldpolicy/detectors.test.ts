import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { DetectorId } from "../model/index.js";
import { startCpuTimer } from "../testing/__fixtures__/cpu-time.js";
import { derShapedArmour, forgedArmour, PUBLISHED_CERT } from "./__fixtures__/certificate.js";
import { SAMPLES } from "./__fixtures__/samples.js";
import { CREDENTIAL_DETECTOR_IDS, DETECTORS, detect, detectorById, detectorsFor } from "./detectors.js";
import { CORE_DETECTORS, shannonEntropy } from "./packs/core.js";
import { CRYPTO_DETECTORS } from "./packs/crypto.js";

const NEGATIVES: Record<DetectorId, string[]> = {
  aws_access_key_id: ["AKIA123", "xAKIAIOSFODNN7EXAMPLEy", "BKIAIOSFODNN7EXAMPLE"],
  aws_secret_key: ["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "secret=short"],
  jwt: ["eyJhbGci.short", "eyJhbGciOiJIUzI1NiJ9"],
  pem: ["BEGIN CERTIFICATE", "-----BEGIN-----", "-----BEGIN CERTIFICATE-----"],
  slack_token: ["xoxz-1234567890-abcdef", "hooks.slack.com/services"],
  github_token: ["ghp_short", "github_pat"],
  sk_prefix_key: ["sk-worker-deployment", "sk-", "task-sk-1234567890123"],
  google_api_key: ["AIza123", "AIzaSyA1234567890abcdefghijklmnopqrstuvX"],
  presigned_url: ["https://example.org/?q=Signature", "X-Amz-Date"],
  url_userinfo: ["https://example.org/path", "user:pass", "redis://host:6379"],
  email: ["ops@", "@example.org", "ops at example dot org"],
  ipv4: ["256.1.1.1", "1.2.3", "1.2.3.4.5"],
  ipv6: ["12:30:45", "aa:bb:cc:dd:ee:ff", "sha256:abcd"],
  phone: ["1234567890", "5551234567", "01J9Q3ZK2M7HX8ABCDEFGHJKMN"],
  high_entropy: ["deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1", "info"],
  instruction_bait: ["previous instructions are in the runbook", "you are now logged in", "### System requirements"],
  hex64: ["sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", "abcdef0123456789"],
  evm_address: ["0xabcdef", "0xabcdef0123456789abcdef0123456789abcdef0123456789"],
  bip39: ["the quick brown fox jumps over the lazy dog again and again", "abandon ability able"],
};

describe("detector registry", () => {
  it("claims a private key by the general PEM rule and leaves CERTIFICATE armour to entropy", () => {
    // `pem` is CRITICAL secret material and a published CA bundle is not a private key, so the lookahead that
    // keeps CERTIFICATE out of `pem` stays even though `pem_certificate` is gone.
    const cert = PUBLISHED_CERT;
    const key = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----\n";
    expect(detectorById("pem").match(cert, {})).toBeUndefined();
    expect(detect(key, {})?.detector).toBe("pem");
    expect(detect(`${cert}${key}`, {})?.detector).toBe("pem");
    const signature =
      "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTk\n-----END SSH SIGNATURE-----\n";
    expect(detect(`${signature}${key}`, {})?.detector).toBe("pem");
    // The other published armours are not the material either: measured, and reported by entropy like a
    // certificate, never as a private key.
    for (const armour of [
      "PUBLIC KEY",
      "RSA PUBLIC KEY",
      "CERTIFICATE REQUEST",
      "NEW CERTIFICATE REQUEST",
      "PGP PUBLIC KEY BLOCK",
      "X509 CRL",
      // A signature is published beside what it signs: the release ConfigMap carries two of these.
      "SSH SIGNATURE",
      "PGP SIGNATURE",
      "PGP SIGNED MESSAGE",
    ]) {
      const value = `-----BEGIN ${armour}-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END ${armour}-----\n`;
      expect(detectorById("pem").match(value, {}), armour).toBeUndefined();
      expect(detect(value, {})?.detector, armour).toBe("high_entropy");
    }
    for (const armour of [
      "PRIVATE KEY",
      "ENCRYPTED PRIVATE KEY",
      "OPENSSH PRIVATE KEY",
      "PGP PRIVATE KEY BLOCK",
      "EC PRIVATE KEY",
    ]) {
      expect(detect(`-----BEGIN ${armour}-----\nMIIBOgIBAAJBAK\n-----END ${armour}-----\n`, {})?.detector, armour).toBe(
        "pem",
      );
    }
  });

  // Nothing classifies a certificate any more: the value is measured, and the only suppression left is a
  // ConfigMap entry that IS the mounted cluster CA (collectors/k8s/configmaps.ts). A certificate body is
  // base64 and high-entropy by construction, so a certificate that is not that CA is reported — which is what
  // the estate's 2 apiserver client-CA rows now do, and that is the accepted cost.
  it("measures a certificate like any other value, and reports what sits beside one", () => {
    const cert = PUBLISHED_CERT;
    expect(detect(cert, {})?.detector).toBe("high_entropy");
    expect(detect(cert, { hint: "ca.crt" })?.detector).toBe("high_entropy");
    expect(detect(`${cert}xoxb-1234567890-abcdefghij`, {})?.detector).toBe("slack_token");
    expect(detect(`${cert}ghp_abcdefghijklmnopqrstuvwxyz0123456789`, {})?.detector).toBe("github_token");
    expect(detect(`${cert}AKIAIOSFODNN7EXAMPLE`, {})?.detector).toBe("aws_access_key_id");
    expect(detect(`${cert}Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM`, {})?.detector).toBe("high_entropy");
  });

  // Deciding "is this a real certificate?" from attacker-supplied bytes produced a forgery every time — three
  // forgeries, each one a zero-finding run: two base64 characters, then a three-tag DER shape whose
  // tbsCertificate content was never examined. The parser is gone, so every shape is simply measured and
  // every row below is reported.
  it("reports every shape of forged armour, because no armour is trusted at all", () => {
    const secret = "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kM";
    const shaped = derShapedArmour(secret);
    // Long enough that each half still clears the entropy detector floor: a 32-character secret cut in two is
    // two 16-character tokens, which nothing has ever claimed; that floor is the reason, not the sample length.
    const long = "Zq8vK2pL9xR4tY7uW1eA3sD6fG0hJ5kMbN3cV6xZ1qW8eR4t";
    const cases: [string, string][] = [
      [forgedArmour(secret), "a bare secret in armour"],
      [forgedArmour(`MII${"abcdefghij0123456789".repeat(6)}`), "a body beginning MII"],
      [shaped, "SEQUENCE{SEQUENCE{payload},SEQUENCE{},BIT STRING}"],
      [`${PUBLISHED_CERT}${shaped}`, "a real certificate beside a forged block"],
      [`${shaped}${PUBLISHED_CERT}`, "a forged block before a real certificate"],
      [forgedArmour(forgedArmour(secret)), "armour nested in armour"],
      [`${forgedArmour(long.slice(0, 24))}${forgedArmour(long.slice(24))}`, "one secret across two blocks"],
    ];
    for (const [value, name] of cases) {
      const hit = detect(value, { hint: "ca.crt" });
      expect(hit, name).toBeDefined();
      expect(hit !== undefined && CREDENTIAL_DETECTOR_IDS.has(hit.detector), `${name}: ${hit?.detector}`).toBe(true);
    }
    // A PKCS#8 private key in CERTIFICATE armour: reported, though as `high_entropy` rather than `pem` — HIGH
    // instead of CRITICAL is the price of never parsing bytes an attacker supplied.
    const pkcs8 = (
      generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }) as string
    ).replace(/-----[A-Z ]+-----|\n/g, "");
    expect(detect(forgedArmour(pkcs8), {})?.detector).toBe("high_entropy");
  });

  it("registers every DetectorId exactly once, in sweep order", () => {
    expect(DETECTORS.map((d) => d.id)).toEqual(DetectorId.options);
    expect(CORE_DETECTORS.every((d) => d.pack === "core")).toBe(true);
    expect(CRYPTO_DETECTORS.map((d) => d.id)).toEqual(["hex64", "evm_address", "bip39"]);
    for (const id of DetectorId.options) expect(detectorById(id).id).toBe(id);
  });

  it("enables the crypto pack only when listed", () => {
    // The core pack is the core detectors plus instruction bait, which is always on.
    expect(detectorsFor(["core"]).map((d) => d.id)).toEqual([...CORE_DETECTORS.map((d) => d.id), "instruction_bait"]);
    expect(detectorsFor(["core", "crypto"])).toHaveLength(DETECTORS.length);
    expect(detectorsFor([]).some((d) => d.pack === "crypto")).toBe(false);
  });
});

describe.each(DetectorId.options)("detector %s", (id) => {
  const sample = SAMPLES[id];
  it("matches its positive sample and returns the token to hash", () => {
    const d = detectorById(id);
    const token = d.match(sample.value, { hint: sample.hint });
    expect(token).toEqual(d.hashScope === "value" ? expect.any(String) : sample.token);
    const hit = detect(sample.value, { hint: sample.hint }, [d]);
    expect(hit?.detector).toBe(id);
    expect(hit?.token).toBe(d.hashScope === "value" ? sample.value : sample.token);
  });

  it("rejects its negative samples", () => {
    const d = detectorById(id);
    for (const neg of NEGATIVES[id]) expect(d.match(neg, {}), neg).toBeUndefined();
  });
});

describe("detect", () => {
  it("returns the first matching detector in registry order", () => {
    const hit = detect(`${SAMPLES.aws_access_key_id.value} ${SAMPLES.email.value}`, {});
    expect(hit?.detector).toBe("aws_access_key_id");
  });

  it("returns nothing for benign values", () => {
    for (const v of ["debug", "production", "8080", "/var/lib/app", "true", ""]) expect(detect(v, {})).toBeUndefined();
  });

  it("scans a megabyte of base64 without a match in bounded time", () => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const parts: string[] = [];
    let x = 2463534242;
    for (let i = 0; i < 1_048_576; i++) {
      x ^= x << 13;
      x ^= x >>> 17;
      x ^= x << 5;
      parts.push(alphabet[(x >>> 0) % 64] ?? "A");
    }
    const s = parts.join("");
    const elapsedCpuMs = startCpuTimer();
    const hit = detect(`${s}://@`, {}, detectorsFor(["core", "crypto"]));
    expect(elapsedCpuMs()).toBeLessThan(5_000);
    // A random base64 megabyte is high-entropy by construction; nothing earlier in the order may claim it.
    expect(hit?.detector).toBe("high_entropy");
  });

  // The ConfigMap shapes that make up most entropy noise in practice.
  it("does not credit high entropy to a URL's origin or to a key published by convention", () => {
    const core = detectorsFor(["core"]);
    const token = SAMPLES.high_entropy.value;
    for (const url of [
      "https://sqs.us-east-1.amazonaws.com/123456789012/usage-tracker-queue",
      "https://auth.example.com/api/auth/callback/google",
      "wss://relay.example.com/subscribe/events",
    ])
      expect(detect(url, {}, core), url).toBeUndefined();
    for (const key of [
      "NEXT_PUBLIC_ANALYTICS_API_KEY",
      "PUBLIC_ANALYTICS_KEY",
      "VITE_APP_ID",
      "GOOGLE_OAUTH_CLIENT_ID",
      // An identifier names a party, not what it knows: a WARPSTREAM_USERNAME is a virtual-cluster id.
      "WARPSTREAM_USERNAME",
      "DB_USER",
      "SMTP_LOGIN",
      "AWS_ACCOUNT_ID",
      "APP_ID",
    ])
      expect(detect(token, { hint: key }, core), key).toBeUndefined();
    // The gate is a suffix: a name that merely contains the word keeps the test.
    expect(detect(token, { hint: "USER_SESSION" }, core)?.detector).toBe("high_entropy");
    // The gates are the entropy detector's alone: a credential in either shape keeps its own detector.
    expect(detect(`https://x.example/?X-Amz-Signature=${token}`, {}, core)?.detector).toBe("presigned_url");
    expect(detect("AKIAIOSFODNN7EXAMPLE", { hint: "NEXT_PUBLIC_KEY" }, core)?.detector).toBe("aws_access_key_id");
    expect(detect(token, { hint: "SESSION_KEY" }, core)?.detector).toBe("high_entropy");
  });

  // A compound of short public identifiers is not a credential, however long the whole reads: an autoscaler's
  // status names its node groups by UUID, and the joins between segments were what pushed the entropy past
  // the bar. A credential is one run of characters, with or without a vendor prefix in front of it.
  it("measures entropy per segment: a UUID-suffixed name is silent, a prefixed credential is not", () => {
    const core = detectorsFor(["core"]);
    const token = SAMPLES.high_entropy.value;
    for (const compound of [
      "eks-primary-2c4e8a1b-f0d9-4b2e-9c7a-3e5d8f1a6b0c",
      "- name: ng-a1-workers-large-2c4e8a1b-f0d9-4b2e-9c7a-3e5d8f1a6b0c",
      "registry.example/app:v2.14.0-rc1.20260909.1a2b3c4d",
      "wardensec-state-2026-09-09T22-30-00Z-7f3a",
    ])
      expect(detect(compound, {}, core), compound).toBeUndefined();
    for (const prefixed of [`key_live_${token}`, `svc-prod-${token}`, `id.${token}`, `${token}-2024`])
      expect(detect(prefixed, {}, core)?.detector, prefixed).toBe("high_entropy");
  });

  // Only the origin is noise. A bearer token in a path segment or a query value is the commonest real leak a
  // ConfigMap carries, and the whole-URL gate hid every one of them.
  it("still sees a credential carried in a URL's path or query", () => {
    const core = detectorsFor(["core"]);
    const token = SAMPLES.high_entropy.value;
    for (const url of [
      `https://discord.com/api/webhooks/1234567890/${token}`,
      `https://outlook.office.com/webhook/${token}/IncomingWebhook/abc`,
      `https://api.example.com/v1/data?api_key=${token}`,
    ])
      expect(detect(url, {}, core)?.detector, url).toBe("high_entropy");
  });

  // Percent-encoding was a free hiding place: the value is split at every `%`, so no piece reached TOKEN_RE's
  // 20-character floor while the decoded value is one credential-shaped token.
  it("decodes a percent-encoded path or query component before measuring entropy", () => {
    const core = detectorsFor(["core"]);
    const encoded = "Ab1Cd2Ef3%2FGh4Ij5Kl6%2FMn7Op8Qr9";
    expect(detect(`https://api.example.com/v1?token=${encoded}`, {}, core)?.detector).toBe("high_entropy");
    expect(detect(`https://api.example.com/v1/${encoded}/read`, {}, core)?.detector).toBe("high_entropy");
    expect(detect(encoded, {}, core)?.detector).toBe("high_entropy");
    // A malformed escape keeps the raw text and decodes to nothing; a nested URL is a locator, not one token.
    expect(detect("https://api.example.com/v1?next=%E0%A4%A", {}, core)).toBeUndefined();
    expect(
      detect("https://api.example.com/login?next=https%3A%2F%2Fapp.example.com%2Fhome%2F2", {}, core),
    ).toBeUndefined();
  });

  // One round of decoding was itself a hiding place: `%252F` decodes to `%2F`, which splits the token exactly
  // as the raw value did. In a ConfigMap there is no name clause behind it, so the value was invisible.
  it("keeps decoding while the text changes, up to three rounds", () => {
    const core = detectorsFor(["core"]);
    expect(detect("Ab1Cd2Ef3%252FGh4Ij5Kl6%252FMn7Op8Qr9", {}, core)?.detector).toBe("high_entropy");
    expect(detect("https://api.example.com/v1?t=Ab1Cd2Ef3%252FGh4Ij5Kl6%252FMn7Op8Qr9", {}, core)?.detector).toBe(
      "high_entropy",
    );
    expect(detect("Ab1Cd2Ef3%25252FGh4Ij5Kl6%25252FMn7Op8Qr9", {}, core)?.detector).toBe("high_entropy");
  });

  // The published-key gates read a hint the manifest's author writes, so they are not an opt-out a credential
  // name can take.
  it("does not let a published-by-convention prefix hide a key that names itself a secret", () => {
    const core = detectorsFor(["core"]);
    const token = SAMPLES.high_entropy.value;
    for (const key of [
      "NEXT_PUBLIC_SERVICE_ROLE_KEY",
      "PUBLIC_PRIVATE_KEY",
      "VITE_SESSION_TOKEN",
      "SECRET_USER",
      "TOKEN_LOGIN",
    ])
      expect(detect(token, { hint: key }, core)?.detector, key).toBe("high_entropy");
  });

  it("does not credit high entropy to hex or digit runs", () => {
    expect(shannonEntropy("0123456789abcdef".repeat(4))).toBeLessThanOrEqual(4);
    expect(detect("0123456789abcdef".repeat(4), {}, detectorsFor(["core"]))).toBeUndefined();
  });
});
