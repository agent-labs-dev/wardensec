import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { Finding } from "../../model/index.js";
import { baseInput, healthyReceipts, receipt, resetCounters } from "../__fixtures__/estate.js";
import {
  ADMIN,
  ANY_IMAGE,
  changed,
  driftEstate,
  holeEstate,
  hostRecord,
  keyRecord,
  PIN,
  profileRecord,
  quietEstate,
  REQUIRE_ATTESTATION_DENY,
  roleArn,
  SIGNER,
  statement,
  V036_FIXTURES,
  v036Input,
} from "../__fixtures__/V-036.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { RuleFixture, runFixture } from "../fixtures.js";
import { RULES, RULES_INTRODUCED_HERE } from "../index.js";
import { ruleContractViolations } from "../invariants.js";
import { TITLES, V036 } from "./V-036.js";

// V-036 Enclave-gated key posture: the gate on an enclave's key is an attestation condition in the key policy; the host
// that runs the enclave must not reach the key without it, the condition must name an image, and the host must not move
// under the image the policy pins.

function run(input: ReturnType<typeof v036Input>): { findings: Finding[]; skipped: unknown[] } {
  const out = runEngine([V036], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return { findings: out.findings, skipped: out.skipped };
}
const checks = (fs: readonly Finding[]) => fs.map((f) => String(f.facts.check)).sort();
const DECRYPT = ["kms:Decrypt"];
const CIPHERTEXT_ONLY = [
  "kms:GenerateDataKeyWithoutPlaintext",
  "kms:GenerateDataKeyPairWithoutPlaintext",
  "kms:ReEncryptTo",
];

describe("V-036 contract", () => {
  it("satisfies the rule contract, is registered, introduced by this build and matches its catalog row", () => {
    expect(ruleContractViolations(V036)).toEqual([]);
    expect(RULES).toContain(V036);
    expect(RULES_INTRODUCED_HERE).toContain("V-036");
    expect(catalogMismatches(V036, catalogEntry(loadCatalog(), "V-036"))).toEqual([]);
  });

  it("passes its fixtures, and the files on disk are the scenarios", () => {
    resetCounters();
    for (const { path, fixture } of V036_FIXTURES) {
      const parsed = RuleFixture.parse(fixture);
      expect(runFixture(V036, parsed).failures, path).toEqual([]);
      const disk = JSON.parse(readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8"));
      expect(RuleFixture.parse(disk).name, path).toBe(parsed.name);
    }
  });
});

describe("a host's role reaches a key without attestation", () => {
  it("is CRITICAL when the key is gated elsewhere and HIGH when it never was, one finding per key", () => {
    resetCounters();
    const { findings } = run(v036Input(holeEstate()));
    expect(checks(findings)).toEqual(["enclave_key_unattested", "enclave_key_unattested"]);
    const sev = findings.map((f) => `${String(f.facts.key_gated)}:${f.severity.assigned}`).sort();
    expect(sev).toEqual(["false:high", "true:critical"]);
    expect(findings[0]?.title).toBe(TITLES.ENCLAVE_KEY_UNATTESTED);
    expect(findings[0]?.pack).toBe("crypto-signing");
  });

  it("joins the role to the host through the instance profile only", () => {
    resetCounters();
    const key = keyRecord("k", [statement("Allow", DECRYPT, [SIGNER])]);
    const without = run(v036Input([hostRecord("i-1"), key]));
    expect(without.findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    const other = run(v036Input([hostRecord("i-1"), profileRecord("signer", ["someone-else"]), key]));
    expect(other.findings).toEqual([]);
    const found = run(v036Input([hostRecord("i-1"), profileRecord("signer", ["signer"]), key]));
    expect(checks(found.findings)).toEqual(["enclave_key_unattested"]);
  });

  it("matches actions the way IAM does: wildcards and kms:* open the key, Sign does not", () => {
    const at = (actions: string[]) => {
      resetCounters();
      return run(
        v036Input([
          hostRecord("i-1"),
          profileRecord("signer", ["signer"]),
          keyRecord("k", [statement("Allow", actions, [SIGNER])]),
        ]),
      ).findings;
    };
    expect(checks(at(["kms:*"]))).toEqual(["enclave_key_unattested"]);
    expect(checks(at(["kms:Gen*"]))).toEqual(["enclave_key_unattested"]);
    expect(checks(at(["kms:GenerateDataKeyPair"]))).toEqual(["enclave_key_unattested"]);
    expect(at(["kms:Sign", "kms:DescribeKey"])).toEqual([]);
    for (const a of ["Decrypt", "GenerateDataKey", "GenerateDataKeyPair", "ReEncryptFrom", "DeriveSharedSecret"]) {
      expect(checks(at([`kms:${a}`])), a).toEqual(["enclave_key_unattested"]);
    }
    expect(at(CIPHERTEXT_ONLY)).toEqual([]);
  });

  it("requires a fixed positive pin on a host grant", () => {
    for (const op of ["ForAllValues:StringEquals", "StringNotEquals", "StringLikeIfExists"]) {
      resetCounters();
      const key = keyRecord("k", [statement("Allow", ["*:Decr?pt"], [SIGNER], [{ ...PIN, op }])]);
      const hits = run(v036Input([hostRecord("i-1"), profileRecord("signer", ["signer"]), key]));
      expect(checks(hits.findings)).toContain("enclave_key_unattested");
    }
  });

  it("is closed only by a Deny that covers the host's role and refuses an unattested call", () => {
    const at = (deny: ReturnType<typeof statement>) => {
      resetCounters();
      return run(
        v036Input([
          hostRecord("i-1"),
          profileRecord("signer", ["signer"]),
          keyRecord("k", [statement("Allow", DECRYPT, [SIGNER]), deny]),
        ]),
      ).findings;
    };
    const negated = { ...PIN, op: "StringNotEquals" };
    expect(at(statement("Deny", DECRYPT, "any", [REQUIRE_ATTESTATION_DENY]))).toEqual([]);
    expect(at(statement("Deny", DECRYPT, [SIGNER], [REQUIRE_ATTESTATION_DENY]))).toEqual([]);
    expect(at(statement("Deny", DECRYPT, "any", [negated]))).toEqual([]);
    // Another role's Deny, a Deny that demands the attestation be equal (it refuses the attested), a NotPrincipal Deny,
    // a negated wildcard, and a Deny narrowed by a second condition each leave the host's role open.
    const fileOne = ["enclave_key_unattested"];
    expect(checks(at(statement("Deny", DECRYPT, [roleArn("other")], [PIN])))).toEqual(fileOne);
    expect(checks(at(statement("Deny", DECRYPT, "any", [PIN])))).toEqual(fileOne);
    const spare = { ...statement("Deny", DECRYPT, "any", [REQUIRE_ATTESTATION_DENY]), NotPrincipal: { Any: true } };
    expect(checks(at(spare))).toEqual(fileOne);
    expect(checks(at(statement("Deny", DECRYPT, "any", [{ ...ANY_IMAGE, op: "StringNotLike" }])))).toEqual(fileOne);
    // A Deny on actions that return no plaintext leaves the ones that do.
    expect(checks(at(statement("Deny", CIPHERTEXT_ONLY, "any", [REQUIRE_ATTESTATION_DENY])))).toEqual(fileOne);
    const region = { op: "StringEquals", key: "aws:RequestedRegion", values: ["none"] };
    expect(checks(at(statement("Deny", DECRYPT, "any", [REQUIRE_ATTESTATION_DENY, region])))).toEqual(fileOne);
  });

  it("is closed by a Deny that demands attestation, by a pinned condition, by a stopped host and a dying key", () => {
    const { findings } = run(v036Input(quietEstate().evidence, { changes: quietEstate().changes }));
    expect(findings).toEqual([]);
  });
});

describe("unpinned attestation", () => {
  it("files a wildcard image and a presence-only test, each once, HIGH, and not a pinned condition", () => {
    resetCounters();
    const e = driftEstate();
    const { findings } = run(v036Input(e.evidence));
    expect(checks(findings)).toEqual(["attestation_unpinned", "attestation_unpinned"]);
    expect(findings.every((f) => f.severity.assigned === "high")).toBe(true);
    resetCounters();
    const ok = run(v036Input([keyRecord("k", [statement("Allow", DECRYPT, [ADMIN], [PIN])])]));
    expect(ok.findings).toEqual([]);
    // Conditions on one statement are ANDed: a wildcard beside a pinned image still pins the image.
    resetCounters();
    const mixed = run(v036Input([keyRecord("k", [statement("Allow", DECRYPT, [ADMIN], [PIN, ANY_IMAGE])])]));
    expect(mixed.findings).toEqual([]);
  });

  it("runs on the KMS read alone: a failed EC2 read leaves it running and holds the host checks UNOBSERVED", () => {
    resetCounters();
    const e = driftEstate();
    const { findings } = run(
      baseInput({
        evidence: e.evidence,
        changes: e.changes,
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "ec2"),
          receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
    );
    const live = findings.filter((f) => f.state !== "UNOBSERVED");
    expect(checks(live)).toEqual(["attestation_unpinned", "attestation_unpinned"]);
  });
});

describe("enclave host drift", () => {
  it("files a changed image, profile or metadata setting on an enclave host, not an unrelated path or a plain host", () => {
    const at = (path: string, enclave = true) => {
      resetCounters();
      const host = hostRecord("i-1", { enclave });
      return run(v036Input([host], { changes: [changed(host, path)] })).findings;
    };
    expect(checks(at("material.ImageId_h"))).toEqual(["enclave_host_drift"]);
    expect(checks(at("material.IamInstanceProfile.Arn_h"))).toEqual(["enclave_host_drift"]);
    expect(checks(at("material.MetadataOptions.HttpTokens"))).toEqual(["enclave_host_drift"]);
    expect(at("material.InstanceType")).toEqual([]);
    expect(at("material.ImageId_h", false)).toEqual([]);
  });

  it("a host new in the diff is a scale-out, not drift", () => {
    resetCounters();
    const host = hostRecord("i-1");
    expect(run(v036Input([host], { changes: [{ eid: host.eid, kind: "NEW", changed_paths: [] }] })).findings).toEqual(
      [],
    );
  });
});

describe("coverage and identity", () => {
  it("is UNOBSERVED, never clean, when every receipt it needs failed", () => {
    resetCounters();
    const failed = baseInput({
      evidence: holeEstate(),
      receipts: [
        ...healthyReceipts().filter((r) => r.collector !== "kms"),
        receipt("kms", { status: "FAILED", reason: "AccessDenied" }),
      ],
    });
    const { findings, skipped } = run(failed);
    expect(findings.filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
    expect(skipped).not.toEqual([]);
  });

  it("keeps fingerprints stable across runs and distinct per check and record", () => {
    resetCounters();
    const one = run(v036Input(holeEstate()));
    resetCounters();
    const two = run(v036Input(holeEstate()));
    expect(one.findings.map((f) => f.fingerprint)).toEqual(two.findings.map((f) => f.fingerprint));
    expect(new Set(one.findings.map((f) => f.fingerprint)).size).toBe(2);
  });
});
