import { describe, expect, it } from "vitest";
import suite from "./data/suite.json" with { type: "json" };
import {
  type AlgorithmParameters,
  type CryptoChoice,
  type CryptoUse,
  classifyEvidence,
  elbPolicyNames,
  normalizeTlsGroupName,
  tlsNamedGroups,
} from "./index.js";
import { suiteSchema } from "./suite-schema.js";

const origin = {
  protocol: "TLS",
  protocolVersion: "1.3",
  role: "server",
  timestamp: "2026-12-04T21:00:00Z",
  source: "test-read",
  confidence: "direct",
} as const;
const group = (name: string): CryptoChoice => ({ kind: "tls-group", name });

function configured(use: CryptoUse, choices: readonly CryptoChoice[]) {
  return classifyEvidence({ use, configured: { ...origin, scope: "configuration", complete: true, choices } })
    .configured;
}

function algorithm(
  use: CryptoUse,
  name: string,
  parameter: string,
  extra?: Pick<AlgorithmParameters, "profile" | "application" | "groupId">,
) {
  return classifyEvidence({
    use,
    configured: {
      ...origin,
      protocol: "key-inventory",
      scope: "configuration",
      choices: [{ kind: "algorithm", algorithm: name, parameter, ...extra }],
    },
  }).configured.choices[0];
}

describe("exact suite and evidence classification", () => {
  it("keeps hybrid 768 below the 1024 target", () => {
    for (const name of ["X25519MLKEM768", "SecP256r1MLKEM768"]) {
      expect(configured("key-establishment", [group(name)]).choices).toMatchObject([
        { match: "below-target", construction: "hybrid" },
      ]);
    }
    expect(configured("key-establishment", [group("SecP384r1MLKEM1024")])).toMatchObject({
      choices: [
        {
          match: "not-listed",
          construction: "hybrid",
          components: { postQuantum: { match: "target" }, classical: { match: "interim" } },
        },
      ],
      fallback: "absent",
      targetOnly: false,
    });
  });

  it("does not mark an offer of a target with fallback as target only", () => {
    const target = group("MLKEM1024");
    expect(configured("key-establishment", [target])).toMatchObject({ fallback: "absent", targetOnly: true });
    expect(configured("key-establishment", [target, group("secp384r1")])).toMatchObject({
      choices: [{ match: "target" }, { match: "interim" }],
      fallback: "present",
      targetOnly: false,
    });
    expect(configured("key-establishment", [target, group("unrecognised")])).toMatchObject({
      fallback: "unknown",
      targetOnly: false,
    });
  });

  it("leaves an unobserved connection unknown despite a known offer", () => {
    const use = "key-establishment";
    const evidence = {
      use,
      configured: { ...origin, scope: "configuration", complete: true, choices: [group("MLKEM1024")] },
    } as const;
    expect(classifyEvidence(evidence).observed).toMatchObject({
      status: "unknown",
      match: "unknown",
      construction: "unknown",
    });
    const observed = {
      ...origin,
      scope: "negotiation",
      source: "connection-log",
      selected: group("secp384r1"),
    } as const;
    expect(classifyEvidence({ ...evidence, observed })).toMatchObject({
      configured: { targetOnly: true },
      observed: { match: "interim", status: "observed" },
    });
  });

  it("treats policy names as references and requires complete sourced offers", () => {
    const use = "key-establishment";
    for (const policyName of [...elbPolicyNames, "unknown-policy"]) {
      expect(
        classifyEvidence({ use, configured: { ...origin, scope: "configuration", policyName } }).configured,
      ).toEqual({ choices: [], targetOnly: false, fallback: "unknown" });
    }
    const evidence = { ...origin, scope: "configuration", choices: [group("MLKEM1024")] } as const;
    expect(classifyEvidence({ use, configured: evidence }).configured.targetOnly).toBe(false);
    const { source: _missing, ...unsourced } = evidence;
    expect(classifyEvidence({ use, configured: { ...unsourced, complete: true } }).configured).toMatchObject({
      reason: "malformed-evidence",
      targetOnly: false,
    });
  });

  it("keeps P-521 unlisted and flags Ed25519", () => {
    // Advisory action 1 excludes P-521 from the curve flag and includes EdDSA.
    // Table II on p. 7 lists P-384 for the interim signature and key exchange rules.
    expect(algorithm("key-establishment", "ECDH", "P-521")?.match).toBe("not-listed");
    expect(algorithm("signature", "ECDSA", "P-521")?.match).toBe("not-listed");
    expect(algorithm("signature", "Ed25519", "25519")?.match).toBe("flagged");
  });

  it("records distinct RSA key establishment and signature rows with the same minimum", () => {
    expect(
      suite.rules.filter((row) => row.algorithms.includes("RSA") && row.class === "interim").map((row) => row.uses),
    ).toEqual([["key-establishment"], ["signature"]]);
    for (const use of ["key-establishment", "signature"] as const) {
      expect(algorithm(use, "RSA", "3072")?.match).toBe("interim");
      expect(algorithm(use, "RSA", "2048")?.match).toBe("not-listed");
    }
    expect(algorithm("hash", "RSA", "3072")?.match).toBe("unknown");
  });

  it("distinguishes SHA-256 from SHA-384 and requires internal hardware for SHA3", () => {
    expect(algorithm("hash", "SHA", "256")?.match).toBe("not-listed");
    expect(algorithm("hash", "SHA", "384")?.match).toBe("target");
    expect(algorithm("hash", "SHA3", "384")?.match).toBe("unknown");
    expect(algorithm("hash", "SHA3", "384", { application: "internal-hardware" })?.match).toBe("target");
  });

  it("classifies ML-DSA parameter 65 below target and allows 87 for firmware", () => {
    expect(algorithm("signature", "ML-DSA", "65")?.match).toBe("below-target");
    expect(algorithm("firmware-signing", "ML-DSA", "87")?.match).toBe("target");
  });

  it("accepts exact stateful parameters for software and firmware signing", () => {
    const lms = "LMS_SHA256_M24_H5+LMOTS_SHA256_N24_W1";
    const xmss = "XMSS-SHA2_10_256";
    for (const use of ["software-signing", "firmware-signing"] as const) {
      expect(algorithm(use, "LMS", lms)?.match).toBe("target");
      expect(algorithm(use, "XMSS", xmss)?.match).toBe("target");
      expect(algorithm(use, "LMS", "LMS_SHA256_M24_H5+LMOTS_SHA256_N32_W1")?.match).toBe("unknown");
      expect(algorithm(use, "ML-DSA", "87")?.match).toBe("target");
    }
    expect(configured("signature", [{ kind: "algorithm", algorithm: "XMSS", parameter: xmss }]).choices[0]?.match).toBe(
      "unknown",
    );
    expect(algorithm("signature", "LMS", lms)?.match).toBe("unknown");
  });

  it("matches only the listed finite-field group identifiers and exact sizes", () => {
    // RFC 3526 section 4 binds a modulus of 3072 bits to group 15.
    for (const [groupId, parameter] of [
      [15, "3072"],
      [16, "4096"],
      [17, "6144"],
      [18, "8192"],
    ] as const) {
      expect(algorithm("key-establishment", "DH", parameter, { profile: "RFC3526", groupId })?.match).toBe("interim");
    }
    for (const [groupId, parameter] of [
      [5, "1536"],
      [14, "2048"],
      [15, "3073"],
      [16, "3072"],
    ] as const) {
      expect(algorithm("key-establishment", "DH", parameter, { profile: "RFC3526", groupId })?.match).toBe(
        "not-listed",
      );
    }
    expect(algorithm("key-establishment", "DH", "3072", { profile: "RFC3526" })?.match).toBe("not-listed");
    expect(algorithm("key-establishment", "DH", "3072", { profile: "ffdhe3072", groupId: 15 })?.match).toBe(
      "not-listed",
    );
    expect(algorithm("key-establishment", "DH", "3072")?.match).toBe("not-listed");
    expect(algorithm("key-establishment", "DH", "ffdhe3072")?.match).toBe("not-listed");
    expect(algorithm("key-establishment", "DH", "unknown-group")?.match).toBe("unknown");
    for (const parameter of ["IKE group 22", "IKE group 23", "IKE group 24"]) {
      expect(algorithm("key-establishment", "DH", parameter)?.match).toBe("flagged");
    }
    expect(algorithm("signature", "RSA", "3072\n")?.match).not.toBe("interim");
  });

  it("requires exact registry names and isolates documented provider spellings", () => {
    for (const name of [
      "unknown",
      "mLkEm1024",
      " MLKEM1024",
      "MLKEM1024 ",
      "prefixMLKEM1024suffix",
      "X25519",
      "SecP256r1",
      "SecP384r1",
    ]) {
      expect(configured("key-establishment", [group(name)]).choices[0]?.match).toBe("unknown");
    }
    expect(normalizeTlsGroupName("generic", "SecP384r1")).toBe("SecP384r1");
    expect(normalizeTlsGroupName("elb-describe-ssl-policies", "X25519")).toBe("X25519");
    const adapted = group(normalizeTlsGroupName("elb-describe-ssl-policies", "SecP384r1"));
    expect(configured("key-establishment", [adapted]).choices[0]?.match).toBe("interim");
    const entries = new Map([
      ["x25519", 29],
      ["secp256r1", 23],
      ["secp384r1", 24],
      ["secp521r1", 25],
      ["MLKEM1024", 514],
      ["SecP256r1MLKEM768", 4587],
      ["X25519MLKEM768", 4588],
      ["SecP384r1MLKEM1024", 4589],
      ["MLKEM1024X448", 4591],
    ]);
    for (const { name, comment } of tlsNamedGroups) {
      expect(comment).toBe(`TLS Supported Groups registry entry ${entries.get(name)}.`);
    }
  });

  it("requires a permitted TLS named group for configured and selected key establishment", () => {
    const raw = { kind: "algorithm", algorithm: "ML-KEM", parameter: "1024" };
    for (const [protocolVersion, choice] of [
      ["1.2", raw],
      ["1.3", raw],
      ["1.2", group("MLKEM1024")],
      ["1.1", group("secp384r1")],
    ] as const) {
      const result = classifyEvidence({
        use: "key-establishment",
        configured: { ...origin, protocolVersion, scope: "configuration", complete: true, choices: [choice] },
        observed: { ...origin, protocolVersion, scope: "negotiation", selected: choice },
      });
      expect(result.configured.choices[0]?.match).toBe("unknown");
      expect(result.configured.targetOnly).toBe(false);
      expect(result.observed).toMatchObject({ status: "observed", match: "unknown" });
    }
    expect(algorithm("key-establishment", "ML-KEM", "1024")?.match).toBe("target");
  });

  it("reports an observed event with unknown selection separately from incomplete provenance", () => {
    const use = "key-establishment";
    const observed = { ...origin, scope: "negotiation", selected: group("unrecognised") };
    expect(classifyEvidence({ use, observed }).observed).toMatchObject({ status: "observed", match: "unknown" });
    expect(classifyEvidence({ use, observed: { ...observed, protocol: undefined } }).observed).toMatchObject({
      status: "incomplete",
      match: "unknown",
      reason: "malformed-evidence",
    });
    expect(classifyEvidence({ use, observed: { ...observed, selected: undefined } }).observed).toMatchObject({
      status: "observed",
      match: "unknown",
      reason: "missing-choice",
    });
  });

  it("fails closed on non-ISO times, blank provenance and malformed JSON choices", () => {
    const use = "key-establishment";
    const offer = { ...origin, scope: "configuration", complete: true, choices: [group("MLKEM1024")] };
    for (const input of [
      null,
      { use, configured: { ...offer, choices: [null] } },
      { use, configured: { ...offer, choices: [{ kind: "unrecognised" }] } },
      { use, configured: { ...offer, timestamp: "2026-12-04" } },
      { use, configured: { ...offer, timestamp: " ", role: " ", source: " " } },
      { use, configured: { ...offer, role: " " } },
      { use, configured: { ...offer, source: " " } },
      { use, configured: { ...offer, protocol: undefined } },
    ]) {
      expect(classifyEvidence(input).configured).toMatchObject({
        targetOnly: false,
        fallback: "unknown",
        reason: "malformed-evidence",
      });
    }
    expect(classifyEvidence({ use, configured: { ...offer, choices: [] } }).configured).toMatchObject({
      targetOnly: false,
      fallback: "unknown",
    });
    expect(classifyEvidence({ use }).observed.status).toBe("unknown");
  });

  it("exposes a flagged classical component beside a target PQ parameter without promoting the hybrid", () => {
    const result = configured("key-establishment", [group("MLKEM1024X448")]);
    expect(result).toMatchObject({
      choices: [
        {
          match: "flagged",
          memberships: [],
          components: { postQuantum: { match: "target" }, classical: { match: "flagged" } },
        },
      ],
      fallback: "absent",
      targetOnly: false,
    });
    expect(configured("key-establishment", [group("MLKEM1024X448"), group("MLKEM1024X448")]).fallback).toBe("absent");
  });

  it("flags recognised unlisted curves and pairing systems while preserving unknown names", () => {
    for (const curve of ["secp256k1", "brainpoolP384r1"]) {
      expect(algorithm("key-establishment", "ECDH", curve)?.match).toBe("flagged");
      expect(algorithm("signature", "ECDSA", curve)?.match).toBe("flagged");
    }
    expect(algorithm("signature", "BLS12-381", "BLS12-381")?.match).toBe("flagged");
    expect(algorithm("signature", "pairing-based", "unidentified")?.match).toBe("unknown");
    expect(algorithm("signature", "ECDSA", "P-999")?.match).toBe("unknown");
  });

  it("rejects unknown class, construction and use vocabulary in the loaded rules", () => {
    for (const change of [{ class: "approved" }, { construction: "other" }, { uses: ["other"] }]) {
      expect(suiteSchema.safeParse({ ...suite, rules: [{ ...suite.rules[0], ...change }] }).success).toBe(false);
    }
    expect(suiteSchema.safeParse(suite).success).toBe(true);
  });

  it("retains both table memberships and uses the target match first", () => {
    expect(algorithm("symmetric", "AES", "256")).toMatchObject({ match: "target", memberships: ["target", "interim"] });
    expect(algorithm("hash", "SHA", "384")).toMatchObject({ match: "target", memberships: ["target", "interim"] });
    expect(algorithm("hash", "SHA", "512")).toMatchObject({ match: "target", memberships: ["target"] });
  });

  it("is total over arbitrary strings and never approves an unknown name", () => {
    const knownGroups = new Set(tlsNamedGroups.map(({ name }) => name));
    const knownAlgorithms = new Set(suite.rules.flatMap(({ algorithms }) => algorithms));
    let seed = 9623697;
    function arbitrary(length: number): string {
      let name = "";
      for (let index = 0; index < length; index += 1) {
        seed = (Math.imul(1664525, seed) + 1013904223) >>> 0;
        name += String.fromCharCode(seed >>> 16);
      }
      return name;
    }
    const names = ["", "__proto__", "toString", "constructor", "MLKEM1024 ", "ML-DSA-87", "💡"];
    for (let trial = 0; trial < 2048; trial += 1) names.push(arbitrary(trial % 40));
    for (const name of names) {
      if (name.trim() && !knownGroups.has(name))
        expect(configured("key-establishment", [group(name)]).choices[0]?.match).toBe("unknown");
      if (name.trim() && !knownAlgorithms.has(name)) expect(algorithm("signature", name, "87")?.match).toBe("unknown");
    }
  });
});
