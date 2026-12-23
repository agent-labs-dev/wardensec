import { describe, expect, it } from "vitest";
import { baseInput, IMAGE_A, SECRET_H, workloadRecord } from "../rules/__fixtures__/estate.js";
import { TITLES, V001 } from "../rules/core/V-001.js";
import { buildRuleCtx, RuleCtxInput } from "../rules/ctx.js";
import { runEngine } from "../rules/engine.js";
import { SAMPLES } from "./__fixtures__/samples.js";
import {
  BENIGN_DETECTOR_IDS,
  CREDENTIAL_DETECTOR_IDS,
  DETECTORS,
  type Detector,
  detect,
  TEXT_DETECTOR_IDS,
} from "./detectors.js";

// The class, as a property rather than as examples.
//
// Fixing this one example at a time closed each door and left the neighbouring one open, because
// each was applied to one detector: one benign classifier was moved behind the credential detectors and
// `email`, `ipv4`, `ipv6` and `phone` were left where they were, so eleven characters of noise still disabled
// the rule for the secret beside them. What follows is not a list of attacks — it is every benign detector in the
// registry crossed with every credential sample, in three arrangements. A detector added later is covered the
// day it is registered, and a future benign classification cannot reopen the class without turning this red.

const BENIGN: readonly Detector[] = DETECTORS.filter((d) => d.kind === "benign");
const CREDENTIALS: readonly Detector[] = DETECTORS.filter((d) => d.kind === "credential");
// Instruction bait: reported by V-044 against its writer, never as a credential. It is crossed with every credential
// below exactly like a benign detector, because it must not mask one either.
const TEXT: readonly Detector[] = DETECTORS.filter((d) => d.kind === "text");

// benign-first, credential-first, interleaved.
const arrangements = (benign: string, credential: string): [string, string][] => [
  [`${benign} ${credential}`, "benign first"],
  [`${credential} ${benign}`, "credential first"],
  [`${benign} ${credential} ${benign}`, "interleaved"],
];

describe("the registry partition", () => {
  it("names all three parts, covers every detector, and overlaps in none", () => {
    expect(BENIGN.length + CREDENTIALS.length + TEXT.length).toBe(DETECTORS.length);
    expect(TEXT.map((d) => d.id)).toEqual(["instruction_bait"]);
    expect([...BENIGN_DETECTOR_IDS].some((id) => CREDENTIAL_DETECTOR_IDS.has(id))).toBe(false);
    // The benign set as measured on the estate. Written down here and nowhere else in the source: every list
    // downstream is derived from `Detector.kind`, so this assertion is what pins the classification itself.
    expect([...BENIGN_DETECTOR_IDS].sort()).toEqual(["email", "evm_address", "ipv4", "ipv6", "phone"]);
  });

  // The two controls the property rests on. Every credential sample is reported when it stands alone — so a
  // silence in the cross-product below is masking and not a coverage gap. And every benign detector really
  // does claim the value used as its mask, so each pairing exercises the collision it is named for. Which
  // detector inside the credential half claims a sample is registry precedence, not the subject here:
  // `hex64`'s sample is 64 hex characters and `high_entropy` reaches it first.
  it("reports every credential sample on its own, and every benign sample is a real benign match", () => {
    for (const d of CREDENTIALS) {
      const sample = SAMPLES[d.id];
      const hit = detect(sample.value, { hint: sample.hint });
      expect(hit !== undefined && CREDENTIAL_DETECTOR_IDS.has(hit.detector), `${d.id}: ${hit?.detector}`).toBe(true);
    }
    for (const d of BENIGN) expect(d.match(SAMPLES[d.id].value, {}), d.id).toBeDefined();
  });
});

describe.each([...BENIGN, ...TEXT].map((d) => d.id))("a %s match never masks a credential", (benignId) => {
  const benign = SAMPLES[benignId].value;

  it.each(CREDENTIALS.map((d) => d.id))("reports the credential in a value that also holds %s", (credentialId) => {
    const sample = SAMPLES[credentialId];
    for (const [value, arrangement] of arrangements(benign, sample.value)) {
      const hit = detect(value, { hint: sample.hint });
      expect(hit, `${benignId} + ${credentialId} (${arrangement})`).toBeDefined();
      expect(
        hit !== undefined && CREDENTIAL_DETECTOR_IDS.has(hit.detector),
        `${benignId} + ${credentialId} (${arrangement}): ${hit?.detector}`,
      ).toBe(true);
    }
  });
});

// The same property one layer up. V-001's name-only clause exists so a credential is not reported twice — once
// by its fingerprint and once by its name — so only a fingerprint that WILL be reported may silence it. Letting any
// fingerprint do it would let a benign classification silence the one clause that could have spoken.
function findings(detector: Parameters<typeof workloadRecord>[2][0]["env"][0]["detector"]) {
  const record = workloadRecord("k8s.workload", `deploy/${detector ?? "none"}`, [
    { image_h: IMAGE_A, env: [{ inline: true, name_credential_shaped: true, detector, hmac: SECRET_H }] },
  ]);
  const out = runEngine([V001], buildRuleCtx(RuleCtxInput.parse(baseInput({ evidence: [record] }))), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

describe("V-001 name-only suppression", () => {
  it("reports a credential-shaped name over an inline value that no detector claimed", () => {
    expect(findings(undefined).map((f) => f.title)).toEqual([TITLES.name_only]);
  });

  it.each([...BENIGN_DETECTOR_IDS, ...TEXT_DETECTOR_IDS])(
    "still reports the name-only clause behind a %s fingerprint",
    (id) => {
      expect(findings(id).map((f) => f.title)).toEqual([TITLES.name_only]);
    },
  );

  it.each([...CREDENTIAL_DETECTOR_IDS])(
    "declines the name-only clause behind a %s fingerprint, which it reports",
    (id) => {
      const out = findings(id);
      expect(out).toHaveLength(1);
      expect(out[0]?.facts.detector).toBe(id);
      expect(out[0]?.title).not.toBe(TITLES.name_only);
    },
  );
});
