import { expect, it } from "vitest";
import { choiceGeneration, isModelTarget, type ModelTargetV1, modelTargetRevision } from "./model-target.js";

const accountId = "123456789012";
const installId = "test-install";
const invokeId = "example.structured-v1";
const directArn = `arn:aws:bedrock:us-east-1::foundation-model/${invokeId}`;

it.each([255, 256, 400, 1024, 1025])("checks a signed probe allowance of %i", (maxIn) => {
  const choice = {
    v: 1,
    ref: { installId, accountId, generation: choiceGeneration(installId, accountId, 1), lane: "lead" },
    before: null,
    target: {
      kind: "foundation",
      invokeId,
      directArn,
      sourceRegion: "us-east-1",
      backingModelArn: null,
      maker: null,
      geography: { kind: "fixed", regions: ["us-east-1"] },
      grants: [
        {
          action: "bedrock:InvokeModel",
          resources: [directArn],
          profileArn: null,
          requestedRegion: null,
          scope: "exact",
        },
      ],
      caps: { maxIn: 2048, maxOut: 128, dayIn: 4096, dayOut: 256, price: { mode: "tokens-only" } },
      probe: { mode: "single-billed-attempt", maxIn, maxOut: 64, timeoutMs: 15000 },
      globalConsent: false,
      wideConsentSha256: null,
    },
  } as const;
  const row: ModelTargetV1 = { ...choice, ref: { ...choice.ref, revision: modelTargetRevision(choice) } };
  expect(isModelTarget(row)).toBe(maxIn >= 256 && maxIn <= 1024);
  expect(
    isModelTarget({ ...row, target: { ...choice.target, probe: { ...choice.target.probe, maxIn: maxIn + 1 } } }),
  ).toBe(false);
});
