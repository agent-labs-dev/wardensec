import { expect, it } from "vitest";
import { type ExportKeyPort, settleExportKey } from "./sbom-key.js";

const account = "111111111111",
  region = "eu-west-1",
  arn = `arn:aws:kms:${region}:${account}:key/01234567-89ab-4cde-8000-0123456789ab`;
const signed = (value: boolean) => ({
  key: "intel.advisories.sbom_export",
  source: "signed" as const,
  value,
  record_sha256: "a".repeat(64),
});
it("confirms the disabled physical key while export is off and changes only the reserved key", async () => {
  let enabled = false;
  const writes: boolean[] = [];
  const kms: ExportKeyPort = {
    describe: (id) => Promise.resolve({ arn: id, enabled, keyState: enabled ? "Enabled" : "Disabled" }),
    setEnabled: (id, on) => {
      expect(id).toBe(arn);
      writes.push(on);
      enabled = on;
      return Promise.resolve();
    },
    sleep: () => Promise.resolve(),
  };
  for (const attempt of [
    undefined,
    { ...signed(true), source: "default" as const },
    signed(false),
    { ...signed(true), key: "other" },
    { ...signed(true), record_sha256: null },
  ]) {
    await expect(settleExportKey(kms, { account, region }, arn, true, attempt)).rejects.toThrow(
      "SBOM_SETTING_UNSIGNED",
    );
  }
  expect(writes).toEqual([]);
  await settleExportKey(kms, { account, region }, arn, false, signed(false));
  await settleExportKey(kms, { account, region }, arn, true, signed(true));
  await settleExportKey(kms, { account, region }, arn, false, signed(false));
  expect(writes).toEqual([true, false]);
  expect((await kms.describe(arn)).keyState).toBe("Disabled");
  await expect(
    settleExportKey(kms, { account, region }, arn.replace(account, "222222222222"), true, signed(true)),
  ).rejects.toThrow("IDENTITY");
  await expect(
    settleExportKey({ ...kms, setEnabled: () => Promise.resolve() }, { account, region }, arn, true, signed(true)),
  ).rejects.toThrow("UNCONFIRMED");
});
