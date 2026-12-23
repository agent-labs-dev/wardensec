import { jsonClient } from "../awslite/json.js";
import { struct } from "../awslite/shape.js";
import { KMS_KEY_ARN, kmsClient } from "../awslite/svc/kms.js";
import { checkPattern, clientOptions, type ServiceOptions } from "../awslite/svc/service.js";
import type { EffectiveRow } from "./effective.js";
/** A signed setting changes only this physical key, and acknowledgement requires a read from KMS. */
export interface ExportKeyPort {
  describe(arn: string): Promise<{ readonly arn: string; readonly keyState: string; readonly enabled: boolean }>;
  setEnabled(arn: string, on: boolean): Promise<void>;
  sleep(ms: number): Promise<void>;
}
export function exportKeyPort(opts: ServiceOptions, sleep: ExportKeyPort["sleep"]): ExportKeyPort {
  const kms = kmsClient(opts);
  const client = jsonClient({ ...clientOptions("kms", opts), version: "1.1", targetPrefix: "TrentService" });
  return {
    describe: (arn) => kms.describeKey(arn),
    async setEnabled(arn, on) {
      const request = { KeyId: checkPattern(arn, KMS_KEY_ARN, "SBOM key ARN") };
      if (on) await client.call("EnableKey", request, struct({}));
      else await client.call("DisableKey", request, struct({}));
    },
    sleep,
  };
}

export async function settleExportKey(
  port: ExportKeyPort,
  scope: { account: string; region: string },
  arn: string,
  on: boolean,
  setting: EffectiveRow | undefined,
) {
  const prefix = `arn:aws:kms:${scope.region}:${scope.account}:key/`;
  if (!arn.startsWith(prefix) || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(arn.slice(prefix.length)))
    throw new Error("SBOM_KEY_IDENTITY");
  const read = async () => {
    const r = await port.describe(arn);
    if (r.arn !== arn || !["Enabled", "Disabled"].includes(r.keyState) || (r.keyState === "Enabled") !== r.enabled)
      throw new Error("SBOM_KEY_STATE_UNREAD");
    return r.enabled;
  };
  const signed =
    setting?.key === "intel.advisories.sbom_export" &&
    setting.source === "signed" &&
    setting.value === on &&
    /^[0-9a-f]{64}$/.test(setting.record_sha256 ?? "");
  if (on && !signed) throw new Error("SBOM_SETTING_UNSIGNED");
  if ((await read()) === on) return;
  if (!signed) throw new Error("SBOM_SETTING_UNSIGNED");
  await port.setEnabled(arn, on);
  for (let i = 0; i < 8; i++) {
    if (i) await port.sleep(1000);
    if ((await read()) === on) return;
  }
  throw new Error("SBOM_KEY_STATE_UNCONFIRMED");
}
