import { ROOT_TRUST_HINT, releaseCommand } from "../release/command.js";
import type { GateIssue } from "./api.js";

type Owner = {
  params: Readonly<Record<string, string | undefined>>;
  outputs: Readonly<Record<string, string | undefined>>;
};
export function defendConfirmationKey(
  owner: Owner | null,
  install: string,
  account: string | null,
  region: string,
): string | GateIssue {
  const prefix = `arn:aws:kms:${region}:${account}:key/`,
    arn = owner?.outputs.ConfirmKeyArn;
  if (
    owner?.params.DefendProduct === "defend" &&
    owner.params.InstallId === install &&
    account &&
    /^\d{12}$/.test(account) &&
    arn?.startsWith(prefix) &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(arn.slice(prefix.length))
  )
    return arn;
  const orgId = owner?.params.InstallId === install ? owner.params.OrgId : undefined;
  const detail =
    orgId === "" && owner?.params.DefendProduct === "watch"
      ? `Run \`${releaseCommand("base-update", undefined, [], "<release>")}\` with the Defend licence to create the confirmation key, then sign Defend activation. ${ROOT_TRUST_HINT}`
      : orgId && owner?.params.DefendProduct === "watch"
        ? "This organization-scoped install was set up for Watch. Coordinate removal and management-account cleanup with your AWS Organizations administrator. Then supply the Defend licence during setup and sign Defend activation."
        : "Warden could not verify the Defend confirmation key. Ask your installation administrator to check the boundaries stack and its ConfirmKeyArn output, then retry.";
  return { code: "GATE_PARAM_NOT_READ", detail };
}
