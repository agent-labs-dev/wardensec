import { INSTALL_ID_PATTERN } from "./install-id.js";

const legacyName = "wardensec-edge-con";

export function consoleTargetName(installId: string): string {
  if (!INSTALL_ID_PATTERN.test(installId)) throw new Error("invalid target group install id");
  return `${legacyName}-${installId}`;
}

export function consoleTargetPrefix(
  partition: string,
  region: string,
  account: string,
  installId: string,
  legacy = false,
): string {
  if (
    !/^aws(?:-[a-z0-9]+)*$/.test(partition) ||
    !/^[a-z]{2}(?:-[a-z0-9]+)+-\d+$/.test(region) ||
    !/^\d{12}$/.test(account)
  )
    throw new Error("invalid target group scope");
  return `arn:${partition}:elasticloadbalancing:${region}:${account}:targetgroup/${legacy ? legacyName : consoleTargetName(installId)}/`;
}

/** Require the entire allocated suffix and one of this installation's exact names. */
export function verifiedConsoleTargetPrefix(
  arn: string,
  region: string,
  account: string,
  installId: string,
): string | null {
  const partition = arn.split(":")[1];
  if (!partition || !/^aws(?:-[a-z0-9]+)*$/.test(partition)) return null;
  for (const legacy of [false, true]) {
    const prefix = consoleTargetPrefix(partition, region, account, installId, legacy);
    if (arn.startsWith(prefix) && /^[0-9a-f]{16}$/.test(arn.slice(prefix.length))) return prefix;
  }
  return null;
}
