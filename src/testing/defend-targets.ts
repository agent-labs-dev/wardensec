import { DEFEND_STACKSETS, deploymentPath, PLANNED_ID } from "../defend/who-can-change.js";

export function fixtureDeploymentPath(at: { partition: string; region: string; account: string }) {
  const iam = `arn:${at.partition}:iam::${at.account}:`;
  return deploymentPath(at, undefined, {
    stacksets: DEFEND_STACKSETS.map(
      (n) => `arn:${at.partition}:cloudformation:${at.region}:${at.account}:stackset/${n}:${PLANNED_ID}`,
    ),
    confirmKey: `arn:${at.partition}:kms:${at.region}:${at.account}:key/${PLANNED_ID}`,
    iamTargets: [iam + "role/Admin", iam + "user/owner", iam + "group/ops", iam + "policy/test"],
  });
}
