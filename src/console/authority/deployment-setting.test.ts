import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { STACK_NAMES } from "../../install/contract.js";
import { WATCH_GLOBAL_REGION } from "../../install/stack-policy-deployment.js";
import { canonTemplate } from "../../release/canon.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { planGlobalRecon, reviewDefendStandDown } from "./deployment-setting.js";

const scope = { account: "111122223333", region: "eu-west-1", installId: "abcdefgh" };
const digest = (source: Uint8Array) => createHash("sha256").update(source).digest("hex");

function artifact(stack: string, parameters: Record<string, string>) {
  const template = Buffer.from(
    JSON.stringify({
      Parameters: Object.fromEntries(Object.keys(parameters).map((key) => [key, { Type: "String" }])),
      Resources: {},
    }),
  );
  const name = `${stack}.yaml`;
  const release = {
    release_sha256: "a".repeat(64),
    text: {
      files: [{ name, sha256: digest(template), bytes: template.length }],
      canon: [{ name, sha256: digest(canonTemplate(template)) }],
    },
  } as unknown as VerifiedRelease;
  return { name, template, release };
}

it.each([
  [scope.account, "Wardensec-Deploy", true],
  [scope.account, "Wardensec-DeployV2", true],
  [scope.account, "Wardensec-DeployV20", false],
  [scope.account, "extra/Wardensec-DeployV2", false],
  ["444455556666", "Wardensec-DeployV2", false],
])("checks the exact account and deploy role for signed settings (%s, %s)", async (account, name, eligible) => {
  const role = `arn:aws:iam::${account}:role/${name}`;
  const global = STACK_NAMES.hubGlobal;
  const globalParams = { GlobalRegion: WATCH_GLOBAL_REGION, HubRegion: scope.region, ReconHubRegion: "" };
  const g = artifact(global, globalParams);
  const recon = planGlobalRecon(
    scope,
    g.release,
    g.template,
    {
      id: `arn:aws:cloudformation:${WATCH_GLOBAL_REGION}:${scope.account}:stack/${global}/stack-id`,
      status: "CREATE_COMPLETE",
      params: globalParams,
      role,
      install: scope.installId,
    },
    scope.region,
  );
  expect(recon !== null).toBe(eligible);

  const cluster = STACK_NAMES.cluster;
  const clusterParams = { InstallId: scope.installId, DefendEnabled: "yes" };
  const c = artifact(cluster, clusterParams);
  const standDown = await reviewDefendStandDown(
    {
      describeStacks: async (stack) => ({
        next: null,
        items:
          stack !== cluster
            ? []
            : [
                {
                  stackId: `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${cluster}/stack-id`,
                  stackStatus: "CREATE_COMPLETE",
                  roleArn: role,
                  tags: [{ key: "wardensec:install", value: scope.installId }],
                  parameters: Object.entries(clusterParams).map(([key, value]) => ({ key, value })),
                },
              ],
      }),
    },
    scope,
    c.release,
    new Map([[c.name, c.template]]),
  );
  expect(standDown !== null).toBe(eligible);
});
