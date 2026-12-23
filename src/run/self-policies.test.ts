import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { OUTPUT, policySource } from "../../tools/install-policy-docs.js";
import { type LoadedConfig, WardenConfig } from "../model/config.js";
import { sha256Hex } from "../model/index.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import type { AuthorityRun } from "./authority.js";
import { signedPolicies } from "./self-policies.js";

const keyed = keyedHasher();
const hub = "111111111111";
const id = "abcdefgh";
const region = "us-east-1";
const config: Pick<LoadedConfig, "config" | "installedScanner" | "hosting"> = {
  installedScanner: true,
  config: WardenConfig.parse({
    admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
    instance_id: id,
    state: { bucket: `wardensec-state-${hub}-${id}` },
  }),
};
const release = "a".repeat(64);
const settings = [
  ["hub", "SpokeRoleName", config.config.spoke_role_name],
  ["hub", "FlowLogBucket", ""],
  ["hub", "TrailLogGroupName", "logs"],
  ["defend", "ConfirmKeyArn", `arn:aws:kms:${region}:${hub}:key/00000000-0000-4000-8000-000000000001`],
  ["base", "ApprovedTrailLogGroupArn", `arn:aws:logs:${region}:${hub}:log-group:logs:*`],
  ["base", "OwnVpcId", "vpc-12345678"],
  [
    "base",
    "EdgeWebAclArn",
    `arn:aws:wafv2:${region}:${hub}:regional/webacl/wardensec-edge/00000000-0000-4000-8000-000000000001`,
  ],
] as const;
const authority = (drop = "", adopted = release, defend = true) =>
  ({
    state: {
      status: "folded",
      degraded: null,
      install: { hub_account_id: hub, instance_id: id, generation: 1 },
      trust: { current: true, adopted: { release_sha256: adopted } },
      license: { state: "valid", features: defend ? ["defend"] : ["watch"] },
      install_records: {
        params: settings
          .filter(([, name]) => name !== drop)
          .map(([stack, name, value]) => ({
            stack,
            name,
            value_sha256: sha256Hex(value),
            shown: name === "TrailLogGroupName" ? null : value,
          })),
      },
    },
    input: { trust: { release: { release_sha256: release } } },
  }) as unknown as AuthorityRun;
const arn = (name: string) => keyed(`arn:aws:iam::${hub}:policy/Wardensec-${name}`);
describe("installation policy commitments", () => {
  it("keeps every compiled document identical to the release templates", () => {
    expect(JSON.parse(readFileSync(OUTPUT, "utf8"))).toEqual(JSON.parse(policySource()));
  });
  it("binds each rendered policy to signed values, entitlement, hosting and adopted release", () => {
    const read = (a = authority(), groups = ["logs"], c = config) => signedPolicies(c, a, hub, region, keyed, groups);
    const all = read();
    const consolePolicy = arn("Boundary-Console");
    const verifier = arn("Boundary-Defend-Verifier");
    const deploy = arn("Deploy-Ecs-6");
    for (const name of [consolePolicy, verifier, arn("Boundary"), arn("Deploy-1")]) expect(all[name]).toBeDefined();
    expect(all[deploy]).toBeUndefined();
    expect(read(authority(), ["logs"], { ...config, hosting: "ecs" })[deploy]).toBeDefined();
    expect(read(authority("ConfirmKeyArn"))[verifier]).toBeUndefined();
    expect(read(authority("SpokeRoleName"))[consolePolicy]).toBeUndefined();
    expect(read(authority(), ["elsewhere"])[consolePolicy]).toBeUndefined();
    expect(read(authority("", "b".repeat(64)))).toEqual({});
    const watch = read(authority("", release, false));
    expect(watch[verifier]).not.toBe(all[verifier]);
    expect(watch[consolePolicy]).not.toBe(all[consolePolicy]);
  });
});
