import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import {
  applierStackScope,
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
  deploymentTemplateFile,
  deploymentTemplateLocation,
  readDeploymentIntent,
} from "./deployment-intent.js";

const original: DeploymentIntent = {
  v: 2,
  install_id: "abcd2345",
  account: "123456789012",
  region: "us-east-1",
  target: { kind: "stack", name: "wardensec-gate" },
  release_sha256: "1".repeat(64),
  template_sha256: "2".repeat(64),
  parameters: { GateBootstrap: "no", BreakglassPrincipals: "" },
  code: { GateFunction: "3".repeat(64) },
  before_sha256: "4".repeat(64),
  nonce: "5".repeat(64),
};

describe("the signed deployment tuple", () => {
  it("selects the fixed global Region and the regional audit template for its exact stack", () => {
    const global = { kind: "stack", name: "wardensec-hub-global" } as const;
    const audit = { kind: "stack", name: "wardensec-member-audit-us-west-2" } as const;
    expect(applierStackScope(global, "us-east-1", "us-west-1")).toBe(true);
    expect(applierStackScope(global, "us-west-1", "us-west-1")).toBe(false);
    expect(applierStackScope(audit, "us-west-2", "us-west-1")).toBe(true);
    expect(applierStackScope(audit, "us-west-1", "us-west-1")).toBe(false);
    const { key, bucket } = deploymentTemplateLocation({
      account: original.account,
      installId: original.install_id,
      storeRegion: "us-west-1",
      stack: audit.name,
      sha256: original.template_sha256,
      version: "pinned-version",
    });
    expect(bucket).toBe("wardensec-templates-123456789012-us-west-1-abcd2345");
    expect(key).toBe(`templates/wardensec-member/${original.template_sha256}.yaml`);
  });
  it("binds a set of intents once each and independently of their order", () => {
    const a = deploymentIntentSha256(original);
    const b = deploymentIntentSha256({ ...original, parameters: { GateBootstrap: "yes" } });
    expect(deploymentIntentSetSha256([a, b])).toEqual(deploymentIntentSetSha256([b, a]));
    expect(deploymentIntentSetSha256([a, b])).not.toEqual(deploymentIntentSetSha256([a]));
    expect(deploymentIntentSetSha256([a, a])).toBeNull();
    expect(deploymentIntentSetSha256([])).toBeNull();
    expect(deploymentIntentSetSha256(["unknown"])).toBeNull();
  });

  it("has one commitment regardless of map insertion order", () => {
    const reordered = { ...original, parameters: { BreakglassPrincipals: "", GateBootstrap: "no" } };
    expect(readDeploymentIntent(canon(original))).toEqual(original);
    expect(deploymentIntentSha256(reordered)).toBe(deploymentIntentSha256(original));
    expect(readDeploymentIntent(JSON.stringify(original))).toBeNull();
  });

  it.each([
    ["parameter", { parameters: { ...original.parameters, GateBootstrap: "yes" } }],
    ["missing parameter", { parameters: { GateBootstrap: "no" } }],
    ["code", { code: { GateFunction: "6".repeat(64) } }],
    ["template", { template_sha256: "7".repeat(64) }],
    ["release", { release_sha256: "8".repeat(64) }],
    ["stack", { target: { kind: "stack", name: "wardensec-hub" } }],
    ["account", { account: "222233334444" }],
    ["Region", { region: "us-west-2" }],
    ["starting configuration", { before_sha256: "b".repeat(64) }],
    ["nonce", { nonce: "c".repeat(64) }],
  ])("binds the %s", (_label, patch) => {
    const changed = readDeploymentIntent(canon({ ...original, ...patch }));
    expect(changed).not.toBeNull();
    if (changed === null) throw new Error("invalid test fixture");
    expect(deploymentIntentSha256(changed)).not.toBe(deploymentIntentSha256(original));
  });

  it("refuses other intent versions, unknown fields and administrator stacks", () => {
    for (const patch of [
      { v: 1 },
      { v: 3 },
      { role_arn: "" },
      { target: { kind: "stack", name: "wardensec-base" } },
      { target: { kind: "stack", name: "wardensec-base-deploy" } },
      { target: { kind: "stack", name: "wardensec-member-audit-us-west-2" } },
      { parameters: { GateBootstrap: false } },
      { code: { GateFunction: "undefined" } },
    ]) {
      expect(readDeploymentIntent(canon({ ...original, ...patch }))).toBeNull();
    }
  });

  it("binds each StackSet account exactly once and the complete overrides", () => {
    const accounts = ["123456789012", "222233334444"];
    const input = {
      ...original,
      target: {
        kind: "member-instances",
        name: "wardensec-member-defend",
        stackset_id: "wardensec-member-defend:01234567-0000-0000-0000-000000000001",
        accounts,
      },
      parameters: { DefendEnabled: "yes", HubAccountId: "123456789012", HubRegion: "us-east-1" },
    };
    const checked = readDeploymentIntent(canon(input));
    if (checked === null) throw new Error("invalid test fixture");
    expect(deploymentIntentSha256({ ...checked, parameters: { ...checked.parameters, DefendEnabled: "no" } })).not.toBe(
      deploymentIntentSha256(checked),
    );
    for (const invalid of [[], [accounts[0], accounts[0]], [...accounts].reverse(), ["wrong"]]) {
      expect(readDeploymentIntent(canon({ ...input, target: { ...input.target, accounts: invalid } }))).toBeNull();
    }
  });

  it.each([
    ["wardensec-gate", "wardensec-gate.yaml"],
    ["wardensec-hub", "wardensec-hub.yaml"],
    ["wardensec-cluster", "wardensec-cluster.yaml"],
    ["wardensec-ecs", "wardensec-ecs.yaml"],
    ["wardensec-address", "wardensec-address.yaml"],
    ["wardensec-edge", "wardensec-edge.yaml"],
    ["wardensec-defend", "wardensec-defend.yaml"],
    ["wardensec-member-defend", "wardensec-member-defend.yaml"],
    ["wardensec-org", "wardensec-org.yaml"],
    ["wardensec-hub-global", "wardensec-hub-global.yaml"],
    ["wardensec-defend-cluster-example", "wardensec-defend-cluster.yaml"],
    ["wardensec-member-audit-us-east-1", "wardensec-member.yaml"],
  ])("uses the released template assigned to %s", (name, file) => {
    expect(deploymentTemplateFile({ kind: "stack", name }, "us-east-1")).toBe(file);
  });
});
