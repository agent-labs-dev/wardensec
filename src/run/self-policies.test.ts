import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { OUTPUT, policySource } from "../../tools/install-policy-docs.js";
import { baseTrust, readTrustFacts, releaseFromEnv } from "../authority/trust-facts.js";
import { type LoadedConfig, WardenConfig } from "../model/config.js";
import { sha256Hex } from "../model/index.js";
import { keyedHasher } from "../normalise/__fixtures__/ctx.js";
import type { AuthorityRun } from "./authority.js";
import { releasedConfirmKey, signedPolicies } from "./self-policies.js";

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
    expect(watch[verifier]).not.toEqual(all[verifier]);
    expect(watch[consolePolicy]).not.toEqual(all[consolePolicy]);
  });

  it("knows the released documents with no license in force, and holds a license in force to its own product", () => {
    const consolePolicy = arn("Boundary-Console");
    const verifier = arn("Boundary-Defend-Verifier");
    const licensed = (license: unknown, drop = "") => {
      const a = authority(drop);
      return { ...a, state: { ...a.state, license } } as unknown as AuthorityRun;
    };
    const read = (a: AuthorityRun, keys: string[] = []) =>
      signedPolicies(config, a, hub, region, keyed, ["logs"], keys);
    const defend = read(authority());
    const watch = read(authority("", release, false));
    for (const documents of [defend, watch])
      for (const hashes of Object.values(documents)) expect(hashes).toHaveLength(1);
    const key = `arn:aws:kms:${region}:${hub}:key/00000000-0000-4000-8000-000000000001`;
    for (const license of [
      { state: "unlicensed" },
      { state: "invalid", reason: "signature" },
      { state: "expired", features: ["watch", "defend"] },
    ]) {
      const none = read(licensed(license));
      expect(Object.keys(none).sort()).toEqual(Object.keys(watch).sort());
      // A policy the product does not change has one document; the console's has the two the release ships.
      expect(none[arn("Boundary")]).toEqual(watch[arn("Boundary")]);
      expect(none[consolePolicy]).toEqual([watch[consolePolicy]?.[0], defend[consolePolicy]?.[0]]);
      // The confirmation key is made with Defend alone, so an install that has it is held to Defend's documents.
      expect(read(licensed(license), [key])).toEqual(defend);
      // With no key known, the document that names one is not guessed.
      expect(read(licensed(license, "ConfirmKeyArn"))[verifier]).toEqual(watch[verifier]);
    }
    expect(read(licensed({ state: "expiring", features: ["watch"] }))).toEqual(watch);
  });

  // Live: neither the chart nor the ECS task tells the scanner its release, so no full scan knew any of these documents.
  it("knows the adopted release's documents when the scanner is not told its release", async () => {
    const { trust } = await readTrustFacts(null, releaseFromEnv({}).release);
    expect(trust.release).toBeUndefined();
    const told = authority();
    const untold = {
      ...told,
      input: { trust },
      // The fold cannot call trust current without the running release.
      state: { ...told.state, trust: { ...told.state.trust, current: false } },
    } as unknown as AuthorityRun;
    const read = (a: AuthorityRun) => signedPolicies(config, a, hub, region, keyed, ["logs"]);
    expect(read(untold)).toEqual(read(told));
    expect(read(untold)[arn("Boundary-Console")]).toBeDefined();
    const known = (current: boolean, running: string) =>
      ({
        ...untold,
        input: { trust: baseTrust({ release_sha256: running, kernel_sha256: "c".repeat(64) }) },
        state: { ...told.state, trust: { ...told.state.trust, current } },
      }) as unknown as AuthorityRun;
    expect(read(known(true, release))).toEqual(read(told));
    expect(read(known(false, release))).toEqual({});
    expect(read(known(true, "b".repeat(64)))).toEqual({});
    const none = { ...untold.state, trust: { ...untold.state.trust, adopted: null } };
    expect(read({ ...untold, state: none } as unknown as AuthorityRun)).toEqual({});
  });

  it("completes the verifier's ceiling only with a key that carries exactly the released policy", () => {
    const source = JSON.parse(policySource()) as { confirmKey: { KeyPolicy: unknown } };
    const keyPolicy = JSON.stringify(source.confirmKey.KeyPolicy).replace(
      /\{"Fn::Sub":("(?:[^"\\]|\\.)*")\}/g,
      (_all, text: string) => text.replaceAll("$" + "{AWS::AccountId}", hub),
    );
    expect(keyPolicy).not.toContain("Fn::");
    const id = "00000000-0000-4000-8000-000000000001";
    const made = {
      Arn: `arn:aws:kms:${region}:${hub}:key/${id}`,
      KeySpec: "HMAC_256",
      KeyUsage: "GENERATE_VERIFY_MAC",
      KeyState: "Enabled",
      KeyManager: "CUSTOMER",
      Origin: "AWS_KMS",
      MultiRegion: false,
      Policy: keyPolicy,
    };
    const accepts = (over: Record<string, unknown> = {}) =>
      releasedConfirmKey({ ...made, ...over }, hub, region, keyed);
    expect(accepts()).toBe(made.Arn);
    const root = `"AWS":"arn:aws:iam::${hub}:root"`;
    expect(keyPolicy).toContain(root);
    for (const over of [
      { Policy: undefined },
      { Policy: keyPolicy.replace(root, '"AWS":"*"') },
      { Policy: keyPolicy.replace("role/Wardensec-Defend-Verifier", "role/Other") },
      { Origin: "EXTERNAL" },
      { KeyState: "PendingDeletion" },
      { KeySpec: "HMAC_512" },
      { MultiRegion: true },
      { Arn: `arn:aws:kms:${region}:222222222222:key/${id}` },
      { Arn: `arn:aws:kms:eu-west-1:${hub}:key/${id}` },
    ])
      expect(accepts(over)).toBeUndefined();

    const verifier = arn("Boundary-Defend-Verifier");
    const read = (keys: string[], a = authority("ConfirmKeyArn")) =>
      signedPolicies(config, a, hub, region, keyed, ["logs"], keys)[verifier];
    expect(read([])).toBeUndefined();
    expect(read([made.Arn])).toEqual(read([], authority()));
    expect(read([made.Arn, made.Arn.replace(/1$/, "2")])).toBeUndefined();
  });
});
