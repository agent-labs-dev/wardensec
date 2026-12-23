import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, expect, it } from "vitest";
import { parseGateRequest } from "../src/gate/api.js";
import { ROOT1_RELEASE } from "../src/release/__fixtures__/release.js";
import { FIXTURE_ROOT_1 } from "../src/release/__fixtures__/root-1.js";
import { requireEcsNetworkTemplate } from "../src/release/blob.js";
import { verifyRootChain } from "../src/release/root.js";
import { RELEASE_NAMESPACE, type VerifiedRelease, verifyRelease } from "../src/release/verify.js";
import { ecsOwnedNetworkPreview, ecsPlanSha256 } from "../src/runtime/ecs-network.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { main } from "./ecs-preview.js";
import { assembleLegacy } from "./release/__fixtures__/legacy-assembly.js";
import { FIXTURE_SDE, writeTree } from "./release/__fixtures__/tree.js";
import { digestSet, prepare, type ReleaseFacts } from "./release/assemble.js";

let dir: string, chart: Buffer, release: VerifiedRelease, templateSha256: string;
beforeAll(() => {
  const facts: ReleaseFacts = {
    release: "v0.1.0-alpha.3",
    seq: 4,
    channel: "candidate",
    commit: "1".repeat(40),
    sourceDateEpoch: FIXTURE_SDE,
    root: 1,
    from: 3,
    rollbackFloor: 2,
    minLauncher: 2,
    schema: Object.fromEntries(
      ["authority", "config", "ledger", "state"].map((k) => [k, { writes: 1, reads_min: 1 }]),
    ) as ReleaseFacts["schema"],
  };
  // The tree's install skill is pinned to the release it is assembled as; assembly refuses any other pin.
  dir = writeTree(makeTempDir("wd-ecs-plan-"), { release: facts.release });
  prepare(dir, { sourceDateEpoch: FIXTURE_SDE });
  const d = digestSet(dir);
  assembleLegacy(dir, facts, { ci: d, "ceremony-a": d }, fileURLToPath(new URL("..", import.meta.url)));
  const roots = verifyRootChain(FIXTURE_ROOT_1, [], { allowTestRoots: true });
  if (!roots.ok) throw new Error(roots.code);
  const text = readFileSync(join(dir, "release.txt"));
  const signatures = ROOT1_RELEASE.map((k) => ({
    name: `release.txt.${k.kid}.sig`,
    bytes: k.sign(text, RELEASE_NAMESPACE, { counter: 7 }),
  }));
  const verified = verifyRelease(text, signatures, roots.state, readFileSync(join(dir, "release.json")));
  if (!verified.ok) throw new Error(verified.code);
  release = verified.release;
  chart = readFileSync(join(dir, "warden-0.1.0.tgz"));
  templateSha256 = ecsPlanSha256(requireEcsNetworkTemplate(chart, release));
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));
// The scope the network preview is planned for (offline values, never cloud evidence).
const scope = { installId: "abcdefgh", generation: 2, account: "111111111111", region: "us-east-1" };

it("refuses an unsigned release without output, and every form but the network preview", () => {
  const path = join(dir, "selection.json");
  writeFileSync(path, "{}");
  const out: string[] = [];
  const location = `${scope.account}:${scope.region}`;
  expect(() =>
    main(["--network", dir, path, scope.installId, String(scope.generation), location], (s) => out.push(s)),
  ).toThrow(/refused/);
  expect(out).toEqual([]);
  // The deployment preview's form, facts and a trusted digest in place of --network, is gone with its account-wide
  // task trust.
  expect(() =>
    main([dir, path, "0".repeat(64), scope.installId, String(scope.generation), location], (s) => out.push(s)),
  ).toThrow(/usage/);
  expect(() =>
    main(["--allow-test-roots"], () => {
      /* output intentionally ignored for argument refusal */
    }),
  ).toThrow(/usage/);
  expect(out).toEqual([]);
  expect(existsSync(fileURLToPath(new URL("../src/runtime/ecs-plan.ts", import.meta.url)))).toBe(false);
});

it("previews a signed network and discloses cost before any stack or edge output exists", () => {
  const f = scope;
  const selection = {
    AuthorityGeneration: "01",
    ZoneA: "use1-az1",
    ZoneB: "use1-az2",
    ImageRepository: "wardensec",
    S3PrefixListId: "pl-aaaaaaaa",
  };
  const plan = ecsOwnedNetworkPreview(chart, release, f, selection);
  expect(plan.templateSha256).toBe(templateSha256);
  expect(plan.parameters).toEqual({ ...selection, InstallId: f.installId, Generation: "2" });
  expect(ecsPlanSha256(plan.templateBody)).toBe(templateSha256);
  expect(plan.costs.lines.join(" ")).toContain("12 endpoint-AZ hours");
  expect(plan.costs.albKeyProxy).toEqual({
    publicIpv4AddressesPerReplica: 1,
    steadyReplicas: { small: 1, standard: 2 },
    vCpuPerReplica: 0.5,
    memoryGiBPerReplica: 1,
  });
  expect(plan.authorizesDeployment).toBe(false);
  expect(plan.authorityBlockers.some((r) => r.includes("real ALB sign-in"))).toBe(true);
  expect(parseGateRequest(plan).ok).toBe(false);
  expect(() => ecsOwnedNetworkPreview(chart, release, f, { ...selection, ZoneB: selection.ZoneA })).toThrow(/distinct/);
  expect(() => ecsOwnedNetworkPreview(chart, release, f, { ...selection, ImageRepository: "wardensec/*" })).toThrow();
  expect(() => ecsOwnedNetworkPreview(chart, release, f, { ...selection, AuthorityGeneration: "1" })).toThrow();
  expect(() => ecsOwnedNetworkPreview(chart, release, f, { ...selection, VpcId: "vpc-aaaaaaaa" })).toThrow();
  expect(() => ecsOwnedNetworkPreview(Buffer.from("tamper"), release, f, selection)).toThrow(/release's chart/);
});
