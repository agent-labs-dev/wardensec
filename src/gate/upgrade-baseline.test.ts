// What the install service compares the stacks with once a signed release moved them.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { readParamsManifest } from "../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../authority/kernel/kinds/release-adopt.js";
import type { Json } from "../authority/kernel/strictjson.js";
import {
  type DeploymentIntent,
  deploymentIntentSetSha256,
  deploymentIntentSha256,
} from "../install/deployment-intent.js";
import { lineStdout } from "../obs/line.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { edgeName, gateName, hubName, runtimeName, upgradeWorld } from "./__fixtures__/ecs-upgrade-world.js";
import { ACCOUNT, INSTALL, REGION } from "./__fixtures__/head-world.js";
import { paramSha256 } from "./effective.js";

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});
// Each case plays some hours of the gate's timer.
vi.setConfig({ testTimeout: 240_000 });
beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

type World = ReturnType<typeof upgradeWorld>;
type Release = World["release"];
const every = (release: string) => ({
  [hubName]: release,
  [gateName]: release,
  [runtimeName]: release,
  [edgeName]: release,
});
const DRIVEN = ["hub", "edge", "gate"];

/** One run of the install service: the drift it tells, and its plans for the stacks a release moves. */
async function seen(u: World, ring: () => ReturnType<World["bell"]> = u.bell) {
  const run = await ring();
  return {
    drift: run?.drift,
    plans: run?.plans.filter(({ stack }) => DRIVEN.includes(stack)),
    refusals: run?.refusals,
  };
}
const QUIET = { drift: [], plans: [], refusals: [] };

async function sign(u: World, to: Release) {
  const plan = await u.review(to);
  if (plan === null) throw new Error("no plan for the release");
  u.publish(plan, to);
  u.adopt(plan, to);
}

/** An install that runs a release it was upgraded to, with every value the install service derives in place. */
async function upgraded() {
  const u = upgradeWorld(undefined, { edge: true });
  await u.settle();
  Object.assign(u.w.live("hub"), {
    ProxiedRegions: "eu-central-1,eu-west-1,us-east-1,us-west-2",
    FlowLogsSensor: "off",
  });
  u.w.live("gate").GenesisHash = u.w.L.genesisHash as string;
  await sign(u, u.release);
  await u.ring(4);
  expect(u.running(), JSON.stringify(u.sent)).toEqual(every("v1.4.3"));
  return u;
}

/** A signed value for the edge stack's session length, as the console's settings form gives it. */
function signSessionHours(u: World, hours: string) {
  const edge = u.w.stacks.get(edgeName);
  const template = u.release.m.files["wardensec-edge.yaml"];
  const params = u.release.contents.get("params.json");
  if (!edge || !template || !params) throw new Error("no edge stack");
  const effect = readParamsManifest(manifestJson(params))
    ?.templates.get("wardensec-edge.yaml")
    ?.get("SessionHours")?.effect;
  if (!effect) throw new Error("no class for the setting");
  const intent: DeploymentIntent = {
    v: 2,
    account: ACCOUNT,
    region: REGION,
    install_id: INSTALL,
    target: { kind: "stack", name: edgeName },
    release_sha256: u.release.sha,
    template_sha256: template.sha256,
    before_sha256: paramSha256(edge.id),
    parameters: { ...edge.params, SessionHours: hours },
    code: {},
    nonce: paramSha256("session length"),
  };
  const change = {
    stack: "edge",
    name: "SessionHours",
    before_sha256: paramSha256(edge.params.SessionHours ?? ""),
    after_sha256: paramSha256(hours),
    shown: hours,
    effect,
  };
  const signed = u.w.L.put(
    "install.params",
    u.w.k.keeper,
    {
      release_sha256: u.release.sha,
      changes: [change],
      expires: null,
      deployment_intent: JSON.parse(canon(intent as unknown as Json)) as Json,
      deployment_intents_sha256: deploymentIntentSetSha256([deploymentIntentSha256(intent)]),
    },
    { key: u.w.k },
  );
  u.w.L.wait(4 * 86_400_000);
  u.w.syncLedger();
  return signed.body_sha256;
}

describe("the stacks after a signed release moved them", () => {
  it("match what was signed: no drift, no plan and no refusal", async () => {
    const u = await upgraded();
    for (let run = 0; run < 3; run++) expect(await seen(u)).toEqual(QUIET);
  });

  it("show no drift while the next release is on its way, and none after it", async () => {
    const u = await upgraded();
    await sign(u, u.addLater());
    const states = new Set<string>();
    for (let run = 0; run < 6; run++) {
      expect((await seen(u)).drift, JSON.stringify(u.running())).toEqual([]);
      states.add(JSON.stringify(u.running()));
    }
    // At least one run saw some stacks moved and others not.
    expect(states.size).toBeGreaterThan(1);
    expect(u.running()).toEqual(every("v1.4.4"));
    expect(await seen(u)).toEqual(QUIET);
  });

  it.each([
    ["hub", "Release"],
    ["edge", "SignerSignedKey"],
    ["gate", "GateZipSha256"],
  ] as const)("still report a change to %s.%s that nobody signed", async (stack, name) => {
    const u = await upgraded();
    const live = u.w.live(stack);
    const signed = live[name] as string;
    // The value of the release before is a change outside Warden too.
    const before = name === "Release" ? "v1.4.2" : null;
    for (const value of [`${signed.slice(0, -1)}${signed.endsWith("0") ? "1" : "0"}`, ...(before ? [before] : [])]) {
      live[name] = value;
      const run = await seen(u);
      expect(run.drift).toEqual([`${stack}.${name}`]);
      expect(run.plans?.map((plan) => plan.stack)).toEqual([stack]);
    }
    live[name] = signed;
    expect(await seen(u)).toEqual(QUIET);
  });

  it("keep a setting that was signed after the release", async () => {
    const u = await upgraded();
    signSessionHours(u, "6");
    const live = u.w.live("edge");
    live.SessionHours = "6";
    expect((await seen(u)).drift).toEqual([]);
    live.SessionHours = "3";
    expect((await seen(u)).drift).toEqual(["edge.SessionHours"]);
  });

  it("still report changed install service code while the receipt of its update cannot be read", async () => {
    const u = await upgraded();
    const live = u.w.live("gate");
    const signed = live.GateZipSha256 as string;
    const unconfirmed = expect.objectContaining({
      code: "GATE_EXECUTE_PENDING",
      detail: expect.stringMatching(/^gate/),
    });
    const readable = u.w.evidence.unread;
    const unreadable = (intent: DeploymentIntent) => intent.target.name === gateName;

    live.GateZipSha256 = "0".repeat(64);
    expect((await seen(u)).drift).toEqual(["gate.GateZipSha256"]);
    u.w.evidence.unread = unreadable;
    const run = await seen(u);
    expect(run.drift).toEqual(["gate.GateZipSha256"]);
    expect(run.refusals).toContainEqual(unconfirmed);
    expect(run.plans?.some(({ executed }) => executed)).toBe(false);

    // With every value in place the run is still not clean.
    live.GateZipSha256 = signed;
    expect(await seen(u)).toMatchObject({ drift: [], refusals: [unconfirmed] });
    u.w.evidence.unread = readable;
    expect(await seen(u)).toEqual(QUIET);
    live.GateZipSha256 = "0".repeat(64);
    expect((await seen(u)).drift).toEqual(["gate.GateZipSha256"]);
  });

  it.each([
    ["with every value in place", false],
    ["with changed code", true],
  ])("ask for the receipt again on every run of one loaded gate, %s", async (_, changed) => {
    const u = await upgraded();
    const ring = u.warm();
    const live = u.w.live("gate");
    const signed = live.GateZipSha256 as string;
    const unconfirmed = expect.objectContaining({
      code: "GATE_EXECUTE_PENDING",
      detail: expect.stringMatching(/^gate/),
    });
    expect(await seen(u, ring)).toEqual(QUIET);

    const readable = u.w.evidence.unread;
    u.w.evidence.unread = ({ target }) => target.name === gateName;
    if (changed) live.GateZipSha256 = "0".repeat(64);
    const run = await seen(u, ring);
    expect(run.drift).toEqual(changed ? ["gate.GateZipSha256"] : []);
    expect(run.refusals).toContainEqual(unconfirmed);
    expect(run.plans?.some(({ executed }) => executed)).toBe(false);

    u.w.evidence.unread = readable;
    live.GateZipSha256 = signed;
    expect(await seen(u, ring)).toEqual(QUIET);
  });

  it("hold a setting confirmed after a release whose own receipt cannot be read", async () => {
    const u = await upgraded();
    const live = u.w.live("edge");
    const brought = live.SessionHours as string;
    expect(brought).not.toBe("6");
    const setting = signSessionHours(u, "6");
    live.SessionHours = "6";
    const confirmed = { record_sha256: setting, outcome: "applied" };
    u.w.putBytes(u.w.release, `gate/refusals/${setting}.json`, Buffer.from(JSON.stringify(confirmed)));
    expect((await seen(u)).drift).toEqual([]);
    u.w.evidence.unread = ({ target, parameters }) => target.name === edgeName && parameters.SessionHours !== "6";
    expect((await seen(u)).drift).toEqual([]);
    live.SessionHours = brought;
    expect((await seen(u)).drift).toEqual(["edge.SessionHours"]);
  });

  it("match the earlier release after a signed return to it", async () => {
    const u = await upgraded();
    const moved = u.w.live("hub").ReleaseSha256 as string;
    await sign(u, u.w.rel);
    await u.ring(12);
    expect(u.running(), JSON.stringify(u.sent)).toEqual(every("v1.4.2"));
    expect(await seen(u)).toEqual(QUIET);
    u.w.live("hub").ReleaseSha256 = moved;
    expect((await seen(u)).drift).toEqual(["hub.ReleaseSha256"]);
  });
});
