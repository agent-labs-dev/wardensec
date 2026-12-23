import { describe, expect, it, vi } from "vitest";
import alpha4 from "../../authority/kernel/data/model-compat-alpha4.json" with { type: "json" };
import { type FoldInput, fold, stateText } from "../../authority/kernel/fold.js";
import { AGENT_MODEL_ALLOW, AGENT_MODEL_SERVING, AGENT_ROLES } from "../../authority/kernel/policykeys/intel.js";
import { preferredRoute, type Serving } from "../../model/bedrock-serving.js";
import { read } from "../../model/estate-read.js";
import records from "./__fixtures__/alpha4-signed-models.json" with { type: "json" };
import { agentModelGrant, alpha4ModelRoute, effectiveModelTarget } from "./agent-models.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

vi.mock("../../authority/kernel/policykeys/intel.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/policykeys/intel.js")>();
  // Today's table with a different preferred model on every lane: an omitted alpha.4 default must not follow it.
  return {
    ...real,
    AGENT_MODEL_ALLOW: {
      lead: ["amazon.nova-pro-v1:0"],
      triage: ["anthropic.claude-sonnet-5-5"],
      hunt: ["anthropic.claude-opus-5-5"],
      refuter: ["amazon.nova-pro-v1:0"],
    },
  };
});

describe("signed records from the published alpha.4 kernel", () => {
  // Six cuts of a ledger produced by the tagged release's fixture signer and fold, with a test licence.
  const { snapshots, ...listing } = records;
  const input: FoldInput = {
    ...listing,
    hub: listing.hub.map(({ bytes, ...object }) => ({ ...object, bytes: Buffer.from(bytes, "base64") })),
  };

  it.each(snapshots)("replays the $name state byte for byte", (snapshot) => {
    const state = fold({ ...input, hub: input.hub?.slice(0, snapshot.records) ?? null }, snapshot.now);
    expect(state.degraded).toBeNull();
    expect(stateText(state)).toBe(snapshot.state);
    const region = ["geographic", "on", "off"].includes(snapshot.name) ? "us-east-1" : "eu-west-2";
    const observation = {
      release: "v0.1.0-alpha.4",
      region,
      partition: "aws",
      installed: read(snapshot.observedGrant),
    };
    expect(effectiveModelTarget(state, "lead", observation)).toMatchObject({ ok: true, value: { origin: "off" } });
    if (snapshot.name === "geographic") {
      expect(alpha4ModelRoute(state.policy, "lead", region)).toMatchObject({
        ok: true,
        value: { kind: "geo", invoke: "us.anthropic.claude-opus-5-5" },
      });
      expect(effectiveModelTarget(state, "lead", { ...observation, installed: read(["unexpected"]) }).ok).toBe(false);
    }
    if (snapshot.name === "off") expect(alpha4ModelRoute(state.policy, "refuter", region)).toEqual(read(null));
    if (snapshot.name === "disabled") expect(alpha4ModelRoute(state.policy, "lead", region)).toEqual(read(null));
    if (snapshot.name === "omitted" || snapshot.name === "grantless") {
      expect(alpha4ModelRoute(state.policy, "lead", region)).toMatchObject({
        ok: true,
        value: { kind: "in_region", invoke: "anthropic.claude-opus-5-5" },
      });
      expect(effectiveModelTarget(state, "lead", { ...observation, release: "v0.1.0-alpha.5" }).ok).toBe(false);
    }
  });

  it.each(AGENT_ROLES)("resolves an omitted %s default by alpha.4's table, never today's", (lane) => {
    const region = "us-east-1";
    const historical = preferredRoute(
      alpha4.serving as unknown as Serving,
      alpha4.roles[lane].allow[0] as string,
      region,
      false,
    );
    const today = preferredRoute(AGENT_MODEL_SERVING, AGENT_MODEL_ALLOW[lane][0] as string, region, false);
    expect(historical.ok && today.ok && historical.route.invoke !== today.route.invoke, lane).toBe(true);
    expect(alpha4ModelRoute({}, lane, region)).toEqual(read(historical.ok ? historical.route : null));
  });

  it("keeps the omitted historical default when the running release chooses a different model", () => {
    const where = { partition: "aws", region: "eu-west-2", account: "123456789012" };
    const state = { status: "folded", policy: {} } as const;
    const current = agentModelGrant(state, where);
    expect(current.ok && current.value.models).toContain(
      "arn:aws:bedrock:eu-west-2::foundation-model/amazon.nova-pro-v1:0",
    );
    expect(alpha4ModelRoute(state.policy, "lead", where.region)).toMatchObject({
      ok: true,
      value: { invoke: "anthropic.claude-opus-5-5" },
    });
  });
});
