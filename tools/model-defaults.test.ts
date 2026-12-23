import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import alpha4 from "../src/authority/kernel/data/model-compat-alpha4.json" with { type: "json" };
import kernelServing from "../src/authority/kernel/data/model-serving.json" with { type: "json" };
import { WARRANT_DATA } from "../src/authority/kernel/describe.js";
import { fold } from "../src/authority/kernel/fold.js";
import { AGENT_MODEL_ALLOW, AGENT_ROLES, agentModelChoices } from "../src/authority/kernel/policykeys/intel.js";
import { RELEASE_MODELS_LOCK } from "../src/checks/models.js";
import { alpha4ModelRoute } from "../src/gate/derived/agent-models.js";
import { idsOf, type Serving } from "../src/model/bedrock-serving.js";
import { ModelsLock } from "../src/model/config.js";
import { DAY } from "../src/testing/authority-ledger.js";
import { licensedLedger, signPolicy } from "../src/testing/policy-change.js";
import { REPRESENTATIVE_VALUES } from "./policy-maps.js";

vi.mock("../src/authority/kernel/data/license-keys.json", async () =>
  (await import("../src/testing/license-keys.js")).testLicenseKeyModule(),
);

// Every lane defaults to the newest Claude generation the release names, and no table the release reads for a new
// choice lists an older one. A choice signed under alpha.4 keeps folding and routing through the frozen alpha.4
// catalog (src/authority/kernel/data/model-compat-alpha4.json), never through today's table.

const LOCK = ModelsLock.parse(JSON.parse(readFileSync(new URL("../models.lock", import.meta.url), "utf8")));
const CLAUDE = /anthropic\.claude-(?:opus|sonnet|haiku)-(\d+)-/;
const generation = (id: string): number | null => {
  const m = CLAUDE.exec(id);
  return m === null ? null : Number(m[1]);
};
const CURRENT = Math.max(...Object.values(LOCK.roles).flatMap((r) => r.allow.map((id) => generation(id) ?? 0)));
const older = (ids: Iterable<string>): string[] =>
  [...ids].filter((id) => {
    const g = generation(id);
    return g !== null && g < CURRENT;
  });

describe("the release's model defaults", () => {
  it("are the 5.x generation, the newest the lock names", () => {
    expect(CURRENT).toBeGreaterThanOrEqual(5);
  });

  // Every lane the lock and the kernel name, found from the tables themselves.
  const lanes = [...new Set([...Object.keys(LOCK.roles), ...Object.keys(RELEASE_MODELS_LOCK.roles), ...AGENT_ROLES])];
  it.each(lanes)("%s defaults to the current generation, and no copy of its allow list names an older one", (lane) => {
    const copies: [string, readonly string[] | undefined][] = [
      ["models.lock", LOCK.roles[lane as keyof typeof LOCK.roles]?.allow],
      ["src/checks/models.ts", RELEASE_MODELS_LOCK.roles[lane as keyof typeof LOCK.roles]?.allow],
      ["kernel AGENT_MODEL_ALLOW", AGENT_MODEL_ALLOW[lane as keyof typeof AGENT_MODEL_ALLOW]],
      [
        "kernel choices",
        (AGENT_ROLES as readonly string[]).includes(lane) ? agentModelChoices(lane as "lead") : undefined,
      ],
    ];
    const present = copies.filter((c): c is [string, readonly string[]] => c[1] !== undefined);
    expect(present.length, lane).toBeGreaterThan(0);
    for (const [where, allow] of present) {
      const first = allow[0] as string;
      // A Claude lane's default is the current generation; a lane of another maker names no Claude model at all.
      const g = generation(first);
      if (g !== null) expect(g, `${lane} default in ${where}`).toBe(CURRENT);
      expect(older(allow), `${lane} in ${where}`).toEqual([]);
    }
  });

  it("serves no older model in the release's serving table, its copies, the signer's model list or the policy maps", () => {
    const tables: [string, Iterable<string>][] = [
      ["models.lock serving", Object.keys(LOCK.serving)],
      ["src/checks/models.ts serving", Object.keys(RELEASE_MODELS_LOCK.serving)],
      ["kernel model-serving.json", Object.keys(kernelServing)],
      ["signer warrant policy_model_ids", WARRANT_DATA.policy_model_ids],
      ["tools/policy-maps.ts AGENT_MODEL_ARNS", REPRESENTATIVE_VALUES.AGENT_MODEL_ARNS as string[]],
      ["tools/policy-maps.ts AGENT_ROUTED_MODEL_ARNS", REPRESENTATIVE_VALUES.AGENT_ROUTED_MODEL_ARNS as string[]],
    ];
    for (const [where, ids] of tables) expect(older(ids), where).toEqual([]);
  });
});

// Each older id a lane could choose under alpha.4, from that release's own allow lists and serving table.
const LEGACY_SERVING = alpha4.serving as unknown as Serving;
const LEGACY_CHOICES = AGENT_ROLES.flatMap((lane) =>
  older(alpha4.roles[lane].allow).flatMap((base) =>
    // A bare id only a profile can call was never a choice (the kernel refuses it: model_needs_profile).
    idsOf(LEGACY_SERVING, base)
      .filter((id) => id !== base || (LEGACY_SERVING[base]?.on_demand.length ?? 0) > 0)
      .map((id) => {
        const m = LEGACY_SERVING[base] as Serving[string];
        // A region the id is called from: its on-demand region, its profile's first source, or the global sources'.
        const region =
          id === base
            ? (m.on_demand[0] as string)
            : id === m.global?.id
              ? (m.global.sources[0] as string)
              : (Object.keys(m.profiles[id] ?? {})[0] as string);
        return { lane, id, region };
      }),
  ),
);

describe("a choice signed under alpha.4 that names an older model", () => {
  it("is every older id alpha.4 let a lane choose, one per route", () => {
    expect(LEGACY_CHOICES.length).toBeGreaterThan(0);
    expect(new Set(LEGACY_CHOICES.map((c) => c.lane))).toEqual(new Set(["lead", "triage", "hunt"]));
  });

  it.each(LEGACY_CHOICES)("$lane: $id still folds and routes unchanged from $region", ({ lane, id, region }) => {
    const { L, k } = licensedLedger();
    // A global profile needs its own signature first.
    if (id.startsWith("global."))
      signPolicy(L, k, { key: "agents.allow_global_profile", op: "set", value: true }, { before: false });
    const signed = signPolicy(L, k, { key: "agents.models", op: "set", subject: lane, value: id });
    const at = signed.lm + 4 * DAY;
    const state = fold(L.input(), { early: at, late: at });
    expect(state.degraded).toBeNull();
    expect(state.policy["agents.models"]).toMatchObject({ [lane]: id });
    expect(alpha4ModelRoute(state.policy, lane, region)).toMatchObject({ ok: true, value: { invoke: id } });
    // Kept, but not offered as a new choice: neither the signer's list nor the lane's choices carry it.
    expect(WARRANT_DATA.policy_model_ids).not.toContain(id);
    expect(agentModelChoices(lane)).not.toContain(id);
  });
});
