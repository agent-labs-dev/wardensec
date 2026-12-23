import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { policyView } from "../authority/project.js";
import { RELEASE_MODELS_LOCK } from "../checks/models.js";
import { ledgerPolicy, withLedgerPolicy } from "../config/ledger-policy.js";
import { DEFAULT_AGENT_CEILINGS, type LoadedConfig, PolicyFile, WardenConfig } from "../model/config.js";
import { modelFor } from "../run/agents/step.js";
import { HOUR, type Ledger } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/authority-run.js";
import { licensedLedger, signPolicy } from "../testing/policy-change.js";
import { agentPolicyOf } from "./policy.js";

// The agents' day pool, attack reserve, chat day, follow-up gigabytes, cases per tick, models and proposals are the
// fold's signed `agents.*`, read at use.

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

function folded(L: Ledger): LoadedConfig {
  const config = WardenConfig.parse({
    state: { bucket: "wardensec-state-111122223333-abcdefgh" },
    admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"] },
  });
  const base = { config, policy: PolicyFile.parse({}), hashes: {} } as unknown as LoadedConfig;
  const state = fold(L.input(), L.now());
  return withLedgerPolicy(base, ledgerPolicy(policyView(state), state));
}

describe("the agents' limits read from the fold", () => {
  it("are the release's ceilings while nothing is signed", () => {
    const { L } = licensedLedger();
    const p = agentPolicyOf(folded(L), "eu-west-2");
    expect(p.ceilings).toEqual(DEFAULT_AGENT_CEILINGS);
    expect(p).toMatchObject({ max_cases: 6, models: {}, allow_global_profile: false });
    expect(p.proposals).toEqual(["suppress", "harden", "lead"]);
  });

  // The gate grants an unsigned role its preferred model's route for the home region; the run calls exactly that route,
  // so accepting onboarding's defaults neither leaves the agents off nor calls an id the hub did not grant.
  it("calls each unsigned role's preferred route for the home region, and nothing where there is none", () => {
    const { L } = licensedLedger();
    const london = agentPolicyOf(folded(L), "eu-west-2");
    expect(modelFor(london, RELEASE_MODELS_LOCK, "lead")).toBe("anthropic.claude-opus-5-5");
    expect(modelFor(london, RELEASE_MODELS_LOCK, "triage")).toBe("eu.anthropic.claude-haiku-5-5");
    const nowhere = agentPolicyOf(folded(L), "sa-east-1");
    expect(modelFor(nowhere, RELEASE_MODELS_LOCK, "lead")).toBeNull();
  });

  it("take a signed lowering of the day pool, the chat day and the follow-up gigabytes", () => {
    const { L, k } = licensedLedger();
    signPolicy(L, k, { key: "agents.budget.day_usd", op: "set", value: 500 });
    signPolicy(L, k, { key: "agents.budget.chat_day_usd", op: "set", value: 100 });
    // Fewer gigabytes than the default starves attack investigations: quiet, after its solo lock.
    signPolicy(L, k, { key: "agents.max_gb_scanned_day", op: "set", value: 2 });
    L.wait(13 * HOUR);
    const p = agentPolicyOf(folded(L), "eu-west-2");
    expect(p.ceilings.day_usd).toBe(5);
    expect(p.ceilings.normal.chat_day_usd).toBe(1);
    expect(p.ceilings.normal.day_gb_scanned).toBe(2);
    // The attack ceilings scale with the release's own ratio and never fall below the normal ones.
    expect(p.ceilings.attack.day_gb_scanned).toBeGreaterThanOrEqual(2);
  });

  it("lets the day pool be signed down to nothing: the agents then spend nothing", () => {
    const { L, k } = licensedLedger();
    signPolicy(L, k, { key: "agents.budget.day_usd", op: "set", value: 0 });
    expect(agentPolicyOf(folded(L), "eu-west-2").ceilings.day_usd).toBe(0);
  });

  it("take signed cases per tick and proposals", () => {
    const { L, k } = licensedLedger();
    signPolicy(L, k, { key: "agents.max_cases", op: "set", value: 8 });
    signPolicy(L, k, { key: "agents.proposals", op: "remove", value: "lead" });
    L.wait(25 * HOUR);
    const p = agentPolicyOf(folded(L), "eu-west-2");
    expect(p.max_cases).toBe(8);
    expect(p.proposals).toEqual(["suppress", "harden"]);
  });
});
