import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { FoundationModel, InferenceProfile } from "../awslite/svc/bedrock.js";
import { AGENT_ERROR_CODES } from "../awslite/svc/bedrock-runtime.js";
import { callIdOf } from "../model/__fixtures__/call-id.js";
import { profileFor } from "../model/bedrock-serving.js";
import { DEFAULT_AGENT_CEILINGS, type ModelRole, ModelsLock } from "../model/config.js";
import {
  AGENT_INVOKE_ROLE,
  type BedrockReadPorts,
  checkModelAccess,
  destinationsSentence,
  hardCeilingSentence,
  outcomeOfAgentError,
  type Principal,
  type ProbeOutcome,
  RULES_ONLY_SENTENCE,
} from "./agents.js";

// narrowed: the installer's Bedrock step reports what the account has, per role, from ListFoundationModels,
// ListInferenceProfiles and one-token Converse probes, first as the installing administrator and then as
// Wardensec-Agent-Invoke, both from the hub region. Where a profile routes a call is Bedrock's choice per call, so the
// regions it may use are named as a prerequisite, never probed. No model means rules only, said in words.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
const ROLES: readonly ModelRole[] = ["lead", "triage", "hunt", "refuter"];
const HUB = "us-east-1";

function fm(modelId: string): FoundationModel {
  return {
    modelId,
    modelArn: `arn:aws:bedrock:${HUB}::foundation-model/${modelId}`,
    modelName: null,
    providerName: null,
    inputModalities: ["TEXT"],
    outputModalities: ["TEXT"],
    inferenceTypesSupported: ["ON_DEMAND"],
    responseStreamingSupported: true,
    lifecycleStatus: "ACTIVE",
  };
}

function profile(id: string, regions: readonly string[]): InferenceProfile {
  const base = id.split(".").slice(1).join(".");
  return {
    id,
    arn: `arn:aws:bedrock:${HUB}:111122223333:inference-profile/${id}`,
    name: id,
    description: null,
    type: "SYSTEM_DEFINED",
    status: "ACTIVE",
    modelArns: regions.map((r) => `arn:aws:bedrock:${r}::foundation-model/${base}`),
    createdAt: null,
    updatedAt: null,
  };
}

const EVERY_ID = [...new Set(ROLES.flatMap((r) => LOCK.roles[r].allow))];
// The hub region's inference profile of every model served only through one, as ListInferenceProfiles lists it.
const EVERY_PROFILE = EVERY_ID.flatMap((base) => {
  const id = profileFor(LOCK.serving, base, HUB);
  return id === null ? [] : [profile(id, LOCK.serving[base]?.profiles[id]?.[HUB] ?? [])];
});
const US = ["us-east-1", "us-east-2", "us-west-2"];

type ProbeFn = (p: Principal, id: string, region: string) => ProbeOutcome;

function ports(over: {
  models?: readonly FoundationModel[];
  profiles?: readonly InferenceProfile[];
  probe?: ProbeFn;
  listFails?: boolean;
}): BedrockReadPorts & { calls: [Principal, string, string][] } {
  const calls: [Principal, string, string][] = [];
  return {
    region: HUB,
    calls,
    listFoundationModels: () =>
      over.listFails === true
        ? Promise.reject(new Error("no endpoint"))
        : Promise.resolve(over.models ?? EVERY_ID.map(fm)),
    listInferenceProfiles: () => Promise.resolve(over.profiles ?? EVERY_PROFILE),
    probe: (p, id, region) => {
      calls.push([p, id, region]);
      return Promise.resolve((over.probe ?? (() => "ok"))(p, id, region));
    },
    quotas: (ids) =>
      Promise.resolve(new Map(ids.map((id) => [id, { requests_per_minute: 50, tokens_per_minute: 200_000 }]))),
  };
}

describe("model access per role", () => {
  it("checks the one model each role calls, its preferred model's route, and offers no other", async () => {
    const p = ports({});
    const r = await checkModelAccess(LOCK, p);
    expect(r.mode).toBe("on");
    // A model served only through a profile is chosen as the hub region's profile.
    for (const role of ROLES) {
      expect(r.roles[role].chosen).toBe(callIdOf(LOCK, role, HUB));
      expect(r.roles[role].candidates, role).toEqual([callIdOf(LOCK, role, HUB)]);
      expect(r.roles[role], role).not.toHaveProperty("fallbacks");
    }
    // Admin first, then the role, both from the hub region, for each choice; no probe goes to a destination.
    const lead = callIdOf(LOCK, "lead", HUB);
    expect(p.calls.slice(0, 2)).toEqual([
      ["admin", lead, HUB],
      ["agent_role", lead, HUB],
    ]);
    expect(new Set(p.calls.map(([, , region]) => region))).toEqual(new Set([HUB]));
    expect(r.probes_used).toBe(8);
    expect(r.quotas.get(lead)).toEqual({
      requests_per_minute: 50,
      tokens_per_minute: 200_000,
    });
  });

  it("refuses a role whose model the account does not list, and never offers the next one in its place", async () => {
    const refuterIds = LOCK.roles.refuter.allow;
    const p = ports({ models: EVERY_ID.filter((id) => id !== refuterIds[0]).map(fm) });
    const r = await checkModelAccess(LOCK, p);
    expect(r.roles.refuter.chosen).toBeNull();
    expect(r.roles.refuter.missing).toEqual([refuterIds[0]]);
    expect(r.roles.refuter.candidates).toEqual([]);
    expect(p.calls.some(([, id]) => id === refuterIds[1])).toBe(false);
    expect(r.roles.refuter.explanation).toMatch(/^MODEL_NOT_CALLABLE: refuter cannot call /);
    expect(r.mode).toBe("rules_only");
  });

  it("completes rules only when any role has no callable model, and says so", async () => {
    const r = await checkModelAccess(
      LOCK,
      ports({
        models: EVERY_ID.filter((id) => !LOCK.roles.refuter.allow.includes(id)).map(fm),
        profiles: EVERY_PROFILE.filter((p) => !LOCK.roles.refuter.allow.some((id) => p.id.endsWith(`.${id}`))),
      }),
    );
    expect(r.mode).toBe("rules_only");
    expect(r.roles.refuter.chosen).toBeNull();
    expect(r.lines).toContain(RULES_ONLY_SENTENCE);
    expect(r.scp).toBeNull();
  });

  it("explains the Anthropic use-case form and the Marketplace subscription by name when the account lacks access", async () => {
    const r = await checkModelAccess(
      LOCK,
      ports({ probe: (_p, id) => (id.includes("anthropic.") || id.startsWith("openai.") ? "no_access" : "ok") }),
      { maxProbes: 40 },
    );
    // In commercial regions the Model access page has nothing to request: the form is sent from the Model catalog or
    // the Anthropic providers page, and the first call starts the Marketplace subscription.
    expect(r.roles.lead.explanation).toContain("use-case form");
    expect(r.roles.lead.explanation).toContain("Model catalog");
    expect(r.roles.lead.explanation).toContain("aws-marketplace:Subscribe");
    expect(r.roles.lead.explanation).not.toContain("Model access");
    expect(r.roles.refuter.chosen).toBeNull();
    // gpt-oss is served to every account with no Marketplace product: a refusal is a policy or the region.
    const openai = r.roles.refuter.attempts.find((a) => a.model === LOCK.roles.refuter.allow[0]);
    expect(openai?.explanation).toContain("needs no subscription and no access request");
    expect(openai?.explanation).not.toMatch(/Marketplace|Model access/);
  });

  it("says a Legacy model is closed to accounts that have not used it, naming its end of life", async () => {
    const opus = LOCK.roles.lead.allow[0] as string;
    const legacy = {
      ...LOCK,
      serving: {
        ...LOCK.serving,
        [opus]: { ...LOCK.serving[opus], lifecycle: { state: "legacy", eol: "2027-05-01" } },
      },
    } as ModelsLock;
    const r = await checkModelAccess(legacy, ports({ probe: (_p, id) => (id.includes(opus) ? "no_access" : "ok") }));
    // The lead takes no other model; the refused attempt says why.
    const refused = r.roles.lead.attempts.find((a) => a.model.includes(opus))?.explanation;
    expect(refused).toContain("Legacy");
    expect(refused).toContain("2027-05-01");
    expect(refused).not.toContain("use-case form");
  });

  it("names the role's own denial when the administrator can call the model and Wardensec-Agent-Invoke cannot", async () => {
    const r = await checkModelAccess(LOCK, ports({ probe: (p) => (p === "admin" ? "ok" : "no_access") }));
    expect(r.mode).toBe("rules_only");
    expect(r.roles.triage.attempts[0]?.explanation).toContain(AGENT_INVOKE_ROLE);
    expect(r.roles.triage.attempts[0]?.explanation).toContain("service control policy");
  });

  it("probes a geographic profile from the hub region alone, and names every region it routes to as a prerequisite", async () => {
    // A probe sent to a destination would test that region's own routing; the profile's destinations from the hub
    // region are instead named as regions a policy must allow. The bare id is never probed.
    const geo = callIdOf(LOCK, "lead", HUB);
    const p = ports({});
    const r = await checkModelAccess(LOCK, p, { maxProbes: 40 });
    const regions = p.calls.filter(([who, id]) => who === "agent_role" && id === geo).map(([, , region]) => region);
    expect(regions).toEqual([HUB]);
    expect(r.roles.lead.chosen).toBe(geo);
    expect(r.roles.lead.routes_to).toEqual(US);
    expect(p.calls.some(([, id]) => id === LOCK.roles.lead.allow[0])).toBe(false);
    expect(r.lines).toContain(destinationsSentence(geo, US, HUB));
    expect(destinationsSentence(geo, US, HUB)).toContain("must allow bedrock:InvokeModel in each of them");
  });

  it("never probes past its limit, and says what it did not check", async () => {
    const p = ports({});
    const r = await checkModelAccess(LOCK, p, { maxProbes: 3 });
    expect(p.calls.length).toBe(3);
    expect(r.probes_used).toBe(3);
    expect(r.mode).toBe("rules_only");
    expect(r.roles.triage.attempts[0]?.outcome).toBe("not_probed");
    expect(r.roles.triage.explanation).toContain("probe limit");
  });

  it("offers the nearest geography's profile when Bedrock is not offered in the hub region", async () => {
    const r = await checkModelAccess(LOCK, { ...ports({ listFails: true }), region: "eu-north-1" });
    expect(r.bedrock_in_region).toBe(false);
    expect(r.geography).toBe("eu");
    expect(r.mode).toBe("rules_only");
    expect(r.lines.join(" ")).toContain("eu.");
  });

  it("states the daily spending stops from the release's ceilings", () => {
    expect(hardCeilingSentence(DEFAULT_AGENT_CEILINGS)).toBe(
      "Spending stops at $15 a day, plus $30 a day only while an attack is in progress.",
    );
  });

  it("recommends a policy that keeps the chosen models to Wardensec-Agent-Invoke and named roles", async () => {
    const r = await checkModelAccess(LOCK, ports({}), { alsoAllowRoles: ["SecurityTeam"] });
    if (r.scp === null) throw new Error("expected a policy");
    const doc = JSON.parse(r.scp) as {
      Statement: { Effect: string; Action: string[]; Resource: string[]; Condition: Record<string, unknown> }[];
    };
    const st = doc.Statement[0];
    expect(st?.Effect).toBe("Deny");
    expect(st?.Action).toEqual(["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]);
    for (const role of ROLES)
      expect(st?.Resource).toContain(`arn:aws:bedrock:*::foundation-model/${LOCK.roles[role].allow[0]}`);
    expect(st?.Condition).toEqual({
      ArnNotLike: {
        "aws:PrincipalArn": [`arn:aws:iam::*:role/${AGENT_INVOKE_ROLE}`, "arn:aws:iam::*:role/SecurityTeam"],
      },
    });
    await expect(checkModelAccess(LOCK, ports({}), { alsoAllowRoles: ["bad role*"] })).rejects.toThrow();
  });

  it("reads a probe that throws as failed, not as an install failure", async () => {
    const p = ports({});
    const r = await checkModelAccess(LOCK, {
      ...p,
      probe: () => Promise.reject(new Error("socket hang up")),
    });
    expect(r.mode).toBe("rules_only");
    expect(r.roles.lead.attempts[0]?.outcome).toBe("failed");
  });

  it("maps the runtime's closed error codes onto probe outcomes", () => {
    expect(outcomeOfAgentError("AGENT_NO_ACCESS")).toBe("no_access");
    // A Bedrock AccessDenied, whichever policy type AWS named, is a model the role cannot reach.
    expect(outcomeOfAgentError("AGENT_DENIED_ORG_POLICY")).toBe("no_access");
    expect(outcomeOfAgentError("AGENT_DENIED_IDENTITY")).toBe("no_access");
    expect(outcomeOfAgentError("AGENT_DENIED_UNNAMED")).toBe("no_access");
    for (const code of AGENT_ERROR_CODES) expect(outcomeOfAgentError(code), code).not.toBeUndefined();
    expect(outcomeOfAgentError("AGENT_MODEL_UNAVAILABLE")).toBe("not_in_region");
    expect(outcomeOfAgentError("AGENT_THROTTLED")).toBe("throttled");
    expect(outcomeOfAgentError("AGENT_PROVIDER_ERROR")).toBe("failed");
  });
});
