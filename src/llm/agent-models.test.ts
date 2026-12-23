import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { assumeInvokeOnly, invokeOnlyClient, sessionPolicy } from "../agent/credentials.js";
import type { AgentPolicy } from "../agent/policy.js";
import kernelServing from "../authority/kernel/data/model-serving.json" with { type: "json" };
import {
  AGENT_MODEL_ALLOW,
  AGENT_MODEL_SERVING,
  agentModelChoices,
  makerOf as kernelMakerOf,
} from "../authority/kernel/policykeys/intel.js";
import { evaluateChange, POLICY_DEFAULT_WHY } from "../authority/kernel/policykeys.js";
import type { BedrockRuntimeClient, ConverseInput } from "../awslite/svc/bedrock-runtime.js";
import { RELEASE_MODELS_LOCK } from "../checks/models.js";
import {
  type AgentModelRelease,
  agentModelArns,
  agentModelGrant,
  agentRoutedModelArns,
  MAX_AGENT_MODEL_ARNS,
} from "../gate/derived/agent-models.js";
import { resolveParam, type ValueEnv } from "../install/param-sources.js";
import {
  geographyOf,
  idsOf,
  preferredRoute,
  routeArns,
  routeOf,
  type Serving,
  servingProblems,
} from "../model/bedrock-serving.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../model/config.js";
import { read } from "../model/estate-read.js";
import { isGeoProfile, makerOf } from "../model/makers.js";
import { agentGrantOf } from "../run/agents/ports.js";
import { type BedrockReadPorts, checkModelAccess } from "../setup/agents.js";
import { BedrockProvider } from "./bedrock.js";
import { sealProjection } from "./project.js";
import { tierPrompt } from "./prompts.js";

// The Anthropic models on Bedrock are invocable on demand only through cross-region inference profiles.
// models.lock and the kernel hold each role's base model with the profiles AWS publishes for it; a profile id goes from
// the lock through the gate's grant, the hub parameter, the session policy and the invoke client to the Converse call;
// a bare id for a profile-only model is refused when it is chosen, naming the profile to use.

const LOCK = ModelsLock.parse(JSON.parse(readFileSync(new URL("../../models.lock", import.meta.url), "utf8")));
const OPUS = "anthropic.claude-opus-4-5-20251101-v1:0";
const HAIKU = "anthropic.claude-haiku-4-5-20251001-v1:0";
const SONNET = "anthropic.claude-sonnet-4-6";
// The roles' models; the older ones above are in no allow list, only in the alpha.4 catalog (AGENT_MODEL_SERVING),
// which routes a choice signed under that release.
const OPUS55 = "anthropic.claude-opus-5-5";
const HAIKU55 = "anthropic.claude-haiku-5-5";
const SONNET55 = "anthropic.claude-sonnet-5-5";
const GPT = "openai.gpt-oss-120b-1:0";
const ACCOUNT = "111122223333";
const EU6 = ["eu-central-1", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-3"];
const fm = (region: string, id: string) => `arn:aws:bedrock:${region}::foundation-model/${id}`;
const profileArn = (region: string, id: string) => `arn:aws:bedrock:${region}:${ACCOUNT}:inference-profile/${id}`;
const folded = (policy: Record<string, unknown>) => ({ status: "folded", policy }) as never;
const agentPolicy = (models: AgentPolicy["models"], home_region: string): AgentPolicy => ({
  ceilings: DEFAULT_AGENT_CEILINGS,
  max_cases: 6,
  models,
  allow_global_profile: false,
  home_region,
  proposals: [],
});

describe("models.lock serving", () => {
  it("holds, for every model a role allows, a profile entry or an on-demand mark with a reason", () => {
    const bases = [...new Set(Object.values(LOCK.roles).flatMap((r) => r.allow))];
    expect(servingProblems(LOCK.serving, bases)).toEqual([]);
    for (const base of bases) {
      const m = LOCK.serving[base];
      expect(m, base).toBeDefined();
      const profiled = Object.keys(m?.profiles ?? {}).length > 0 || m?.global !== null;
      const onDemand = (m?.on_demand.length ?? 0) > 0 && (m?.reason ?? "").length > 0;
      expect(profiled || onDemand, base).toBe(true);
    }
  });

  it("is the kernel's copy and the checks function's, and the allow lists still name base models", () => {
    expect(LOCK.serving).toEqual(kernelServing);
    expect(RELEASE_MODELS_LOCK.serving).toEqual(LOCK.serving);
    for (const role of ["lead", "triage", "hunt", "refuter"] as const) {
      expect(LOCK.roles[role].allow).toEqual(AGENT_MODEL_ALLOW[role]);
    }
  });

  it("carries the geographic profiles AWS publishes for the Claude models, with global kept apart", () => {
    // The older generation is in the alpha.4 catalog only, never in the release's table.
    for (const old of [OPUS, SONNET, HAIKU]) expect(LOCK.serving[old], old).toBeUndefined();
    expect(Object.keys(AGENT_MODEL_SERVING[OPUS]?.profiles ?? {}).sort()).toEqual([`eu.${OPUS}`, `us.${OPUS}`]);
    expect(Object.keys(AGENT_MODEL_SERVING[SONNET]?.profiles ?? {}).sort()).toEqual(
      ["au", "eu", "jp", "us"].map((g) => `${g}.${SONNET}`),
    );
    expect(Object.keys(AGENT_MODEL_SERVING[HAIKU]?.profiles ?? {}).sort()).toEqual(
      ["au", "eu", "in", "jp", "us"].map((g) => `${g}.${HAIKU}`),
    );
    expect(AGENT_MODEL_SERVING[OPUS]?.global?.id).toBe(`global.${OPUS}`);
    expect(AGENT_MODEL_SERVING[OPUS]?.on_demand).toEqual([]);
    // The 5.5 models: Opus is also served in-region on demand in London, so its bare id is a choice.
    for (const [base, geos] of [
      [OPUS55, ["au", "eu", "jp", "us"]],
      [SONNET55, ["au", "eu", "us"]],
      [HAIKU55, ["au", "eu", "jp", "us"]],
    ] as const) {
      expect(Object.keys(LOCK.serving[base]?.profiles ?? {}).sort(), base).toEqual(geos.map((g) => `${g}.${base}`));
      expect(LOCK.serving[base]?.global?.id, base).toBe(`global.${base}`);
    }
    expect(LOCK.serving[OPUS55]?.on_demand).toEqual(["eu-west-2"]);
    expect(LOCK.serving[SONNET55]?.on_demand).toEqual([]);
    expect(LOCK.serving[HAIKU55]?.on_demand).toEqual([]);
    expect(agentModelChoices("lead")).toEqual([
      OPUS55,
      ...["au", "eu", "jp", "us", "global"].map((g) => `${g}.${OPUS55}`),
    ]);
  });

  it("refuses a lock that names a profile in an allow list or leaves a model unserved", () => {
    const raw = JSON.parse(readFileSync(new URL("../../models.lock", import.meta.url), "utf8"));
    const profiled = structuredClone(raw);
    profiled.roles.lead.allow = [`us.${OPUS}`];
    expect(ModelsLock.safeParse(profiled).success).toBe(false);
    const unserved = structuredClone(raw);
    delete unserved.serving[GPT];
    expect(ModelsLock.safeParse(unserved).success).toBe(false);
    const noReason = structuredClone(raw);
    delete noReason.serving[GPT].reason;
    expect(ModelsLock.safeParse(noReason).success).toBe(false);
  });
});

describe("profile ids and geography", () => {
  it("reads the maker and the geography through every real prefix", () => {
    for (const p of ["us", "eu", "apac", "au", "jp", "in", "us-gov"]) {
      expect(isGeoProfile(`${p}.${HAIKU}`)).toBe(true);
      expect(makerOf(`${p}.${HAIKU}`)).toBe("anthropic");
      expect(kernelMakerOf(`${p}.${HAIKU}`)).toBe("anthropic");
    }
    expect(makerOf(`global.${HAIKU}`)).toBe("anthropic");
    expect(isGeoProfile(`global.${HAIKU}`)).toBe(false);
    expect(makerOf("us.meta.llama4-maverick-17b-instruct-v1:0")).toBe("meta");
  });

  it("takes a region's geography from the profiles that serve it, never from the region's name", () => {
    // Canada calls the US profile; Tokyo has a Japanese profile and no APAC one for Claude; Singapore has none.
    expect(preferredRoute(LOCK.serving, SONNET55, "ca-central-1", false)).toMatchObject({
      ok: true,
      route: { kind: "geo", invoke: `us.${SONNET55}` },
    });
    expect(preferredRoute(LOCK.serving, HAIKU55, "ap-northeast-1", false)).toMatchObject({
      ok: true,
      route: { kind: "geo", invoke: `jp.${HAIKU55}`, destinations: ["ap-northeast-1", "ap-northeast-3"] },
    });
    expect(preferredRoute(LOCK.serving, OPUS55, "ap-southeast-1", false).ok).toBe(false);
    expect(preferredRoute(LOCK.serving, OPUS55, "ap-southeast-1", true)).toMatchObject({
      ok: true,
      route: { kind: "global", invoke: `global.${OPUS55}` },
    });
    expect(geographyOf(LOCK.serving, "ca-central-1")).toBe("us");
    // Hyderabad's only Claude profile (in the alpha.4 catalog) is the Indian one, not an Asia Pacific guess from its name.
    expect(geographyOf(AGENT_MODEL_SERVING, "ap-south-2")).toBe("in");
    expect(geographyOf(LOCK.serving, "ap-south-2")).toBeNull();
    expect(geographyOf(LOCK.serving, "af-south-1")).toBeNull();
  });
});

describe("a profile id from models.lock to the invoke call and the policy", () => {
  it("round-trips: kernel row, gate grant, hub parameter, session policy, invoke client, Converse", async () => {
    const lead = `eu.${OPUS55}`;
    // The keeper's signed choice.
    const verdict = evaluateChange({ key: "agents.models", op: "set", subject: "lead", value: lead }, {});
    expect(verdict.ok).toBe(true);

    // The gate's grant, two lists from the one choice: the profile and the on-demand model, called directly; and the
    // model in each region the profile routes to from there, reachable only through the profile.
    const policy = { "llm.enabled": true, "agents.models": { lead, triage: "off", hunt: "off", refuter: GPT } };
    const where = { partition: "aws", region: "eu-west-1", account: ACCOUNT };
    const direct = [profileArn("eu-west-1", lead), fm("eu-west-1", GPT)].sort();
    const routed = EU6.map((r) => fm(r, OPUS55));
    expect(agentModelGrant(folded(policy), where)).toEqual({ ok: true, value: { models: direct, routed } });
    expect(agentModelArns(folded(policy), where)).toEqual({ ok: true, value: direct });
    expect(agentRoutedModelArns(folded(policy), where)).toEqual({ ok: true, value: routed });
    const expected = [...direct, ...routed].sort();

    // The hub parameter takes the list as it is.
    const env: ValueEnv = {
      context: { region: "eu-west-1", accountId: ACCOUNT },
      outputs: {},
      estate: { "authority.agentModelArns": read(direct) },
      release: {},
      keeper: {},
      docs: {},
    };
    expect(resolveParam("AgentModelArns", env)).toEqual({ ok: true, value: direct });

    // The run reads the two lists back from the invoke role's grant, as the hub stack wrote the parameters into it:
    // the direct list unconditioned, the routed list callable only through the chosen profile.
    const grant = {
      Version: "2012-10-17",
      Statement: [
        { Effect: "Allow", Action: "bedrock:InvokeModel", Resource: direct },
        {
          Effect: "Allow",
          Action: "bedrock:InvokeModel",
          Resource: routed,
          Condition: { StringEquals: { "bedrock:InferenceProfileArn": [profileArn("eu-west-1", lead)] } },
        },
      ],
    };
    expect(agentGrantOf(JSON.stringify(grant))).toEqual(read({ models: direct, routed }));

    // The session policy names the profile, and the model once with any region; well under STS's 2048 characters.
    const session = JSON.parse(sessionPolicy(expected));
    expect(session.Statement[0].Resource).toEqual([
      fm("*", OPUS55),
      profileArn("eu-west-1", lead),
      fm("eu-west-1", GPT),
    ]);

    // The invoke client and the provider pass the profile id to Converse.
    const creds = await assumeInvokeOnly(
      async (i) => ({
        credentials: { accessKeyId: "A", secretAccessKey: "S", sessionToken: "T", expiration: new Date(9e12) },
        assumedRoleArn: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Agent-Invoke/${i.roleSessionName}`,
      }),
      { partition: "aws", hubAccountId: ACCOUNT, models: expected, sessionName: "wardensec-agent-run1", nowMs: 0 },
    );
    const calls: ConverseInput[] = [];
    const inner: BedrockRuntimeClient = {
      converse: (input) => {
        calls.push(input);
        return Promise.reject(new Error("stop"));
      },
    };
    const client = invokeOnlyClient(creds, { region: "eu-west-1", now: () => new Date(0) }, () => inner);
    const provider = new BedrockProvider({
      client,
      lock: LOCK,
      prices: null,
      promptLeakCanary: "ref-leak-1",
      policy: agentPolicy({ lead, triage: "off", hunt: "off", refuter: GPT }, "eu-west-1"),
    });
    expect(provider.modelFor("lead")).toBe(lead);
    await provider
      .complete({
        run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
        tier: "t2",
        system: tierPrompt("t2"),
        user: sealProjection({ a: 1 }),
        attempt: "primary",
      })
      .catch(() => undefined);
    expect(calls.map((c) => c.modelId)).toEqual([lead]);
  });

  it("routes each role's preferred model for the home region when nobody chose one", () => {
    const got = agentModelGrant(folded({ "llm.enabled": true }), {
      partition: "aws",
      region: "us-east-1",
      account: ACCOUNT,
    });
    const us = ["us-east-1", "us-east-2", "us-west-2"];
    expect(got).toEqual({
      ok: true,
      value: {
        models: [
          ...[OPUS55, HAIKU55, SONNET55].map((id) => profileArn("us-east-1", `us.${id}`)),
          fm("us-east-1", GPT),
        ].sort(),
        routed: [OPUS55, HAIKU55, SONNET55].flatMap((id) => us.map((r) => fm(r, id))).sort(),
      },
    });
  });

  it("grants a global profile only under a signed agents.allow_global_profile", () => {
    const models = { lead: `global.${OPUS55}`, triage: "off", hunt: "off", refuter: "off" };
    const where = { partition: "aws", region: "us-east-1", account: ACCOUNT };
    const off = agentModelGrant(folded({ "llm.enabled": true, "agents.models": models }), where);
    expect(off.ok).toBe(false);
    const on = agentModelGrant(
      folded({ "llm.enabled": true, "agents.models": models, "agents.allow_global_profile": true }),
      where,
    );
    // The global profile is called directly; the model in the home region and the model with no region are reached
    // only through it.
    expect(on).toEqual({
      ok: true,
      value: {
        models: [profileArn("us-east-1", `global.${OPUS55}`)],
        routed: [fm("", OPUS55), fm("us-east-1", OPUS55)],
      },
    });
    expect(resolveParam("AgentModelArns", { ...envOf(on.ok ? on.value.models : []) })).toMatchObject({ ok: true });
  });

  it("never grants a profile from a region it is not called from", () => {
    const models = { lead: `us.${OPUS55}`, triage: "off", hunt: "off", refuter: "off" };
    const where = { partition: "aws", region: "eu-west-1", account: ACCOUNT };
    const refused = {
      ok: false,
      notRead: `not read: agents.models: lead: us.${OPUS55} cannot be called from eu-west-1: use eu.${OPUS55}.`,
    };
    const policy = folded({ "llm.enabled": true, "agents.models": models });
    expect(agentModelGrant(policy, where)).toEqual(refused);
    expect(agentModelArns(policy, where)).toEqual(refused);
    expect(agentRoutedModelArns(policy, where)).toEqual(refused);
  });
});

// The invoke grant is two lists derived from one signed choice. IAM allows a request on any matching Allow
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html), so an ARN in both lists
// would void the profile condition on the routed one: a foundation-model ARN a role calls on demand stays only in
// AgentModelArns, and AgentRoutedModelArns holds only what a chosen profile alone reaches.
describe("the two invoke lists from one signed choice", () => {
  const ROLES = ["lead", "triage", "hunt", "refuter"] as const;
  const RELEASE: AgentModelRelease = {
    roles: Object.fromEntries(ROLES.map((r) => [r, { allow: AGENT_MODEL_ALLOW[r] }])),
    serving: AGENT_MODEL_SERVING,
  };
  // Two roles that share a base model the home region serves on demand and through a geographic profile: Sonnet 4.6 in
  // the alpha.4 catalog, on demand in eu-west-2 and through the EU profile from there.
  const SHARED: AgentModelRelease = {
    roles: {
      lead: { allow: [SONNET] },
      triage: { allow: [HAIKU] },
      hunt: { allow: [SONNET] },
      refuter: { allow: [GPT] },
    },
    serving: AGENT_MODEL_SERVING,
  };
  const LONDON = { partition: "aws", region: "eu-west-2", account: ACCOUNT };
  const EU7 = [...EU6, "eu-west-2"].sort();

  it("puts the shared home-region ARN only in AgentModelArns, and the profile's other destinations only in the routed list", () => {
    const policy = {
      "llm.enabled": true,
      "agents.models": { lead: SONNET, triage: "off", hunt: `eu.${SONNET}`, refuter: "off" },
    };
    const got = agentModelGrant(folded(policy), LONDON, SHARED);
    expect(got).toEqual({
      ok: true,
      value: {
        models: [fm("eu-west-2", SONNET), profileArn("eu-west-2", `eu.${SONNET}`)].sort(),
        routed: EU6.map((r) => fm(r, SONNET)),
      },
    });
    // The same two roles the other way round derive the same grant.
    const swapped = {
      ...policy,
      "agents.models": { lead: `eu.${SONNET}`, triage: "off", hunt: SONNET, refuter: "off" },
    };
    expect(agentModelGrant(folded(swapped), LONDON, SHARED)).toEqual(got);
    // Through the profile alone, the home region's model is reachable only through it.
    const profiled = {
      ...policy,
      "agents.models": { lead: "off", triage: "off", hunt: `eu.${SONNET}`, refuter: "off" },
    };
    expect(agentModelGrant(folded(profiled), LONDON, SHARED)).toEqual({
      ok: true,
      value: { models: [profileArn("eu-west-2", `eu.${SONNET}`)], routed: EU7.map((r) => fm(r, SONNET)) },
    });
    // A global profile beside the same on-demand model: the home region's ARN stays direct, the regionless one routed.
    const global = {
      "llm.enabled": true,
      "agents.allow_global_profile": true,
      "agents.models": { lead: SONNET, triage: "off", hunt: `global.${SONNET}`, refuter: "off" },
    };
    expect(agentModelGrant(folded(global), LONDON, SHARED)).toEqual({
      ok: true,
      value: {
        models: [fm("eu-west-2", SONNET), profileArn("eu-west-2", `global.${SONNET}`)].sort(),
        routed: [fm("", SONNET)],
      },
    });
  });

  it("refuses both lists when the choice is unread, never one without the other", () => {
    const where = { partition: "aws", region: "eu-west-1", account: ACCOUNT };
    const unread = [
      [{ status: "awaiting_genesis", policy: {} }, where],
      [{ status: "folded", policy: { "llm.enabled": "yes" } }, where],
      [{ status: "folded", policy: { "agents.allow_global_profile": 1 } }, where],
      [{ status: "folded", policy: { "agents.models": ["lead"] } }, where],
      [{ status: "folded", policy: { "agents.models": { lead: 7 } } }, where],
      [
        { status: "folded", policy: {} },
        { ...where, region: "Mars" },
      ],
      [
        { status: "folded", policy: {} },
        { ...where, account: "1" },
      ],
    ] as const;
    for (const [state, at] of unread) {
      const grant = agentModelGrant(state as never, at);
      expect(grant.ok, JSON.stringify(state)).toBe(false);
      expect(agentModelArns(state as never, at)).toEqual(grant);
      expect(agentRoutedModelArns(state as never, at)).toEqual(grant);
    }
  });

  it("holds the cap over both lists together", () => {
    // A profile that routes to more regions than one list may carry beside the other list's on-demand model.
    const wide = Array.from({ length: MAX_AGENT_MODEL_ARNS - 1 }, (_, i) => `xx-wide-${i + 1}`);
    const serving: Serving = {
      ...AGENT_MODEL_SERVING,
      [SONNET]: {
        ...(AGENT_MODEL_SERVING[SONNET] as Serving[string]),
        profiles: { [`eu.${SONNET}`]: { "eu-west-2": wide } },
      },
    };
    const release: AgentModelRelease = { ...SHARED, serving };
    const one = {
      "llm.enabled": true,
      "agents.models": { lead: "off", triage: "off", hunt: `eu.${SONNET}`, refuter: "off" },
    };
    const fits = agentModelGrant(folded(one), LONDON, release);
    expect(fits.ok && fits.value.models.length + fits.value.routed.length).toBe(MAX_AGENT_MODEL_ARNS);
    const two = { ...one, "agents.models": { ...one["agents.models"], refuter: GPT } };
    const over = agentModelGrant(folded(two), LONDON, release);
    expect(over).toEqual({ ok: false, notRead: "not read: agents.models" });
  });

  // Every choice the serving table allows, from every region it names, with and without the global profile signed:
  // the release's own table, and the shared table where an overlap can arise.
  it("never overlaps, loses no ARN a route needs, and routes only foundation models a chosen profile alone reaches", () => {
    let checked = 0;
    let shared = 0;
    const failures: string[] = [];
    for (const release of [RELEASE, SHARED]) {
      const regions = new Set<string>();
      for (const m of Object.values(release.serving)) {
        for (const r of m.on_demand) regions.add(r);
        for (const p of Object.values(m.profiles)) for (const r of Object.keys(p)) regions.add(r);
        for (const r of m.global?.sources ?? []) regions.add(r);
      }
      for (const region of [...regions].sort()) {
        const where = { partition: "aws", region, account: ACCOUNT };
        for (const allowGlobal of [false, true]) {
          // Each role's options from this region: unset, off, or an id routeOf accepts.
          const options = ROLES.map((role) => {
            const ids = (release.roles[role]?.allow ?? []).flatMap((b) => idsOf(release.serving, b));
            const callable = [...new Set(ids)].filter((id) => routeOf(release.serving, id, region, allowGlobal).ok);
            return [undefined, "off", ...callable] as (string | undefined)[];
          });
          const combos: (string | undefined)[][] = [[]];
          for (const opts of options) {
            const next: (string | undefined)[][] = [];
            for (const c of combos) for (const o of opts) next.push([...c, o]);
            combos.splice(0, combos.length, ...next);
          }
          for (const combo of combos) {
            const models: Record<string, string> = {};
            ROLES.forEach((role, i) => {
              const v = combo[i];
              if (v !== undefined) models[role] = v;
            });
            const policy = { "llm.enabled": true, "agents.allow_global_profile": allowGlobal, "agents.models": models };
            const got = agentModelGrant(folded(policy), where, release);
            // The oracle: each role's route and the ARNs it needs, computed apart from the derivation.
            const direct = new Set<string>();
            const throughProfile = new Set<string>();
            const needed = new Set<string>();
            for (const [i, role] of ROLES.entries()) {
              const v = combo[i];
              if (v === "off") continue;
              const answer =
                v === undefined
                  ? preferredRoute(release.serving, release.roles[role]?.allow[0] ?? "", region, allowGlobal)
                  : routeOf(release.serving, v, region, allowGlobal);
              if (!answer.ok) continue;
              const arns = routeArns(answer.route, "aws", region, ACCOUNT);
              for (const a of arns) needed.add(a);
              if (answer.route.kind === "in_region") for (const a of arns) direct.add(a);
              else for (const a of arns) (a.includes(":inference-profile/") ? direct : throughProfile).add(a);
            }
            // Plain comparisons here, and one assertion over every failure at the end: the enumeration is large.
            const fail = (why: string) => failures.push(`${region} ${allowGlobal} ${JSON.stringify(models)}: ${why}`);
            const same = (xs: readonly string[], want: ReadonlySet<string>) =>
              xs.length === want.size && xs.every((x) => want.has(x));
            const ordered = (xs: readonly string[]) => xs.every((x, i) => i === 0 || (xs[i - 1] as string) < x);
            if (!got.ok) {
              if (needed.size <= MAX_AGENT_MODEL_ARNS) fail(`refused: ${got.notRead}`);
              continue;
            }
            const { models: m, routed: r } = got.value;
            const inM = new Set(m);
            if (r.some((a) => inM.has(a))) fail("an ARN in both lists");
            if (!same([...m, ...r], needed)) fail("the lists are not every ARN the routes need");
            if (!same(m, direct)) fail("AgentModelArns is not the profiles and on-demand models");
            if (!same(r, new Set([...throughProfile].filter((a) => !direct.has(a)))))
              fail("AgentRoutedModelArns is not what only a profile reaches");
            if (!r.every((a) => /^arn:aws:bedrock:[a-z0-9-]*::foundation-model\//.test(a)))
              fail("a routed ARN is not a foundation model");
            if (m.length + r.length > MAX_AGENT_MODEL_ARNS) fail("over the cap");
            if (!ordered(m) || !ordered(r)) fail("not sorted and unique");
            if ([...throughProfile].some((a) => direct.has(a))) shared++;
            checked++;
          }
        }
      }
    }
    // The enumeration reached choices where a profile and an on-demand route share an ARN, so the rule was exercised.
    expect(failures.slice(0, 5)).toEqual([]);
    expect(checked).toBeGreaterThan(1000);
    expect(shared).toBeGreaterThan(0);
    // Thousands of derivations: a budget that holds while other suites share the machine.
  }, 120_000);
});

describe("a bare id for a profile-only model", () => {
  it("is refused when it is chosen, naming the profile to use", () => {
    const verdict = evaluateChange({ key: "agents.models", op: "set", subject: "lead", value: OPUS }, {});
    expect(verdict).toMatchObject({ ok: false, reason: "model_needs_profile" });
    expect(routeOf(AGENT_MODEL_SERVING, OPUS, "us-east-1", false)).toEqual({
      ok: false,
      sentence: `${OPUS} is not served on demand in us-east-1; it is called through an inference profile: use us.${OPUS}.`,
    });
    // An on-demand model is still choosable by its bare id, where the region serves it.
    expect(evaluateChange({ key: "agents.models", op: "set", subject: "refuter", value: GPT }, {}).ok).toBe(true);
    expect(routeOf(AGENT_MODEL_SERVING, GPT, "us-east-1", false).ok).toBe(true);
    expect(routeOf(AGENT_MODEL_SERVING, GPT, "eu-west-3", false).ok).toBe(false);
  });

  it("is never called: the provider and the run refuse it", () => {
    const provider = new BedrockProvider({
      client: { converse: () => Promise.reject(new Error("never")) },
      lock: LOCK,
      prices: null,
      promptLeakCanary: "ref-leak-1",
      policy: agentPolicy({ lead: OPUS }, "us-east-1"),
    });
    expect(() => provider.modelFor("lead")).toThrow();
  });
});

describe("the install's model-access check through profiles", () => {
  const profileOnly = (ids: readonly string[]) => ids.map((modelId) => ({ modelId, outputModalities: ["TEXT"] }));
  const ports = (outcome: (id: string) => Awaited<ReturnType<BedrockReadPorts["probe"]>>): BedrockReadPorts => ({
    region: "us-east-1",
    listFoundationModels: async () => profileOnly([OPUS55, HAIKU55, SONNET55, GPT]) as never,
    listInferenceProfiles: async () =>
      [OPUS55, HAIKU55, SONNET55].map((id) => ({ id: `us.${id}`, status: "ACTIVE", modelArns: [] })) as never,
    probe: async (_who, id) => outcome(id),
    quotas: async () => new Map(),
  });

  it("probes and chooses the region's profile for each profile-only model, and turns the agents on", async () => {
    const probed: string[] = [];
    const report = await checkModelAccess(
      LOCK,
      ports((id) => {
        probed.push(id);
        return "ok";
      }),
    );
    expect(report.mode).toBe("on");
    expect(report.roles.lead.chosen).toBe(`us.${OPUS55}`);
    expect(report.roles.triage.chosen).toBe(`us.${HAIKU55}`);
    expect(report.roles.hunt.chosen).toBe(`us.${SONNET55}`);
    expect(report.roles.refuter.chosen).toBe(GPT);
    expect(probed).not.toContain(OPUS55);
    expect(report.geography).toBe("us");
  });

  it("names the Anthropic form where the commercial console keeps it, and the regions the profile may use", async () => {
    const report = await checkModelAccess(
      LOCK,
      ports((id) => (id === `us.${OPUS55}` ? "no_access" : "ok")),
    );
    expect(report.mode).toBe("rules_only");
    expect(report.roles.lead.explanation).toMatch(/^MODEL_NOT_CALLABLE: lead cannot call /);
    expect(report.roles.lead.explanation).toContain(
      `The account cannot call us.${OPUS55} yet. Anthropic asks for a one-time use-case form per account or organization: in the Bedrock console in us-east-1, choose the model in the Model catalog or open the Anthropic providers page, and submit the form (the PutUseCaseForModelAccess API does the same). The first call also starts the model's AWS Marketplace subscription, so whoever makes it needs aws-marketplace:Subscribe. Then check again. Calls through us.${OPUS55} may be processed in us-east-1, us-east-2, us-west-2, so a policy that denies any of them refuses some calls.`,
    );
    const unserved = await checkModelAccess(
      LOCK,
      ports((id) => (id === `us.${HAIKU55}` ? "not_in_region" : "ok")),
    );
    expect(unserved.roles.triage.explanation).not.toMatch(/not offered|Model access/);
    expect(unserved.roles.triage.explanation).toMatch(/Model catalog/);
  });
});

function envOf(arns: readonly string[]): ValueEnv {
  return {
    context: { region: "us-east-1", accountId: ACCOUNT },
    outputs: {},
    estate: { "authority.agentModelArns": read([...arns]) },
    release: {},
    keeper: {},
    docs: {},
  };
}

// The default's own sentence on the Settings row is the only place a keeper reads where model calls go before choosing.
// With no keeper's choice every role takes its preferred route: the hub region itself, or the destinations of the
// region's geographic profile, never a global one. The sentence says that, and the table holds it true.
describe("the default's sentence about where model calls go", () => {
  it("names the hub region and its geography, and no unsigned route leaves them", () => {
    const why = POLICY_DEFAULT_WHY["agents.allow_global_profile"] ?? "";
    expect(why).not.toContain("your own regions");
    expect(why).toContain("geography");
    const sources = new Set(
      Object.values(AGENT_MODEL_SERVING).flatMap((m) => [
        ...m.on_demand,
        ...Object.values(m.profiles).flatMap((p) => Object.keys(p)),
      ]),
    );
    for (const region of sources) {
      for (const role of Object.keys(AGENT_MODEL_ALLOW) as (keyof typeof AGENT_MODEL_ALLOW)[]) {
        const answer = preferredRoute(AGENT_MODEL_SERVING, AGENT_MODEL_ALLOW[role][0] as string, region, false);
        if (!answer.ok) continue;
        expect(["in_region", "geo"], `${role} from ${region}`).toContain(answer.route.kind);
      }
    }
  });
});

// AWS moves models to Legacy, which no account that has not used them can call
// (https://docs.aws.amazon.com/bedrock/latest/userguide/model-lifecycle-legacy.html). A role's preferred model must be
// Active, every Legacy row names its end of life, and the hunt role prefers the Active Sonnet its card lists.
describe("the models' Bedrock lifecycle", () => {
  it("ships no Legacy model, and the hunt role prefers Sonnet 5.5; the alpha.4 catalog keeps Sonnet 4.6 as its card serves it", () => {
    for (const [base, m] of Object.entries(LOCK.serving)) expect(m.lifecycle.state, base).toBe("active");
    expect(LOCK.roles.hunt.allow).toEqual([SONNET55, OPUS55]);
    expect(LOCK.roles.lead.allow).toEqual([OPUS55]);
    expect(LOCK.roles.triage.allow).toEqual([HAIKU55]);
    expect(preferredRoute(LOCK.serving, SONNET55, "eu-west-2", false)).toMatchObject({
      ok: true,
      route: { kind: "geo", invoke: `eu.${SONNET55}`, destinations: [...EU6, "eu-west-2"].sort() },
    });
    expect(LOCK.roles.refuter.allow).toEqual(["openai.gpt-oss-120b-1:0", "amazon.nova-pro-v1:0"]);
    const s46 = AGENT_MODEL_SERVING["anthropic.claude-sonnet-4-6"];
    expect(s46?.on_demand).toEqual(["eu-west-2"]);
    expect(s46?.profiles["eu.anthropic.claude-sonnet-4-6"]?.["eu-west-2"]).toEqual([...EU6, "eu-west-2"].sort());
    expect(s46?.profiles["jp.anthropic.claude-sonnet-4-6"]?.["ap-northeast-3"]).toEqual([
      "ap-northeast-1",
      "ap-northeast-3",
    ]);
    expect(preferredRoute(AGENT_MODEL_SERVING, "anthropic.claude-sonnet-4-6", "eu-west-2", false)).toMatchObject({
      ok: true,
      route: { kind: "in_region", invoke: "anthropic.claude-sonnet-4-6" },
    });
  });

  it("refuses a lock whose preferred model is Legacy, or a Legacy row with no end of life", () => {
    const raw = JSON.parse(readFileSync(new URL("../../models.lock", import.meta.url), "utf8"));
    const legacyFirst = structuredClone(raw);
    legacyFirst.serving[SONNET55].lifecycle = { state: "legacy", eol: "2027-08-17" };
    const refused = ModelsLock.safeParse(legacyFirst);
    expect(refused.success).toBe(false);
    expect(JSON.stringify(refused.error?.issues)).toContain(`its preferred model ${SONNET55} is Legacy`);
    const noEol = structuredClone(raw);
    noEol.serving["openai.gpt-oss-120b-1:0"].lifecycle = { state: "legacy", eol: null };
    expect(JSON.stringify(ModelsLock.safeParse(noEol).error?.issues)).toContain("is Legacy with no end-of-life date");
    // Later in a list, a Legacy model with its date is allowed: a keeper who already uses it keeps it until then.
    const later = structuredClone(raw);
    later.serving["amazon.nova-pro-v1:0"].lifecycle = { state: "legacy", eol: "2027-08-17" };
    expect(later.roles.refuter.allow).toEqual([GPT, "amazon.nova-pro-v1:0"]);
    expect(ModelsLock.safeParse(later).success).toBe(true);
  });
});
