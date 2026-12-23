import { describe, expect, it } from "vitest";
import {
  AGENT_MODEL_ALLOW,
  AGENT_MODEL_SERVING,
  AGENT_ROLES,
  agentModelChoices,
} from "../authority/kernel/policykeys/intel.js";
import { AgentCallError, type BedrockRuntimeOptions, type ConverseInput } from "../awslite/svc/bedrock-runtime.js";
import { stsClient } from "../awslite/svc/sts.js";
import { MAX_AGENT_MODEL_ARNS } from "../gate/derived/agent-models.js";
import { preferredRoute, routeArns, routeOf, type Serving } from "../model/bedrock-serving.js";
import {
  AGENT_INVOKE_ROLE,
  type AssumeInvokeRequest,
  type AssumePort,
  assumeInvokeOnly,
  INVOKE_SESSION_SECONDS,
  InvokeCredentialsError,
  type InvokeOnlyCredentials,
  invokeOnlyClient,
  MAX_MODELS,
  SESSION_POLICY_MAX_CHARS,
  sessionPolicy,
} from "./credentials.js";

// A1.2: model calls use Wardensec-Agent-Invoke, assumed with a session policy naming the pinned models again; the
// credentials are an opaque, branded value that only the model client here can open, so the model path cannot read the
// estate and the read path cannot spend on models.

const HUB = "111111111111";
const MODELS = [
  "arn:aws:bedrock:eu-central-1:111111111111:inference-profile/eu.anthropic.claude-opus-4-5-20251101-v1:0",
  "arn:aws:bedrock:*::foundation-model/anthropic.claude-opus-4-5-20251101-v1:0",
];
const NOW = Date.parse("2026-10-20T08:00:00Z");
const SESSION = "wardensec-agent-r1";
const ROLE_ARN = `arn:aws:iam::${HUB}:role/${AGENT_INVOKE_ROLE}`;
const SECRET = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s3cr3t-value", sessionToken: "tok" };

function port(over: Partial<{ arn: string; expiresMs: number; fail: Error }> = {}) {
  const calls: AssumeInvokeRequest[] = [];
  const assume: AssumePort = (input) => {
    calls.push(input);
    if (over.fail !== undefined) return Promise.reject(over.fail);
    return Promise.resolve({
      credentials: { ...SECRET, expiration: new Date(over.expiresMs ?? NOW + 900_000) },
      assumedRoleArn: over.arn ?? `arn:aws:sts::${HUB}:assumed-role/${AGENT_INVOKE_ROLE}/${SESSION}`,
      packedPolicySize: 12,
    });
  };
  return { assume, calls };
}

const ask = { partition: "aws", hubAccountId: HUB, models: MODELS, sessionName: SESSION, nowMs: NOW };

describe("sessionPolicy", () => {
  it("allows InvokeModel on exactly the pinned models, and nothing else", () => {
    expect(JSON.parse(sessionPolicy(MODELS))).toEqual({
      Version: "2012-10-17",
      Statement: [{ Sid: "PinnedModelsOnly", Effect: "Allow", Action: "bedrock:InvokeModel", Resource: MODELS }],
    });
  });

  it("refuses no models, a duplicate, and anything that is not a Bedrock model ARN", () => {
    for (const bad of [
      [],
      [MODELS[0] as string, MODELS[0] as string],
      ["*"],
      ["arn:aws:s3:::bucket/key"],
      ["arn:aws:bedrock:eu-central-1:111111111111:agent/x"],
      ["anthropic.claude-opus-4-5-20251101-v1:0"],
    ]) {
      expect(() => sessionPolicy(bad), JSON.stringify(bad)).toThrow(InvokeCredentialsError);
    }
  });
});

// The session policy carries both of the hub's lists: AgentModelArns (the profiles and the on-demand models) and
// AgentRoutedModelArns (the foundation models a profile routes to, which the role's own policy allows only through the
// profile). It carries no condition: the session's permission is its intersection with the role's policy and boundary.
describe("sessionPolicy over the hub's two lists", () => {
  const ACCT = "111122223333";
  const OPUS = "anthropic.claude-opus-4-5-20251101-v1:0";
  const GPT = "openai.gpt-oss-120b-1:0";
  const EU6 = ["eu-central-1", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-3"];
  const fm = (region: string, id: string) => `arn:aws:bedrock:${region}::foundation-model/${id}`;

  it("lists both lists' ARNs, a routed model once with any Region, and no condition", () => {
    const models = [`arn:aws:bedrock:eu-west-1:${ACCT}:inference-profile/eu.${OPUS}`, fm("eu-west-1", GPT)];
    const routed = EU6.map((r) => fm(r, OPUS));
    const doc = JSON.parse(sessionPolicy([...models, ...routed]));
    expect(doc.Statement).toEqual([
      {
        Sid: "PinnedModelsOnly",
        Effect: "Allow",
        Action: "bedrock:InvokeModel",
        Resource: [models[0], fm("eu-west-1", GPT), fm("*", OPUS)],
      },
    ]);
    // A global profile's home-Region and Region-less model collapse into the same one ARN.
    const global = [`arn:aws:bedrock:us-east-1:${ACCT}:inference-profile/global.${OPUS}`];
    expect(JSON.parse(sessionPolicy([...global, fm("us-east-1", OPUS), fm("", OPUS)])).Statement[0].Resource).toEqual([
      ...global,
      fm("*", OPUS),
    ]);
  });

  it("refuses a policy STS would refuse for its length, before any call", () => {
    const long = Array.from(
      { length: MAX_MODELS },
      (_, i) =>
        `arn:aws:bedrock:ap-southeast-7:${ACCT}:inference-profile/global.anthropic.claude-haiku-4-5-20251001-v${i}:0`,
    );
    expect(() => sessionPolicy(long)).toThrow(InvokeCredentialsError);
    expect(SESSION_POLICY_MAX_CHARS).toBe(2048);
  });

  // Every choice the release's serving table and allow lists admit, from every Region the table names, with and
  // without the global profile: each role off, unset (its preferred model's route), or any id it may choose.
  it("fits MAX_MODELS and STS's plaintext cap for the worst-case choice the release allows", () => {
    const serving = AGENT_MODEL_SERVING as unknown as Serving;
    const regions = new Set<string>();
    for (const m of Object.values(AGENT_MODEL_SERVING)) {
      for (const r of m.on_demand) regions.add(r);
      for (const from of Object.values(m.profiles))
        for (const [src, dests] of Object.entries(from)) for (const r of [src, ...dests]) regions.add(r);
      for (const r of m.global?.sources ?? []) regions.add(r);
    }
    let most = { arns: 0, chars: 0 };
    const over: string[] = [];
    for (const region of regions) {
      for (const global of [false, true]) {
        const perRole = AGENT_ROLES.map((role) => {
          const options: string[][] = [[]];
          const preferred = AGENT_MODEL_ALLOW[role][0] as string;
          const p = preferredRoute(serving, preferred, region, global);
          options.push(p.ok ? routeArns(p.route, "aws", region, ACCT) : []);
          for (const id of agentModelChoices(role)) {
            const a = routeOf(serving, id, region, global);
            if (a.ok) options.push(routeArns(a.route, "aws", region, ACCT));
          }
          return options;
        });
        const walk = (i: number, acc: readonly string[]): void => {
          if (i === perRole.length) {
            const union = [...new Set(acc)].sort();
            if (union.length === 0) return;
            if (union.length > MAX_MODELS) {
              over.push(`${region} ${global}: ${union.length} ARNs`);
              return;
            }
            const chars = sessionPolicy(union).length;
            if (chars > SESSION_POLICY_MAX_CHARS) over.push(`${region} ${global}: ${chars} characters`);
            most = { arns: Math.max(most.arns, union.length), chars: Math.max(most.chars, chars) };
            return;
          }
          for (const o of perRole[i] ?? []) walk(i + 1, [...acc, ...o]);
        };
        walk(0, []);
      }
    }
    expect(over).toEqual([]);
    // The enumeration reached the long choices: several profiles, each routing to many Regions.
    expect(most.arns).toBeGreaterThan(20);
    expect(most.chars).toBeGreaterThan(600);
    // The gate refuses a choice past the session policy's own cap, so no signed choice fails at the run.
    expect(MAX_AGENT_MODEL_ARNS).toBe(MAX_MODELS);
  }, 120_000);
});

describe("assumeInvokeOnly", () => {
  it("assumes Wardensec-Agent-Invoke in the hub, for fifteen minutes, with the session policy naming the models", async () => {
    const { assume, calls } = port();
    await assumeInvokeOnly(assume, ask);
    expect(calls).toEqual([
      {
        roleArn: ROLE_ARN,
        roleSessionName: SESSION,
        durationSeconds: INVOKE_SESSION_SECONDS,
        policy: sessionPolicy(MODELS),
      },
    ]);
    expect(INVOKE_SESSION_SECONDS).toBe(900);
  });

  it("hands back an opaque value that carries no key material", async () => {
    const creds = await assumeInvokeOnly(port().assume, ask);
    const seen = JSON.stringify(creds) + Object.keys(creds).join(",") + String(Object.values(creds));
    for (const v of Object.values(SECRET)) expect(seen).not.toContain(v);
    expect(creds.roleArn).toBe(ROLE_ARN);
    expect(creds.models).toEqual(MODELS);
    expect(Object.isFrozen(creds)).toBe(true);
  });

  it("refuses a session that is not the invoke role, one that is expiring, and a failed call, saying nothing of AWS's words", async () => {
    const code = async (p: ReturnType<typeof port>, input = ask) =>
      assumeInvokeOnly(p.assume, input).then(
        () => "ok",
        (e: unknown) => (e instanceof InvokeCredentialsError ? `${e.code}:${e.message}` : "other"),
      );
    expect(await code(port({ arn: `arn:aws:sts::${HUB}:assumed-role/Wardensec-Hub-ReadOnly/${SESSION}` }))).toMatch(
      /^INVOKE_WRONG_ROLE/,
    );
    expect(await code(port({ arn: `arn:aws:sts::222222222222:assumed-role/${AGENT_INVOKE_ROLE}/${SESSION}` }))).toMatch(
      /^INVOKE_WRONG_ROLE/,
    );
    expect(await code(port({ expiresMs: NOW + 30_000 }))).toMatch(/^INVOKE_EXPIRED/);
    const failed = await code(port({ fail: new Error("User: arn:aws:iam::1:user/x is not authorized <script>") }));
    expect(failed).toMatch(/^INVOKE_ASSUME_FAILED/);
    expect(failed).not.toMatch(/script|authorized/);
    expect(await code(port(), { ...ask, hubAccountId: "1" })).toMatch(/^INVOKE_BAD_INPUT/);
    expect(await code(port(), { ...ask, sessionName: "anything" })).toMatch(/^INVOKE_BAD_INPUT/);
  });

  it("is not a credential any other client accepts", async () => {
    const creds = await assumeInvokeOnly(port().assume, ask);
    // @ts-expect-error InvokeOnlyCredentials is not Credentials: no other awslite client can sign with it
    stsClient({ region: "eu-central-1", credentials: () => creds });
    // @ts-expect-error nor can it be read as one
    const keys: { accessKeyId: string } = creds;
    expect(keys.accessKeyId).toBeUndefined();
  });
});

describe("invokeOnlyClient", () => {
  const converse: ConverseInput = {
    modelId: "anthropic.claude-opus-4-5-20251101-v1:0",
    mode: "text",
    system: [{ kind: "text", text: "s" }],
    messages: [{ role: "user", content: [{ kind: "text", text: "u" }] }],
    schema: { type: "object" },
    maxTokens: 10,
  } as unknown as ConverseInput;

  async function client(nowMs = NOW) {
    const creds = await assumeInvokeOnly(port().assume, ask);
    const made: BedrockRuntimeOptions[] = [];
    const sent: string[] = [];
    const c = invokeOnlyClient(creds, { region: "eu-central-1", now: () => new Date(nowMs) }, (opts) => {
      made.push(opts);
      return {
        converse: (input) => {
          sent.push(input.modelId);
          return Promise.resolve({} as never);
        },
      };
    });
    return { c, made, sent };
  }

  it("signs with the invoke credentials, and only the model client ever sees them", async () => {
    const { made } = await client();
    expect(made).toHaveLength(1);
    expect(made[0]?.credentials()).toEqual(SECRET);
  });

  it("calls a pinned model and refuses any other, and refuses once the session has expired", async () => {
    const { c, sent } = await client();
    await c.converse(converse);
    expect(sent).toEqual([converse.modelId]);
    const other = { ...converse, modelId: "amazon.nova-pro-v1:0" } as ConverseInput;
    await expect(c.converse(other)).rejects.toMatchObject({ code: "AGENT_MODEL_UNAVAILABLE" });
    const late = await client(NOW + 900_000);
    await expect(late.c.converse(converse)).rejects.toBeInstanceOf(AgentCallError);
    await expect(late.c.converse(converse)).rejects.toMatchObject({ code: "AGENT_NO_ACCESS" });
    expect(late.sent).toEqual([]);
  });

  it("refuses a value this module did not make", () => {
    const forged = Object.freeze({ roleArn: ROLE_ARN, models: MODELS, expiresAtMs: NOW + 1e9 }) as unknown;
    expect(() => invokeOnlyClient(forged as InvokeOnlyCredentials, { region: "eu-central-1" })).toThrow(
      InvokeCredentialsError,
    );
  });
});
