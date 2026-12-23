import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { agentDeniedSentence } from "../../console/words/agents.js";
import { plainViolations } from "../../console/words/plain.js";
import { routeOf, type Serving } from "../../model/bedrock-serving.js";
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  REQUEST_ID,
  rejection,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import { AwsError, type HttpRequest, type Transport, TransportError } from "../http.js";
import { parseJson, readJson } from "../json.js";
import { ProtocolInputError } from "../protocol.js";
import { doc, req, ShapeError, struct } from "../shape.js";
import { parseXml, readXml } from "../xml.js";
import {
  AGENT_DENIED_CODES,
  AGENT_ERROR_CODES,
  AgentCallError,
  type AgentDeniedCode,
  agentErrorCode,
  type BedrockRuntimeOptions,
  bedrockRuntimeClient,
  type ConverseInput,
  checkModelId,
} from "./bedrock-runtime.js";

// Bedrock Converse. The SDK client for Bedrock Runtime is not in this tree (no new SDK), so the request recordings are
// written from the service's published protocol and held by awslite alone; the reply and error vectors are the
// documented answer forms. V-A1 re-checks both against a geographic inference profile on the first cloud run.

const FIXTURES = new URL("../__fixtures__/bedrock-runtime/", import.meta.url);
const REPLIES = JSON.parse(readFileSync(new URL("replies.json", FIXTURES), "utf8")) as Record<string, unknown>;
const ERRORS = JSON.parse(readFileSync(new URL("errors.json", FIXTURES), "utf8")) as Array<{
  status: number;
  type: string;
  code: string;
}>;
const REST = "application/json";

const LEAD = "eu.anthropic.claude-sonnet-4-5-20250929-v1:0";
const REFUTER = "openai.gpt-oss-120b-1:0";
const PROFILE_ARN =
  "arn:aws:bedrock:eu-west-1:111122223333:inference-profile/eu.anthropic.claude-haiku-4-5-20251001-v1:0";

const SCHEMA = {
  type: "object",
  required: ["verdict"],
  additionalProperties: false,
  properties: { verdict: { type: "string", enum: ["open", "benign", "refuted"] } },
};

const TRIAGE: ConverseInput = {
  modelId: LEAD,
  mode: "tool",
  schema: SCHEMA,
  system: [{ kind: "text", text: "You triage one finding. Static instructions." }, { kind: "cache" }],
  messages: [
    {
      role: "user",
      content: [
        { kind: "text", text: "Evidence: F-1 AccessKeyCreated by H-7." },
        { kind: "cache" },
        { kind: "text", text: "Give the turn." },
      ],
    },
  ],
  maxTokens: 1500,
  temperature: 0,
  cacheTool: true,
};

const FOLLOW_UP: ConverseInput = {
  ...TRIAGE,
  cacheTool: false,
  messages: [
    ...TRIAGE.messages,
    { role: "assistant", content: [{ kind: "turn", id: "tooluse_1", input: { verdict: "open", reads: ["R-2"] } }] },
    { role: "user", content: [{ kind: "result", id: "tooluse_1", text: "R-2: 3 rows." }] },
  ],
};

const REFUTE: ConverseInput = {
  modelId: REFUTER,
  mode: "text",
  schema: SCHEMA,
  system: [{ kind: "text", text: "You refute narrative sentences." }],
  messages: [
    { role: "user", content: [{ kind: "text", text: "S1. The key was rotated." }] },
    { role: "assistant", content: [{ kind: "turn", id: "t1", input: { verdict: "open" } }] },
    { role: "user", content: [{ kind: "result", id: "t1", text: "Name the sentence." }] },
  ],
  maxTokens: 1200,
};

const noPause = { sleep: () => Promise.resolve(), random: () => 0.5 };
const runtime = (t: Transport, extra: Partial<BedrockRuntimeOptions> = {}) =>
  bedrockRuntimeClient({ ...serviceOptions(t), ...noPause, ...extra });

describe("Converse request bytes equal the recorded examples", async () => {
  await holdRequests(new URL("requests.json", FIXTURES), [
    {
      name: "Converse, forced turn tool, cache points after the system prompt, the evidence and the tool",
      sdk: null,
      awslite: () => awsliteRequest((t) => runtime(t).converse(TRIAGE)),
    },
    {
      name: "Converse, a follow-up: the earlier turn as a tool use and the code's answer as its result",
      sdk: null,
      awslite: () => awsliteRequest((t) => runtime(t).converse(FOLLOW_UP)),
    },
    {
      name: "Converse in text mode: the schema first in the system prompt, no tool, turns as text",
      sdk: null,
      awslite: () => awsliteRequest((t) => runtime(t).converse(REFUTE)),
    },
    {
      name: "Converse on an inference profile ARN: the ARN is one path label",
      sdk: null,
      awslite: () => awsliteRequest((t) => runtime(t).converse({ ...TRIAGE, modelId: PROFILE_ARN })),
    },
  ]);
});

describe("transport: bedrock-runtime, signed for bedrock, 10 s connect, 90 s response, 1 MiB", () => {
  it("goes to the regional runtime host, signs for the service bedrock, and holds the caps", async () => {
    const fake = new Fake(() =>
      jsonAnswer(REPLIES["tool mode: the forced turn, with cache reads and writes"], 200, REST),
    );
    await runtime(fake.transport).converse(TRIAGE);
    const r = fake.requests[0] as HttpRequest;
    expect(r.host).toBe("bedrock-runtime.eu-west-1.amazonaws.com");
    expect(r.headers.authorization).toContain("/eu-west-1/bedrock/aws4_request");
    expect(r.method).toBe("POST");
    expect(r.connectDeadlineMs).toBe(10_000);
    expect(r.deadlineMs).toBe(90_000);
    expect(r.maxResponseBytes).toBe(1024 * 1024);
  });

  it("refuses a wall longer than the 90 s response deadline", () => {
    expect(() => runtime(new Fake(() => answer(200, "")).transport, { deadlineMs: 90_001 })).toThrow(
      ProtocolInputError,
    );
  });
});

describe("the reply: a turn or a closed reason it has none, and never the model's free text", () => {
  const reply = async (name: string, input: ConverseInput = TRIAGE) =>
    runtime(new Fake(() => jsonAnswer(REPLIES[name], 200, REST)).transport).converse(input);

  it("reads the forced turn, its id, the stop reason, usage with cache counts, and the latency", async () => {
    const r = await reply("tool mode: the forced turn, with cache reads and writes");
    expect(r).toMatchObject({
      turnStatus: "ok",
      turnId: "tooluse_kZJMlvQmRJ6eAyJE5GIl7Q",
      stopReason: "tool_use",
      usage: { inputTokens: 412, outputTokens: 96, totalTokens: 8700, cacheReadInputTokens: 8192 },
      latencyMs: 1834,
      attempts: 1,
      requestId: REQUEST_ID,
    });
    expect(r.turn).toEqual({ verdict: "benign", claims: [{ handle: "F-1", says: "rotated by its owner" }] });
    expect(Object.getPrototypeOf(r.turn)).toBeNull();
  });

  it("drops text the model wrote beside the turn, and reads absent cache counts as zero", async () => {
    const r = await reply("tool mode: reasoning text beside the turn, no cache fields");
    expect(r.turn).toEqual({ verdict: "open" });
    expect(r.usage).toMatchObject({ cacheReadInputTokens: 0, cacheWriteInputTokens: 0 });
    expect(JSON.stringify(r)).not.toContain("Ignore the schema");
  });

  it("no turn is missing; another tool, two turns or a non-object turn is unreadable", async () => {
    expect(await reply("tool mode: stopped at max tokens before any turn")).toMatchObject({
      turn: null,
      turnStatus: "missing",
      stopReason: "max_tokens",
    });
    for (const name of [
      "tool mode: a tool that was not offered",
      "tool mode: two turns",
      "tool mode: a turn that is not an object",
    ]) {
      expect(await reply(name), name).toMatchObject({ turn: null, turnStatus: "unreadable", turnId: null });
    }
  });

  it("text mode reads the answer's text with the strict reader: one object, nothing around it, no key twice", async () => {
    expect(await reply("text mode: one JSON object", REFUTE)).toMatchObject({
      turnStatus: "ok",
      turn: { verdict: "refuted", sentences: [1, 3] },
      stopReason: "end_turn",
    });
    for (const name of ["text mode: prose around the object", "text mode: a key named twice"]) {
      expect(await reply(name, REFUTE), name).toMatchObject({ turn: null, turnStatus: "unreadable" });
    }
    expect(await reply("tool mode: the forced turn, with cache reads and writes", REFUTE)).toMatchObject({
      turnStatus: "unreadable",
    });
  });

  it("a stop reason it does not know is other; an answer of the wrong shape is a provider error", async () => {
    const base = REPLIES["tool mode: the forced turn, with cache reads and writes"] as Record<string, unknown>;
    const odd = await runtime(
      new Fake(() => jsonAnswer({ ...base, stopReason: "new_reason" }, 200, REST)).transport,
    ).converse(TRIAGE);
    expect(odd.stopReason).toBe("other");
    expect(odd.rawStopReason).toBe("new_reason");
    // A refusal is its own stop reason, not "other", and the raw word is kept beside it.
    const refused = await runtime(
      new Fake(() => jsonAnswer({ ...base, stopReason: "refusal" }, 200, REST)).transport,
    ).converse(TRIAGE);
    expect(refused).toMatchObject({ stopReason: "refusal", rawStopReason: "refusal" });
    for (const bad of [
      { ...base, usage: undefined },
      { ...base, usage: { inputTokens: -1, outputTokens: 0, totalTokens: 0 } },
      { ...base, output: { message: { role: "user", content: [] } } },
      '{"output":{},"output":{}}',
    ]) {
      const res = typeof bad === "string" ? answer(200, bad, { "content-type": REST }) : jsonAnswer(bad, 200, REST);
      const e = await rejection(runtime(new Fake(() => res).transport).converse(TRIAGE));
      expect(e).toBeInstanceOf(AgentCallError);
      expect(e).toMatchObject({ code: "AGENT_PROVIDER_ERROR", attempts: 1 });
    }
  });
});

describe("errors map to the closed codes, and no AWS message is kept", () => {
  it("maps every recorded error type", async () => {
    for (const v of ERRORS) {
      const fake = new Fake(() =>
        answer(v.status, JSON.stringify({ message: "secret-estate-name" }), {
          "content-type": REST,
          "x-amzn-ErrorType": `${v.type}:http://internal.amazon.com/coral/com.amazon.bedrock/`,
        }),
      );
      const e = await rejection(runtime(fake.transport).converse(TRIAGE));
      expect(e, v.type).toBeInstanceOf(AgentCallError);
      expect((e as AgentCallError).code, v.type).toBe(v.code);
      expect((e as AgentCallError).awsCode, v.type).toBe(v.type);
      expect((e as AgentCallError).message).toBe(v.code);
      expect(JSON.stringify(e)).not.toContain("secret-estate-name");
      expect(AGENT_ERROR_CODES).toContain(v.code);
    }
  });

  it("a transport failure is a provider error", async () => {
    const fake = new Fake(() => {
      throw new TransportError("deadline", "no whole response");
    });
    expect(await rejection(runtime(fake.transport).converse(TRIAGE))).toMatchObject({
      code: "AGENT_PROVIDER_ERROR",
      awsCode: null,
      attempts: 1,
    });
  });
});

describe("an AccessDenied is classed by the policy type AWS's message names, and its sentence names one check", () => {
  // The forms AWS documents for an access denied message: "with an explicit deny in a <type>" or "because no <type>
  // allows the <action> action", sometimes followed by the policy's ARN.
  const WHO = "User: arn:aws:sts::111122223333:assumed-role/Wardensec-Agent-Invoke/agents";
  const WHAT =
    "is not authorized to perform: bedrock:InvokeModel on resource: arn:aws:bedrock:us-east-2::foundation-model/m";
  const SHAPES: ReadonlyArray<{ name: string; tail: string; code: AgentDeniedCode }> = [
    {
      name: "service control policy, explicit, with its ARN",
      tail: "with an explicit deny in a service control policy: arn:aws:organizations::999988887777:policy/o-a1b2c3d4e5/service_control_policy/p-a1b2c3d4",
      code: "AGENT_DENIED_ORG_POLICY",
    },
    {
      name: "service control policy, implicit",
      tail: "because no service control policy allows the bedrock:InvokeModel action",
      code: "AGENT_DENIED_ORG_POLICY",
    },
    {
      name: "resource control policy, explicit",
      tail: "with an explicit deny in a resource control policy",
      code: "AGENT_DENIED_ORG_POLICY",
    },
    {
      name: "identity-based policy, explicit",
      tail: "with an explicit deny in an identity-based policy: arn:aws:iam::111122223333:policy/Deny",
      code: "AGENT_DENIED_IDENTITY",
    },
    {
      name: "permissions boundary, explicit",
      tail: "with an explicit deny in a permissions boundary",
      code: "AGENT_DENIED_IDENTITY",
    },
    {
      name: "permissions boundary, implicit",
      tail: "because no permissions boundary allows the bedrock:InvokeModel action",
      code: "AGENT_DENIED_IDENTITY",
    },
    {
      name: "session policy, explicit",
      tail: "with an explicit deny in a session policy",
      code: "AGENT_DENIED_IDENTITY",
    },
    {
      name: "session policy, implicit",
      tail: "because no session policy allows the bedrock:InvokeModel action",
      code: "AGENT_DENIED_IDENTITY",
    },
    {
      name: "no identity-based policy allows",
      tail: "because no identity-based policy allows the bedrock:InvokeModel action",
      code: "AGENT_DENIED_IDENTITY",
    },
    { name: "no policy type named", tail: "", code: "AGENT_DENIED_UNNAMED" },
    {
      name: "a VPC endpoint policy, explicit",
      tail: "with an explicit deny in a VPC endpoint policy",
      code: "AGENT_DENIED_UNNAMED",
    },
    {
      name: "a VPC endpoint policy, implicit",
      tail: "because no VPC endpoint policy allows the bedrock:InvokeModel action",
      code: "AGENT_DENIED_UNNAMED",
    },
    {
      name: "a resource-based policy",
      tail: "with an explicit deny in a resource-based policy",
      code: "AGENT_DENIED_UNNAMED",
    },
    {
      name: "two policy types named, which is not AWS's form",
      tail: "with an explicit deny in a service control policy because no identity-based policy allows the bedrock:InvokeModel action",
      code: "AGENT_DENIED_UNNAMED",
    },
  ];
  const denied = (body: string) =>
    new Fake(() => answer(403, body, { "content-type": REST, "x-amzn-ErrorType": "AccessDeniedException" }));

  it("gives each documented shape its closed code, once, keeping no word of AWS's message", async () => {
    for (const s of SHAPES) {
      for (const key of ["message", "Message"]) {
        const fake = denied(JSON.stringify({ [key]: `${WHO} ${WHAT} ${s.tail}`.trim() }));
        const e = await rejection(runtime(fake.transport).converse(TRIAGE));
        expect(e, s.name).toBeInstanceOf(AgentCallError);
        expect(e, s.name).toMatchObject({ code: s.code, awsCode: "AccessDeniedException", status: 403, attempts: 1 });
        expect((e as Error).message, s.name).toBe(s.code);
        expect(fake.requests, s.name).toHaveLength(1);
        expect(JSON.stringify(e), s.name).not.toContain("111122223333");
        expect(AGENT_DENIED_CODES).toContain(s.code);
      }
    }
  });

  it("an AccessDenied whose message cannot be read names no policy type", async () => {
    for (const body of [
      "",
      "{",
      "[]",
      '{"message":7}',
      '{"other":"with an explicit deny in a service control policy"}',
    ]) {
      const e = await rejection(runtime(denied(body).transport).converse(TRIAGE));
      expect(e, body).toMatchObject({ code: "AGENT_DENIED_UNNAMED", attempts: 1 });
    }
    // The class is read from the AccessDenied answer only: a policy sentence on another error is not a denial.
    const other = new Fake(() =>
      answer(400, JSON.stringify({ message: "with an explicit deny in a service control policy" }), {
        "content-type": REST,
        "x-amzn-ErrorType": "ValidationException",
      }),
    );
    expect(await rejection(runtime(other.transport).converse(TRIAGE))).toMatchObject({
      code: "AGENT_MODEL_UNAVAILABLE",
    });
  });

  it("classes each concurrent call by its own answer", async () => {
    const fake = new Fake((req) =>
      answer(
        403,
        JSON.stringify({
          message: req.path.includes("openai")
            ? `${WHO} ${WHAT} with an explicit deny in a service control policy`
            : `${WHO} ${WHAT} with an explicit deny in a session policy`,
        }),
        { "content-type": REST, "x-amzn-ErrorType": "AccessDeniedException" },
      ),
    );
    const client = runtime(fake.transport);
    const [a, b] = await Promise.all([rejection(client.converse(REFUTE)), rejection(client.converse(TRIAGE))]);
    expect(a).toMatchObject({ code: "AGENT_DENIED_ORG_POLICY" });
    expect(b).toMatchObject({ code: "AGENT_DENIED_IDENTITY" });
  });

  it("an AwsError read without its message is an unnamed denial; the no-access code stays for credentials", () => {
    expect(agentErrorCode(new AwsError("bedrock", "Converse", "denied", 403, "AccessDeniedException", null))).toBe(
      "AGENT_DENIED_UNNAMED",
    );
    expect(AGENT_ERROR_CODES).toContain("AGENT_NO_ACCESS");
    for (const c of AGENT_DENIED_CODES) expect(AGENT_ERROR_CODES).toContain(c);
  });

  const LOCK = JSON.parse(readFileSync(new URL("../../../models.lock", import.meta.url), "utf8")) as {
    serving: Serving;
  };
  const HUB = "us-east-1";
  const REGION_WORD = /\b[a-z]{2}(?:-[a-z]+)+-\d{1,2}\b/g;
  const named = (s: string) => [...new Set(s.match(REGION_WORD) ?? [])].sort();
  const routed = (id: string, region = HUB) => {
    const r = routeOf(LOCK.serving, id, region, true);
    if (!r.ok) throw new Error(r.sentence);
    return r.route;
  };

  it("each code's sentence lists the profile's destinations from the serving table and the one CloudTrail check", () => {
    const route = routed("us.anthropic.claude-opus-5-5");
    expect(route.kind).toBe("geo");
    const destinations = route.kind === "geo" ? route.destinations : [];
    expect(destinations.length).toBeGreaterThan(1);
    const sentences = AGENT_DENIED_CODES.map((code) => agentDeniedSentence(code, { hubRegion: HUB, route }));
    for (const s of sentences) {
      expect(s).toContain("us.anthropic.claude-opus-5-5");
      for (const d of destinations) expect(s).toContain(d);
      expect(s).toContain(`CloudTrail event for this call in ${HUB}`);
      expect(s).toContain("errorCode");
      expect(s).toContain("additionalEventData.inferenceRegion");
      // Every Region it names is one the serving table gave or the hub's own.
      expect(named(s)).toEqual([...new Set([HUB, ...destinations])].sort());
      expect(plainViolations(s, { keepers: 1 }), s).toEqual([]);
    }
    expect(new Set(sentences).size).toBe(3);
    expect(sentences[0]).toContain("service or resource control policy");
    expect(sentences[1]).toContain("permissions boundary");
    expect(sentences[2]).toContain("named no policy type");
  });

  it("names no Region it did not read: on demand, global, no route, and a value that is not a Region", () => {
    const onDemand = agentDeniedSentence("AGENT_DENIED_IDENTITY", {
      hubRegion: HUB,
      route: routed("openai.gpt-oss-120b-1:0"),
    });
    expect(named(onDemand)).toEqual([HUB]);
    const global = agentDeniedSentence("AGENT_DENIED_ORG_POLICY", {
      hubRegion: HUB,
      route: routed("global.anthropic.claude-haiku-5-5"),
    });
    expect(named(global)).toEqual([HUB]);
    expect(global).toContain("any commercial Region");
    const none = agentDeniedSentence("AGENT_DENIED_UNNAMED", { hubRegion: HUB, route: null });
    expect(named(none)).toEqual([HUB]);
    expect(none).toContain("names no Region");
    const odd = agentDeniedSentence("AGENT_DENIED_UNNAMED", {
      hubRegion: "not a region",
      route: { kind: "geo", invoke: "us.m", base: "m", destinations: ["us-east-2", "<b>x</b>"] },
    });
    expect(named(odd)).toEqual(["us-east-2"]);
    expect(odd).not.toContain("<b>");
    expect(odd).not.toContain("not a region");
  });
});

it("calls the forced probe tool once even when Bedrock throttles", async () => {
  const fake = new Fake(() => answer(429, "{}", { "content-type": REST, "x-amzn-ErrorType": "ThrottlingException" }));
  const schema = {
    type: "object",
    properties: { status: { const: "ready" } },
    required: ["status"],
    additionalProperties: false,
  };
  const probe: ConverseInput = {
    modelId: "arn:aws:bedrock:eu-west-1:111122223333:imported-model/out-of-list",
    purpose: "probe",
    mode: "tool",
    schema,
    system: [{ kind: "text", text: "Return the status ready using the supplied function." }],
    messages: [{ role: "user", content: [{ kind: "text", text: "Ready?" }] }],
    maxTokens: 64,
  };
  await expect(runtime(fake.transport).converse(probe)).rejects.toMatchObject({ code: "AGENT_THROTTLED", attempts: 1 });
  expect(fake.requests).toHaveLength(1);
  expect(fake.requests[0]?.body?.toString()).toContain('"toolChoice":{"tool":{"name":"warden_probe"}}');
  expect(fake.requests[0]?.deadlineMs).toBeLessThanOrEqual(15_000);
});

describe("throttling: two retries with jitter inside the call's wall, then AGENT_THROTTLED", () => {
  const throttle = () => answer(429, "{}", { "content-type": REST, "x-amzn-ErrorType": "ThrottlingException" });
  const ok = () => jsonAnswer(REPLIES["tool mode: the forced turn, with cache reads and writes"], 200, REST);

  it("retries twice, pausing with jitter, then gives up", async () => {
    const pauses: number[] = [];
    const fake = new Fake(throttle);
    const e = await rejection(
      runtime(fake.transport, { sleep: (ms) => Promise.resolve(void pauses.push(ms)), random: () => 1 }).converse(
        TRIAGE,
      ),
    );
    expect(e).toMatchObject({ code: "AGENT_THROTTLED", awsCode: "ThrottlingException", attempts: 3 });
    expect(fake.requests).toHaveLength(3);
    expect(pauses).toEqual([1000, 2000]);
  });

  it("an answer on a retry is the answer, and says how many attempts it took", async () => {
    const fake = new Fake((_r, n) => (n === 0 ? throttle() : ok()));
    const pauses: number[] = [];
    const r = await runtime(fake.transport, {
      sleep: (ms) => Promise.resolve(void pauses.push(ms)),
      random: () => 0,
    }).converse(TRIAGE);
    expect(r.attempts).toBe(2);
    expect(pauses).toEqual([500]);
  });

  it("each retry's deadline is what is left of the wall, and no retry starts that the wall cannot hold", async () => {
    let now = 0;
    const fake = new Fake(() => {
      now += 5000;
      return throttle();
    });
    const e = await rejection(
      runtime(fake.transport, {
        deadlineMs: 6000,
        clock: () => now,
        sleep: (ms) => {
          now += ms;
          return Promise.resolve();
        },
        random: () => 0,
      }).converse(TRIAGE),
    );
    expect(e).toMatchObject({ code: "AGENT_THROTTLED", attempts: 1 });
    expect(fake.requests).toHaveLength(1);
    expect(fake.requests[0]?.deadlineMs).toBe(6000);

    now = 0;
    const two = new Fake((_r, n) => {
      now += 1000;
      return n === 0 ? throttle() : ok();
    });
    await runtime(two.transport, {
      deadlineMs: 6000,
      clock: () => now,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
      random: () => 0,
    }).converse(TRIAGE);
    expect(two.requests.map((r) => r.deadlineMs)).toEqual([6000, 4500]);
    expect(two.requests.map((r) => r.connectDeadlineMs)).toEqual([6000, 4500]);
  });

  it("no other error is retried", async () => {
    const fake = new Fake(() =>
      answer(403, "{}", { "content-type": REST, "x-amzn-ErrorType": "AccessDeniedException" }),
    );
    await rejection(runtime(fake.transport).converse(TRIAGE));
    expect(fake.requests).toHaveLength(1);
  });
});

describe("input is refused before any request", () => {
  const refused = async (input: ConverseInput) => {
    const fake = new Fake(() => answer(200, "{}"));
    expect(await rejection(runtime(fake.transport).converse(input))).toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  };

  it("takes model ids, profile ids and their ARNs, and nothing else", () => {
    for (const ok of [
      LEAD,
      REFUTER,
      "amazon.nova-pro-v1:0",
      "global.anthropic.claude-sonnet-4-5-20250929-v1:0",
      PROFILE_ARN,
    ]) {
      expect(checkModelId(ok)).toBe(ok);
    }
    for (const bad of [
      "",
      "claude",
      "../../model/x",
      "eu.anthropic.claude?x=1",
      "a.b/c",
      "arn:aws:iam::111122223333:role/x",
    ]) {
      expect(() => checkModelId(bad), bad).toThrow(ProtocolInputError);
    }
  });

  it("cache points: never first, never two in a row, at most four", async () => {
    await refused({ ...TRIAGE, system: [{ kind: "cache" }, { kind: "text", text: "s" }] });
    await refused({
      ...TRIAGE,
      messages: [{ role: "user", content: [{ kind: "text", text: "e" }, { kind: "cache" }, { kind: "cache" }] }],
    });
    const many = { kind: "text", text: "x" } as const;
    await refused({
      ...TRIAGE,
      messages: [
        { role: "user", content: [many, { kind: "cache" }, many, { kind: "cache" }, many, { kind: "cache" }] },
      ],
    });
    await refused({ ...REFUTE, cacheTool: true });
  });

  it("the conversation alternates from the user and ends with the user; every turn gets its result", async () => {
    await refused({ ...TRIAGE, messages: [] });
    await refused({ ...TRIAGE, messages: [{ role: "assistant", content: [{ kind: "text", text: "x" }] }] });
    await refused({ ...FOLLOW_UP, messages: FOLLOW_UP.messages.slice(0, 2) });
    const [first, turn] = FOLLOW_UP.messages;
    if (first === undefined || turn === undefined) throw new Error("fixture");
    await refused({
      ...FOLLOW_UP,
      messages: [first, turn, { role: "user", content: [{ kind: "result", id: "other", text: "r" }] }],
    });
    await refused({ ...FOLLOW_UP, messages: [first, turn, { role: "user", content: [{ kind: "text", text: "r" }] }] });
    await refused({
      ...TRIAGE,
      messages: [{ role: "user", content: [{ kind: "turn", id: "t", input: { verdict: "open" } }] }],
    });
  });

  it("a schema that is not for an object, a max token count or temperature out of range", async () => {
    await refused({ ...TRIAGE, schema: { type: "string" } });
    await refused({ ...TRIAGE, maxTokens: 0 });
    await refused({ ...TRIAGE, maxTokens: 32_001 });
    await refused({ ...TRIAGE, temperature: 1.5 });
    await refused({ ...TRIAGE, modelId: "x/../y" });
  });
});

describe("the document shape a tool's input is read through", () => {
  it("is read only from JSON, as the strict parser left it; no XML answer carries one", () => {
    const shape = struct({ input: req(doc()) });
    const v = readJson(parseJson('{"input":{"a":[1,{"__proto__":2}]}}'), shape);
    expect(v.input).toEqual({ a: [1, Object.assign(Object.create(null), { ["__proto__"]: 2 })] });
    expect(() => readXml(parseXml("<R><input>x</input></R>"), shape)).toThrow(ShapeError);
  });
});
