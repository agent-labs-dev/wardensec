import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { extractPolicyDocuments, findPolicyDoc, findResource } from "../../../tools/cfn.js";
import {
  HUB_TEMPLATE_MAP,
  loadTemplate,
  placeholderDoc,
  TEMPLATES,
  type Template,
} from "../../../tools/policy-docs.js";
import { AGENT_INVOKE_POLICY, AGENT_INVOKE_ROLE, sessionPolicy } from "../../agent/credentials.js";
import type { HubSession } from "../../aws/identity.js";
import type { BedrockRuntimeClient, BedrockRuntimeOptions } from "../../awslite/svc/bedrock-runtime.js";
import { notRead, read } from "../../model/estate-read.js";
import { EvidenceRecord } from "../../model/evidence.js";
import type { KeyedHash } from "../../model/primitives.js";
import { HandleTable } from "../../normalise/handles.js";
import type { StepContext } from "../lifecycle.js";
import { iamEntityReader } from "./iam-read.js";
import {
  agentEndpointOf,
  agentGrantOf,
  deployGenerationOf,
  type HubStackFacts,
  invokeConverse,
  openAgentModel,
  readAgentGrant,
  runFollowupPorts,
} from "./ports.js";

// The agents' follow-up ports in production (src/run/agents/ports.ts runFollowupPorts), driven with a step context
// whose clients record what is asked of them.

const HUB = { account: "111122223333", partition: "aws" } as unknown as HubSession;

function stepCtx(): StepContext {
  return {
    run: { home_region: "us-east-1", run_id: "01M1ZXFBQRDDVX0WMW5R33VVSJ", clock: { now: () => 0 } },
    signal: new AbortController().signal,
    clients: { client: () => ({ send: () => Promise.resolve({ Events: [] }) }) },
  } as unknown as StepContext;
}

describe("the sweep cache reads the run's collected inventory", () => {
  it("answers a principal's sweep-cache read with its inventory records, and nothing for anyone else", () => {
    const record = { kind: "iam.user", eid: "e/1" };
    const arn = "arn:aws:iam::111122223333:user/alice";
    const ports = runFollowupPorts({
      ctx: stepCtx(),
      hub: HUB,
      events: () => {
        throw new Error("no lookup here");
      },
      keyed: (v) => v,
      inventory: (subject) => (subject === arn ? [record] : []),
    });
    expect(ports.sweepCache({ subject: arn }).evidence).toEqual([record]);
    expect(ports.sweepCache({ principal: arn }).evidence).toEqual([record]);
    expect(ports.sweepCache({ subject: "arn:aws:iam::111122223333:user/bob" }).evidence).toEqual([]);
    expect(ports.sweepCache({}).evidence).toEqual([]);
  });
});

// (D4): targeted reads go to the account the subject lives in, through the broker's session for it.
describe("the follow-up reads per account", () => {
  const MEMBER = "444455556666";
  const W = { start: "2026-09-08T05:00:00.000Z", end: "2026-09-08T06:00:00.000Z" };

  function recording(answer: (service: string, input: unknown) => unknown) {
    const asked: { service: string; account: string | undefined; input: unknown }[] = [];
    const ctx = {
      ...stepCtx(),
      broker: { scope: (account: string, region: string) => ({ account, region, credentials: () => ({}) }) },
      clients: {
        client: (service: string, scope: { account?: string }) => ({
          send: (cmd: { input: unknown }) => {
            asked.push({ service, account: scope.account, input: cmd.input });
            return Promise.resolve(answer(service, cmd.input));
          },
        }),
      },
    } as unknown as StepContext;
    return { ctx, asked };
  }

  it("preserves a continuation through an empty response and across multiple event names", async () => {
    let n = 0;
    const { ctx, asked } = recording(() => ({ Events: [], ...(n++ < 2 ? { NextToken: "more" } : {}) }));
    const ports = runFollowupPorts({ ctx, hub: HUB, events: () => ({}) as never, keyed: (v) => v });
    const before = ports.lookupSlack();
    const single = await ports.lookupEvents({
      api: "lookup_events",
      attribute: "Username",
      value: "nobody",
      window: W,
    });
    const names = await ports.lookupEvents({ api: "lookup_names", names: ["CreateRole", "DeleteRole"], window: W });
    expect(single).toEqual({ events: [], truncated: true });
    expect(names).toEqual(single);
    expect(asked).toHaveLength(3);
    expect(ports.lookupSlack()).toBe(before - 3);
  });

  it("looks a member-account event up in that account, and an unknown subject up in the hub", async () => {
    const { ctx, asked } = recording(() => ({ Events: [] }));
    const ports = runFollowupPorts({
      ctx,
      hub: HUB,
      events: () => ({}) as never,
      keyed: (v) => v,
      accountOf: (attr) => (attr.value === "AKIAMEMBERKEY0000000" ? MEMBER : null),
    });
    await ports.lookupEvents({
      api: "lookup_events",
      attribute: "AccessKeyId",
      value: "AKIAMEMBERKEY0000000",
      window: W,
    });
    await ports.lookupEvents({ api: "lookup_events", attribute: "Username", value: "nobody", window: W });
    expect(asked.map((a) => [a.service, a.account])).toEqual([
      ["cloudtrail", MEMBER],
      ["cloudtrail", HUB.account],
    ]);
  });

  it("reads an IAM role in its own account and hands back the record collection would have made", async () => {
    const role = {
      Path: "/",
      RoleName: "ci",
      RoleId: "AROAEXAMPLEROLEID0001",
      Arn: `arn:aws:iam::${MEMBER}:role/ci`,
      CreateDate: new Date("2026-01-01T00:00:00Z"),
      MaxSessionDuration: 3600,
    };
    const { ctx, asked } = recording((service) => (service === "iam" ? { Role: role } : {}));
    const handles = new HandleTable({ rng: seq() });
    const read = iamEntityReader({
      ctx,
      keyed: (v) => createHash("sha256").update(v).digest("hex").slice(0, 32) as KeyedHash,
      handles,
      accountsOfKey: () => [],
      hub: HUB.account,
    });
    const ports = runFollowupPorts({ ctx, hub: HUB, events: () => ({}) as never, keyed: (v) => v, iamEntity: read });
    const out = await ports.iamEntity({ api: "iam_entity", arn: role.Arn });
    expect(asked).toEqual([{ service: "iam", account: MEMBER, input: { RoleName: "ci" } }]);
    const rec = EvidenceRecord.parse(out.evidence[0]);
    expect(rec).toMatchObject({ kind: "iam.role", source: { account: MEMBER, api: "iam:GetRole" } });
    // Without a reader the request is refused on its own (followup.ts answers the rest of the plan).
    const bare = runFollowupPorts({ ctx, hub: HUB, events: () => ({}) as never, keyed: (v) => v });
    await expect(bare.iamEntity({ api: "iam_entity", arn: role.Arn })).rejects.toThrow("FOLLOWUP_NOT_WIRED");
  });
});

// The models the agents' session may call follow the hub's grant: the two parameters as the hub stack wrote them into
// Wardensec-Agent-Invoke's own policy, read back each run, never recomputed from the run's model ids.
describe("the agents' model grant, read from the hub", () => {
  const ACCT = HUB.account;
  const OPUS = "anthropic.claude-opus-4-5-20251101-v1:0";
  const GPT = "openai.gpt-oss-120b-1:0";
  const fm = (region: string, id: string) => `arn:aws:bedrock:${region}::foundation-model/${id}`;
  const PROFILE = `arn:aws:bedrock:eu-west-1:${ACCT}:inference-profile/eu.${OPUS}`;
  const MODELS = [PROFILE, fm("eu-west-1", GPT)].sort();
  const ROUTED = ["eu-central-1", "eu-north-1", "eu-west-1", "eu-west-3"].map((r) => fm(r, OPUS));
  const direct = (resource: unknown) => ({
    Sid: "PinnedModelsOnly",
    Effect: "Allow",
    Action: "bedrock:InvokeModel",
    Resource: resource,
  });
  const throughProfile = (
    resource: unknown,
    condition: unknown = { ArnEquals: { "bedrock:InferenceProfileArn": MODELS } },
  ) => ({
    Sid: "RoutedThroughProfiles",
    Effect: "Allow",
    Action: ["bedrock:InvokeModel"],
    Resource: resource,
    Condition: condition,
  });
  const policy = (...Statement: unknown[]) => JSON.stringify({ Version: "2012-10-17", Statement });

  it("reads the unconditioned statement as AgentModelArns and the one bound to a profile as AgentRoutedModelArns", () => {
    expect(agentGrantOf(policy(direct(MODELS), throughProfile(ROUTED)))).toEqual(
      read({ models: MODELS, routed: ROUTED }),
    );
    // A one-item list reads as IAM may hand it back, a string; the condition key is case-insensitive in IAM.
    expect(
      agentGrantOf(
        policy(
          direct(PROFILE),
          throughProfile(ROUTED[0], { StringEquals: { "Bedrock:InferenceProfileArn": PROFILE } }),
        ),
      ),
    ).toEqual(read({ models: [PROFILE], routed: [ROUTED[0]] }));
    // A grant with no routed models (every role on demand) carries no conditioned statement.
    expect(agentGrantOf(policy(direct(MODELS)))).toEqual(read({ models: MODELS, routed: [] }));
  });

  it("reads nothing from a grant of any other shape", () => {
    for (const [why, doc] of [
      ["not JSON", "{"],
      ["no statement", JSON.stringify({ Version: "2012-10-17" })],
      ["only the routed statement", policy(throughProfile(ROUTED))],
      ["a deny", policy(direct(MODELS), { ...direct(ROUTED), Effect: "Deny" })],
      ["another action", policy({ ...direct(MODELS), Action: "bedrock:InvokeModel*" })],
      ["a wildcard resource", policy(direct("*"))],
      ["not a model", policy(direct(["arn:aws:s3:::bucket/key"]))],
      ["NotResource", policy({ Effect: "Allow", Action: "bedrock:InvokeModel", NotResource: MODELS })],
      ["a profile in the routed list", policy(direct(MODELS), throughProfile([PROFILE]))],
      [
        "another condition key",
        policy(direct(MODELS), throughProfile(ROUTED, { ArnEquals: { "aws:SourceVpce": "v" } })),
      ],
      [
        "a second condition",
        policy(
          direct(MODELS),
          throughProfile(ROUTED, {
            ArnEquals: { "bedrock:InferenceProfileArn": MODELS },
            Bool: { "aws:SecureTransport": "true" },
          }),
        ),
      ],
      [
        "a pattern operator",
        policy(direct(MODELS), throughProfile(ROUTED, { ArnLike: { "bedrock:InferenceProfileArn": "*" } })),
      ],
      ["an empty list", policy(direct([]))],
    ] as const) {
      expect(agentGrantOf(doc).ok, why).toBe(false);
    }
  });

  function hubCtx(answer: (service: string, name: string, input: unknown) => unknown) {
    const asked: { service: string; account: string | undefined; name: string; input: unknown }[] = [];
    const logged: string[] = [];
    const ctx = {
      ...stepCtx(),
      log: { warn: (event: string) => logged.push(event) },
      clients: {
        client: (service: string, scope: { account?: string }) => ({
          send: (cmd: { constructor: { name: string }; input: unknown }) => {
            asked.push({ service, account: scope.account, name: cmd.constructor.name, input: cmd.input });
            try {
              return Promise.resolve(answer(service, cmd.constructor.name, cmd.input));
            } catch (e) {
              return Promise.reject(e);
            }
          },
        }),
      },
    } as unknown as StepContext;
    return { ctx, asked, logged };
  }

  it("reads both parameters with one GetRolePolicy on the invoke role in the hub, its document URL-encoded", async () => {
    const doc = policy(direct(MODELS), throughProfile(ROUTED));
    const { ctx, asked } = hubCtx(() => ({
      RoleName: AGENT_INVOKE_ROLE,
      PolicyName: AGENT_INVOKE_POLICY,
      PolicyDocument: encodeURIComponent(doc),
    }));
    expect(await readAgentGrant(ctx, HUB)).toEqual(read({ models: MODELS, routed: ROUTED }));
    expect(asked).toEqual([
      {
        service: "iam",
        account: ACCT,
        name: "GetRolePolicyCommand",
        input: { RoleName: "Wardensec-Agent-Invoke", PolicyName: "InvokePinnedModels" },
      },
    ]);
  });

  it("no invoke role (AgentModelArns empty, AgentsOn false) reads as a grant of no model", async () => {
    const absent = hubCtx(() => {
      throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntityException" });
    });
    expect(await readAgentGrant(absent.ctx, HUB)).toEqual(read({ models: [], routed: [] }));
    expect(absent.logged).toEqual([]);
  });

  it("reads nothing when the policy cannot be read for any other reason", async () => {
    const refused = hubCtx(() => {
      throw Object.assign(new Error("denied"), { name: "AccessDeniedException" });
    });
    expect((await readAgentGrant(refused.ctx, HUB)).ok).toBe(false);
    expect(refused.logged).toEqual(["agents.grant.unread"]);
    const throttled = hubCtx(() => {
      throw Object.assign(new Error("slow down"), { name: "Throttling" });
    });
    expect((await readAgentGrant(throttled.ctx, HUB)).ok).toBe(false);
    const empty = hubCtx(() => ({}));
    expect((await readAgentGrant(empty.ctx, HUB)).ok).toBe(false);
  });

  const assumed = (service: string, name: string, input: unknown) => {
    if (service !== "sts" || name !== "AssumeRoleCommand") throw new Error(`unexpected ${service} ${name}`);
    const i = input as { RoleSessionName: string };
    return {
      Credentials: { AccessKeyId: "ASIA0", SecretAccessKey: "s", SessionToken: "t", Expiration: new Date(900_000) },
      AssumedRoleUser: { Arn: `arn:aws:sts::${ACCT}:assumed-role/${AGENT_INVOKE_ROLE}/${i.RoleSessionName}` },
    };
  };

  it("opens the model session with a session policy over both lists", async () => {
    const { ctx, asked } = hubCtx(assumed);
    const converse = await invokeConverse(ctx, HUB, read({ models: MODELS, routed: ROUTED }));
    expect(converse).not.toBeNull();
    expect(asked).toHaveLength(1);
    expect((asked[0]?.input as { Policy?: string } | undefined)?.Policy).toBe(
      sessionPolicy([...MODELS, ...ROUTED].sort()),
    );
  });

  it("opens no model session on an unread grant, or one that grants no model", async () => {
    for (const grant of [notRead("agent grant"), read({ models: [], routed: [] })]) {
      const { ctx, asked } = hubCtx(assumed);
      expect(await invokeConverse(ctx, HUB, grant)).toBeNull();
      expect(asked).toEqual([]);
    }
  });

  // The reader and the hub template agree: the invoke role's policy, rendered with each agent parameter the template
  // declares, reads back as those values.
  it("reads the hub template's own invoke grant back as the parameters it was rendered with", () => {
    const template = loadTemplate(TEMPLATES.find((t) => t.name === "hub") as Template) as {
      Parameters: Record<string, unknown>;
    };
    const role = findResource(template as never, "AgentInvokeRole") as {
      Properties: { Policies: { PolicyName: string }[] };
    };
    expect(role.Properties.Policies.map((p) => p.PolicyName)).toEqual([AGENT_INVOKE_POLICY]);
    const routedDeclared = Object.hasOwn(template.Parameters, "AgentRoutedModelArns");
    const map = {
      ...HUB_TEMPLATE_MAP,
      refs: {
        ...HUB_TEMPLATE_MAP.refs,
        AgentModelArns: MODELS,
        ...(routedDeclared ? { AgentRoutedModelArns: ROUTED } : {}),
      },
    };
    const doc = placeholderDoc(
      findPolicyDoc(extractPolicyDocuments(template as never), "AgentInvokeRole", "Policies[0].PolicyDocument"),
      map,
    );
    expect(agentGrantOf(JSON.stringify(doc))).toEqual(read({ models: MODELS, routed: routedDeclared ? ROUTED : [] }));
  });
});

it.each<[Record<string, string> | null, "1" | "2" | null]>([
  [null, null],
  [{}, "1"],
  [{ DeployRoleSuffix: "" }, "1"],
  [{ DeployRoleSuffix: "V2" }, "2"],
  [{ DeployRoleSuffix: "V3" }, null],
  [{ DeployRoleSuffix: "v2" }, null],
])("selects the installed deploy generation from %j", (parameters, expected) => {
  expect(deployGenerationOf(parameters === null ? null : { parameters })).toBe(expected);
});

// The agents' model calls and the route proof go through the hub's own Bedrock Runtime endpoint whenever the hub
// created one: its private DNS is off, so only a client that names the endpoint's DNS name reaches it, and AWS applies
// an endpoint policy only to requests sent through that endpoint.
describe("the agents' model path through the hub's Bedrock Runtime endpoint", () => {
  const ACCT = HUB.account;
  const OPUS = "anthropic.claude-opus-4-5-20251101-v1:0";
  const PROFILE = `arn:aws:bedrock:us-east-1:${ACCT}:inference-profile/us.${OPUS}`;
  const ROUTED = ["us-east-1", "us-east-2", "us-west-2"].map((r) => `arn:aws:bedrock:${r}::foundation-model/${OPUS}`);
  const DNS = "vpce-0a1b2c3d4e5f60718-k2x9w4qe.bedrock-runtime.us-east-1.vpce.amazonaws.com";
  const stack = (parameters: Record<string, string>, outputs: Record<string, string> = {}): HubStackFacts => ({
    parameters,
    outputs,
  });
  const ON = { AgentModelArns: PROFILE, ReuseEndpointIds: "" };
  const GRANT_DOC = JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      { Sid: "PinnedModelsOnly", Effect: "Allow", Action: "bedrock:InvokeModel", Resource: [PROFILE] },
      {
        Sid: "RoutedModelsThroughProfiles",
        Effect: "Allow",
        Action: "bedrock:InvokeModel",
        Resource: ROUTED,
        Condition: { ArnEquals: { "bedrock:InferenceProfileArn": [PROFILE] } },
      },
    ],
  });

  it("names the endpoint's own DNS name when the hub created the endpoint", () => {
    expect(agentEndpointOf(stack(ON, { AgentEndpointDns: DNS }), "us-east-1", "aws")).toEqual(read(DNS));
    const cn = "vpce-0a1b2c3d4e5f60718-k2x9w4qe.bedrock-runtime.cn-north-1.vpce.amazonaws.com.cn";
    expect(agentEndpointOf(stack(ON, { AgentEndpointDns: cn }), "cn-north-1", "aws-cn")).toEqual(read(cn));
  });

  it("names none when the hub has no endpoint of its own: agents off, or the customer's endpoints reused", () => {
    expect(agentEndpointOf(stack({ AgentModelArns: "", ReuseEndpointIds: "" }), "us-east-1", "aws")).toEqual(
      read(null),
    );
    const reused = { AgentModelArns: PROFILE, ReuseEndpointIds: "vpce-0123456789abcdef0,vpce-0fedcba9876543210" };
    expect(agentEndpointOf(stack(reused), "us-east-1", "aws")).toEqual(read(null));
  });

  it("reads nothing when the endpoint exists but its DNS name is missing or names any other host", () => {
    for (const [why, dns] of [
      ["no output", undefined],
      ["empty", ""],
      ["the public regional name", "bedrock-runtime.us-east-1.amazonaws.com"],
      ["another Region", DNS.replace("us-east-1", "us-west-2")],
      ["another service", DNS.replace("bedrock-runtime", "sts")],
      ["the hosted zone pair", `Z7HUB23UULQXV:${DNS}`],
      ["another domain", `${DNS}.example.com`],
      ["another partition's domain", `${DNS}.cn`],
    ] as const) {
      const outputs: Record<string, string> = dns === undefined ? {} : { AgentEndpointDns: dns };
      expect(agentEndpointOf(stack(ON, outputs), "us-east-1", "aws").ok, why).toBe(false);
    }
    expect(agentEndpointOf(null, "us-east-1", "aws").ok, "no hub stack").toBe(false);
    expect(agentEndpointOf(stack({ ReuseEndpointIds: "" }), "us-east-1", "aws").ok, "no AgentModelArns").toBe(false);
    expect(agentEndpointOf(stack({ AgentModelArns: PROFILE }), "us-east-1", "aws").ok, "no ReuseEndpointIds").toBe(
      false,
    );
  });

  // The reader and the hub template agree on when the endpoint and its output exist.
  it("expects the output exactly when the hub template creates the endpoint", () => {
    const t = loadTemplate(TEMPLATES.find((x) => x.name === "hub") as Template) as {
      Conditions: Record<string, unknown>;
      Outputs: Record<string, { Condition?: string; Value: unknown }>;
      Resources: Record<string, { Condition?: string; Properties: Record<string, unknown> }>;
    };
    const endpoint = t.Resources.BedrockRuntimeEndpoint;
    expect(endpoint?.Properties.PrivateDnsEnabled).toBe(false);
    expect(endpoint?.Condition).toBe("AgentEndpoint");
    expect(t.Outputs.AgentEndpointDns?.Condition).toBe("AgentEndpoint");
    expect(t.Conditions.AgentEndpoint).toEqual({
      "Fn::And": [{ "Fn::Condition": "AgentsOn" }, { "Fn::Condition": "CreateEndpoints" }],
    });
    expect(t.Conditions.AgentsOn).toEqual({
      "Fn::Not": [{ "Fn::Equals": [{ "Fn::Join": ["", { Ref: "AgentModelArns" }] }, ""] }],
    });
    expect(t.Conditions.CreateEndpoints).toEqual({
      "Fn::Equals": [{ "Fn::Join": ["", { Ref: "ReuseEndpointIds" }] }, ""],
    });
  });

  function rig(stackAnswer: () => Promise<HubStackFacts | null>) {
    const asked: string[] = [];
    const hosts: (string | undefined)[] = [];
    const ctx = {
      ...stepCtx(),
      clients: {
        client: (service: string) => ({
          send: (cmd: { constructor: { name: string }; input: unknown }) => {
            asked.push(`${service}:${cmd.constructor.name}`);
            if (service === "iam") return Promise.resolve({ PolicyDocument: encodeURIComponent(GRANT_DOC) });
            const i = cmd.input as { RoleSessionName: string };
            return Promise.resolve({
              Credentials: { AccessKeyId: "ASIA0", SecretAccessKey: "s", SessionToken: "t", Expiration: new Date(9e5) },
              AssumedRoleUser: { Arn: `arn:aws:sts::${ACCT}:assumed-role/${AGENT_INVOKE_ROLE}/${i.RoleSessionName}` },
            });
          },
        }),
      },
    } as unknown as StepContext;
    const make = (opts: BedrockRuntimeOptions): BedrockRuntimeClient => {
      hosts.push(opts.host);
      return { converse: () => Promise.reject(new Error("not called")) };
    };
    return { ctx, asked, hosts, deps: { hubStack: stackAnswer, make } };
  }

  it("the production path opens the model session on the endpoint's DNS name, signed for bedrock in the hub", async () => {
    const r = rig(() => Promise.resolve(stack(ON, { AgentEndpointDns: DNS })));
    const path = await openAgentModel(r.ctx, HUB, r.deps);
    expect(path.grant).toEqual(read({ models: [PROFILE], routed: [...ROUTED].sort() }));
    expect(path.converse).not.toBeNull();
    expect(r.asked).toEqual(["iam:GetRolePolicyCommand", "sts:AssumeRoleCommand"]);
    expect(r.hosts).toEqual([DNS]);
  });

  it("calls the regional name only when the hub has no endpoint of its own", async () => {
    const r = rig(() =>
      Promise.resolve(stack({ AgentModelArns: PROFILE, ReuseEndpointIds: "vpce-0123456789abcdef0" })),
    );
    const path = await openAgentModel(r.ctx, HUB, r.deps);
    expect(path.converse).not.toBeNull();
    expect(r.hosts).toEqual([undefined]);
  });

  it("opens no session when the endpoint exists but its DNS name cannot be read, or the hub stack cannot be read", async () => {
    for (const answer of [
      () => Promise.resolve(stack(ON)),
      () => Promise.resolve(null),
      () => Promise.reject(new Error("AccessDenied")),
    ]) {
      const r = rig(answer);
      const path = await openAgentModel(r.ctx, HUB, r.deps);
      expect(path.converse).toBeNull();
      expect(path.endpoint.ok).toBe(false);
      expect(r.asked).not.toContain("sts:AssumeRoleCommand");
      expect(r.hosts).toEqual([]);
    }
  });
});

function seq(): () => number {
  let n = 0;
  return () => {
    n += 1;
    return (n % 97) / 97;
  };
}
