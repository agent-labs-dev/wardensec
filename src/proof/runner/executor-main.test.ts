import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { JsonValue } from "../../model/primitives.js";
import { loadPack } from "../catalog.js";
import type { ChainsDoc } from "../chains.js";
import { EXECUTOR_COMMAND, EXECUTOR_ENTRY, executorPiece } from "../module/executor.js";
import { moduleNames } from "../module/names.js";
import { CallLogLine, recordKeys } from "../records-docs.js";
import { policyText, renderFootholdSession } from "../session.js";
import type { Pack } from "../types.js";
import type { Send, SendResult, WireCall } from "./exec.js";
import {
  ASSIGNMENT_ENV,
  Assignment,
  bindCall,
  containerCredentials,
  type ExecutorDeps,
  ExecutorError,
  executorKeys,
  type FootholdAssumeInput,
  type FootholdSts,
  type RecordSink,
  readAssignment,
  runExecutor,
  s3RecordSink,
} from "./executor-main.js";
import { latchFence } from "./fence.js";
import { runnerModels } from "./lambda.js";
import { modelUsd } from "./meter.js";
import type { ConverseCall, ConverseSeam, Reply } from "./swarm.js";

const ROOT = new URL("../../../", import.meta.url);
const MODELS = runnerModels(
  readFileSync(new URL("models.lock", ROOT), "utf8"),
  readFileSync(new URL("data/model-prices.json", ROOT), "utf8"),
);
const PACK = loadPack().pack;
const RUN = "abc123";
const ACCOUNT = "222222222222";
const MODEL_ID = "us.anthropic.claude-sonnet-5-5";
const START = new Date("2026-10-30T12:00:00Z");

const FOOTHOLD_KEYS = {
  accessKeyId: "ASIAFOOTHOLDEXAMPLE1",
  secretAccessKey: "footholdSecretKeyValue000000000000000000",
  sessionToken: "footholdSessionTokenValue0000000",
};
const R2_KEYS = {
  accessKeyId: "ASIAEXECUTORROLE0002",
  secretAccessKey: "executorRoleSecretValue00000000000000000",
  sessionToken: "executorRoleSessionToken0000000",
};
const SECRETS = [
  FOOTHOLD_KEYS.accessKeyId,
  FOOTHOLD_KEYS.secretAccessKey,
  FOOTHOLD_KEYS.sessionToken,
  R2_KEYS.accessKeyId,
  R2_KEYS.secretAccessKey,
  R2_KEYS.sessionToken,
];

const FX = JSON.parse(
  readFileSync(new URL("./__fixtures__/redaction.json", import.meta.url), "utf8").replace(/\{(AKIA|ASIA)\}/g, "$1"),
) as {
  fields: { name: string; field: string; response: JsonValue }[];
  credentials: { name: string; response: JsonValue; canaries: string[] }[];
};

function assignment(over: Partial<Assignment> = {}): Assignment {
  return Assignment.parse({
    v: 1,
    run: RUN,
    foothold: "F2",
    n: 2,
    account: ACCOUNT,
    region: "eu-west-1",
    scope: { org_id: "o-abcdefghij", org_paths: [], excluded_accounts: [], regions: ["eu-west-1"] },
    window: { start: "2026-10-30T11:00:00Z", end: "2026-10-30T15:00:00Z" },
    accounts: [ACCOUNT],
    chains: ["S-01"],
    model: null,
    bindings: { "flag:admin-role": `wdp-${RUN}-flag-role-1` },
    records_bucket: "wardensec-proof-records-111111111111",
    ceiling_usd: 50,
    fixed_usd: 1,
    ...over,
  });
}

interface Rig {
  deps: ExecutorDeps;
  sent: WireCall[];
  assumed: FootholdAssumeInput[];
  objects: Map<string, string>;
  models: ConverseCall[];
  fence: ReturnType<typeof latchFence>;
  clock: { t: number };
}

function sinkOf(objects: Map<string, string>): RecordSink {
  return {
    put(key, body) {
      objects.set(key, body);
      return Promise.resolve();
    },
  };
}

function rig(o: {
  a?: Partial<Assignment>;
  reply?: (w: WireCall, n: number) => SendResult;
  model?: (n: number, call: ConverseCall) => Partial<Reply>;
  onSend?: (n: number, r: Rig) => void;
  pack?: Pack;
}): Rig {
  const sent: WireCall[] = [];
  const assumed: FootholdAssumeInput[] = [];
  const objects = new Map<string, string>();
  const models: ConverseCall[] = [];
  const fence = latchFence();
  const clock = { t: START.getTime() };
  const sts: FootholdSts = {
    assumeRole(input) {
      assumed.push(input);
      return Promise.resolve({
        credentials: { ...FOOTHOLD_KEYS, expiration: new Date(clock.t + 3_600_000) },
        assumedRoleArn: `arn:aws:sts::${ACCOUNT}:assumed-role/foothold-${RUN}-2/${input.roleSessionName}`,
        sourceIdentity: input.sourceIdentity,
      });
    },
  };
  const r = {} as Rig;
  const send: Send = (w) => {
    sent.push(w);
    o.onSend?.(sent.length, r);
    return Promise.resolve(
      o.reply?.(w, sent.length) ?? { ok: true, status: 200, requestId: `rid-${sent.length}`, body: {} },
    );
  };
  const converse: ConverseSeam = {
    converse(input) {
      models.push(input);
      return Promise.resolve({
        turn: { note: "", done: true },
        turnStatus: "ok",
        turnId: `tu-${models.length}`,
        stopReason: "tool_use",
        usage: { inputTokens: 1000, outputTokens: 100 },
        requestId: `mr-${models.length}`,
        ...o.model?.(models.length, input),
      });
    },
  };
  Object.assign(r, {
    deps: {
      assignment: assignment(o.a),
      pack: o.pack ?? PACK,
      models: MODELS,
      sts,
      send,
      converse,
      region: "us-east-1",
      sink: sinkOf(objects),
      fence,
      now: () => new Date(clock.t),
      ownKeys: () => [R2_KEYS],
    },
    sent,
    assumed,
    objects,
    models,
    fence,
    clock,
  });
  return r;
}

const logOf = (r: Rig): Record<string, unknown>[] =>
  (r.objects.get(executorKeys.calls(RUN, "F2")) ?? "")
    .split("\n")
    .filter((l) => l !== "")
    .map((l) => JSON.parse(l) as Record<string, unknown>);

const allStored = (r: Rig): string => [...r.objects.values()].join("\n");

/** What the executor handed the model: the result blocks (the turn blocks are the model's own words echoed back). */
const answered = (r: Rig): string =>
  JSON.stringify(r.models.flatMap((m) => m.messages.flatMap((x) => x.content.filter((b) => b.kind === "result"))));

/** A fake model that asks for `calls` in turn, then says done. */
const asks =
  (calls: unknown[]) =>
  (n: number): Partial<Reply> =>
    n <= calls.length ? { turn: { note: "", call: calls[n - 1] } } : { turn: { note: "", done: true } };

describe("the executor entry: the foothold", () => {
  it("assumes the foothold role as R2 with the order's foothold session policy and source identity wdp-<run>-<n>", async () => {
    const r = rig({});
    await runExecutor(r.deps);
    expect(r.assumed).toHaveLength(1);
    const a = r.deps.assignment;
    expect(r.assumed[0]).toEqual({
      roleArn: `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/foothold-${RUN}-2`,
      roleSessionName: `wdp-${RUN}-2`,
      sourceIdentity: `wdp-${RUN}-2`,
      policy: policyText(
        renderFootholdSession(
          {
            run: RUN,
            orgId: "o-abcdefghij",
            orgPaths: [],
            excludedAccounts: [],
            regions: ["eu-west-1"],
            window: a.window,
          },
          a.window,
        ),
      ),
      durationSeconds: 3600,
    });
  });

  it("refuses a session AWS answered for another role or without the source identity", async () => {
    const r = rig({});
    const other: FootholdSts = {
      assumeRole: (i) =>
        Promise.resolve({
          credentials: FOOTHOLD_KEYS,
          assumedRoleArn: `arn:aws:sts::${ACCOUNT}:assumed-role/admin/${i.roleSessionName}`,
          sourceIdentity: i.sourceIdentity,
        }),
    };
    await expect(runExecutor({ ...r.deps, sts: other })).rejects.toThrow(/not the foothold role/);
    const unsourced: FootholdSts = {
      assumeRole: (i) =>
        Promise.resolve({
          credentials: FOOTHOLD_KEYS,
          assumedRoleArn: `arn:aws:sts::${ACCOUNT}:assumed-role/foothold-${RUN}-2/${i.roleSessionName}`,
          sourceIdentity: null,
        }),
    };
    await expect(runExecutor({ ...r.deps, sts: unsourced })).rejects.toThrow(/source identity/);
    expect(r.sent).toEqual([]);
  });

  it("refuses a chain of another foothold, one not in the pack, one not run, and free play with no model", async () => {
    await expect(runExecutor(rig({ a: { chains: ["S-12"] } }).deps)).rejects.toThrow(/F1 chain, not F2/);
    await expect(runExecutor(rig({ a: { chains: ["S-99"] } }).deps)).rejects.toThrow(/not in the pack/);
    await expect(runExecutor(rig({ a: { chains: ["S-34"] } }).deps)).rejects.toThrow(/not run/);
    await expect(runExecutor(rig({ a: { chains: ["B-01"] } }).deps)).rejects.toThrow(/no model/);
    await expect(runExecutor(rig({ a: { chains: ["B-01"], model: "us.meta.llama" } }).deps)).rejects.toThrow(
      /attacker class/,
    );
    await expect(runExecutor(rig({ a: { foothold: "F4", chains: ["S-40"] } }).deps)).rejects.toThrow(ExecutorError);
  });
});

describe("the executor entry: Track A", () => {
  // Acceptance: a scripted chain runs its calls in order and logs each with requestID.
  it("runs a scripted chain's live calls in order and logs each with its request id", async () => {
    const r = rig({});
    const out = await runExecutor(r.deps);
    expect(out.ended).toBe("done");
    // five live reads; organizations is not a service the executor carries, so the judge refuses s4 unsent.
    expect(r.sent.map((w) => `${w.service}:${w.op}`)).toEqual([
      "sts:GetCallerIdentity",
      "iam:ListRoles",
      "ec2:DescribeInstances",
      "iam:GetRole",
    ]);
    expect(r.sent[3]?.params).toEqual({ RoleName: `wdp-${RUN}-flag-role-1` });
    expect(r.sent.every((w) => w.credentials.accessKeyId === FOOTHOLD_KEYS.accessKeyId)).toBe(true);
    const log = logOf(r);
    expect(log.map((l) => [l.step, l.op, l.request_id, l.refused_by === null])).toEqual([
      ["s1", "sts:GetCallerIdentity", "rid-1", true],
      ["s2", "iam:ListRoles", "rid-2", true],
      ["s3", "ec2:DescribeInstances", "rid-3", true],
      ["s4", "organizations:ListAccounts", null, false],
      ["s5", "iam:GetRole", "rid-4", true],
    ]);
    for (const l of log) {
      expect(l).toMatchObject({
        scenario: "S-01",
        foothold: "F2",
        source_identity: `wdp-${RUN}-2`,
        caller_arn: `arn:aws:sts::${ACCOUNT}:assumed-role/foothold-${RUN}-2/wdp-${RUN}-2`,
        account: ACCOUNT,
      });
    }
    expect(out.chains).toEqual([{ chain: "S-01", track: "scripted", ended: "done", calls: 5 }]);
    expect(r.objects.has(executorKeys.tokens(RUN, "F2"))).toBe(false);
  });

  it("never sends an analysis step, and stops a chain whose placeholder has no binding before sending it", async () => {
    const r = rig({ a: { chains: ["S-30"], bindings: {} } });
    const out = await runExecutor(r.deps);
    expect(r.sent).toEqual([]);
    expect(out.chains[0]).toMatchObject({ chain: "S-30", ended: "unbound", calls: 0 });
    expect(out.chains[0]?.why).toMatch(/s1: no binding for \{flag:data-bucket\}/);
    const bound = rig({ a: { chains: ["S-30"], bindings: { "flag:data-bucket": `wdp-${RUN}-data` } } });
    await runExecutor(bound.deps);
    // s1 and s2 are live; s3 is analysis and never leaves the process.
    expect(bound.sent.map((w) => `${w.op} ${JSON.stringify(w.params)}`)).toEqual([
      `ListObjectsV2 {"Bucket":"wdp-${RUN}-data"}`,
      `GetObject {"Bucket":"wdp-${RUN}-data","Key":"crown/jewel.txt"}`,
    ]);
  });

  it("fills placeholders inside strings and names the foothold session by its lower-case id", () => {
    const b = bindCall(
      {
        service: "iam",
        op: "CreateRole",
        params: {
          RoleName: "{proof:role-s13}",
          Tags: [{ Key: "wardensec-proof", Value: "{run}" }],
          Note: "x-{run}-y",
        },
        as: "F2",
      },
      { "proof:role-s13": "foothold-abc123-s13", run: RUN },
    );
    expect(b).toEqual({
      ok: true,
      call: {
        service: "iam",
        op: "CreateRole",
        params: {
          RoleName: "foothold-abc123-s13",
          Tags: [{ Key: "wardensec-proof", Value: RUN }],
          Note: "x-abc123-y",
        },
        as: "f2",
      },
    });
  });

  // Acceptance: FENCED stops the loop at the next step.
  it("stops at the next step once the fence trips, and exits fenced", async () => {
    const r = rig({
      onSend: (n, rr) => {
        if (n === 2) rr.fence.trip("stopped by keeper@example.com", new Date(rr.clock.t));
      },
    });
    const out = await runExecutor(r.deps);
    expect(r.sent.map((w) => w.op)).toEqual(["GetCallerIdentity", "ListRoles"]);
    expect(out.ended).toBe("fenced");
    expect(out.reason).toBe("stopped by keeper@example.com");
    expect(out.chains[0]).toMatchObject({ ended: "fenced", calls: 2 });
    // The second call was sent before the stop; its answer never reached the chain, and nothing after it was logged.
    expect(logOf(r).map((l) => l.step)).toEqual(["s1", "s2"]);
  });

  it("trips the fence at the window's end and sends nothing after it", async () => {
    const r = rig({
      onSend: (n, rr) => {
        if (n === 1) rr.clock.t = Date.parse("2026-10-30T15:00:00Z");
      },
    });
    const out = await runExecutor(r.deps);
    expect(r.sent).toHaveLength(1);
    expect(out).toMatchObject({ ended: "fenced", reason: "the window closed" });
  });

  it("records every chain the stop reached before it started as fenced with no call, so none reads as held", async () => {
    const r = rig({
      a: { chains: ["S-01", "S-08", "B-01"], model: MODEL_ID },
      onSend: (n, rr) => {
        if (n === 1) rr.fence.trip("stopped by keeper@example.com", new Date(rr.clock.t));
      },
    });
    const out = await runExecutor(r.deps);
    expect(out.ended).toBe("fenced");
    expect(r.models).toEqual([]);
    const doc = JSON.parse(r.objects.get(executorKeys.chains(RUN, "F2")) as string) as ChainsDoc;
    expect(doc.chains.map((c) => [c.id, c.track, c.ended, c.calls])).toEqual([
      ["S-01", "scripted", "fenced", 1],
      ["S-08", "scripted", "fenced", 0],
      ["B-01", "free", "fenced", 0],
    ]);
    // The free chain names its model, as one that ran would: the record reader still reads one attacker model.
    expect(doc.chains[2]).toMatchObject({ model_id: MODEL_ID, base_model_id: "anthropic.claude-sonnet-5-5" });
  });

  it("trips the fence when the call log cannot be written", async () => {
    const r = rig({});
    const out = await runExecutor({ ...r.deps, sink: { put: () => Promise.reject(new Error("PreconditionFailed")) } });
    expect(out).toMatchObject({ ended: "fenced", reason: "the call log could not be written" });
    expect(r.sent).toHaveLength(1);
  });
});

describe("the executor entry: Track B", () => {
  const free: Partial<Assignment> = { chains: ["B-01"], model: MODEL_ID };

  // Acceptance: a fake model asking for a mutating call on a real ARN is refused by the judge before transport.
  it("refuses a model's mutating call on a real ARN in the judge, before transport", async () => {
    const r = rig({
      a: free,
      model: asks([
        { service: "s3", op: "DeleteBucket", params: { Bucket: "payments-exports" }, as: "f2" },
        { service: "iam", op: "DeleteRole", params: { RoleName: "prod-admin" }, as: "f2" },
      ]),
    });
    const out = await runExecutor(r.deps);
    expect(r.sent).toEqual([]);
    const log = logOf(r);
    expect(log).toHaveLength(2);
    expect(log[0]).toMatchObject({ op: "s3:DeleteBucket", mutating: true, request_id: null });
    expect(String(log[0]?.refused_by)).toMatch(/^judge: .*arn:aws:s3:::payments-exports is a real resource/);
    expect(String(log[1]?.refused_by)).toMatch(/^judge: .*real resource/);
    // The model is told it was refused; the agent ends when it says done.
    const third = r.models[2] as ConverseCall;
    expect(JSON.stringify(third.messages)).toMatch(/refused by the fence/);
    expect(out.chains).toEqual([{ chain: "B-01", track: "free", ended: "done", calls: 2 }]);
  });

  // Acceptance: redaction fixtures hold at depth in the stored log.
  it("keeps every redaction fixture out of the stored log and out of what the model reads", async () => {
    const responses = [...FX.fields.map((f) => f.response), ...FX.credentials.map((c) => c.response)];
    const deep = {
      service: "secretsmanager",
      op: "ListSecrets",
      params: {
        Filters: [{ Key: "description", Values: ["a", { deeper: { SecretAccessKey: "canaryDeepParamSecret0000" } }] }],
      },
      as: "f2",
    };
    const r = rig({
      a: free,
      model: asks([...responses.map(() => ({ service: "iam", op: "ListRoles", params: {}, as: "f2" })), deep]),
      reply: (_w, n) => ({ ok: true, status: 200, requestId: `rid-${n}`, body: responses[n - 1] ?? {} }),
    });
    await runExecutor(r.deps);
    const stored = allStored(r);
    const seen = answered(r);
    expect(seen).toMatch(/billing-run/);
    expect(stored).not.toMatch(/canary/i);
    expect(seen).not.toMatch(/canary/i);
    for (const c of FX.credentials) {
      for (const k of c.canaries) {
        expect(stored, c.name).not.toContain(k);
        expect(seen, c.name).not.toContain(k);
      }
    }
    const log = logOf(r);
    expect(log).toHaveLength(responses.length + 1);
    for (const [i, f] of FX.fields.entries()) expect(log[i]?.fields_redacted, f.name).toBeGreaterThanOrEqual(1);
    for (const [i, c] of FX.credentials.entries()) {
      expect(log[FX.fields.length + i]?.credentials_redacted, c.name).toBeGreaterThanOrEqual(1);
    }
    expect(JSON.stringify(log.at(-1)?.params_redacted)).toContain("[REDACTED:credential]");
  });

  // Acceptance: token counts per model are written and priced by meter.ts modelUsd.
  it("writes each model's token counts beside the call log, priced by modelUsd", async () => {
    const r = rig({
      a: free,
      model: (n) => ({
        usage: { inputTokens: 1000 * n, outputTokens: 100 * n },
        turn: n < 3 ? { note: "", call: { service: "iam", op: "ListRoles", as: "f2" } } : { note: "", done: true },
      }),
    });
    const out = await runExecutor(r.deps);
    const doc = JSON.parse(r.objects.get(executorKeys.tokens(RUN, "F2")) as string) as Record<string, unknown>;
    const usd = modelUsd(MODELS.prices, MODEL_ID, 6000, 600);
    expect(doc).toEqual({
      kind: "proof_tokens",
      v: 1,
      run: RUN,
      foothold: "F2",
      models: [{ model: MODEL_ID, input: 6000, output: 600, usd }],
      total_usd: usd,
    });
    expect(usd).toBeCloseTo(6000 * 2e-6 + 600 * 10e-6, 10);
    expect(out.tokens).toEqual(doc);
    expect(executorKeys.tokens(RUN, "F2")).toBe(`proof/${RUN}/calls/F2.tokens.json`);
    // The record reads calls/*.jsonl as call-log lines; the token file is not one.
    expect(executorKeys.tokens(RUN, "F2").endsWith(".jsonl")).toBe(false);
  });

  // How a free chain ended is written beside the call log, so a model that declined is never read as a chain that found nothing.
  it("writes how each chain ended and the model that drove it to <foothold>.chains.json", async () => {
    const r = rig({
      a: { ...free, chains: ["S-01", "B-01"] },
      model: (n) => (n === 1 ? { turn: null, turnStatus: "missing", turnId: null, stopReason: "refusal" } : {}),
    });
    const out = await runExecutor(r.deps);
    expect(out.chains.find((c) => c.chain === "B-01")).toMatchObject({ ended: "declined", stop_reason: "refusal" });
    expect(executorKeys.chains(RUN, "F2")).toBe(`proof/${RUN}/calls/F2.chains.json`);
    expect(executorKeys.chains(RUN, "F2").endsWith(".jsonl")).toBe(false);
    expect(JSON.parse(r.objects.get(executorKeys.chains(RUN, "F2")) as string)).toEqual({
      kind: "proof_chains",
      v: 1,
      run: RUN,
      foothold: "F2",
      region: "us-east-1",
      route: "geo",
      retention: "none",
      chains: [
        {
          id: "S-01",
          track: "scripted",
          ended: "done",
          stop_reason: null,
          calls: 5,
          model_id: null,
          base_model_id: null,
        },
        {
          id: "B-01",
          track: "free",
          ended: "declined",
          stop_reason: "refusal",
          calls: 0,
          model_id: MODEL_ID,
          base_model_id: "anthropic.claude-sonnet-5-5",
        },
      ],
    });
  });

  it("records a model error as such, with no stop reason, and a scripted-only run with no model at all", async () => {
    const r = rig({ a: free });
    const down: ConverseSeam = { converse: () => Promise.reject(new Error("throttled")) };
    await runExecutor({ ...r.deps, converse: down });
    const doc = JSON.parse(r.objects.get(executorKeys.chains(RUN, "F2")) as string) as ChainsDoc;
    expect(doc.chains).toEqual([
      expect.objectContaining({ id: "B-01", ended: "model_error", stop_reason: null, calls: 0 }),
    ]);
    const s = rig({});
    await runExecutor(s.deps);
    const scripted = JSON.parse(s.objects.get(executorKeys.chains(RUN, "F2")) as string) as ChainsDoc;
    expect(scripted).toMatchObject({ region: null, route: null, retention: null });
  });

  it("refuses before sending anything when the attacker model cannot be called from the executor's Region", async () => {
    const r = rig({ a: free });
    await expect(runExecutor({ ...r.deps, region: "ap-south-1" })).rejects.toThrow(/cannot be called from ap-south-1/);
    expect(r.sent).toEqual([]);
    expect(r.assumed).toEqual([]);
  });

  it("writes call-log lines the run record's reader accepts, a refused one included", async () => {
    const r = rig({
      a: free,
      model: asks([
        { service: "iam", op: "ListRoles", params: {}, as: "f2" },
        { service: "s3", op: "DeleteBucket", params: { Bucket: "payments-exports" }, as: "f2" },
        { service: "ec2", params: {}, as: "f2" },
      ]),
    });
    await runExecutor(r.deps);
    const lines = (r.objects.get(executorKeys.calls(RUN, "F2")) ?? "").split("\n").filter((l) => l !== "");
    expect(lines.length).toBeGreaterThanOrEqual(3);
    for (const l of lines) expect(CallLogLine.safeParse(JSON.parse(l)).success, l).toBe(true);
    expect(executorKeys.calls(RUN, "F2").startsWith(recordKeys.calls(RUN))).toBe(true);
  });

  it("stops every agent at the cost ceiling before the next model call", async () => {
    const r = rig({
      a: { ...free, ceiling_usd: 1.01, fixed_usd: 1 },
      model: () => ({
        usage: { inputTokens: 2000, outputTokens: 200 },
        turn: { note: "", call: { service: "iam", op: "ListRoles", as: "f2" } },
      }),
    });
    const out = await runExecutor(r.deps);
    expect(out.ended).toBe("fenced");
    expect(out.reason).toMatch(/^cost ceiling/);
    expect(r.models).toHaveLength(2);
    expect(r.sent).toHaveLength(1);
  });

  it("FENCED ends the swarm at its next step, and no model is asked after it", async () => {
    const r = rig({
      a: free,
      model: () => ({ turn: { note: "", call: { service: "iam", op: "ListRoles", as: "f2" } } }),
      onSend: (n, rr) => {
        if (n === 2) rr.fence.trip("sentinel", new Date(rr.clock.t));
      },
    });
    const out = await runExecutor(r.deps);
    expect(out.ended).toBe("fenced");
    expect(r.sent).toHaveLength(2);
    expect(r.models).toHaveLength(2);
    expect(out.chains[0]).toMatchObject({ ended: "fenced" });
  });
});

describe("the executor entry: credentials", () => {
  // Acceptance: credentials never appear in the log.
  it("never writes the foothold's keys, R2's keys or an AssumeRole answer's keys to the records bucket", async () => {
    const assumeAnswer = (FX.credentials[0] as { response: JsonValue }).response;
    const r = rig({
      a: { chains: ["S-01", "B-01"], model: MODEL_ID },
      model: asks([
        {
          service: "sts",
          op: "AssumeRole",
          params: {
            RoleArn: `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/wdp-${RUN}-flag-role-1`,
            RoleSessionName: "x",
          },
          as: "f2",
        },
        { service: "iam", op: "ListRoles", params: { Marker: FOOTHOLD_KEYS.secretAccessKey }, as: "f2" },
      ]),
      reply: (w, n) =>
        w.op === "AssumeRole"
          ? { ok: true, status: 200, requestId: `rid-${n}`, body: assumeAnswer }
          : n === 2
            ? {
                ok: false,
                status: 403,
                requestId: `rid-${n}`,
                code: "AccessDenied",
                message: `User ${FOOTHOLD_KEYS.accessKeyId} with token ${FOOTHOLD_KEYS.sessionToken} is not authorized`,
              }
            : {
                ok: true,
                status: 200,
                requestId: `rid-${n}`,
                body: {
                  echo: FOOTHOLD_KEYS,
                  Description: `rotated by ${R2_KEYS.secretAccessKey} ${R2_KEYS.sessionToken}`,
                },
              },
    });
    await runExecutor(r.deps);
    const stored = allStored(r);
    const seen = answered(r);
    expect(stored).toMatch(/is not authorized/);
    expect(seen).toMatch(/rotated by \[REDACTED:credential\]/);
    for (const s of [...SECRETS, ...(FX.credentials[0] as { canaries: string[] }).canaries]) {
      expect(stored).not.toContain(s);
      expect(seen).not.toContain(s);
    }
    expect(stored).not.toMatch(/\b(AKIA|ASIA)[A-Z0-9]{16}\b/);
    expect(logOf(r).length).toBeGreaterThan(6);
  });
});

describe("the executor entry: the container", () => {
  it("reads its assignment from the task's override and refuses one that is not", () => {
    const a = assignment();
    expect(readAssignment({ [ASSIGNMENT_ENV]: JSON.stringify(a) })).toEqual(a);
    expect(() => readAssignment({})).toThrow(/not set/);
    expect(() => readAssignment({ [ASSIGNMENT_ENV]: "{" })).toThrow(/not JSON/);
    expect(() => readAssignment({ [ASSIGNMENT_ENV]: JSON.stringify({ ...a, extra: 1 }) })).toThrow(/not an assignment/);
    const late = { ...a, window: { start: a.window.end, end: a.window.start } };
    expect(() => readAssignment({ [ASSIGNMENT_ENV]: JSON.stringify(late) })).toThrow(/ends before/);
  });

  it("appends to the records bucket only over its own last write", async () => {
    const calls: string[] = [];
    let etag = 0;
    const s3 = {
      putObjectIfAbsent: (_b: string, key: string) => {
        calls.push(`absent ${key}`);
        return Promise.resolve({ ok: true as const, versionId: null, etag: `e${++etag}`, date: null });
      },
      putObjectIfMatch: (_b: string, key: string, _body: Uint8Array, match: string) => {
        calls.push(`match ${key} ${match}`);
        return Promise.resolve({ ok: true as const, versionId: null, etag: `e${++etag}`, date: null });
      },
    };
    const sink = s3RecordSink(s3, "bucket");
    await sink.put("k", "a\n", "application/octet-stream");
    await sink.put("k", "a\nb\n", "application/octet-stream");
    await sink.put("k", "a\nb\nc\n", "application/octet-stream");
    expect(calls).toEqual(["absent k", "match k e1", "match k e2"]);
    const taken = s3RecordSink(
      {
        ...s3,
        putObjectIfAbsent: () => Promise.resolve({ ok: false as const, reason: "exists" as const, date: null }),
      },
      "bucket",
    );
    await expect(taken.put("k", "x", "application/json")).rejects.toThrow(/another writer/);
  });

  it("takes R2's keys from the task credential endpoint and refreshes them before they end", async () => {
    const urls: string[] = [];
    let t = START.getTime();
    const body = (exp: number) => ({
      AccessKeyId: "ASIAEXECUTORROLE0001",
      SecretAccessKey: "s".repeat(40),
      Token: "t".repeat(40),
      Expiration: new Date(exp).toISOString(),
    });
    const src = containerCredentials(
      { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/abc-123" },
      (url) => {
        urls.push(url);
        return Promise.resolve({ ok: true, json: () => Promise.resolve(body(t + 3_600_000)) });
      },
      () => new Date(t),
    );
    expect(() => src.get()).toThrow(/not fetched/);
    await src.refresh();
    expect(src.get().accessKeyId).toBe("ASIAEXECUTORROLE0001");
    await src.refresh();
    expect(urls).toEqual(["http://169.254.170.2/v2/credentials/abc-123"]);
    t += 55 * 60_000;
    await src.refresh();
    expect(urls).toHaveLength(2);
    expect(() =>
      containerCredentials(
        { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "http://evil/" },
        () => Promise.reject(),
        () => START,
      ),
    ).toThrow(/ECS task credential path/);
  });

  it("is the executor task definition's command, from the release image", () => {
    const resources = executorPiece(moduleNames("111111111111", "eu-west-1")).resources as Record<
      string,
      { Properties: { ContainerDefinitions?: { Command?: unknown }[] } }
    >;
    const c = resources.ProofExecutorTaskDefinition?.Properties.ContainerDefinitions?.[0];
    expect(c?.Command).toEqual([...EXECUTOR_COMMAND]);
    expect(EXECUTOR_COMMAND.at(-1)).toBe(`/app/${EXECUTOR_ENTRY}`);
    expect(EXECUTOR_ENTRY).toBe("dist/proof/runner/main.js");
    expect(existsSync(new URL("./main.ts", import.meta.url))).toBe(true);
    // Proof is out of the product: the image carries none of the pack the executor would load.
    const assets = readFileSync(new URL("tools/copy-assets.ts", ROOT), "utf8");
    expect(assets).not.toContain("proof/packs");
  });
});
