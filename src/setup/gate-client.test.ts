import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { deploymentSha256 } from "../authority/kernel/genesis-deployment.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { checkHttpRequest, type HttpRequest, TransportError } from "../awslite/http.js";
import { ACCOUNT, INSTALL, REGION } from "../gate/__fixtures__/head-world.js";
import { GATE_CHANGE_SET_PREFIX } from "../gate/api.js";
import { HANDS_INVOKE_DEADLINE_MS } from "../gate/lease.js";
import { deploymentIntentSha256, readDeploymentIntent } from "../install/deployment-intent.js";
import { parseTemplateStrict } from "../release/canon.js";
import { CREDS } from "../testing/__fixtures__/awslite-fake.js";
import { foundedWorld, gateHeadAt, HeadWorld } from "./__fixtures__/gate-head.js";
import { notFound, recordingAws } from "./__fixtures__/verified.js";
import * as gateClientModule from "./gate-client.js";
import { type GatePlan, planCard } from "./gate-client.js";
import { readRetainedPositionZero } from "./genesis.js";

// The gate client: a setup act's transport is the install gate head, and the card is drawn from the plan and nothing
// else.

const httpRequest = (): HttpRequest => ({
  method: "POST",
  host: "sts.eu-west-1.amazonaws.com",
  path: "/",
  queryString: "",
  headers: {},
  body: Buffer.alloc(0),
  maxResponseBytes: 1024,
  deadlineMs: 1000,
});

it("keeps the exact local target list through the preview handoff", async () => {
  const targets = ["arn:aws:iam::111122223333:role/Wardensec-Deploy"];
  const facts = {
    path_targets: targets,
    deploy_assumers: [],
    path_access: [],
    alarm_targets: [],
    network: ["VpcId: local"],
    concurrency: "shared" as const,
  };
  const deployment = { facts, sha256: deploymentSha256(facts) };
  const send = vi.fn(() => Promise.resolve({ ok: true, op: "readback", deployment }));
  expect(await gateClientModule.readDefendPreview(send, "abcd2345", targets)).toEqual(deployment);
  expect(send).toHaveBeenCalledWith({ op: "readback", install_id: "abcd2345", preview: true, path_targets: targets });
  expect(
    await gateClientModule.readDefendPreview(send, "abcd2345", ["arn:aws:iam::111122223333:role/Other"]),
  ).toBeNull();
});

// A plan as the install gate drew it: the card says who executes it.
function gatePlan(): GatePlan {
  const body: Omit<GatePlan, "plan_sha256"> = {
    v: 1,
    executor: "gate",
    stack: "wardensec-hub",
    change_set_arn: `arn:aws:cloudformation:eu-central-1:111122223333:changeSet/${GATE_CHANGE_SET_PREFIX}0123/1`,
    release_sha256: "1".repeat(64),
    template: { file: "wardensec-hub.yaml", raw_sha256: "2".repeat(64), matched: "raw" },
    params: [
      {
        name: "PagerEmail",
        class: "keeper",
        value_sha256: "3".repeat(64),
        shown: "ops@example.com",
        source: "proposed",
      },
    ],
    changes_sha256: "4".repeat(64),
    changes: [{ action: "Add", logical_id: "Topic", resource_type: "AWS::SNS::Topic", replacement: "False" }],
    refusals: [],
  };
  return { ...body, plan_sha256: "5".repeat(64) };
}

describe("the step summary", () => {
  it("discloses a maintenance cutover only for a planned replacement of the edge load balancer", () => {
    const before = gatePlan();
    const plan: GatePlan = {
      ...before,
      stack: "wardensec-edge",
      params: [{ name: "EdgeGeneration", class: "keeper", value_sha256: "3".repeat(64), shown: "2", source: "signed" }],
      changes: [
        {
          logical_id: "Alb",
          resource_type: "AWS::ElasticLoadBalancingV2::LoadBalancer",
          action: "Modify",
          replacement: "True",
        },
      ],
    };
    expect(planCard(plan).filter((s) => s.includes("no fixed duration"))).toEqual([
      "Replace the console load balancer with generation 2. The console and signing page are unavailable during the target-group transfer. Scheduled scans continue. The cutover has no fixed duration if AWS refuses the calls.",
    ]);
    expect(
      planCard({ ...plan, changes: plan.changes.map((c) => ({ ...c, replacement: "False" })) }).join(" "),
    ).not.toContain("target-group transfer");
  });

  it("is drawn from the plan and nothing else, and says who executes it", () => {
    const plan = gatePlan();
    expect(planCard.length).toBe(1);
    const card = planCard(plan);
    expect(planCard(structuredClone(plan))).toEqual(card);
    expect(card[0]).toContain("(install service in your account)");
    // No executor plans on this workstation: the workstation's own executor and its residual are gone.
    expect(Object.keys(gateClientModule)).not.toContain("localGateClient");
    expect(Object.keys(gateClientModule)).not.toContain("WORKSTATION_RESIDUAL");
    expect(card.join("\n")).toContain("Add Topic AWS::SNS::Topic");
    expect(card.join("\n")).toContain("PagerEmail (approver, proposed) = ops@example.com");
    expect(card.at(-1)).toBe("Executable: yes");
    // Every field the card shows comes from the plan: change one and the card changes.
    for (const edit of [
      (p: GatePlan) => ({ ...p, stack: "wardensec-edge" }),
      (p: GatePlan) => ({ ...p, changes: [] }),
      (p: GatePlan) => ({ ...p, refusals: [{ code: "GATE_NO_CHANGES" as const, detail: "x" }] }),
      (p: GatePlan) => ({ ...p, params: [] }),
    ]) {
      expect(planCard(edit(plan))).not.toEqual(card);
    }
    // The card module reads nothing: the function body names no AWS door or file read.
    const src = readFileSync(fileURLToPath(new URL("./gate-client.ts", import.meta.url)), "utf8");
    const body = src.slice(src.indexOf("export function planCard"));
    expect(body).not.toMatch(/aws\.|read\(|deps\./);
  });
});

// A setup act reaches its stack only through the gate head, before genesis and after it; never the workstation.
describe("the transport a setup step takes", () => {
  const { readLedger, transportFor } = gateClientModule;
  const gate = {
    executor: "gate" as const,
    send: vi.fn(() => Promise.resolve({ ok: false as const, code: "GATE_ABSENT" as const, detail: "x" })),
  };

  // This test's subject changed: before genesis the transport is the gate head in its bootstrap window, since the
  // installer's session holds no stack write; the workstation's change sets are no transport at all.
  it("is the install service head before the first signature (its bootstrap window) and after it, never the workstation", () => {
    const aws = recordingAws({});
    expect(transportFor("pre_genesis", { aws, gate: null }).kind).toBe("refused");
    expect(transportFor("pre_genesis", { aws, gate })).toEqual({ kind: "gate", client: gate, bootstrap: true });
    expect(transportFor("genesis", { aws, gate })).toEqual({ kind: "gate", client: gate });
    // After genesis with no transport to the gate, and whenever the ledger was not read, nothing is submitted.
    expect(transportFor("genesis", { aws, gate: null }).kind).toBe("refused");
    expect(transportFor({ unread: "the hub stack was not read" }, { aws, gate }).kind).toBe("refused");
    // A client that is itself the workstation cannot stand in for the gate.
    const workstation = { executor: "workstation" as const, send: gate.send };
    expect(transportFor("genesis", { aws, gate: workstation }).kind).toBe("refused");
    expect(transportFor("pre_genesis", { aws, gate: workstation }).kind).toBe("refused");
  });

  it("reads the ledger from position 0 of the ledger bucket the hub names, and unread is never pre-genesis", async () => {
    const hub = (o: { absent?: boolean; fail?: boolean }) =>
      recordingAws({
        "cloudformation:DescribeStacks": () => {
          if (o.fail === true) return notFound("cloudformation", "DescribeStacks", "Throttling");
          if (o.absent === true) return notFound("cloudformation", "DescribeStacks");
          return {
            Stacks: [
              {
                Parameters: [
                  { ParameterKey: "InstallId", ParameterValue: "abcd2345" },
                  { ParameterKey: "AuthorityGeneration", ParameterValue: "02" },
                ],
              },
            ],
          };
        },
      });
    const seen: string[] = [];
    const zero = (answer: "present" | "absent") => (bucket: string) => {
      seen.push(bucket);
      return Promise.resolve(answer);
    };
    expect(await readLedger(hub({ absent: true }), "111122223333", zero("present"), "abcd2345")).toBe("genesis");
    expect(await readLedger(hub({}), "111122223333", zero("present"))).toBe("genesis");
    expect(seen).toEqual([
      "wardensec-authority-111122223333-abcd2345-g01",
      "wardensec-authority-111122223333-abcd2345-g02",
    ]);
    expect(await readLedger(hub({}), "111122223333", zero("absent"))).toBe("pre_genesis");
    expect(await readLedger(hub({ fail: true }), "111122223333", zero("absent"))).toMatchObject({
      unread: expect.any(String),
    });
    expect(await readLedger(hub({}), "111122223333", () => Promise.resolve({ unread: "refused" }))).toEqual({
      unread: "refused",
    });
  });

  it.each(["missing", "review-only"])(
    "keeps bootstrap closed for a %s Hub with a retained first signature behind a delete marker",
    async (mode) => {
      const key = "r/000000000000.json";
      const aws = recordingAws({
        "cloudformation:DescribeStacks": () =>
          mode === "missing"
            ? notFound("cloudformation", "DescribeStacks")
            : { Stacks: [{ StackStatus: "REVIEW_IN_PROGRESS", Parameters: [] }] },
        "s3:ListObjectVersions": (input) => {
          expect(input).toMatchObject({
            Bucket: "wardensec-authority-111122223333-abcd2345-g01",
            Prefix: key,
            ExpectedBucketOwner: "111122223333",
          });
          return { Versions: [{ Key: key }], DeleteMarkers: [{ Key: key }], IsTruncated: false };
        },
      });
      const ledger = await readLedger(
        aws,
        "111122223333",
        (bucket) => readRetainedPositionZero(aws, bucket, "111122223333"),
        "abcd2345",
      );
      expect(ledger).toBe("genesis");
      expect(aws.calls.map(({ action }) => action)).toEqual(["ListObjectVersions"]);
    },
  );

  it("permits a genuinely empty retained ledger behind a review-only Hub", async () => {
    const aws = recordingAws({
      "cloudformation:DescribeStacks": () => ({ Stacks: [{ StackStatus: "REVIEW_IN_PROGRESS", Parameters: [] }] }),
    });
    expect(await readLedger(aws, "111122223333", () => Promise.resolve("absent"), "abcd2345")).toBe("pre_genesis");
    await expect(
      readLedger(aws, "111122223333", () => Promise.resolve({ unread: "refused" }), "abcd2345"),
    ).resolves.toEqual({ unread: "refused" });
  });
});

// (wiring audit 2, B3): after genesis setup's walk reaches the install gate head by one Lambda Invoke on
// wardensec-gate:live, and the gate's real handler answers it over the fake estate: no stub transport.
describe("the install service head, over Lambda Invoke", () => {
  function signedRequest(w: HeadWorld) {
    w.stack("memberDefend", { InstallId: INSTALL, DefendEnabled: "no" });
    const intent = readDeploymentIntent(
      canon({
        v: 2,
        install_id: INSTALL,
        account: ACCOUNT,
        region: REGION,
        target: { kind: "stack", name: "wardensec-member-defend" },
        release_sha256: w.rel.sha,
        template_sha256: "1".repeat(64),
        parameters: { InstallId: INSTALL, DefendEnabled: "no" },
        code: {},
        before_sha256: "2".repeat(64),
        nonce: "3".repeat(64),
      }),
    );
    if (!intent) throw new Error("missing signed deployment test tuple");
    const record = w.L.put(
      "defend.disable",
      w.k.keeper,
      { local_deployment: [intent] as unknown as Json },
      { key: w.k },
    );
    w.L.wait(4 * 86_400_000);
    w.syncLedger();
    return {
      op: "deploy",
      request: {
        op: "apply",
        intent: canon(intent),
        approval_sha256: record.body_sha256,
        intent_hashes: [deploymentIntentSha256(intent)],
      },
    };
  }

  it("forwards the exact signed deployment request through the Gate alias after founding", async () => {
    const w = foundedWorld();
    const request = signedRequest(w);
    const applier = vi.fn().mockResolvedValue({ ok: true });
    w.functions.set("wardensec-applier", applier);
    const head = gateHeadAt(w);
    const client = gateClientModule.headGateClient(head.invoke);
    const transport = gateClientModule.transportFor("genesis", { aws: recordingAws({}), gate: client });
    if (transport.kind !== "gate") throw new Error("missing signed deployment transport");
    expect(await transport.client.send(request)).toEqual({ ok: true, op: "deploy" });
    expect(applier).toHaveBeenCalledExactlyOnceWith(request.request);
    expect(w.executed).toEqual([]);
    expect(w.operations()).not.toContain("CreateChangeSet");
    expect(head.sent).toEqual([request]);
    expect(head.invokes.map((r) => [r.method, r.path, r.queryString])).toEqual([
      ["POST", "/2015-03-31/functions/wardensec-gate/invocations", "Qualifier=live"],
    ]);
    expect(head.invokes[0]?.headers.authorization).toContain("/lambda/aws4_request");
  });

  // The administrator's session cannot read the authority ledger, so base-update asks the gate head's status.
  it("answers whether first signature is written from the install service's status, with the first-signature hash only after it", async () => {
    const before = gateHeadAt(new HeadWorld());
    expect(await gateClientModule.readGateStatus(before.invoke)).toEqual({ mode: "pre_genesis", genesis_hash: null });
    expect(before.sent).toEqual([{ op: "status" }]);
    const after = await gateClientModule.readGateStatus(gateHeadAt(foundedWorld()).invoke);
    expect(after?.mode).toBe("post_genesis");
    expect(after?.genesis_hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("answers nothing when the install service cannot be invoked or answers outside its strict shape", async () => {
    expect(await gateClientModule.readGateStatus(() => Promise.reject(new Error("no function")))).toBeNull();
    expect(
      await gateClientModule.readGateStatus(async () => ({ ok: true, op: "status", mode: "pre_genesis" })),
    ).toBeNull();
    expect(await gateClientModule.readGateStatus(async () => ({ ok: false, op: "status", refusals: [] }))).toBeNull();
    expect(await gateClientModule.readGateStatus(async () => "late")).toBeNull();
  });

  it("reports the applier's refusal and sends no deployment before founding", async () => {
    const w = foundedWorld();
    const applier = vi.fn().mockResolvedValue({ ok: false, code: "APPLIER_APPROVAL_MISSING" });
    w.functions.set("wardensec-applier", applier);
    const request = signedRequest(w);
    const client = gateClientModule.headGateClient(gateHeadAt(w).invoke);
    expect(await client.send(request)).toMatchObject({
      ok: false,
      code: "GATE_OP_UNAVAILABLE",
      detail: "APPLIER_APPROVAL_MISSING",
    });
    expect(w.executed).toEqual([]);
    const before = new HeadWorld();
    before.functions.set("wardensec-applier", applier);
    expect(await gateClientModule.headGateClient(gateHeadAt(before).invoke).send(request)).toMatchObject({
      ok: false,
      code: "GATE_OP_UNAVAILABLE",
    });
    expect(applier).toHaveBeenCalledTimes(1);
    expect(before.executed).toEqual([]);
  });

  it("sends the approved regional request through the real client", async () => {
    const invoke = vi.fn(async () => ({
      ok: false,
      op: "plan",
      refusals: [{ code: "GATE_DRIFT", detail: "Region refused" }],
    }));
    const request = {
      op: "plan",
      stack: "wardensec-member-audit",
      region: "us-west-2",
      index_chain: [],
      release_sha256: "1".repeat(64),
      keeper_params: {},
    };
    expect(await gateClientModule.headGateClient(invoke).send(request)).toMatchObject({
      ok: false,
      code: "GATE_DRIFT",
    });
    expect(invoke).toHaveBeenCalledWith(request);
  });

  it("takes only the strict request union: unknown fields and ops are refused before any invoke, naming no value", async () => {
    const invoke = vi.fn(() => Promise.reject(new Error("never asked")));
    const client = gateClientModule.headGateClient(invoke);
    const plan = {
      op: "plan",
      release_sha256: "1".repeat(64),
      index_chain: [],
      stack: "wardensec-hub",
      keeper_params: { PagerEmail: "ops@example.com" },
    };
    for (const bad of [
      { op: "plan" },
      { ...plan, facts: { vpc: "x" } },
      { ...plan, region: "us-west-2" },
      { ...plan, stack: "wardensec-member-audit" },
      { ...plan, stack: "wardensec-member-audit", region: "us-west-2" },
      { op: "invoke", fn: "wardensec-gate" },
      { op: "apply", plan_sha256: "nothex" },
      { ...plan, stack: "other-stack" },
      { ...plan, keeper_params: { "bad name": "v" } },
    ]) {
      expect(await client.send(bad)).toMatchObject({ ok: false, code: "GATE_REQUEST_INVALID" });
    }
    const r = await client.send({ op: "apply", plan_sha256: "SECRET-VALUE" });
    expect(JSON.stringify(r)).not.toContain("SECRET-VALUE");
    expect(invoke).not.toHaveBeenCalled();
  });

  // The chart's apply carries what the cluster controllers answered; a controller code passes through as the gate's.
  it("takes a union's controllers word and a controller refusal in the head's own shapes, and nothing else", async () => {
    const sha = "a".repeat(64);
    const answer = (a: unknown) => gateClientModule.headGateClient(() => Promise.resolve(a));
    const union = {
      ok: true,
      op: "kube.apply",
      kube_plan_sha256: sha,
      phase: "union",
      applied: 3,
      progress: { acknowledged: 3 },
    };
    const send = (c: ReturnType<typeof answer>) => c.send({ op: "kube.apply", plan_sha256: sha, phase: "union" });
    expect(await send(answer({ ...union, controllers: "unread" }))).toEqual({
      ok: true,
      op: "kube.apply",
      applied: 3,
      progress: { acknowledged: 3 },
      phase: "union",
      controllers: "unread",
    });
    const largest = { ...union, controllers: "settled", applied: 513, progress: { acknowledged: 513 } };
    expect(await send(answer(largest))).toMatchObject({ ok: true, applied: 513, progress: { acknowledged: 513 } });
    for (const bad of [
      union,
      { ...union, controllers: "fine" },
      { ...largest, applied: 512 },
      { ...largest, progress: undefined },
    ]) {
      expect(await send(answer(bad))).toMatchObject({ ok: false, code: "GATE_TRANSPORT_ABSENT" });
    }
    for (const code of [
      "GATE_KUBE_ESO_NOT_RECONCILING",
      "GATE_KUBE_ESO_NOT_READY",
      "GATE_KUBE_LBC_NOT_RECONCILING",
      "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
    ]) {
      const refused = { ok: false, op: "kube.apply", refusals: [{ code, detail: "the install service's sentence" }] };
      expect(await send(answer(refused))).toEqual({ ok: false, code, detail: "the install service's sentence" });
    }
  });

  it("takes an optional bounded write count only on kube.apply refusals", async () => {
    const refusal = { ok: false, op: "kube.apply", refusals: [{ code: "GATE_KUBE_REFUSED", detail: "refused" }] };
    const request = { op: "kube.apply", plan_sha256: "a".repeat(64), phase: "union" };
    let payload: object = refusal;
    const invoke = gateClientModule.lambdaGateInvoke({
      region: "eu-west-1",
      credentials: () => Promise.resolve(CREDS),
      transport: () => Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(payload)) }),
    });
    const client = gateClientModule.headGateClient(invoke);
    expect(await client.send(request)).toEqual({ ok: false, code: "GATE_KUBE_REFUSED", detail: "refused" });
    payload = { ...refusal, progress: { acknowledged: 300, unconfirmed: true } };
    expect(await client.send(request)).toMatchObject({ progress: { acknowledged: 300, unconfirmed: true } });
    payload = { ...refusal, progress: { acknowledged: 513 } };
    expect(await client.send(request)).toMatchObject({ progress: { acknowledged: 513 } });
    for (const acknowledged of [-1, 1.5, 514]) {
      payload = { ...refusal, progress: { acknowledged } };
      expect(await client.send(request)).toMatchObject({ ok: false, code: "GATE_TRANSPORT_ABSENT" });
    }
  });

  it("carries rollback hosting through the transport and accepts older gate replies", async () => {
    const release = { release_sha256: "a".repeat(64), version: "v1.0.0", seq: 1, rollback_floor: 0 };
    const reply = { ok: true, op: "rollback", release };
    for (const hosting of ["ecs", "eks", undefined, "unknown"]) {
      const invoke = gateClientModule.lambdaGateInvoke({
        region: "eu-west-1",
        credentials: () => Promise.resolve(CREDS),
        transport: () =>
          Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify({ ...reply, hosting })) }),
      });
      const result = await gateClientModule.headUpgradePort(invoke).rollback?.(release.release_sha256, "plan");
      if (hosting === "unknown") expect(result).toMatchObject({ ok: false });
      else expect(result).toEqual({ ok: true, release, ...(hosting === undefined ? {} : { hosting }) });
    }
  });

  it("waits for the head as long as its own timeout lets it run, through the transport's checks", async () => {
    const gate = readFileSync(
      fileURLToPath(new URL("../../infra/cloudformation/wardensec-gate.yaml", import.meta.url)),
    );
    const head = /\n {2}GateFunction:\n(?: {4}.*\n)*? {6}Timeout: ([0-9]+)\n/.exec(gate.toString("utf8"));
    const timeoutMs = Number(head?.[1]) * 1000;
    expect(timeoutMs).toBeGreaterThanOrEqual(900_000);
    const deadlines: number[] = [];
    const invoke = gateClientModule.lambdaGateInvoke({
      region: "eu-west-1",
      credentials: async () => ({ accessKeyId: "AKIDEXAMPLE", secretAccessKey: "secret" }),
      transport: (req) => {
        checkHttpRequest(req);
        deadlines.push(req.deadlineMs);
        return Promise.resolve({
          status: 200,
          headers: {},
          body: Buffer.from('{"ok":false,"op":"plan","refusals":[]}'),
        });
      },
    });
    await invoke({ op: "plan" });
    expect(deadlines).toHaveLength(1);
    expect(deadlines[0]).toBeGreaterThan(timeoutMs);
    const elsewhere = { ...httpRequest(), deadlineMs: deadlines[0] as number };
    expect(() => checkHttpRequest(elsewhere)).toThrow("deadline is out of range");
  });

  it("waits for the install service as long as its function may run, and says a late answer may still be working", async () => {
    const gate = parseTemplateStrict(
      readFileSync(new URL("../../infra/cloudformation/wardensec-gate.yaml", import.meta.url)),
    ) as { Resources: Record<string, { Properties: { FunctionName?: string; Timeout?: number } }> };
    const timeoutMs = (name: string) =>
      1000 * Number(Object.values(gate.Resources).find((r) => r.Properties?.FunctionName === name)?.Properties.Timeout);
    expect(HANDS_INVOKE_DEADLINE_MS).toBeGreaterThan(timeoutMs("wardensec-gate-kube"));
    const sent: HttpRequest[] = [];
    const invoke = gateClientModule.lambdaGateInvoke({
      region: "eu-west-1",
      credentials: () => Promise.resolve(CREDS),
      transport: (req) => {
        checkHttpRequest(req);
        sent.push(req);
        return Promise.reject(new TransportError("deadline", "no whole response"));
      },
    });
    const answer = await gateClientModule.headGateClient(invoke).send({ op: "apply", plan_sha256: "a".repeat(64) });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.deadlineMs).toBeGreaterThan(timeoutMs("wardensec-gate"));
    expect(answer).toMatchObject({ ok: false, code: "GATE_TRANSPORT_ABSENT" });
    expect(answer.ok === false && answer.detail).toContain("may still be working");
    const broken = await gateClientModule
      .headGateClient(() => Promise.reject(new TransportError("network", "response broke")))
      .send({ op: "apply", plan_sha256: "a".repeat(64) });
    expect(broken.ok === false && broken.detail).toContain("may still be working");
  });

  it("carries every refusal of one answer, not only the first", async () => {
    const refusals = [
      { code: "GATE_PARAM_NOT_READ", detail: "CoverageEvaluationPeriods: not read: no value requested or live" },
      { code: "GATE_PARAM_NOT_READ", detail: "DeadmanEvaluationPeriods: not read: no value requested or live" },
      { code: "GATE_PARAM_UNCLASSED", detail: "X is not classed" },
    ];
    const client = gateClientModule.headGateClient(() => Promise.resolve({ ok: false, op: "plan", refusals }));
    const plan = { op: "plan", release_sha256: "a".repeat(64), index_chain: [], stack: "wardensec-hub" };
    expect(await client.send({ ...plan, keeper_params: {} })).toEqual({
      ok: false,
      code: "GATE_PARAM_NOT_READ",
      // parameters refused for one reason are named once, so the reason survives the launcher's cut.
      detail:
        "CoverageEvaluationPeriods, DeadmanEvaluationPeriods: not read: no value requested or live; GATE_PARAM_UNCLASSED: X is not classed",
    });
  });

  it("answers as unreached when the install service does not answer, and submits nothing else", async () => {
    const client = gateClientModule.headGateClient(() => Promise.reject(new Error("network")));
    expect(await client.send({ op: "apply", plan_sha256: "a".repeat(64) })).toMatchObject({
      ok: false,
      code: "GATE_TRANSPORT_ABSENT",
    });
  });
});

describe("a change set CloudFormation would not create", () => {
  it("carries its StatusReason as one printable line, capped, for every caller", async () => {
    const reason = `The caller arn:aws:sts::1:assumed-role/x/\u001b[31mme@example.com\u0007\n\tfailed ${"x".repeat(400)}`;
    const aws = recordingAws({
      "cloudformation:DescribeChangeSet": () => ({ Status: "FAILED", StatusReason: reason }),
    });
    const out = await gateClientModule.readChangeSet({ aws, sleep: () => Promise.resolve() }, "cs");
    if (out.ok) throw new Error("ok");
    expect(out.reason).toBeDefined();
    expect(out.reason).toMatch(/^[ -~]*$/);
    expect((out.reason ?? "").length).toBeLessThanOrEqual(300);
    expect(out.detail).toBe(`change set status FAILED: ${out.reason}`);
  });
});

it("checks raw Gate update rows and reports an unknown field once across pages, by digest when outside the model", async () => {
  const aws = recordingAws({
    "cloudformation:DescribeChangeSet": ({ NextToken }) => ({
      Status: "CREATE_COMPLETE",
      ...(NextToken === undefined ? { NextToken: "page-two" } : {}),
      Changes: [
        {
          Type: "Resource",
          ResourceChange: {
            Action: "Modify",
            LogicalResourceId: NextToken === undefined ? "GateFunction" : "GateAlias",
            ResourceType: NextToken === undefined ? "AWS::Lambda::Function" : "AWS::Lambda::Alias",
            Replacement: "False",
            Scope: ["Properties"],
            Details: [],
            PhysicalResourceId: "fixture-resource",
            FutureProviderMetadata: "unpublished-annotation",
          },
        },
      ],
    }),
  });
  const names: string[] = [];
  const read = await gateClientModule.readChangeSet(
    { aws, sleep: () => Promise.resolve(), unknownField: (name) => names.push(name) },
    "fixture-change-set",
    false,
    true,
    true,
  );
  expect(read.ok && read.rows.map(({ logicalId }) => logicalId)).toEqual(["GateFunction", "GateAlias"]);
  // The name is outside the shipped CloudFormation model, so it is reported once, as a count and a digest, never verbatim.
  const digest = createHash("sha256").update("FutureProviderMetadata").digest("hex").slice(0, 16);
  expect(names).toEqual([JSON.stringify({ names: [], count: 1, digests: [digest] })]);
  expect(names.join("")).not.toContain("FutureProviderMetadata");
});

describe("the Gate fakes' request guard", () => {
  it("refuses a plan value the setup client refuses for its characters, in the client's words", async () => {
    const { requireClientShape } = await import("./__fixtures__/client-shaped.js");
    const { nonAsciiSentence } = await import("./gate-client.js");
    const plan = (OwnerEmail: string) => ({
      op: "plan",
      release_sha256: "1".repeat(64),
      index_chain: [],
      stack: "wardensec-hub",
      keeper_params: { OwnerEmail },
    });
    expect(() => requireClientShape(plan("ops@example.com"))).not.toThrow();
    expect(() => requireClientShape(plan("opé@example.com"))).toThrow(nonAsciiSentence(["OwnerEmail"]));
  });

  it("keeps a fake's own object when it sends", async () => {
    const { clientShaped } = await import("./__fixtures__/client-shaped.js");
    const fake = {
      executor: "gate" as const,
      seen: [] as unknown[],
      send(this: { seen: unknown[] }, request: unknown) {
        this.seen.push(request);
        return Promise.resolve({ ok: false as const, code: "GATE_ABSENT" as const, detail: "x" });
      },
    };
    await clientShaped(fake).send({ op: "status" });
    expect(fake.seen).toEqual([{ op: "status" }]);
  });

  it("refuses in a test exactly what the setup client refuses before sending", async () => {
    const { clientShaped, requireClientShape } = await import("./__fixtures__/client-shaped.js");
    const plan = {
      op: "plan",
      release_sha256: "1".repeat(64),
      index_chain: [],
      stack: "wardensec-hub",
      keeper_params: {},
    };
    expect(() => requireClientShape(plan)).not.toThrow();
    expect(() => requireClientShape({ ...plan, unknown_field: true })).toThrow(
      "the setup client would refuse this plan request",
    );
    const send = vi.fn((_request: unknown) =>
      Promise.resolve({ ok: false as const, code: "GATE_ABSENT" as const, detail: "x" }),
    );
    const gate = clientShaped({ executor: "gate" as const, send });
    expect(() => gate.send({ ...plan, keeper_params: { Bad: 1 } })).toThrow("keeper_params");
    expect(send).not.toHaveBeenCalled();
  });
});
