import { afterEach, describe, expect, it, vi } from "vitest";
import { AwsError } from "../awslite/http.js";
import type { WindowReport } from "../install/deploy-window.js";
import { emfLine } from "../obs/emf.js";
import { lineStdout, obsLine } from "../obs/line.js";
import { ownStdout, processStdioGuard } from "../obs/stdio-guard.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { READ } from "./defend-estate.js";
import { GATE_DRIFT_PARAMS } from "./derived/index.js";
import { foldDetail, foldFailure, logApplierFailure, logApplierWindowRefused, logFoldFailure } from "./failure.js";
import {
  DEPLOY_WINDOW_STALE,
  functionOf,
  GATE_BASE_ADMIN_PENDING,
  GATE_BELL_REFUSED,
  GATE_FOLD_FAILED,
  GATE_FUNCTIONS,
  GATE_SWEEP_REFUSED,
  handler,
  invokeGate,
  reportBaseAdminPending,
  reportDeployWindow,
  reportFuseDrift,
  reportParamNotRead,
  reportReconcile,
  reportRefusal,
  reportSweepRefused,
} from "./handler.js";
import { createGate, NO_CLUSTER_WORDS, readGateConfig } from "./main.js";
import { baseAdminPendingDetail } from "./reconcile.js";

// The gate zip's one entry. Four functions, told apart by the runtime's function name; the head answers status
// from its closed variables; the hands and the retire functions fail closed until their ports are wired; each
// invocation writes one line of codes and one count, and nothing the caller sent. (the hands and the retire functions
// are wired; what fails closed now is a configuration they refuse.)

const ENV = {
  GENESIS_HASH: "",
  RELEASE_BUCKET: "wardensec-release-111122223333-abcd2345",
  AUTHORITY_BUCKET: "",
  CLUSTER_ARN: "",
  HOSTING: "ecs",
  INSTALL_ID: "abcd2345",
  HOME_REGION: "eu-west-1",
};
const ctx = (functionName: string) => ({ functionName });
const ARN = "arn:aws:lambda:eu-west-1:111122223333:function:wardensec-gate:live";

let lines: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  lines = [];
});
function capture() {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
    lines.push(String(chunk));
    return true;
  });
}

describe("the install service's entry", () => {
  it("knows exactly its four functions by name", () => {
    expect(Object.keys(GATE_FUNCTIONS).sort()).toEqual([
      "wardensec-gate",
      "wardensec-gate-kube",
      "wardensec-gate-retire",
      "wardensec-gate-retire-kube",
    ]);
    expect(functionOf(ctx("wardensec-ecs-bootstrap"))).toBeNull();
    for (const bad of [null, {}, ctx("wardensec-gate:live"), ctx("toString"), ctx("other")])
      expect(functionOf(bad)).toBeNull();
  });

  it("has no ECS bootstrap entry: a function by that name is refused like any other, with no AWS call", async () => {
    capture();
    const transport = vi.fn(() => {
      throw new Error("an unknown function made an AWS call");
    });
    const context = {
      ...ctx("wardensec-ecs-bootstrap"),
      invokedFunctionArn: ARN.replace("wardensec-gate", "wardensec-ecs-bootstrap"),
    };
    for (const op of ["status", "plan", "kube.apply"]) {
      await expect(invokeGate({ op }, context, ENV, { transport })).resolves.toMatchObject({
        ok: false,
        refusals: [{ code: "GATE_REQUEST_INVALID" }],
      });
    }
    expect(transport).not.toHaveBeenCalled();
  });

  // ECS hosting (CLUSTER_ARN empty): the gate stack makes no hands, so the head never reaches a Kubernetes port.
  it("refuses kube.plan and kube.apply on an install with no cluster before the first signature, before any port", async () => {
    const kube = vi.fn(async () => ({ ok: true }) as never);
    const ask = [
      { op: "kube.plan", release_sha256: "1".repeat(64), index_chain: [] },
      { op: "kube.apply", plan_sha256: "1".repeat(64), phase: "union" },
    ];
    const gate = (clusterArn: string) =>
      createGate({
        config: readGateConfig({ ...ENV, CLUSTER_ARN: clusterArn, HOSTING: clusterArn === "" ? "ecs" : "eks" }),
        authority: null,
        bootstrapKubePlan: kube,
        bootstrapKubeApply: kube,
      });
    for (const event of ask) {
      await expect(gate("")(event)).resolves.toEqual({
        ok: false,
        op: event.op,
        refusals: [{ code: "GATE_OP_UNAVAILABLE", detail: NO_CLUSTER_WORDS }],
      });
    }
    expect(kube).not.toHaveBeenCalled();
    // On EKS the same requests reach the bootstrap ports.
    for (const event of ask) await gate("arn:aws:eks:eu-west-1:111122223333:cluster/prod-1")(event).catch(() => null);
    expect(kube).toHaveBeenCalledTimes(2);
  });

  it("answers the head's status and logs one line of codes and one count", async () => {
    capture();
    const hostile = "{{x}} %s\n";
    expect(await invokeGate({ op: "status" }, ctx("wardensec-gate"), ENV)).toEqual({
      ok: true,
      op: "status",
      mode: "pre_genesis",
      genesis_hash: null,
      // the install's id, and no adoption before genesis.
      install_id: "abcd2345",
      adopted: null,
      previous_adopted: null,
    });
    await invokeGate({ op: "status", [hostile]: hostile }, ctx("wardensec-gate"), ENV);
    const json = lines.map((l) => JSON.parse(l));
    expect(json.filter((l) => l.msg === "install_gate.answered")[0]).toMatchObject({
      component: "gate",
      fn: "head",
      op: "status",
      code: "ok",
    });
    expect(json.filter((l) => l.msg === "install_gate.refused")[0]).toMatchObject({
      fn: "head",
      op: "status",
      code: "GATE_REQUEST_INVALID",
    });
    expect(json.filter((l) => l._aws !== undefined).map((l) => Object.keys(l).filter((k) => /^Gate/.test(k)))).toEqual([
      ["GateAnswered"],
      ["GateRefused"],
    ]);
    expect(lines.join("")).not.toContain("{{x}}");
  });

  // This test's subject changed: the hands and the retire functions are wired (below and retire/index.test.ts), so a
  // configuration they refuse (here no CLUSTER_ARN, and no AUTHORITY_BUCKET before the hub exists) is what fails closed
  // now, with nothing read or written.
  it("fails closed for a hands configuration they refuse, the uninstall functions and any other name", async () => {
    capture();
    expect(
      await invokeGate(
        { op: "apply", kube_plan_sha256: "a".repeat(64), phase: "union" },
        ctx("wardensec-gate-kube"),
        ENV,
      ),
    ).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });
    for (const fn of ["wardensec-gate-retire", "wardensec-gate-retire-kube"]) {
      expect(await invokeGate({ decommission_ref: "a".repeat(64), step: "stacks" }, ctx(fn), ENV)).toMatchObject({
        ok: false,
        code: "RETIRE_FOLD_DEGRADED",
      });
    }
    expect(await invokeGate({ op: "status" }, ctx("someone-else"), ENV)).toMatchObject({
      refusals: [{ code: "GATE_REQUEST_INVALID" }],
    });
  });
});

// The Lambda runtime calls the entry as (event, context, callback). The entry reads the process's environment, never
// a third argument as configuration: read as one, the callback named no RELEASE_BUCKET and every operation, status
// included, fell to the head's catch-all.
describe("the Lambda entry as the runtime calls it", () => {
  afterEach(() => vi.unstubAllEnvs());

  it("writes its line and its count as its own, never as foreign text the stdout guard hashes", async () => {
    const guard = processStdioGuard();
    if (guard === null) throw new Error("boot.ts installed no stdout guard");
    // As boot.ts leaves it: obsLine writes through the guard's own write, which the suites' captures replace.
    lineStdout.write = ownStdout;
    const before = guard.foreignLines();
    await invokeGate({ op: "status" }, ctx("wardensec-gate"), ENV, {});
    expect(guard.foreignLines()).toBe(before);
  });

  it("takes the event and the context only, and answers status from the process's environment", async () => {
    capture();
    expect(handler.length).toBe(2);
    for (const [k, v] of Object.entries(ENV)) vi.stubEnv(k, v);
    const runtime = handler as unknown as (e: unknown, c: unknown, cb: () => void) => Promise<unknown>;
    expect(await runtime({ op: "status" }, ctx("wardensec-gate"), () => undefined)).toMatchObject({
      ok: true,
      op: "status",
      mode: "pre_genesis",
      install_id: "abcd2345",
    });
  });
});

// A catch-all that answers is told to someone: one error line with the stage, the error's class and its AWS code and
// status, one GateFoldFailed count (wardensec-gate-fold-failed pages on it), and a refusal that names the stage.
describe("a function's catch-all says why", () => {
  const json = () => lines.map((l) => JSON.parse(l) as Record<string, unknown>);
  const failed = () => json().filter((l) => l.msg === "install_gate.fold_failed");
  const counted = () => json().filter((l) => typeof l[GATE_FOLD_FAILED] === "number").length;

  it("names the configuration stage and the variable, never its value", async () => {
    capture();
    const env = { ...ENV, RELEASE_BUCKET: "Not_A_Bucket{{x}}" };
    const a = (await invokeGate({ op: "status" }, ctx("wardensec-gate"), env, {})) as {
      refusals: { code: string; detail: string }[];
    };
    expect(a.refusals[0]?.code).toBe("GATE_FOLD_DEGRADED");
    expect(a.refusals[0]?.detail).toMatch(
      /stage config: GateConfigError, RELEASE_BUCKET is not set or not well formed/,
    );
    expect(failed()).toEqual([
      expect.objectContaining({
        level: "error",
        component: "gate",
        fn: "head",
        op: "status",
        stage: "config",
        error_class: "GateConfigError",
        variable: "RELEASE_BUCKET",
        aws_code: null,
      }),
    ]);
    expect(counted()).toBe(1);
    expect(lines.join("")).not.toContain("{{x}}");
  });

  it("names the ports stage when a port cannot be built, with one line and one count", async () => {
    capture();
    const withAccount = { functionName: "wardensec-gate", invokedFunctionArn: ARN };
    const a = (await invokeGate({ op: "status" }, withAccount, ENV, {})) as { refusals: { detail: string }[] };
    expect(a.refusals[0]?.detail).toMatch(
      /^the install service could not build its AWS ports \(stage ports: EnvironmentError/,
    );
    expect(failed()).toHaveLength(1);
    expect(failed()[0]).toMatchObject({ stage: "ports", error_class: "EnvironmentError", variable: "AWS_REGION" });
    expect(counted()).toBe(1);
  });

  it("writes one line and one count from the hands' and each uninstall function's catch-all", async () => {
    const cases = [
      ["wardensec-gate-kube", "kube", { op: "apply", kube_plan_sha256: "a".repeat(64), phase: "union" }],
      ["wardensec-gate-retire", "retire", { decommission_ref: "a".repeat(64), step: "stacks" }],
      ["wardensec-gate-retire-kube", "retire_kube", { decommission_ref: "a".repeat(64), step: "stacks" }],
    ] as const;
    for (const [name, fn, event] of cases) {
      lines = [];
      capture();
      await invokeGate(event, ctx(name), ENV, {});
      expect(failed(), name).toEqual([
        expect.objectContaining({ level: "error", component: "gate", fn, stage: "config" }),
      ]);
      expect(counted(), name).toBe(1);
      vi.restoreAllMocks();
    }
  });

  it("names an AWS answer by service, code and HTTP status, and never its message", () => {
    const out: string[] = [];
    const log = obsLine({ component: "gate", write: (l) => out.push(l) });
    const e = new AwsError("s3", "ListObjectsV2", "denied", 403, "AccessDenied", "req-secret-value");
    const f = foldFailure("operation", e);
    logFoldFailure(log, "kube", "kube.apply", f);
    expect(foldDetail("the executor", f)).toBe(
      "the executor failed while it ran the operation (stage operation: AwsError, s3 AccessDenied, HTTP 403); its log group holds the same line",
    );
    expect(out.map((l) => JSON.parse(l))).toEqual([
      expect.objectContaining({
        level: "error",
        msg: "install_gate.fold_failed",
        fn: "kube",
        op: "kube.apply",
        stage: "operation",
        error_class: "AwsError",
        aws_service: "s3",
        aws_code: "AccessDenied",
        http_status: 403,
        variable: null,
      }),
    ]);
    expect(out.join("")).not.toContain("secret-value");
    expect(foldFailure("operation", new AwsError("s3", "X", "denied", 400, "Forged{{x}}", null))).toMatchObject({
      aws_code: "other",
    });
  });

  it("names why the applier refused, and never the error's message", () => {
    capture();
    logApplierWindowRefused("GATE_DEPLOY_WINDOW_REFUSED");
    logApplierFailure(new AwsError("s3", "PutObject", "server", 500, "InternalError", "req-secret-value"));
    expect(json()).toEqual([
      expect.objectContaining({
        level: "warn",
        component: "gate",
        msg: "install_gate.refused",
        fn: "applier",
        code: "GATE_DEPLOY_WINDOW_REFUSED",
      }),
      expect.objectContaining({
        level: "error",
        component: "gate",
        msg: "install_gate.refused",
        fn: "applier",
        stage: "operation",
        error_class: "AwsError",
        aws_service: "s3",
        http_status: 500,
      }),
    ]);
    expect(lines.join("")).not.toContain("secret-value");
  });
});

// the kube function is the hands as handsFromEnv builds them: the release bucket through awslite with the role's
// credentials, every gate object re-derived from what the gate wrote. Over recorded S3 answers, a plan the gate never
// wrote is the hands' own refusal, read from gate/plans/ and nowhere else.
describe("the kube function", () => {
  const KUBE_ENV = {
    ...ENV,
    CLUSTER_ARN: "arn:aws:eks:eu-west-1:111122223333:cluster/prod",
    AWS_REGION: "eu-west-1",
    AWS_ACCESS_KEY_ID: "ASIAEXAMPLEEXAMPLE01",
    AWS_SECRET_ACCESS_KEY: "secret-secret-secret-secret-secret-secret",
    AWS_SESSION_TOKEN: "session-token-session-token",
  };

  it("routes to the executor, which read the release bucket's gate/ prefix only and refuse a plan the install service never wrote", async () => {
    capture();
    const seen: string[] = [];
    const transport = (req: { host: string; method: string; path: string }) => {
      seen.push(`${req.method} ${req.host} ${decodeURIComponent(req.path)}`);
      return Promise.resolve({
        status: 404,
        headers: { "content-type": "application/xml" },
        body: Buffer.from("<Error><Code>NoSuchKey</Code><Message>x</Message></Error>"),
      });
    };
    const answer = await invokeGate(
      { op: "apply", kube_plan_sha256: "f".repeat(64), phase: "union" },
      ctx("wardensec-gate-kube"),
      KUBE_ENV,
      { transport, allowTestRoots: true, builtInRoot: FIXTURE_ROOT_1 },
    );
    expect(answer).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_KUBE_PLAN_FOREIGN", detail: "the install service wrote no plan by that hash" }],
    });
    expect(seen).toEqual([`GET ${ENV.RELEASE_BUCKET}.s3.eu-west-1.amazonaws.com /gate/plans/${"f".repeat(64)}.json`]);
    const json = lines.map((l) => JSON.parse(l));
    expect(json.find((l) => l.msg === "install_gate.refused")).toMatchObject({
      fn: "kube",
      code: "GATE_KUBE_PLAN_FOREIGN",
    });
  });

  it("refuses a request that is not one the executor take, before any read", async () => {
    capture();
    let reads = 0;
    const transport = () => {
      reads++;
      return Promise.resolve({ status: 500, headers: {}, body: Buffer.alloc(0) });
    };
    expect(
      await invokeGate({ op: "delete", what: "everything" }, ctx("wardensec-gate-kube"), KUBE_ENV, { transport }),
    ).toMatchObject({ ok: false, refusals: [{ code: "GATE_REQUEST_INVALID" }] });
    expect(reads).toBe(0);
  });
});

// (B13): a bell or sweep that refuses is counted under its own metric, which a presence alarm pages on; the install's
// own window (pre-genesis) answers both without a refusal, so no install pages while it is being set up.
describe("a refused reconcile trigger or scheduled check reaches someone", () => {
  it("counts each refused run under its own metric, and a pre-genesis one under neither", async () => {
    capture();
    const counted = (metric: string) =>
      lines.map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => typeof l[metric] === "number").length;
    expect(await invokeGate({ op: "reconcile" }, ctx("wardensec-gate"), ENV)).toMatchObject({ ok: true, seq: null });
    expect(await invokeGate({ op: "sweep" }, ctx("wardensec-gate"), ENV)).toMatchObject({ ok: true, reverts: [] });
    expect(counted(GATE_BELL_REFUSED) + counted(GATE_SWEEP_REFUSED)).toBe(0);
    // GENESIS_HASH set over an authority bucket nobody can list: degraded, and the sweep is refused.
    const degraded = {
      ...ENV,
      GENESIS_HASH: "9".repeat(64),
      AUTHORITY_BUCKET: "wardensec-authority-x",
      AWS_REGION: "eu-west-1",
    };
    const env = { ...degraded, AWS_ACCESS_KEY_ID: "A", AWS_SECRET_ACCESS_KEY: "B", AWS_SESSION_TOKEN: "C" };
    const fail = () => Promise.reject(new Error("network"));
    expect(await invokeGate({ op: "sweep" }, ctx("wardensec-gate"), env, { transport: fail })).toMatchObject({
      ok: false,
    });
    expect(await invokeGate({ op: "reconcile" }, ctx("wardensec-gate"), env, { transport: fail })).toMatchObject({
      ok: false,
    });
    expect([counted(GATE_SWEEP_REFUSED), counted(GATE_BELL_REFUSED)]).toEqual([1, 1]);
    for (const name of [GATE_SWEEP_REFUSED, GATE_BELL_REFUSED]) {
      const point = lines.map((line) => JSON.parse(line)).find((row) => row[name] === 1);
      expect(point.InstallId).toBe(ENV.INSTALL_ID);
      expect(point._aws.CloudWatchMetrics[0].Dimensions).toEqual([[], ["InstallId"]]);
    }
  });
});

// Silencing raises an alarm: a signed wardensec-base value waits on the administrator's own update. Each reconcile that still
// finds it unapplied is one BaseAdminActPending count; wardensec-gate-base-admin-pending pages when a whole day of
// hours each carried one. A resolved base answers no notice, so nothing is counted and the alarm clears.
describe("a signed base value the administrator has not applied reaches someone", () => {
  it("counts the records a GATE_BASE_ADMIN_ACT notice names, with fixed words, and nothing once resolved", () => {
    const out: string[] = [];
    const write = (l: string) => out.push(l);
    const log = obsLine({ component: "gate", write });
    const count = emfLine({ namespace: "Wardensec/Gate", write });
    const pending = {
      ok: true,
      op: "reconcile",
      seq: 4,
      notices: [{ code: "GATE_BASE_ADMIN_ACT", detail: baseAdminPendingDetail(2) }],
    };
    expect(reportBaseAdminPending(pending, log, count)).toBe(2);
    const json = out.map((l) => JSON.parse(l));
    expect(json.filter((l) => l._aws !== undefined).map((l) => l[GATE_BASE_ADMIN_PENDING])).toEqual([2]);
    expect(json.filter((l) => l.msg === "install_gate.base_admin_pending")).toHaveLength(1);
    out.length = 0;
    // resolved: no notice, no count, no line. A forged detail, a refusal or another op counts nothing either.
    expect(reportBaseAdminPending({ ok: true, op: "reconcile", seq: 5, notices: [] }, log, count)).toBe(0);
    const forged = { ok: true, op: "reconcile", seq: 6, notices: [{ code: "GATE_BASE_ADMIN_ACT", detail: "9{{x}}" }] };
    expect(reportBaseAdminPending(forged, log, count)).toBe(0);
    expect(reportBaseAdminPending({ ok: false, op: "reconcile", refusals: [] }, log, count)).toBe(0);
    expect(out).toEqual([]);
  });
});

// The bell's callers are asynchronous and discard the answer, so drift is told through the gate's own closed signals:
// one ReconcileDrift count (wardensec-gate-reconcile-drift pages on it) and one line per parameter, named from the
// closed list of derived parameters.
describe("a reconcile's drift reaches someone", () => {
  it("counts each GATE_DRIFT notice and names its parameter from the closed list, never the text", () => {
    const out: string[] = [];
    const write = (l: string) => out.push(l);
    const log = obsLine({ component: "gate", write });
    const count = emfLine({ namespace: "Wardensec/Gate", write });
    const tail = " was neither the signed value nor the last one applied; reset";
    const n = reportReconcile(
      {
        ok: true,
        op: "reconcile",
        seq: 4,
        notices: [
          { code: "GATE_DRIFT", detail: `hub.FlowLogsSensor${tail}` },
          { code: "GATE_DRIFT", detail: `hub.{{x}}%s${tail}` },
          { code: "GATE_BELL_QUEUED", detail: "run 3 holds the lease; it runs once more for this ring" },
        ],
      },
      log,
      count,
    );
    expect(n).toBe(2);
    const json = out.map((l) => JSON.parse(l));
    expect(json.filter((l) => l.msg === "install_gate.drift").map((l) => l.param)).toEqual([
      "hub.FlowLogsSensor",
      "other",
    ]);
    expect(json.filter((l) => l._aws !== undefined).map((l) => l.ReconcileDrift)).toEqual([2]);
    expect(out.join("")).not.toContain("{{x}}");
    // Nothing is counted for a run without drift or for a refusal.
    expect(reportReconcile({ ok: true, op: "reconcile", seq: 5, notices: [] }, log, count)).toBe(0);
    expect(reportReconcile({ ok: false, op: "reconcile", refusals: [] }, log, count)).toBe(0);
  });

  it("a plan refused GATE_PARAM_NOT_READ names the failed read once, closed", () => {
    const out: string[] = [];
    const log = obsLine({ component: "gate", write: (l) => out.push(l) });
    const why = `not read: ${READ.routeTables}`;
    const n = reportParamNotRead(
      {
        ok: false,
        op: "plan",
        refusals: [
          { code: "GATE_PARAM_NOT_READ", detail: `ClusterRouteTable1: ${why}` },
          { code: "GATE_PARAM_NOT_READ", detail: `ClusterRouteTable2: ${why}` },
          { code: "GATE_PARAM_NOT_READ", detail: "Odd{{x}}: not read: something {{y}}" },
        ],
      },
      log,
    );
    expect(n).toBe(2);
    const json = out.map((l) => JSON.parse(l));
    expect(json.map((l) => [l.msg, l.param, l.read])).toEqual([
      ["install_gate.param_not_read", "ClusterRouteTable1", "routeTables"],
      ["install_gate.param_not_read", "other", "other"],
    ]);
    expect(out.join("")).not.toContain("{{");
    expect(reportParamNotRead({ ok: true, op: "plan" }, log)).toBe(0);
  });

  it("a sweep's refusals each name the stack, the parameters, the code and why, closed, never a value", () => {
    const out: string[] = [];
    const log = obsLine({ component: "gate", write: (l) => out.push(l) });
    const n = reportSweepRefused(
      {
        ok: true,
        op: "sweep",
        reverts: [{ stack: "gate", params: ["BreakglassPrincipals"], plan_sha256: null, applied: false }],
        issues: [
          {
            code: "GATE_PARAM_NOT_READ",
            detail: "GateBootstrap on gate: not read: the clear form of its signed value (not the template default)",
          },
          { code: "GATE_STACK_IN_PROGRESS", detail: "BreakglassPrincipals on gate: plan refused: UPDATE_IN_PROGRESS" },
          { code: "GATE_CHANGE_SET_FAILED", detail: "Odd{{x}} on {{y}}: apply refused: arn:aws:iam::1:role/{{z}}" },
          { code: "GATE_CHANGE_SET_FAILED", detail: "no shape at all {{w}}" },
        ],
      },
      log,
    );
    expect(n).toBe(4);
    const json = out.map((l) => JSON.parse(l));
    expect(json.map((l) => [l.msg, l.op, l.stack, l.params, l.code, l.why])).toEqual([
      ["install_gate.sweep_refused", "sweep", "gate", ["GateBootstrap"], "GATE_PARAM_NOT_READ", "not_read"],
      [
        "install_gate.sweep_refused",
        "sweep",
        "gate",
        ["BreakglassPrincipals"],
        "GATE_STACK_IN_PROGRESS",
        "plan_refused",
      ],
      ["install_gate.sweep_refused", "sweep", "other", ["other"], "GATE_CHANGE_SET_FAILED", "apply_refused"],
      ["install_gate.sweep_refused", "sweep", "other", [], "GATE_CHANGE_SET_FAILED", "other"],
    ]);
    expect(out.join("")).not.toContain("{{");
    expect(out.join("")).not.toContain("arn:");
    expect(reportSweepRefused({ ok: true, op: "sweep", reverts: [], issues: [] }, log)).toBe(0);
    expect(reportSweepRefused({ ok: true, op: "reconcile", seq: 1, notices: [] }, log)).toBe(0);
  });

  it("logs the ECS readback's drift on the ECS stack as drift, never its text", () => {
    const out: string[] = [];
    const log = obsLine({ component: "gate", write: (l) => out.push(l) });
    const issue = {
      code: "GATE_DRIFT" as const,
      detail: "ECS tasks on runtime: drift: wardensec-lane: revision 4 is registered after the stack's revision 3",
    };
    expect(reportSweepRefused({ ok: true, op: "sweep", reverts: [], issues: [issue] }, log)).toBe(1);
    const line = JSON.parse(out[0] as string);
    expect([line.stack, line.params, line.code, line.why]).toEqual(["runtime", ["other"], "GATE_DRIFT", "drift"]);
    expect(out.join("")).not.toContain("wardensec-lane");
  });

  // widened this test's subject: the member targets are the organisation stack's parameters.
  it("labels drift only with parameters the install service derives, each one its stack's template declares", async () => {
    const { readFileSync } = await import("node:fs");
    // widened it again: the bell sets the gate stack's own GenesisHash.
    const file = {
      hub: "wardensec-hub.yaml",
      hubGlobal: "wardensec-hub-global.yaml",
      org: "wardensec-org.yaml",
      gate: "wardensec-gate.yaml",
    } as Record<string, string>;
    for (const p of GATE_DRIFT_PARAMS) {
      const [stack, name] = p.split(".");
      expect(Object.keys(file)).toContain(stack);
      const text = readFileSync(
        new URL(`../../infra/cloudformation/${file[stack as string]}`, import.meta.url),
        "utf8",
      );
      expect(text, p).toMatch(new RegExp(`^  ${name}:\\n    Type: `, "m"));
    }
  });
});

// The deploy window left attached with no live lease past an hour is told through the gate's own closed signals: one
// DeployWindowStale count per ring (wardensec-gate-deploy-window-stale pages on it) and one warn line naming the marked
// stacks still in progress or not read, each by its stack family and Region, or saying that none is, so the detach is
// failing. A Defend cluster stack's cluster name is estate text and never written.
describe("a deploy window left open reaches someone", () => {
  const NOW = 1_800_000_000_000;
  const S = NOW / 1000;
  const report = (o: Partial<WindowReport> = {}): WindowReport => ({
    attached: true,
    detached: false,
    restored: false,
    detachFailed: false,
    liveLeases: 0,
    inProgress: [],
    unread: [],
    unnamed: 0,
    idleSince: S - 3601,
    foreign: 0,
    ...o,
  });
  const sink = () => {
    const out: string[] = [];
    const write = (l: string) => out.push(l);
    const log = obsLine({ component: "gate", write });
    const count = emfLine({ namespace: "Wardensec/Gate", write });
    const json = () => out.map((l) => JSON.parse(l) as Record<string, unknown>);
    const counted = () => json().filter((l) => l._aws !== undefined && l[DEPLOY_WINDOW_STALE] === 1).length;
    const warned = () => json().filter((l) => l.msg === "install_gate.deploy_window_stale" && l.level === "warn");
    return { log, count, out, counted, warned };
  };

  it("pages immediately when a live opener cannot be restored from its record", () => {
    const k = sink();
    expect(reportDeployWindow(report({ unrecorded: 2, liveLeases: 2, idleSince: null }), NOW, k.log, k.count)).toBe(
      true,
    );
    expect(k.counted()).toBe(1);
    expect(k.warned()).toMatchObject([
      {
        unrecorded_openers: 2,
        restore_withheld: "attachment_record_missing_or_incomplete",
      },
    ]);
  });

  it("pages for grants outside the caller's scope and logs a settled record without paging", () => {
    const k = sink();
    reportDeployWindow(report({ outsideScope: true, idleSince: null }), NOW, k.log, k.count);
    expect(k.warned()[0]?.scope_warning).toMatch(/administrator/);
    reportDeployWindow(report({ settledOtherHosting: true, attached: false, idleSince: null }), NOW, k.log, k.count);
    expect(k.counted()).toBe(1);
    expect(k.out.map((line) => JSON.parse(line))).toContainEqual(
      expect.objectContaining({ level: "info", msg: "install_gate.deploy_window_stale", settled_other_hosting: true }),
    );
  });

  it("names the marked stacks in progress and not read, with their Regions, and counts one", () => {
    const k = sink();
    const r = report({
      inProgress: [
        { region: "eu-west-1", stack: "wardensec-hub", token: null },
        { region: "ap-southeast-2", stack: "wardensec-defend-cluster-payments-prod", token: null },
      ],
      unread: [{ region: "us-east-1", stack: "wardensec-hub-global", token: null }],
      unnamed: 1,
    });
    expect(reportDeployWindow(r, NOW, k.log, k.count)).toBe(true);
    expect(k.counted()).toBe(1);
    expect(k.warned()).toHaveLength(1);
    expect(k.warned()[0]).toMatchObject({
      level: "warn",
      component: "gate",
      fn: "head",
      in_progress: [
        { stack: "wardensec-hub", region: "eu-west-1" },
        { stack: "wardensec-defend-cluster", region: "ap-southeast-2" },
      ],
      not_read: [{ stack: "wardensec-hub-global", region: "us-east-1" }],
      unnamed_markers: 1,
      detach_failing: false,
    });
    expect(k.out.join("")).not.toContain("payments-prod");
  });

  it("says the detach is failing when no marked stack holds the window", () => {
    const k = sink();
    expect(reportDeployWindow(report({ detachFailed: true }), NOW, k.log, k.count)).toBe(true);
    expect(k.counted()).toBe(1);
    expect(k.warned()[0]).toMatchObject({ in_progress: [], not_read: [], unnamed_markers: 0, detach_failing: true });
  });

  it("counts a grant on role/Wardensec-Deploy the window never gives at once, even with the window detached", () => {
    const k = sink();
    const r = report({ attached: false, detached: true, idleSince: null, foreign: 2 });
    expect(reportDeployWindow(r, NOW, k.log, k.count)).toBe(true);
    expect(k.counted()).toBe(1);
    expect(k.warned()[0]).toMatchObject({ foreign_grants: 2, detach_failing: false });
  });

  it("writes a stack outside the install service's families as other, never its name", () => {
    const k = sink();
    const r = report({ unread: [{ region: "eu-west-1", stack: "someone-elses-stack", token: null }] });
    expect(reportDeployWindow(r, NOW, k.log, k.count)).toBe(true);
    expect(k.warned()[0]).toMatchObject({ not_read: [{ stack: "other", region: "eu-west-1" }] });
    expect(k.out.join("")).not.toContain("someone-elses");
  });

  it("counts nothing and says nothing until the window has been idle more than 60 minutes, or once it closed", () => {
    const k = sink();
    // exactly an hour idle is not yet stale; a window that just went idle never counts.
    for (const idleSince of [S - 3600, S - 60, S]) {
      expect(reportDeployWindow(report({ idleSince }), NOW, k.log, k.count)).toBe(false);
    }
    // detached, never idle, or a close that could not read the window's state at all.
    expect(reportDeployWindow(report({ attached: false, detached: true }), NOW, k.log, k.count)).toBe(false);
    expect(reportDeployWindow(report({ idleSince: null }), NOW, k.log, k.count)).toBe(false);
    expect(reportDeployWindow(null, NOW, k.log, k.count)).toBe(false);
    expect(k.out).toEqual([]);
  });

  it.each([
    ["legacy", undefined, 1],
    ["serial", "2", 0],
  ] as const)(
    "reports an idle expired fuse for the %s deployment generation as appropriate",
    (_generation, roleGeneration, infos) => {
      const j = sink();
      const expired = report({
        ...(roleGeneration === undefined ? {} : { roleGeneration }),
        idleSince: S - 60,
        fuse: { attached: true, deadlineS: S - 10, expired: true },
      });
      expect(reportDeployWindow(expired, NOW, j.log, j.count, new Set())).toBe(false);
      expect(
        j.out
          .map((line) => JSON.parse(line))
          .filter((line) => line.msg === "install_gate.deploy_window_stale" && line.fuse_expired === true),
      ).toHaveLength(infos);
      expect(j.counted()).toBe(0);
    },
  );

  // The fuse's three states: a damaged document and a failed extension each count at once, inside the hour too; a
  // fuse attached past its deadline is inert, said once as information and never counted, even past the hour.
  it("counts a damaged fuse and a failed fuse extension at once, and says an expired fuse without counting", () => {
    const k = sink();
    const damaged = report({
      idleSince: null,
      fuse: { attached: true, deadlineS: null, expired: false, damaged: true },
    });
    expect(reportDeployWindow(damaged, NOW, k.log, k.count)).toBe(true);
    const failing = report({
      idleSince: S - 60,
      inProgress: [{ region: "eu-west-1", stack: "wardensec-hub", token: null }],
      fuse: { attached: true, deadlineS: S + 600, expired: false, extensionFailed: true },
    });
    expect(reportDeployWindow(failing, NOW, k.log, k.count)).toBe(true);
    expect(k.counted()).toBe(2);
    expect(k.warned()[0]).toMatchObject({ fuse_damaged: true });
    expect(k.warned()[0]).not.toHaveProperty("fuse_extension_failed");
    expect(k.warned()[1]).toMatchObject({ fuse_extension_failed: true });
    expect(k.warned()[1]).not.toHaveProperty("fuse_damaged");

    const j = sink();
    const seen = new Set<string>();
    for (const idleSince of [S - 60, S - 7200]) {
      const inert = report({ idleSince, fuse: { attached: true, deadlineS: S - 10, expired: true, versionId: "v3" } });
      expect(reportDeployWindow(inert, NOW, j.log, j.count, seen)).toBe(false);
    }
    expect(j.counted()).toBe(0);
    expect(j.warned()).toEqual([]);
    // Version-keyed: emitted ONCE for v3, silent on second ring for v3, emitted again when v4 expires.
    const expiredInfos = () => j.out.map((line) => JSON.parse(line)).filter((l) => l.fuse_expired === true);
    expect(expiredInfos()).toHaveLength(1);
    expect(expiredInfos()[0]).toMatchObject({
      level: "info",
      fuse_expired: true,
      fuse_deadline_s: S - 10,
      fuse_version_id: "v3",
    });
    expect(
      reportDeployWindow(
        report({ idleSince: S - 60, fuse: { attached: true, deadlineS: S - 5, expired: true, versionId: "v4" } }),
        NOW,
        j.log,
        j.count,
        seen,
      ),
    ).toBe(false);
    expect(expiredInfos()).toHaveLength(2);

    // M5: absent fuse attachment while grants remain and unread fuse each count DeployWindowStale immediately.
    const m5 = sink();
    expect(
      reportDeployWindow(
        report({
          idleSince: null,
          fuse: { attached: false, deadlineS: S + 600, expired: false, missingAttachment: true },
        }),
        NOW,
        m5.log,
        m5.count,
      ),
    ).toBe(true);
    expect(
      reportDeployWindow(
        report({ idleSince: null, fuse: { attached: true, deadlineS: null, expired: false, unread: true } }),
        NOW,
        m5.log,
        m5.count,
      ),
    ).toBe(true);
    expect(m5.counted()).toBe(2);
    expect(m5.warned()[0]).toMatchObject({ fuse_missing_attachment: true });
    expect(m5.warned()[1]).toMatchObject({ fuse_unread: true });

    // L2: fuse drift notice is emitted through the head's structured log.
    const driftSink = sink();
    reportFuseDrift(
      {
        fuseArn: "arn:aws:iam::111122223333:policy/Wardensec-Deploy-Fuse",
        previousDeadlineS: S + 99_999,
        deadlineS: S + 21_600,
      },
      driftSink.log,
    );
    expect(driftSink.warned()[0]).toMatchObject({
      fuse_drift: true,
      previous_deadline_s: S + 99_999,
      fuse_deadline_s: S + 21_600,
    });

    // R3-M3: confirmed expired fuse emits its expired info (with hosting) AND counts/warns when the other fuse fails.
    const mixed = sink();
    const mixedSeen = new Set<string>();
    expect(
      reportDeployWindow(
        report({
          idleSince: null,
          fuse: {
            attached: true,
            deadlineS: S - 60,
            expired: true,
            versionId: "v5",
            policyArn: "arn:aws:iam::111122223333:policy/Wardensec-Deploy-Fuse",
            unread: true,
          },
        }),
        NOW,
        mixed.log,
        mixed.count,
        mixedSeen,
      ),
    ).toBe(true);
    const mixedExpired = mixed.out.map((l) => JSON.parse(l)).filter((l) => l.fuse_expired === true);
    expect(mixedExpired).toHaveLength(1);
    expect(mixedExpired[0]).toMatchObject({
      fuse_expired: true,
      fuse_deadline_s: S - 60,
      fuse_version_id: "v5",
      fuse_hosting: "eks",
    });
    expect(mixed.warned()[0]).toMatchObject({ fuse_unread: true });
    expect(mixed.counted()).toBe(1);
  });
});

it("answers an approved live Defend poll with a retryable wait without planning again", async () => {
  const gate = createGate({
    config: readGateConfig(ENV),
    authority: null,
    frozenWindow: async (_, poll) => (poll ? { stage: "prepare" } : "ambiguous"),
  });
  expect(await gate({ op: "defend.plan", archives: {} })).toEqual({
    ok: true,
    op: "defend.plan",
    plan: { state: "waiting", stage: "prepare", target: "wardensec-defend", reason: "receipt" },
  });
});

it.each(["frozen", "ambiguous"] as const)("reports a %s deployment journal on every sweep", async (held) => {
  const gate = createGate({ config: readGateConfig(ENV), authority: null, frozenWindow: async () => held });
  expect(await gate({ op: "sweep" })).toMatchObject({
    ok: true,
    reverts: [],
    issues: [{ code: "GATE_DEPLOY_WINDOW_BUSY", detail: expect.stringMatching(/Resume|Reconcile/) }],
  });
});

// The deploy window's rings run before the bell's reconcile and the sweep, in every mode, and never stand in their way:
// a ring that fails is tried again at the next one, and the op it precedes still answers as it would have.
describe("the deploy window's rings in the head's dispatch", () => {
  const founded = () => {
    const L = new Ledger();
    const g = L.genesis([newKey(keeperId(1))]);
    const records: Record<string, Uint8Array> = { "r/000000000000.json": new Uint8Array(g.raw) };
    return {
      config: readGateConfig({ ...ENV, GENESIS_HASH: g.hash, AUTHORITY_BUCKET: L.bucket }),
      authority: {
        listKeys: (prefix: string) => Promise.resolve(Object.keys(records).filter((k) => k.startsWith(prefix))),
        get: (key: string) => Promise.resolve(records[key] ?? null),
      },
    };
  };

  it("runs the reconcile trigger's ring before its reconcile and the scheduled check's before the scheduled check, and neither for another op", async () => {
    const order: string[] = [];
    const gate = createGate({
      ...founded(),
      ring: () => {
        order.push("ring");
        return Promise.resolve();
      },
      sweepRing: () => {
        order.push("sweepRing");
        return Promise.resolve();
      },
      reconcile: () => {
        order.push("reconcile");
        return Promise.resolve({ ok: true, op: "reconcile", seq: 3, notices: [] });
      },
      sweep: () => {
        order.push("sweep");
        return Promise.resolve({ ok: true, op: "sweep", reverts: [], issues: [] });
      },
    });
    await gate({ op: "reconcile" });
    await gate({ op: "sweep" });
    await gate({ op: "status" });
    expect(order).toEqual(["ring", "reconcile", "sweepRing", "sweep"]);
  });

  it("continues reconciliation and refuses the scheduled check when deploy-role cleanup is unread", async () => {
    let reconciled = 0;
    let swept = 0;
    const gate = createGate({
      ...founded(),
      ring: () => Promise.reject(new Error("AccessDenied")),
      sweepRing: () => Promise.reject(new Error("Throttling")),
      reconcile: () => {
        reconciled++;
        return Promise.resolve({ ok: true, op: "reconcile", seq: 3, notices: [] });
      },
      sweep: () => {
        swept++;
        return Promise.resolve({ ok: true, op: "sweep", reverts: [], issues: [] });
      },
    });
    expect(await gate({ op: "reconcile" })).toEqual({ ok: true, op: "reconcile", seq: 3, notices: [] });
    expect(await gate({ op: "sweep" })).toMatchObject({ ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    expect([reconciled, swept]).toEqual([1, 0]);
  });

  it("rings before the first signature and while degraded too, where the op itself answers as its mode says", async () => {
    let rings = 0;
    const ring = () => {
      rings++;
      return Promise.reject(new Error("network"));
    };
    const preGenesis = createGate({ config: readGateConfig(ENV), authority: null, ring, sweepRing: ring });
    expect(await preGenesis({ op: "reconcile" })).toEqual({ ok: true, op: "reconcile", seq: null, notices: [] });
    expect(await preGenesis({ op: "sweep" })).toMatchObject({ ok: false, refusals: [{ code: "GATE_FOLD_DEGRADED" }] });
    const degraded = createGate({
      config: readGateConfig({ ...ENV, GENESIS_HASH: "9".repeat(64), AUTHORITY_BUCKET: "wardensec-authority-x" }),
      authority: { listKeys: () => Promise.reject(new Error("AccessDenied")), get: () => Promise.resolve(null) },
      ring,
      sweepRing: ring,
    });
    expect(await degraded({ op: "reconcile" })).toMatchObject({
      ok: false,
      refusals: [{ code: "GATE_FOLD_DEGRADED" }],
    });
    expect(rings).toBe(3);
  });
});

it("logs only a closed reason for a refused reconcile", () => {
  for (const reason of [
    "COGNITO_SETTINGS_ADMIN_DRIFT",
    "SBOM_KEY_STATE_UNREAD",
    "COGNITO_SETTINGS_PRIVATE",
    "SBOM_PRIVATE",
  ]) {
    const lines: string[] = [];
    const log = obsLine({ component: "gate", write: (line) => lines.push(line) });
    reportRefusal(log, "head", "reconcile", "GATE_DRIFT", {
      ok: false,
      op: "reconcile",
      refusals: [{ code: "GATE_DRIFT", detail: `${reason}: private pool details` }],
    });
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0] ?? "")).toMatchObject({
      msg: "install_gate.refused",
      code: "GATE_DRIFT",
      reason: reason.endsWith("_PRIVATE") ? "other" : reason,
    });
    expect(lines.join("")).not.toMatch(/PRIVATE|private pool/);
  }
});
