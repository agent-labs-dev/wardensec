import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AwsError } from "../awslite/http.js";
import { reportGateFuseDrift } from "../gate/window-port.js";
import { lineStdout } from "../obs/line.js";
import * as entry from "./entry.js";
import * as functions from "./handler.js";
import { answered, logApplierFailure } from "./log.js";

// The applier's lines say which function answered what, and what AWS said behind an answer that could not say why. The
// answer itself, its detail, an ARN and an error's message never reach a line.

const lines: string[] = [];
const original = lineStdout.write;
beforeEach(() => {
  lines.length = 0;
  lineStdout.write = (line) => void lines.push(line);
});
afterEach(() => {
  lineStdout.write = original;
  vi.unstubAllEnvs();
});
const said = () => lines.map((l) => JSON.parse(l) as Record<string, unknown>);

const SECRET = "arn:aws:iam::111122223333:role/acme-payroll token=hunter2 https://hooks.acme.example/x";
const denied = () => new AwsError("s3", "GetObject", "denied", 403, "AccessDenied", "REQ0123456789ABCD", SECRET);

describe("one line per applier invocation", () => {
  it("names the operation and the refusal's code at warn, never its detail, and returns the answer untouched", async () => {
    const answer = { ok: false, code: "APPLIER_BUSY", detail: SECRET, data: { stack: SECRET } };
    let t = 1_000;
    const got = await answered(
      "apply",
      { op: "continue-rollback", stack: SECRET },
      () => Promise.resolve(answer),
      () => (t += 250),
    );
    expect(got).toBe(answer);
    expect(said()).toEqual([
      {
        level: "warn",
        time: expect.any(String),
        service: "wardensec",
        component: "applier",
        fn: "apply",
        op: "continue-rollback",
        ok: false,
        code: "APPLIER_BUSY",
        ms: 250,
        msg: "applier.answered",
      },
    ]);
    expect(lines.join("")).not.toMatch(/arn:|acme|hunter2|https/);
  });

  it("is info for an answer that is ok, and closes an operation or a code it does not know", async () => {
    await answered("apply", { record: SECRET }, () => Promise.resolve({ ok: true }));
    await answered("apply", { op: SECRET }, () => Promise.resolve({ ok: false, code: SECRET }));
    await answered("fuse", { op: SECRET }, () => Promise.resolve({ ok: true }));
    expect(said().map((l) => [l.level, l.fn, l.op, l.ok, l.code])).toEqual([
      ["info", "apply", "deploy", true, null],
      ["warn", "apply", "other", false, null],
      ["info", "fuse", null, true, null],
    ]);
    expect(lines.join("")).not.toMatch(/arn:|acme|hunter2|https/);
  });

  it("says what AWS answered when a function throws, and throws the same error on", async () => {
    const error = denied();
    await expect(answered("fuse", {}, () => Promise.reject(error))).rejects.toBe(error);
    expect(said()).toEqual([
      expect.objectContaining({
        level: "error",
        msg: "applier.failed",
        fn: "fuse",
        error_class: "AwsError",
        aws_service: "s3",
        aws_code: "AccessDenied",
        http_status: 403,
        aws_request_id: "REQ0123456789ABCD",
      }),
    ]);
    expect(lines.join("")).not.toMatch(/arn:|acme|hunter2|https/);
  });

  it("writes no message of an error that is not AWS's", () => {
    logApplierFailure("apply", new TypeError(SECRET));
    logApplierFailure("apply", SECRET);
    expect(said().map((l) => [l.error_class, l.aws_code, l.http_status])).toEqual([
      ["TypeError", null, null],
      ["other", null, null],
    ]);
    expect(lines.join("")).not.toMatch(/arn:|acme|hunter2|https/);
  });
});

describe("the applier zip's entry", () => {
  it("carries the functions of handler.ts under the names the templates call", () => {
    expect(Object.keys(entry).sort()).toEqual(Object.keys(functions).sort());
  });

  it("logs an invocation of each function", async () => {
    for (const name of ["AWS_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"])
      vi.stubEnv(name, "");
    for (const run of [entry.handler, entry.handlerEks, entry.handlerEcs]) {
      lines.length = 0;
      expect(await run({})).toEqual({ ok: false, code: "APPLIER_EVIDENCE_UNREAD" });
      expect(said()).toEqual([
        expect.objectContaining({
          level: "error",
          msg: "install_gate.refused",
          fn: "applier",
          error_class: "EnvironmentError",
          variable: "AWS_REGION",
        }),
        expect.objectContaining({
          level: "warn",
          msg: "applier.answered",
          op: "deploy",
          code: "APPLIER_EVIDENCE_UNREAD",
        }),
      ]);
    }
    for (const run of [entry.fuseHandlerEks, entry.fuseHandlerEcs]) {
      lines.length = 0;
      await expect(run({})).rejects.toThrow("AWS_REGION is not set");
      expect(said()).toEqual([
        expect.objectContaining({ level: "error", msg: "applier.failed", fn: "fuse", error_class: "EnvironmentError" }),
      ]);
    }
  });
});

describe("a fuse deadline an opener lowered", () => {
  it("is logged by the function that lowered it", () => {
    const notice = { previousDeadlineS: 2, deadlineS: 1 } as Parameters<typeof reportGateFuseDrift>[1];
    for (const fn of ["applier", "head", "retire"] as const) reportGateFuseDrift(fn, notice);
    expect(said().map((l) => [l.component, l.fn])).toEqual([
      ["applier", "applier"],
      ["gate", "head"],
      ["gate", "retire"],
    ]);
  });
});
