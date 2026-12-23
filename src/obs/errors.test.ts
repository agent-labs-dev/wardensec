import { Writable } from "node:stream";
import { NoSuchEntityException } from "@aws-sdk/client-iam";
import { AccessDenied, NoSuchKey, S3ServiceException } from "@aws-sdk/client-s3";
import { describe, expect, it } from "vitest";
import { classifyAwsError as collectorClass } from "../collectors/aws/errors.js";
import { createLogger, ERROR_MESSAGE, redactDeep } from "../log.js";
import { StateError } from "../state/errors.js";
import {
  CLASSIFIED_CODES,
  classifyAwsError,
  ERROR_CLASSES,
  ERROR_NAMES,
  type ErrorClass,
  type ErrorInfo,
  errorInfo,
  FRAMES_MAX,
} from "./errors.js";
import { obsLine } from "./line.js";
import { obsLog } from "./log.js";
import { ErrorInfoWire, errorInfoWire } from "./telemetry.js";
import { setUntrustedKey, untrusted, untrustedDigest, untrustedOut } from "./untrusted.js";

const KEY = new Uint8Array(32).map((_, i) => 200 - i);
setUntrustedKey(KEY);

// The estate text an intruder chooses and an SDK error repeats: a bucket, an object key, a parameter name and an
// e-mail-shaped user name. None may appear in any output.
const BUCKET = "prod-payroll-exports-7731";
const OBJECT_KEY = "hr/salaries/2026-q3.csv";
const PARAMETER = "x-hostile-param-zq";
const USER = "ceo.jane.doe@victim-corp.example";
const HOSTILE = [
  BUCKET,
  OBJECT_KEY,
  PARAMETER,
  USER,
  "payroll",
  "salaries",
  "hostile-param",
  "jane.doe",
  "victim-corp",
];

const REQUEST_ID = "4442587FB7D0A2F9";

function s3Denied(): Error {
  const e = new AccessDenied({
    $metadata: { httpStatusCode: 403, requestId: REQUEST_ID, extendedRequestId: `${BUCKET}/ext` },
    message: `Access Denied for s3://${BUCKET}/${OBJECT_KEY}`,
  });
  Object.assign(e, { BucketName: BUCKET, Key: OBJECT_KEY, HostId: USER });
  return e;
}

function iamMissingUser(): Error {
  return new NoSuchEntityException({
    $metadata: { httpStatusCode: 404, requestId: "2b5f0a3e-8a4c-4f8e-9d55-0f6c2b7e1a90" },
    message: `The user with name ${USER} cannot be found.`,
  });
}

function validation(): Error {
  const e = new S3ServiceException({
    name: "ValidationException",
    $fault: "client",
    $metadata: { httpStatusCode: 400, requestId: "abcd1234-ef56" },
    message: `1 validation error detected: Value at '${PARAMETER}' failed to satisfy constraint`,
  });
  Object.assign(e, { ParameterName: PARAMETER, Detail: { user: USER } });
  return e;
}

function noSuchKey(): Error {
  const e = new NoSuchKey({ $metadata: { httpStatusCode: 404 }, message: `The key ${OBJECT_KEY} does not exist` });
  Object.assign(e, { Key: OBJECT_KEY, BucketName: BUCKET });
  return e;
}

const SDK_ERRORS: readonly [string, () => Error][] = [
  ["s3 AccessDenied", s3Denied],
  ["iam NoSuchEntity", iamMissingUser],
  ["ValidationException", validation],
  ["s3 NoSuchKey", noSuchKey],
];

function capture() {
  const lines: string[] = [];
  const destination = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(String(chunk));
      callback();
    },
  });
  const logger = createLogger({ level: "debug", destination });
  return { logger, lines };
}

function expectClean(output: string, label: string): void {
  for (const s of HOSTILE) expect(output.includes(s), `${label}: ${s}`).toBe(false);
}

describe("errorInfo()", () => {
  it("writes the closed record of an SDK error: name, hashed code, class, status, request id, fault, frames", () => {
    const info = errorInfo(s3Denied());
    expect(JSON.parse(JSON.stringify(info))).toEqual({
      name: "AccessDenied",
      code: { h: untrustedDigest(KEY, "AccessDenied"), len: 12, class: "ascii" },
      error_class: "access_denied",
      http_status: 403,
      request_id: REQUEST_ID,
      fault: "client",
      frames: [],
    });
    expect(Object.isFrozen(info)).toBe(true);
    expect(Object.isFrozen(info.frames)).toBe(true);
    expect(Object.keys(info).sort()).toEqual([
      "code",
      "error_class",
      "fault",
      "frames",
      "http_status",
      "name",
      "request_id",
    ]);
  });

  it("serializes no hostile bucket, key, parameter or e-mail name, from the message or any own property", () => {
    for (const [label, make] of SDK_ERRORS) {
      const e = make();
      const info = errorInfo(e);
      expectClean(JSON.stringify(info), label);
      const { logger, lines } = capture();
      obsLog(logger).error("persist.step.failed", { error: info, nested: { error: info } });
      expect(lines, label).toHaveLength(1);
      expectClean(lines.join(""), label);
      const record = JSON.parse(lines[0] ?? "{}") as { error: Record<string, unknown> };
      expect(record.error.code).toMatchObject({ h: expect.stringMatching(/^[0-9a-f]{16}$/) });
      expect(record.error).not.toHaveProperty("message");
      expect(record.error).not.toHaveProperty("stack");
    }
  });

  it("classifies the SDK errors it is given", () => {
    const got = SDK_ERRORS.map(([label, make]) => [label, errorInfo(make()).name, errorInfo(make()).error_class]);
    expect(got).toEqual([
      ["s3 AccessDenied", "AccessDenied", "access_denied"],
      ["iam NoSuchEntity", "NoSuchEntityException", "not_found"],
      ["ValidationException", "ValidationException", "client"],
      ["s3 NoSuchKey", "NoSuchKey", "not_found"],
    ]);
  });

  it("closes the name: an unknown exception name is `other`, its code still hashed", () => {
    const e = Object.assign(new Error("m"), { name: `Bucket${BUCKET}Error`, $metadata: { httpStatusCode: 409 } });
    const info = errorInfo(e);
    expect(info.name).toBe("other");
    expect(info.error_class).toBe("client");
    expect(untrustedOut(info.code)).toEqual({
      h: untrustedDigest(KEY, `Bucket${BUCKET}Error`),
      len: `Bucket${BUCKET}Error`.length,
      class: "ascii",
    });
    expectClean(JSON.stringify(info), "unknown name");
    expect(ERROR_NAMES).toContain("Error");
    expect(ERROR_NAMES).toContain("TypeError");
    expect(ERROR_NAMES).toContain("AbortError");
    expect(ERROR_NAMES).toContain("other");
    expect(new Set(ERROR_NAMES).size).toBe(ERROR_NAMES.length);
  });

  it("reads a system error's code and the runtime's own names", () => {
    const reset = Object.assign(new Error(`connect ECONNRESET ${BUCKET}.s3.amazonaws.com`), { code: "ECONNRESET" });
    expect(errorInfo(reset)).toMatchObject({ name: "Error", error_class: "server", http_status: null });
    expect(untrustedOut(errorInfo(reset).code)?.h).toBe(untrustedDigest(KEY, "ECONNRESET"));
    expect(errorInfo(new TypeError(`cannot read ${USER}`))).toMatchObject({ name: "TypeError", error_class: "other" });
    const abort = new DOMException("aborted", "AbortError");
    expect(errorInfo(abort)).toMatchObject({ name: "AbortError", error_class: "timeout" });
    const throttled = Object.assign(new Error("slow"), { name: "Weird", $retryable: { throttling: true } });
    expect(errorInfo(throttled).error_class).toBe("throttle");
  });

  it("admits a request id and a status only in their own grammar", () => {
    const bad = Object.assign(new Error("x"), {
      name: "AccessDenied",
      $metadata: { httpStatusCode: 4030, requestId: `${BUCKET} ${USER}` },
      $fault: "intruder",
    });
    expect(errorInfo(bad)).toMatchObject({ http_status: null, request_id: null, fault: null });
    const shortId = Object.assign(new Error("x"), { $metadata: { httpStatusCode: 500.5, requestId: "abc" } });
    expect(errorInfo(shortId)).toMatchObject({ http_status: null, request_id: null });
  });

  it("never throws: thrown non-errors, getters that throw and proxies give `other`", () => {
    const getter = Object.defineProperty(new Error("x"), "name", {
      get() {
        throw new Error(BUCKET);
      },
    });
    const proxy = new Proxy(
      {},
      {
        get() {
          throw new Error(BUCKET);
        },
        getPrototypeOf() {
          throw new Error(BUCKET);
        },
      },
    );
    for (const thrown of [BUCKET, null, undefined, 42, Symbol(BUCKET), getter, proxy, () => USER]) {
      const info = errorInfo(thrown);
      expect(info.name === "other" || info.name === "Error").toBe(true);
      expect(info.error_class).toBe("other");
      expectClean(JSON.stringify(info), String(typeof thrown));
    }
  });
});

describe("frames", () => {
  // A stack as the runtime writes it, header first.
  function withStack(message: string, frameLines: readonly string[], name = "AccessDenied"): Error {
    const e = Object.assign(new Error(message), { name });
    const header = message === "" ? name : `${name}: ${message}`;
    Object.defineProperty(e, "stack", { value: [header, ...frameLines].join("\n") });
    return e;
  }

  it("keeps file:line for frames inside /app/dist and drops the rest", () => {
    const e = withStack("denied", [
      "    at S3Client.send (/app/node_modules/@smithy/core/dist-cjs/index.js:12:3)",
      "    at persistStep (file:///app/dist/state/persist.js:146:11)",
      "    at async runOnce (/app/dist/run/lifecycle.js:485:7)",
      "    at node:internal/process/task_queues:95:5",
      "    at /app/dist/main.js:30:1",
    ]);
    expect(errorInfo(e).frames).toEqual(["state/persist.js:146", "run/lifecycle.js:485", "main.js:30"]);
  });

  it("keeps at most 8", () => {
    const lines = Array.from({ length: 12 }, (_, i) => `    at f${i} (/app/dist/run/step${i}.js:${i + 1}:1)`);
    expect(errorInfo(withStack("m", lines)).frames).toHaveLength(FRAMES_MAX);
    expect(FRAMES_MAX).toBe(8);
  });

  it("never parses the message: frame-shaped lines in it stay in the header", () => {
    const message = `Access Denied\n    at /app/dist/${BUCKET}.js:1:1\n    at /app/dist/hr/salaries.js:2:2`;
    const e = withStack(message, ["    at persistStep (/app/dist/state/persist.js:146:11)"]);
    expect(errorInfo(e).frames).toEqual(["state/persist.js:146"]);
    expectClean(JSON.stringify(errorInfo(e)), "frames");
  });

  it("gives no frames when the stack does not start with the header, or a later line is not a frame", () => {
    const moved = withStack("denied", ["    at /app/dist/run/lifecycle.js:485:7"]);
    Object.defineProperty(moved, "message", { value: "changed after the stack was written" });
    expect(errorInfo(moved).frames).toEqual([]);
    const injected = withStack("denied", [
      "    at /app/dist/run/lifecycle.js:485:7",
      `${BUCKET} was here`,
      "    at /app/dist/run/collect.js:1:1",
    ]);
    expect(errorInfo(injected).frames).toEqual([]);
    const traversal = withStack("denied", ["    at /app/dist/../../etc/passwd.js:1:1", "    at /app/dist/./a.js:1:1"]);
    expect(errorInfo(traversal).frames).toEqual([]);
  });

  it("reads a real runtime stack without throwing", () => {
    const info = errorInfo(new Error(`real ${BUCKET}`));
    expect(Array.isArray(info.frames)).toBe(true);
    expectClean(JSON.stringify(info), "real");
  });
});

describe("classifyAwsError()", () => {
  it("maps every classified code to its class, and an unknown code by its status", () => {
    for (const [cls, codes] of Object.entries(CLASSIFIED_CODES)) {
      for (const code of codes) expect(classifyAwsError(code), code).toBe(cls);
    }
    const byStatus: [number | null | undefined, ErrorClass][] = [
      [429, "throttle"],
      [401, "access_denied"],
      [403, "access_denied"],
      [404, "not_found"],
      [408, "timeout"],
      [504, "timeout"],
      [500, "server"],
      [503, "server"],
      [400, "client"],
      [409, "client"],
      [200, "other"],
      [null, "other"],
      [undefined, "other"],
      [Number.NaN, "other"],
    ];
    for (const [status, cls] of byStatus) expect(classifyAwsError("SomethingNew", status), String(status)).toBe(cls);
    expect(classifyAwsError("NoSuchKey", 403)).toBe("not_found");
    expect(classifyAwsError("__proto__")).toBe("other");
    expect(classifyAwsError("constructor")).toBe("other");
    expect(ERROR_CLASSES).toEqual(["throttle", "access_denied", "not_found", "timeout", "server", "client", "other"]);
  });

  it("agrees with the collectors' classifier on every code both know", () => {
    const COLLECTOR: Record<string, ErrorClass> = {
      Throttled: "throttle",
      AccessDenied: "access_denied",
      NotFound: "not_found",
      Timeout: "timeout",
      Transient: "server",
    };
    // Codes the collectors reach only through a status, or call Other.
    const ONLY_HERE = new Set([
      ...(CLASSIFIED_CODES.client ?? []),
      "ExpiredToken",
      "ExpiredTokenException",
      "InvalidClientTokenId",
      "UnrecognizedClientException",
      "SignatureDoesNotMatch",
      "IncompleteSignature",
      "MissingAuthenticationToken",
      "NoSuchBucket",
      "NoSuchKey",
      "NotFound",
    ]);
    for (const [cls, codes] of Object.entries(CLASSIFIED_CODES)) {
      for (const code of codes) {
        if (ONLY_HERE.has(code)) continue;
        const theirs = collectorClass({ name: code }).cls;
        expect(COLLECTOR[theirs], `${code}: collectors say ${theirs}`).toBe(cls);
      }
    }
  });
});

describe("redactDeep and the raw logger, the second fence", () => {
  it("keeps only an error's type and its HTTP status", () => {
    expect(redactDeep(s3Denied())).toEqual({ type: "AccessDenied", $metadata: { httpStatusCode: 403 } });
    expect(redactDeep(new Error(`failed for ${USER}`))).toEqual({ type: "Error" });
    expect(redactDeep({ cause: noSuchKey() })).toEqual({
      cause: { type: "NoSuchKey", $metadata: { httpStatusCode: 404 } },
    });
    const odd = Object.assign(new Error("x"), { name: `${BUCKET} error\n` });
    expect(redactDeep(odd)).toEqual({ type: "other" });
  });

  it("writes no message, stack or own property when an error is logged raw", () => {
    for (const [label, make] of SDK_ERRORS) {
      const { logger, lines } = capture();
      logger.error({ err: make() }, "persist.step.failed");
      logger.error({ err: make() });
      logger.error(make());
      logger.warn({ cause: make(), list: [make()] }, "run.step.failed");
      expect(lines, label).toHaveLength(4);
      expectClean(lines.join(""), label);
      const [withMsg, noMsg, bare] = lines.map((l) => JSON.parse(l) as Record<string, unknown>);
      expect(withMsg?.msg).toBe("persist.step.failed");
      expect(noMsg?.msg).toBe(ERROR_MESSAGE);
      expect(bare?.msg).toBe(ERROR_MESSAGE);
      expect(Object.keys(withMsg?.err as object).sort()).toEqual(["$metadata", "type"]);
    }
  });
});

// Type tests, checked by tsc -p tsconfig.test.json.
describe("ErrorInfo at the type level", () => {
  it("admits ErrorInfo in a pod field, refuses a forged one and refuses it in a bundle field", () => {
    const { logger } = capture();
    const log = obsLog(logger);
    const info: ErrorInfo = errorInfo(new Error("x"));
    log.error("persist.step.failed", { error: info });
    const forged = {
      name: "Error" as const,
      code: untrusted("x"),
      error_class: "other" as const,
      http_status: null,
      request_id: null,
      fault: null,
      frames: [] as const,
    };
    // @ts-expect-error an ErrorInfo is made only by errorInfo()
    const notInfo: ErrorInfo = forged;
    // @ts-expect-error an Error is never a field: log errorInfo(e)
    log.error("persist.step.failed", { error: new Error("x") });
    const line = obsLine({ component: "verifier", write: () => undefined });
    // @ts-expect-error the bundles log codes and hashes only, never an ErrorInfo
    line.error("authority.fold", { error: info });
    expect(notInfo).toBe(forged);
  });
});

// four failed writes logged one hashed code (the wrapper's class name, StateError) with no status, which read as
// a socket fault; one was a key the store refused and one was an AWS refusal. The product's closed code and the AWS
// name and status under it are now what the line carries.
describe("errorInfo names a product error's code and the error under it", () => {
  it("reads LEDGER_WRITE_FAILED over AccessDeniedException 400", () => {
    const aws = Object.assign(new Error("not authorized to perform: logs:CreateLogStream on resource"), {
      name: "AccessDeniedException",
      $metadata: { httpStatusCode: 400, requestId: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" },
      $fault: "client",
    });
    const info = errorInfo(new StateError("LEDGER_WRITE_FAILED", "CreateLogStream failed", { cause: aws }));
    expect(info.wrapped).toBe("LEDGER_WRITE_FAILED");
    expect(info.name).toBe("AccessDeniedException");
    expect(info.http_status).toBe(400);
    expect(info.error_class).toBe("access_denied");
    expect(info.fault).toBe("client");
    expect(info.request_id).toBe("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
    expect(errorInfoWire(info)).toMatchObject({ name: "AccessDeniedException", wrapped: "LEDGER_WRITE_FAILED" });
    expect(ErrorInfoWire.parse(errorInfoWire(info)).wrapped).toBe("LEDGER_WRITE_FAILED");
  });

  it("names a refusal with no cause by its code alone, and never the key or message", () => {
    const info = errorInfo(
      new StateError("STATE_KEY_FOREIGN", "key outside wardensec/x/", { key: "wardensec/secret" }),
    );
    expect(info.wrapped).toBe("STATE_KEY_FOREIGN");
    expect(info.name).toBe("other");
    expect(info.http_status).toBeNull();
    expect(JSON.stringify(errorInfoWire(info))).not.toContain("secret");
  });

  it("reads through a product error wrapped in another to the AWS error under both, and stops on a loop", () => {
    const aws = Object.assign(new Error("denied"), {
      name: "AccessDeniedException",
      $metadata: { httpStatusCode: 400 },
    });
    const inner = new StateError("STATE_WRITE_FAILED", "put failed", { cause: aws });
    const outer = errorInfo(new StateError("LEDGER_WRITE_FAILED", "write failed", { cause: inner }));
    expect([outer.wrapped, outer.name, outer.http_status]).toEqual([
      "LEDGER_WRITE_FAILED",
      "AccessDeniedException",
      400,
    ]);
    const loop = new StateError("LEDGER_WRITE_FAILED", "loop");
    Object.defineProperty(loop, "cause", { value: loop });
    const info = errorInfo(loop);
    expect([info.wrapped, info.name]).toEqual(["LEDGER_WRITE_FAILED", "other"]);
  });

  it("leaves a plain error as it was, with nothing wrapped", () => {
    const info = errorInfo(Object.assign(new Error("socket hang up"), { code: "ECONNRESET" }));
    expect(info.wrapped).toBeUndefined();
    expect(info.error_class).toBe("server");
    expect("wrapped" in errorInfoWire(info)).toBe(false);
  });
});
