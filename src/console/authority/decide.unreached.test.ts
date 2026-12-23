import { describe, expect, it } from "vitest";
import { AwsError, ProxyRefusedError, TransportError } from "../../awslite/http.js";
import { JsonError } from "../../awslite/json.js";
import { ProtocolInputError } from "../../awslite/protocol.js";
import { ShapeError } from "../../awslite/shape.js";
import { SigningError } from "../../awslite/sigv4.js";
import { WardenError } from "../../model/errors.js";
import { ExitCode } from "../../model/exit.js";
import { decideAuthority, errorMessageDigest, SignOutcomes, type Unreached, unreachedOf } from "./decide.js";

// a decide whose invoke threw something that is not a transport error. The log line must name the class and a
// keyed digest of the message, and the page must say "not reached" only for errors that prove nothing was recorded.
const SECRET = "SECRETTOKENVALUE0123";
const HOST = "lambda.us-east-1.amazonaws.com";

const CASES: ReadonlyArray<{
  readonly name: string;
  readonly error: unknown;
  readonly reach: "not_reached" | "no_answer";
  readonly fields: Partial<Unreached>;
}> = [
  {
    name: "AwsError denied",
    error: new AwsError("lambda", "Invoke", "denied", 403, "AccessDeniedException", "req-1"),
    reach: "not_reached",
    fields: {
      errorName: "AwsError",
      awsKind: "denied",
      awsStatus: 403,
      awsCode: "AccessDeniedException",
      awsRequestId: "req-1",
    },
  },
  {
    name: "AwsError not_found",
    error: new AwsError("lambda", "Invoke", "not_found", 404, "ResourceNotFoundException", null),
    reach: "not_reached",
    fields: { errorName: "AwsError", awsKind: "not_found", awsStatus: 404, awsRequestId: null },
  },
  {
    name: "AwsError throttled",
    error: new AwsError("lambda", "Invoke", "throttled", 429, "TooManyRequestsException", null),
    reach: "not_reached",
    fields: { errorName: "AwsError", awsKind: "throttled" },
  },
  {
    name: "AwsError client",
    error: new AwsError("lambda", "Invoke", "client", 400, "InvalidRequestContentException", null),
    reach: "not_reached",
    fields: { errorName: "AwsError", awsKind: "client" },
  },
  {
    name: "AwsError Lambda conflict (version Pending)",
    error: new AwsError("lambda", "Invoke", "conflict", 409, "ResourceConflictException", null),
    reach: "not_reached",
    fields: { errorName: "AwsError", awsKind: "conflict", awsStatus: 409 },
  },
  {
    name: "AwsError Lambda not ready",
    error: new AwsError("lambda", "Invoke", "server", 502, "ResourceNotReadyException", null),
    reach: "not_reached",
    fields: { errorName: "AwsError", awsKind: "server", awsStatus: 502 },
  },
  {
    name: "AwsError conflict on another service",
    error: new AwsError("sqs", "SendMessage", "conflict", 409, "ResourceConflictException", null),
    reach: "no_answer",
    fields: { errorName: "AwsError", awsKind: "conflict" },
  },
  {
    name: "AwsError server",
    error: new AwsError("lambda", "Invoke", "server", 500, "ServiceException", null),
    reach: "no_answer",
    fields: { errorName: "AwsError", awsKind: "server", awsStatus: 500 },
  },
  {
    name: "AwsError malformed",
    error: new AwsError("lambda", "Invoke", "malformed", 200, "Unrecognised", null),
    reach: "no_answer",
    fields: { errorName: "AwsError", awsKind: "malformed" },
  },
  {
    name: "WardenError",
    error: new WardenError("AWS_CREDENTIALS_MISSING", ExitCode.USAGE, `no credentials ${SECRET}`),
    reach: "not_reached",
    fields: { errorName: "WardenError", wardenCode: "AWS_CREDENTIALS_MISSING" },
  },
  {
    name: "SigningError",
    error: new SigningError(`bad ${SECRET}`),
    reach: "not_reached",
    fields: { errorName: "SigningError" },
  },
  {
    name: "ProtocolInputError",
    error: new ProtocolInputError(`bad ${SECRET}`),
    reach: "not_reached",
    fields: { errorName: "ProtocolInputError" },
  },
  { name: "JsonError", error: new JsonError(`bad ${SECRET}`), reach: "no_answer", fields: { errorName: "JsonError" } },
  {
    name: "ShapeError",
    error: new ShapeError(`bad ${SECRET}`),
    reach: "no_answer",
    fields: { errorName: "ShapeError" },
  },
  { name: "TypeError", error: new TypeError(SECRET), reach: "no_answer", fields: { errorName: "TypeError" } },
  { name: "RangeError", error: new RangeError(SECRET), reach: "no_answer", fields: { errorName: "RangeError" } },
  { name: "Error", error: new Error(SECRET), reach: "no_answer", fields: { errorName: "Error" } },
  {
    name: "a thrown string",
    error: SECRET,
    reach: "no_answer",
    fields: { errorName: "non_error", errorMessageDigest: null },
  },
];

const FIXED_TEXT = [AwsError, WardenError, SigningError, ProtocolInputError];

describe("a decide whose invoke threw", () => {
  it("names the cause of an error from a closed list, and nothing of its text", () => {
    const sdk = Object.assign(new Error(`token ${SECRET}`), { name: "CredentialsProviderError" });
    const refused = Object.assign(new Error(`connect ${SECRET}`), { code: "ECONNREFUSED" });
    const wrapped = (cause: unknown): WardenError =>
      new WardenError("AWS_CREDENTIALS_MISSING", ExitCode.FAILED, "m", { cause });
    expect(unreachedOf(wrapped(sdk), 1).causeName).toBe("CredentialsProviderError");
    expect(unreachedOf(wrapped(refused), 1).causeName).toBe("ECONNREFUSED");
    expect(unreachedOf(wrapped(Object.assign(new Error("x"), { code: "ETIMEDOUT" })), 1).causeName).toBe("ETIMEDOUT");
    expect(unreachedOf(wrapped(Object.assign(new Error("x"), { code: "ENOENT" })), 1).causeName).toBe("ENOENT");
    expect(unreachedOf(wrapped(new Error("x", { cause: refused })), 1).causeName).toBe("ECONNREFUSED");
    expect(unreachedOf(wrapped(new Error(SECRET)), 1).causeName).toBe("other");
    expect(unreachedOf(wrapped("a string"), 1).causeName).toBe("other");
    expect(unreachedOf(new WardenError("AWS_CREDENTIALS_MISSING", ExitCode.FAILED, "m"), 1).causeName).toBeNull();
    expect(JSON.stringify(unreachedOf(wrapped(sdk), 1))).not.toContain(SECRET);
  });

  for (const c of CASES) {
    it(`${c.name}: reach ${c.reach}, class and digest logged, never the text`, async () => {
      const seen: Unreached[] = [];
      const answer = await decideAuthority("{}", { kindClass: "special" } as never, {
        invoke: () => Promise.reject(c.error),
        outcomes: new SignOutcomes(),
        unreached: (u) => seen.push(u),
      });
      expect(answer).toMatchObject({ outcome: "refused", reason: "unavailable", reach: c.reach });
      expect(seen).toHaveLength(1);
      const u = seen[0] as Unreached;
      expect(u).toMatchObject({ host: null, errorClass: "other", failure: null, proxyStatus: null, ...c.fields });
      if (FIXED_TEXT.some((k) => c.error instanceof k)) {
        expect(u.errorMessageDigest).toBe(errorMessageDigest((c.error as Error).message));
        expect(u.errorMessageDigest).toMatch(/^[0-9a-f]{32}$/);
      } else {
        // a class whose text is not fixed by the product may quote a value: no digest
        expect(u.errorMessageDigest).toBeNull();
      }
      expect(JSON.stringify(u)).not.toContain(SECRET);
    });
  }

  it("keeps the transport errors as they were: host, class, no error name", () => {
    const t = unreachedOf(new TransportError("network", `down ${SECRET}`, HOST), 5);
    expect(t).toMatchObject({ host: HOST, errorClass: "TransportError", failure: "network", errorName: null });
    const p = unreachedOf(new ProxyRefusedError(HOST, 403, "EGRESS_HOST_REFUSED", undefined), 5);
    expect(p).toMatchObject({ errorClass: "ProxyRefusedError", proxyStatus: 403, errorName: null });
  });

  it("digests the same text to the same id and different text to a different one", () => {
    expect(errorMessageDigest("a")).toBe(errorMessageDigest("a"));
    expect(errorMessageDigest("a")).not.toBe(errorMessageDigest("b"));
  });
});
