import { Readable } from "node:stream";
import { IAMClient } from "@aws-sdk/client-iam";
import { S3ControlClient } from "@aws-sdk/client-s3-control";
import { PublishCommand } from "@aws-sdk/client-sns";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { HttpResponse } from "@smithy/core/protocols";
import { describe, expect, it, vi } from "vitest";
import { RUN_ID } from "../model/__fixtures__/samples.js";
import { createRequestHandler } from "../net/http.js";
import {
  attemptCounterMiddleware,
  CLIENT_ROUTES,
  ClientFactory,
  callBudgetMiddleware,
  classifyError,
  GLOBAL_SERVICES,
  isCredentialsMissing,
  proxiedHomeHost,
  RETRY,
  runUserAgent,
  SERVICE_NAMES,
  tokenOf,
  userAgentPrefixMiddleware,
} from "./clients.js";
import { BudgetExhaustedError, RateLimits } from "./ratelimit.js";

const ACCOUNT = "123456789012";
const OTHER = "210987654321";

const resolved = <T>(v: T | (() => Promise<T>)): Promise<T> =>
  typeof v === "function" ? (v as () => Promise<T>)() : Promise.resolve(v);

function factory(limits?: RateLimits): ClientFactory {
  return new ClientFactory({ runId: RUN_ID, requestHandler: createRequestHandler({}), limits, version: "9.9.9" });
}

describe("ClientFactory", () => {
  it("builds clients with the retry policy, the shared handler and per-scope caching", async () => {
    const f = factory();
    const sts = f.client("sts", { account: ACCOUNT, region: "eu-west-1" });
    expect(sts).toBeInstanceOf(STSClient);
    expect(await sts.config.region()).toBe("eu-west-1");
    expect(await sts.config.maxAttempts()).toBe(RETRY.maxAttempts);
    expect(await resolved(sts.config.retryMode)).toBe("adaptive");
    expect(sts.config.requestHandler).toBe(f.requestHandler);
    expect(f.client("sts", { account: ACCOUNT, region: "eu-west-1" })).toBe(sts);
    expect(f.client("sts", { account: OTHER, region: "eu-west-1" })).not.toBe(sts);
    expect(f.client("sts", { account: ACCOUNT, region: "us-west-2" })).not.toBe(sts);
    expect(f.userAgent).toBe(`wardensec/9.9.9 run/${RUN_ID}`);
    expect(runUserAgent(RUN_ID, "1.2.3")).toBe(`wardensec/1.2.3 run/${RUN_ID}`);
    f.destroy();
  });

  it("does not replay a case publish when SNS accepts the request and the acknowledgement is lost", async () => {
    const handler = createRequestHandler({});
    const accepted: string[] = [];
    vi.spyOn(handler, "handle").mockImplementation((request) => {
      accepted.push(request.hostname);
      if (accepted.length <= 2)
        return Promise.reject(Object.assign(new Error("accepted before socket reset"), { code: "ECONNRESET" }));
      return Promise.resolve({
        response: new HttpResponse({
          statusCode: 200,
          headers: { "content-type": "text/xml" },
          body: Readable.from([
            "<PublishResponse><PublishResult><MessageId>receipt</MessageId></PublishResult></PublishResponse>",
          ]),
        }),
      });
    });
    const f = new ClientFactory({ runId: RUN_ID, requestHandler: handler });
    const scope = {
      account: ACCOUNT,
      region: "us-east-1",
      credentials: async () => ({ accessKeyId: "fixture", secretAccessKey: "fixture" }),
    } as const;
    const publish = () =>
      new PublishCommand({
        TopicArn: `arn:aws:sns:us-east-1:${ACCOUNT}:notice`,
        Message: "fixture notice",
      });
    const caseClient = f.client("sns", scope, { singleAttempt: true });
    try {
      await expect(caseClient.send(publish())).rejects.toMatchObject({
        code: "ECONNRESET",
        $metadata: { attempts: 1 },
      });
      expect(accepted).toHaveLength(1);
      expect(f.client("sns", scope)).not.toBe(caseClient);
      await expect(f.client("sns", scope).send(publish())).resolves.toMatchObject({
        MessageId: "receipt",
        $metadata: { attempts: 2 },
      });
      expect(accepted).toHaveLength(3);
      expect(await f.client("s3", scope).config.maxAttempts()).toBe(RETRY.maxAttempts);
    } finally {
      f.destroy();
    }
  });

  it("pins global services to the global region and knows every packaged service", async () => {
    const f = factory();
    const iam = f.client("iam", { account: ACCOUNT, region: "eu-west-1" });
    expect(iam).toBeInstanceOf(IAMClient);
    expect(await iam.config.region()).toBe("us-east-1");
    expect(f.client("iam", { account: ACCOUNT, region: "ap-south-1" })).toBe(iam);
    expect(await f.client("organizations", { account: ACCOUNT, region: "eu-west-1" }).config.region()).toBe(
      "us-east-1",
    );
    expect(await f.client("account", { account: ACCOUNT, region: "eu-west-1" }).config.region()).toBe("us-east-1");
    expect(ClientFactory.regionFor("ec2", "eu-west-1")).toBe("eu-west-1");
    expect([...GLOBAL_SERVICES].sort()).toEqual(["account", "iam", "organizations"]);
    // 19, and the vulnerability collectors' eleven.
    expect(SERVICE_NAMES).toHaveLength(30);
    for (const s of SERVICE_NAMES) expect(f.client(s, { account: ACCOUNT, region: "us-east-1" })).toBeDefined();
    f.destroy();
  });

  it("routes every client and dials S3 Control at the account-prefixed host the proxy's home line admits", async () => {
    expect(Object.keys(CLIENT_ROUTES).sort()).toEqual([...SERVICE_NAMES].sort());
    expect(CLIENT_ROUTES.s3control).toEqual({ via: "proxied-home", service: "s3-control" });
    expect(CLIENT_ROUTES.s3).toEqual({ via: "s3-gateway" });
    for (const g of GLOBAL_SERVICES) expect(CLIENT_ROUTES[g]).toEqual({ via: "global" });
    const host = proxiedHomeHost("s3-control", "us-west-1", ACCOUNT);
    expect(host).toBe(`${ACCOUNT}.s3-control.us-west-1.amazonaws.com`);
    const f = factory();
    const c = f.client("s3control", { account: ACCOUNT, region: "us-west-1" });
    expect(c).toBeInstanceOf(S3ControlClient);
    expect(await c.config.region()).toBe("us-west-1");
    // The SDK hoists AccountId into the host: the exact host config and the egress list name for the account.
    const withAccount = await c.config.endpointProvider({
      Region: "us-west-1",
      AccountId: ACCOUNT,
      RequiresAccountId: true,
      UseFIPS: false,
      UseDualStack: false,
    });
    expect(withAccount.url.hostname).toBe(host);
    // Another account dials another host: one entry each, never a suffix.
    expect(proxiedHomeHost("s3-control", "us-west-1", "999999999999")).not.toBe(host);
    f.destroy();
  });

  it("plugs the budget, attempt and user-agent middleware into every stack in the right places", () => {
    const f = factory();
    const names = f.client("ec2", { account: ACCOUNT, region: "us-east-1" }).middlewareStack.identify();
    const at = (n: string) => names.findIndex((x) => x.startsWith(`${n} - `));
    expect(at("wardenCallBudget")).toBeGreaterThanOrEqual(0);
    expect(names[at("wardenCallBudget")]).toContain("initialize");
    expect(at("wardenUserAgentPrefix")).toBeGreaterThan(at("getUserAgentMiddleware"));
    expect(at("wardenAttemptCounter")).toBeGreaterThan(at("retryMiddleware"));
    f.destroy();
  });

  it("accepts a bootstrap scope without an account for the hub's first STS call", () => {
    const f = factory();
    const boot = f.client("sts", { region: "us-east-1" });
    expect(f.client("sts", { region: "us-east-1" })).toBe(boot);
    expect(f.counter("hub")).toEqual({ calls: 0, attempts: 0 });
    f.destroy();
  });
});

describe("middleware", () => {
  const next = <A>(args: A) => Promise.resolve(args);

  it("prefixes the SDK user agent with wardensec/<ver> run/<id> and leaves non-HTTP args alone", async () => {
    const mw = userAgentPrefixMiddleware("wardensec/1.0.0 run/X");
    const request = { hostname: "sts.us-east-1.amazonaws.com", headers: { "user-agent": "aws-sdk-js/3.0 os/linux" } };
    await mw(next)({ request });
    expect(request.headers["user-agent"]).toBe("wardensec/1.0.0 run/X aws-sdk-js/3.0 os/linux");
    const bare = { hostname: "x", headers: {} as Record<string, string> };
    await mw(next)({ request: bare });
    expect(bare.headers["user-agent"]).toBe("wardensec/1.0.0 run/X");
    const untouched = { input: {} };
    expect(await mw(next)(untouched)).toBe(untouched);
  });

  it("counts calls, spends the budget before the retry loop and refuses past the cap", async () => {
    const counter = { calls: 0, attempts: 0 };
    const limits = new RateLimits({ api_calls_per_account: 2, region_concurrency: 1 });
    const budget = limits.budget(ACCOUNT);
    const mw = callBudgetMiddleware(counter, ACCOUNT, () => budget.take());
    await mw(next)({});
    await mw(next)({});
    expect(counter.calls).toBe(2);
    await expect(mw(next)({})).rejects.toBeInstanceOf(BudgetExhaustedError);
    expect(counter.calls).toBe(2);
    // The call that ends a query still being billed goes out with the budget spent.
    for (const commandName of ["StopQueryCommand", "StopQueryExecutionCommand"]) await mw(next, { commandName })({});
    await expect(mw(next, { commandName: "GetQueryResultsCommand" })({})).rejects.toBeInstanceOf(BudgetExhaustedError);
    expect(counter.calls).toBe(4);
    const attempts = attemptCounterMiddleware(counter);
    await attempts(next)({});
    await attempts(next)({});
    expect(counter.attempts).toBe(2);
  });

  it("wires the account budget from RateLimits into the client", () => {
    const limits = new RateLimits({ api_calls_per_account: 1, region_concurrency: 1 });
    const f = factory(limits);
    f.client("ec2", { account: ACCOUNT, region: "us-east-1" });
    expect(limits.budget(ACCOUNT).remaining).toBe(1);
    f.destroy();
  });
});

describe("classifyError", () => {
  const sdkError = (name: string, status?: number, fault: "client" | "server" = "client") =>
    Object.assign(new Error(name), { name, $fault: fault, $metadata: { httpStatusCode: status } });

  it.each([
    ["AccessDeniedException", 403, "AccessDenied"],
    ["UnauthorizedOperation", 403, "AccessDenied"],
    ["SomethingElse", 403, "AccessDenied"],
    ["ExpiredTokenException", 400, "AccessDenied"],
    ["Throttling", 400, "Throttled"],
    ["TooManyRequestsException", 429, "Throttled"],
    ["Whatever", 429, "Throttled"],
    ["RequestTimeout", 408, "Timeout"],
    ["InternalError", 500, "Timeout"],
    ["ValidationException", 400, "AccessDenied"],
  ])("%s (%s) -> %s", (name, status, reason) => {
    const c = classifyError(sdkError(name, status, status >= 500 ? "server" : "client"));
    expect(c.reason).toBe(reason);
    expect(c.code).toBe(name);
    expect(c.status).toBe(status);
  });

  it("classifies a refused egress tunnel as a network fault, never as an AWS denial", () => {
    // squid answers a blocked CONNECT with 403. Reading that as AccessDenied would blame the estate's IAM for
    // our own allowlist; the code stays exact so the receipt names the real cause.
    for (const name of ["ProxyDenied", "TunnelFailed"]) {
      const c = classifyError(Object.assign(new Error("CONNECT refused"), { name, status: 403 }));
      expect(c).toMatchObject({ code: name, reason: "Timeout", fault: "network" });
      expect(c.status).toBeUndefined();
    }
  });

  it("classifies transport errors, budgets, retryable throttles and unknowns", () => {
    expect(classifyError(Object.assign(new Error("x"), { code: "ECONNRESET" })).reason).toBe("Timeout");
    expect(classifyError(Object.assign(new Error("x"), { name: "TimeoutError" })).reason).toBe("Timeout");
    expect(classifyError(new BudgetExhaustedError(ACCOUNT, 5))).toMatchObject({
      reason: "BudgetExhausted",
      fault: "budget",
    });
    expect(classifyError(Object.assign(new Error("x"), { name: "Odd", $retryable: { throttling: true } })).reason).toBe(
      "Throttled",
    );
    const unknown = classifyError(new Error("plain"));
    expect(unknown.reason).toBeNull();
    expect(unknown.code).toBe("Error");
    expect(classifyError("string").code).toBe("UnknownError");
    expect(classifyError(null).reason).toBeNull();
    expect(classifyError(Object.assign(new Error("x"), { Code: "AccessDenied" })).reason).toBe("AccessDenied");
  });

  it("sanitises codes into tokens and recognizes the missing-credentials error", () => {
    expect(tokenOf("weird code with spaces!")).toBe("weird_code_with_spaces_");
    expect(tokenOf("")).toBe("UnknownError");
    expect(tokenOf("a".repeat(200))).toHaveLength(128);
    expect(isCredentialsMissing(Object.assign(new Error("no creds"), { name: "CredentialsProviderError" }))).toBe(true);
    expect(isCredentialsMissing(new Error("x"))).toBe(false);
    expect(isCredentialsMissing(undefined)).toBe(false);
  });
});

describe("ClientFactory credentials (the real SDK, offline)", () => {
  it("hands every client its own copy of what the scope's provider answers, so a frozen or shared one is never tagged", async () => {
    const handler = createRequestHandler({});
    const signed: string[] = [];
    vi.spyOn(handler, "handle").mockImplementation((request) => {
      signed.push(String(request.headers.authorization ?? ""));
      return Promise.resolve({
        response: new HttpResponse({
          statusCode: 200,
          headers: { "content-type": "text/xml" },
          body: Readable.from([
            `<GetCallerIdentityResponse><GetCallerIdentityResult><Arn>arn:aws:iam::${ACCOUNT}:role/fixture</Arn><UserId>AROAFIXTURE</UserId><Account>${ACCOUNT}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`,
          ]),
        }),
      });
    });
    const f = new ClientFactory({ runId: RUN_ID, requestHandler: handler });
    // One frozen object behind the provider, as a run that keeps its session immutable would hold it.
    const shared = Object.freeze({ accessKeyId: "ASIAEXAMPLEFROZEN", secretAccessKey: "fixture", sessionToken: "t" });
    const scope = { account: ACCOUNT, region: "us-east-1", credentials: async () => shared } as const;
    for (const region of ["us-east-1", "eu-west-1"] as const) {
      await expect(f.client("sts", { ...scope, region }).send(new GetCallerIdentityCommand({}))).resolves.toMatchObject(
        { Account: ACCOUNT },
      );
    }
    expect(signed).toHaveLength(2);
    for (const s of signed) expect(s).toContain("Credential=ASIAEXAMPLEFROZEN/");
    expect(Object.keys(shared).sort()).toEqual(["accessKeyId", "secretAccessKey", "sessionToken"]);
    f.destroy();
  });
});
