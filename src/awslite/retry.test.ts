import { getEventListeners } from "node:events";
import { readdirSync, readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { classifyAwsError } from "../collectors/aws/errors.js";
import { EGRESS_REFUSAL_CODES, EGRESS_REFUSALS } from "../egress/refusals.js";
import {
  AwsError,
  type HttpRequest,
  type HttpResponse,
  headerObject,
  ProxyRefusedError,
  type Transport,
  TransportError,
} from "./http.js";
import { jsonClient } from "./json.js";
import { exchange, isThrottled, regionalEndpoint } from "./protocol.js";
import { queryClient } from "./query.js";
import { restJsonClient } from "./restjson.js";
import { isReadOperation, READ_ATTEMPTS } from "./retry.js";
import { s3Client } from "./s3.js";
import { opt, str, struct } from "./shape.js";
import { iamClient } from "./svc/iam.js";

// The one retry in awslite. A read that AWS throttled or could not serve is asked again within the caller's own
// deadline, signed afresh; a write goes out once whatever comes back, because a second send can repeat its effect and
// the deploy-window journal accounts for every request it signed.

const REGION = "eu-west-1";
const DATE = "Mon, 05 Oct 2026 12:00:00 GMT";
const OK = struct({ Name: opt(str()) });
const credentials = () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "s".repeat(40), sessionToken: "t" });

type Step = HttpResponse | Error | "hang";

const answer = (status: number, body = "{}", headers: Record<string, string> = {}): HttpResponse => ({
  status,
  headers: headerObject(["Date", DATE, ...Object.entries(headers).flat()]),
  body: Buffer.from(body),
});
const throttled = (headers: Record<string, string> = {}) =>
  answer(400, JSON.stringify({ __type: "ThrottlingException" }), headers);
const down = (headers: Record<string, string> = {}) => answer(503, "", headers);
const PROXIED = "svc.eu-west-1.amazonaws.com";
const passingProxyFailures = [
  new ProxyRefusedError(PROXIED, 503, "EGRESS_BUSY", undefined),
  ...[408, 502, 503, 504].map((status) => new ProxyRefusedError(PROXIED, status, undefined, undefined)),
  ...["ECONNRESET", "ECONNREFUSED", "ETIMEDOUT", "EPIPE", "EAI_AGAIN"].map(
    (cause) => new ProxyRefusedError(PROXIED, undefined, undefined, cause),
  ),
];
const noConnection = () => new TransportError("deadline", "no connection in time", PROXIED, true);
const queryThrottled = () =>
  answer(400, "<ErrorResponse><Error><Code>Throttling</Code></Error><RequestId>r</RequestId></ErrorResponse>");

// Answers in order, the last one for good, and keeps what was sent and when.
function script(steps: readonly Step[]) {
  const sent: (HttpRequest & { at: number })[] = [];
  const transport: Transport = (req) => {
    const step = steps[Math.min(sent.length, steps.length - 1)] as Step;
    sent.push({ ...req, at: performance.now() });
    if (step === "hang")
      return new Promise((_, reject) =>
        setTimeout(() => reject(new TransportError("deadline", "no answer in time")), req.deadlineMs),
      );
    return step instanceof Error ? Promise.reject(step) : Promise.resolve(step);
  };
  return { sent, transport };
}

const options = (transport: Transport, deadlineMs?: number) => ({
  endpoint: regionalEndpoint("svc", REGION),
  credentials,
  transport,
  ...(deadlineMs === undefined ? {} : { deadlineMs }),
});
const json = (transport: Transport, deadlineMs?: number) =>
  jsonClient({ ...options(transport, deadlineMs), version: "1.1", targetPrefix: "Svc" });

// Runs a call to its end on the fake clock.
async function settle<T>(call: Promise<T>): Promise<{ value: T } | { error: unknown }> {
  const done = call.then(
    (value) => ({ value }),
    (error: unknown) => ({ error }),
  );
  await vi.runAllTimersAsync();
  return done;
}

beforeEach(() => {
  vi.useFakeTimers({
    now: Date.parse("2026-10-05T12:00:00Z"),
    toFake: ["Date", "performance", "setTimeout", "clearTimeout"],
  });
  vi.spyOn(Math, "random").mockReturnValue(0.5);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("a read is asked again when its failure is a passing one", () => {
  it.each<[string, Step]>([
    ["a 503", down()],
    ["a 500", answer(500)],
    ["a throttling code at 400", throttled()],
    ["a 429", answer(429)],
    ["a lost connection", new TransportError("network", "socket hang up")],
  ])("answers after %s", async (_, first) => {
    const { sent, transport } = script([first, first, answer(200, '{"Name":"n"}')]);
    const r = await settle(json(transport).call("DescribeThing", {}, OK));
    expect(r).toMatchObject({ value: { value: { Name: "n" } } });
    expect(sent).toHaveLength(3);
  });

  it.each(passingProxyFailures.map((e) => [e.refusal ?? e.proxyStatus ?? e.cause_, e] as const))(
    "answers after a passing proxy failure: %s",
    async (_, failure) => {
      const { sent, transport } = script([failure, failure, answer(200, '{"Name":"n"}')]);
      const r = await settle(json(transport).call("DescribeThing", {}, OK));
      expect(r).toMatchObject({ value: { value: { Name: "n" } } });
      expect(sent).toHaveLength(3);
    },
  );

  it("reports the proxy when it never recovers, after four attempts", async () => {
    const { sent, transport } = script([passingProxyFailures[0] as ProxyRefusedError]);
    const r = await settle(json(transport).call("DescribeThing", {}, OK));
    expect(r).toMatchObject({ error: { name: "ProxyRefusedError", refusal: "EGRESS_BUSY" } });
    expect(sent).toHaveLength(READ_ATTEMPTS);
  });

  it("agrees with the collectors on which of the egress proxy's refusals pass", async () => {
    for (const refusal of EGRESS_REFUSAL_CODES) {
      const status = EGRESS_REFUSALS[refusal];
      const { sent, transport } = script([new ProxyRefusedError(PROXIED, status, refusal, undefined), answer(200)]);
      await settle(json(transport).call("GetThing", {}, OK));
      const { retryable } = classifyAwsError({ name: "ProxyDenied", status, refusal });
      expect(sent, refusal).toHaveLength(retryable ? 2 : 1);
    }
  });

  it("reads the error code of every protocol: query, REST-JSON and S3", async () => {
    const query = script([queryThrottled(), answer(200, "<GetThingResponse><GetThingResult/></GetThingResponse>")]);
    const q = queryClient({ ...options(query.transport), version: "2010-05-08", flavor: "query" });
    expect(await settle(q.call("GetThing", {}, struct({})))).toHaveProperty("value");
    expect(query.sent).toHaveLength(2);

    const rest = script([
      answer(400, "{}", { "x-amzn-errortype": "TooManyRequestsException" }),
      answer(200, '{"Name":"n"}'),
    ]);
    const r = restJsonClient(options(rest.transport));
    expect(await settle(r.call("GetThing", { method: "GET", path: "/things" }, OK))).toHaveProperty("value");
    expect(rest.sent).toHaveLength(2);

    const slow = answer(503, "<Error><Code>SlowDown</Code></Error>");
    const s3 = script([slow, slow, answer(200, "body")]);
    const got = await settle(
      s3Client({ region: REGION, credentials, transport: s3.transport }).getObject("wardensec-state-x", "a/b"),
    );
    expect(got).toMatchObject({ value: { body: Buffer.from("body") } });
    expect(s3.sent).toHaveLength(3);
  });

  it("stops at four attempts and hands back AWS's own last answer, still typed as a throttle", async () => {
    const { sent, transport } = script([throttled()]);
    const r = await settle(json(transport).call("ListThings", {}, OK));
    expect(sent).toHaveLength(READ_ATTEMPTS);
    expect(READ_ATTEMPTS).toBe(4);
    expect("error" in r && isThrottled(r.error)).toBe(true);
  });

  it("leaves the repeats to a caller that makes its own", async () => {
    const { sent, transport } = script([throttled()]);
    const client = jsonClient({ ...options(transport), version: "1.1", targetPrefix: "Svc", retryReads: false });
    const r = await settle(client.call("ListThings", {}, OK));
    expect(sent).toHaveLength(1);
    expect("error" in r && isThrottled(r.error)).toBe(true);
    // A service client passes the choice on.
    const service = script([queryThrottled()]);
    const iam = iamClient({ region: REGION, credentials, transport: service.transport, retryReads: false });
    expect(await settle(iam.getRole("Wardensec-Deploy"))).toHaveProperty("error");
    expect(service.sent).toHaveLength(1);
  });

  it("waits full jitter, doubling the most it may wait", async () => {
    const { sent, transport } = script([down()]);
    await settle(json(transport).call("ListThings", {}, OK));
    const gaps = sent.slice(1).map((s, i) => Math.round(s.at - (sent[i]?.at ?? 0)));
    expect(gaps).toEqual([100, 200, 400]);
    vi.mocked(Math.random).mockReturnValue(0);
    const none = script([down()]);
    await settle(json(none.transport).call("ListThings", {}, OK));
    expect(Math.round((none.sent.at(-1)?.at ?? 0) - (none.sent[0]?.at ?? 0))).toBe(0);
  });

  it("signs every attempt again, with the credentials and the time of that attempt", async () => {
    const { sent, transport } = script([down({ "retry-after": "2" }), answer(200)]);
    let n = 0;
    const rotating = () => ({ ...credentials(), sessionToken: `token-${++n}` });
    const client = jsonClient({
      ...options(transport),
      credentials: rotating,
      version: "1.1",
      targetPrefix: "Svc",
    });
    await settle(client.call("GetThing", {}, OK));
    expect(sent.map((s) => s.headers["x-amz-security-token"])).toEqual(["token-1", "token-2"]);
    expect(sent.map((s) => s.headers["x-amz-date"])).toEqual(["20261005T120000Z", "20261005T120002Z"]);
    expect(sent[0]?.headers.authorization).not.toBe(sent[1]?.headers.authorization);
    expect(sent[0]?.body).toEqual(sent[1]?.body);
  });

  it.each([
    ["answered", answer(400, JSON.stringify({ __type: "ValidationException" }))],
    ["denied", answer(403, JSON.stringify({ __type: "AccessDeniedException" }))],
    ["missing", answer(404)],
    ["an expired session", answer(403, JSON.stringify({ __type: "ExpiredTokenException" }))],
    ["a refused proxy tunnel", new ProxyRefusedError(PROXIED, 403, "not_allowed", undefined)],
    ["a proxy that wants credentials", new ProxyRefusedError(PROXIED, 407, undefined, undefined)],
    ["a proxy that does not speak HTTP", new ProxyRefusedError(PROXIED, undefined, undefined, "BAD_REPLY")],
    ["a proxy certificate not trusted", new ProxyRefusedError(PROXIED, undefined, undefined, "CERT_HAS_EXPIRED")],
    ["an answer past the size cap", new TransportError("too_large", "too large")],
  ] as const)("does not ask again when the failure is final: %s", async (_, first) => {
    const { sent, transport } = script([first, answer(200)]);
    expect(await settle(json(transport).call("GetThing", {}, OK))).toHaveProperty("error");
    expect(sent).toHaveLength(1);
  });
});

describe("a read stays inside the deadline its caller gave", () => {
  it("never waits less than Retry-After, in seconds or as a date", async () => {
    for (const value of ["3", "Mon, 05 Oct 2026 12:00:03 GMT"]) {
      const { sent, transport } = script([down({ "retry-after": value }), answer(200)]);
      expect(await settle(json(transport).call("GetThing", {}, OK))).toHaveProperty("value");
      expect(Math.round((sent[1]?.at ?? 0) - (sent[0]?.at ?? 0))).toBe(3_100);
    }
  });

  it("answers at once when AWS asks for a wait past the deadline, and does not ask sooner", async () => {
    const { sent, transport } = script([throttled({ "retry-after": "30" }), answer(200)]);
    const before = Date.now();
    const r = await settle(json(transport, 10_000).call("GetThing", {}, OK));
    expect("error" in r && isThrottled(r.error)).toBe(true);
    expect(sent).toHaveLength(1);
    expect(Date.now() - before).toBe(0);
  });

  it("gives each attempt only the time that is left", async () => {
    const { sent, transport } = script([down({ "retry-after": "1" })]);
    const before = Date.now();
    await settle(json(transport, 2_500).call("GetThing", {}, OK));
    // 2,500 at first, 1,400 after a wait of 1,100, 200 after one of 1,200; the next wait would pass the deadline.
    expect(sent.map((s) => s.deadlineMs)).toEqual([2_500, 1_400, 200]);
    expect(Date.now() - before).toBe(2_300);
  });

  it("reports the throttle AWS answered when a later attempt runs out of time", async () => {
    const { sent, transport } = script([throttled(), "hang"]);
    const before = Date.now();
    const r = await settle(json(transport, 1_000).call("GetThing", {}, OK));
    expect("error" in r && isThrottled(r.error)).toBe(true);
    expect(sent).toHaveLength(2);
    expect(Date.now() - before).toBe(1_000);
  });

  it("reports the deadline when no attempt was ever answered", async () => {
    const { sent, transport } = script(["hang"]);
    const r = await settle(json(transport, 1_000).call("GetThing", {}, OK));
    expect(r).toMatchObject({ error: { failure: "deadline" } });
    expect(sent).toHaveLength(1);
  });

  it("asks again when no connection opened, with the time that is left", async () => {
    const sent: HttpRequest[] = [];
    const transport: Transport = async (req) => {
      sent.push(req);
      if (sent.length > 1) return answer(200, '{"Name":"n"}');
      await new Promise((resolve) => setTimeout(resolve, req.connectDeadlineMs));
      throw noConnection();
    };
    const r = await settle(json(transport).call("GetThing", {}, OK));
    expect(r).toMatchObject({ value: { value: { Name: "n" } } });
    expect(sent.map((s) => [s.deadlineMs, s.connectDeadlineMs])).toEqual([
      [10_000, 3_000],
      [6_900, 3_000],
    ]);
  });

  it("reports the throttle AWS answered when no later connection opened", async () => {
    const { transport } = script([throttled(), noConnection()]);
    const r = await settle(json(transport).call("GetThing", {}, OK));
    expect("error" in r && isThrottled(r.error)).toBe(true);
  });

  it("gives a service client's reads a connect deadline by default, and leaves its writes and lone reads alone", async () => {
    const xml = script([answer(400, "<ErrorResponse><Error><Code>ValidationError</Code></Error></ErrorResponse>")]);
    const service = { region: REGION, credentials, transport: xml.transport };
    await settle(iamClient(service).getRole("Wardensec-Deploy"));
    await settle(iamClient({ ...service, deadlineMs: 2_000 }).getRole("Wardensec-Deploy"));
    await settle(iamClient({ ...service, retryReads: false }).getRole("Wardensec-Deploy"));
    await settle(iamClient(service).untagRole("Wardensec-Deploy", ["k"]));
    await settle(s3Client(service).getObject("wardensec-state-x", "a/b"));
    await settle(s3Client(service).putObjectIfAbsent("wardensec-state-x", "j", Buffer.from("{}")));
    expect(xml.sent.map((s) => s.connectDeadlineMs)).toEqual([3_000, 2_000, undefined, undefined, 3_000, undefined]);
  });

  it("holds the connect deadline to the time that is left", async () => {
    const { sent, transport } = script([down({ "retry-after": "1" }), answer(200)]);
    const client = jsonClient({
      ...options(transport, 1_500),
      connectDeadlineMs: 1_000,
      version: "1.1",
      targetPrefix: "Svc",
    });
    await settle(client.call("GetThing", {}, OK));
    expect(sent.map((s) => [s.deadlineMs, s.connectDeadlineMs])).toEqual([
      [1_500, 1_000],
      [400, 400],
    ]);
  });
});

describe("a read its caller stops", () => {
  const ask = (transport: Transport, signal: AbortSignal) =>
    exchange(options(transport), { method: "GET", path: "/", readErrorCode: () => null }, { signal });
  const reason = new Error("the other listing failed");

  it("ends its wait at once, asks nothing more and leaves no timer or listener", async () => {
    const { sent, transport } = script([down()]);
    const stop = new AbortController();
    const outcome = expect(ask(transport, stop.signal)).rejects.toBe(reason);
    await vi.advanceTimersByTimeAsync(50);
    expect([vi.getTimerCount(), getEventListeners(stop.signal, "abort").length]).toEqual([1, 1]);
    stop.abort(reason);
    await outcome;
    expect([vi.getTimerCount(), getEventListeners(stop.signal, "abort").length]).toEqual([0, 0]);
    await vi.runAllTimersAsync();
    expect(sent).toHaveLength(1);
  });

  it.each([
    ["answered", down()],
    ["lost", new TransportError("network", "stopped")],
  ] as const)("does not wait after an attempt that was stopped under way and %s", async (_, step) => {
    const stop = new AbortController();
    const { sent, transport } = script([step]);
    const stopping: Transport = (req) => {
      expect(req.signal).toBe(stop.signal);
      stop.abort(reason);
      return transport(req);
    };
    await expect(ask(stopping, stop.signal)).rejects.toBe(reason);
    expect(vi.getTimerCount()).toBe(0);
    expect(sent).toHaveLength(1);
  });

  it("is never sent when it was stopped before", async () => {
    const { sent, transport } = script([answer(200)]);
    await expect(ask(transport, AbortSignal.abort(reason))).rejects.toBe(reason);
    expect(sent).toHaveLength(0);
  });

  it("keeps its usual waits, and no listener, when nobody stops it", async () => {
    const { sent, transport } = script([down(), down(), answer(200)]);
    const { signal } = new AbortController();
    expect(await settle(ask(transport, signal))).toMatchObject({ value: { status: 200 } });
    expect(sent.slice(1).map((s, i) => Math.round(s.at - (sent[i]?.at ?? 0)))).toEqual([100, 200]);
    expect(getEventListeners(signal, "abort")).toHaveLength(0);
  });
});

describe("a write is sent once, whatever comes back", () => {
  const failures: readonly Step[] = [
    down(),
    throttled(),
    answer(429),
    new TransportError("network", "reset"),
    noConnection(),
    ...passingProxyFailures,
  ];

  it.each([
    "PutThing",
    "CreateThing",
    "DeleteThing",
    "AttachRolePolicy",
    "TagResource",
    "UpdateThing",
    "ReceiveMessage",
  ])("%s over JSON", async (operation) => {
    for (const first of failures) {
      const { sent, transport } = script([first, answer(200)]);
      expect(await settle(json(transport).call(operation, {}, OK))).toHaveProperty("error");
      expect(sent).toHaveLength(1);
    }
  });

  it("a REST-JSON write, and a GET or a POST only half of which says it reads", async () => {
    for (const [operation, method] of [
      ["CreateThing", "POST"],
      ["DeleteThing", "DELETE"],
      ["PutThing", "PUT"],
      ["GetThing", "POST"],
      ["StartThing", "GET"],
    ] as const) {
      const { sent, transport } = script([down(), answer(200)]);
      const r = await settle(restJsonClient(options(transport)).call(operation, { method, path: "/things" }, OK));
      expect(r).toHaveProperty("error");
      expect(sent, `${method} ${operation}`).toHaveLength(1);
    }
  });

  it("the deploy window's journal writes: both conditional S3 puts", async () => {
    for (const first of [
      answer(503, "<Error><Code>SlowDown</Code></Error>"),
      new TransportError("network", "reset"),
      noConnection(),
      ...passingProxyFailures,
    ]) {
      const put = script([first, answer(200)]);
      const s3 = s3Client({ region: REGION, credentials, transport: put.transport });
      expect(await settle(s3.putObjectIfAbsent("wardensec-state-x", "j", Buffer.from("{}")))).toHaveProperty("error");
      expect(put.sent).toHaveLength(1);
      expect(await settle(s3.putObjectIfMatch("wardensec-state-x", "j", Buffer.from("{}"), '"e"'))).toBeDefined();
      expect(put.sent.map((s) => s.method)).toEqual(["PUT", "PUT"]);
    }
  });

  it("the deploy window's IAM writes: attach, detach, tag and untag", async () => {
    const { sent, transport } = script([queryThrottled()]);
    const iam = iamClient({ region: "us-east-1", credentials, transport });
    const arn = "arn:aws:iam::111122223333:policy/Wardensec-Deploy-1";
    const writes = [
      () => iam.attachRolePolicy("Wardensec-Deploy", arn),
      () => iam.detachRolePolicy("Wardensec-Deploy", arn),
      () => iam.tagRole("Wardensec-Deploy", [{ key: "wardensec:window:idle", value: "1" }]),
      () => iam.untagRole("Wardensec-Deploy", ["wardensec:window:idle"]),
    ];
    for (const [i, write] of writes.entries()) {
      const r = await settle(write());
      expect("error" in r && r.error instanceof AwsError && r.error.kind).toBe("throttled");
      expect(sent).toHaveLength(i + 1);
    }
  });

  it("a request handed to exchange with no word that it reads", async () => {
    const { sent, transport } = script([down(), answer(200)]);
    const r = await settle(exchange(options(transport), { method: "GET", path: "/" }, {}));
    expect(r).toMatchObject({ value: { status: 503 } });
    expect(sent).toHaveLength(1);
  });
});

describe("which operations read", () => {
  it("knows AWS's read names, and takes any other name for a write", () => {
    for (const op of ["GetRole", "ListStacks", "DescribeStacks", "LookupEvents", "FilterLogEvents", "BatchGetImage"])
      expect(isReadOperation(op), op).toBe(true);
    for (const op of ["AssumeRole", "ReceiveMessage", "Decrypt", "Sign", "Listen", "Getaway", "getRole", "StartQuery"])
      expect(isReadOperation(op), op).toBe(false);
  });

  // Every operation this client sends, by the name it sends: none that is asked again names a change.
  it("asks no operation of any service client again that changes something", () => {
    const dir = new URL("./svc/", import.meta.url);
    const names = new Set(
      readdirSync(dir)
        .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
        .flatMap((f) => [...readFileSync(new URL(f, dir), "utf8").matchAll(/"([A-Z][a-z]+[A-Z][A-Za-z0-9]+)"/g)])
        .map((m) => m[1] as string),
    );
    const writes = [...names].filter((n) =>
      /^(?:Put|Create|Delete|Update|Attach|Detach|Tag|Untag|Set|Add|Remove|Modify|Start|Stop|Enable|Disable|Send|Publish|Cancel|Execute|Terminate|Revoke|Authorize)[A-Z]/.test(
        n,
      ),
    );
    expect(writes.length).toBeGreaterThan(40);
    expect(writes.filter(isReadOperation)).toEqual([]);
    expect([...names].filter(isReadOperation).length).toBeGreaterThan(60);
  });
});
