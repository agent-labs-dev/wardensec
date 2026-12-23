import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { describe, expect, it } from "vitest";
import { FoldClock, foldTime } from "../authority/time.js";
import { AWS_DATE_MIDDLEWARE, awsDateMiddleware, awsTimeClock, watchAwsTime } from "../collectors/aws/clock.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { MINIMAL_CONFIG_YAML } from "../model/__fixtures__/samples.js";
import { SELF_CODES } from "../rules/selfcodes/index.js";
import { CLOCK_SKEW_LIMIT_MS, type LocalClocks, TrustedClock } from "../time/trusted.js";
import { idleBaseline, testStages } from "./__fixtures__/stages.js";
import { authoritySignals } from "./authority.js";
import { runLifecycle } from "./lifecycle.js";
import { readRunTime, runClockSignals, runClockSkewMs } from "./self.js";

// A node whose clock is wrong, seen from the run: the SDK hides it, the run reads AWS time anyway, and the reading is
// skewed, which is what raises CLOCK_SKEW. The long-memory prune cap and trip expiry under the same clock join this file when their slices land.

const DAY_MS = 86_400_000;
const AWS_T = Date.parse("2026-09-08T06:00:00Z");
const CREDS = { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };

const CALLER_XML = new TextEncoder().encode(
  '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>' +
    "<Arn>arn:aws:iam::123456789012:role/example</Arn><UserId>AROAEXAMPLE:run</UserId>" +
    "<Account>123456789012</Account></GetCallerIdentityResult>" +
    "<ResponseMetadata><RequestId>00000000-0000-0000-0000-000000000000</RequestId></ResponseMetadata>" +
    "</GetCallerIdentityResponse>",
);

const DENIED_XML = new TextEncoder().encode(
  '<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type>' +
    "<Code>AccessDenied</Code><Message>denied</Message></Error>" +
    "<RequestId>00000000-0000-0000-0000-000000000000</RequestId></ErrorResponse>",
);

// One fake for the node: a wall clock someone may have set wrong, a monotonic clock, and waits that pass time.
class Node implements LocalClocks {
  monoMs = 50_000;
  constructor(public wallMs: number) {}
  wall(): number {
    return this.wallMs;
  }
  mono(): number {
    return this.monoMs;
  }
  // The node's own clock, as the run would read it without this module.
  now(): number {
    return this.wallMs;
  }
  sleep(ms: number): Promise<void> {
    this.wallMs += ms;
    this.monoMs += ms;
    return Promise.resolve();
  }
}

// AWS, answering every request with its own time in the `Date` header. Time at AWS passes with the node's waits.
function awsAnswering(node: Node, status = 200, at = () => AWS_T + (node.monoMs - 50_000)) {
  return {
    handle: async () => ({
      response: {
        statusCode: status,
        reason: status === 200 ? "OK" : "Forbidden",
        headers: { date: new Date(Math.floor(at() / 1000) * 1000).toUTCString(), "content-type": "text/xml" },
        body: status === 200 ? CALLER_XML : DENIED_XML,
      },
    }),
    updateHttpClientConfig: () => undefined,
    httpHandlerConfigs: () => ({}),
  };
}

function stsClient(node: Node, status = 200): STSClient {
  return new STSClient({
    region: "us-east-1",
    credentials: CREDS,
    maxAttempts: 1,
    requestHandler: awsAnswering(node, status),
  });
}

describe("a node clock 400 days ahead", () => {
  it("reads as skewed from the STS Date header, though the SDK quietly corrected itself", async () => {
    const node = new Node(AWS_T + 400 * DAY_MS);
    const trusted = new TrustedClock(node);
    const sts = stsClient(node);
    watchAwsTime(sts, trusted, "sts");

    const out = await sts.send(new GetCallerIdentityCommand({}));
    expect(out.Account).toBe("123456789012");

    // The SDK absorbed the difference between its own clock (the process's real one here) and the header into its
    // signing offset, and reported nothing. This is why the run reads the header itself.
    const sdkOffset = sts.config.systemClockOffset ?? 0;
    expect(Math.abs(sdkOffset - (AWS_T - Date.now()))).toBeLessThan(60_000);
    expect(Math.abs(sdkOffset)).toBeGreaterThan(0);

    const r = trusted.reading();
    expect(r.aws_ms).toBe(AWS_T);
    expect(r.skew_ms).toBe(400 * DAY_MS);
    expect(trusted.skewMs()).toBe(400 * DAY_MS);
    expect(r.skewed).toBe(true);
    expect(r.now).toEqual({ early: AWS_T, late: AWS_T + 400 * DAY_MS });
    sts.destroy();
  });

  it("raises CLOCK_SKEW from the run, once, under the fold's subject, and judges on AWS time", async () => {
    const node = new Node(AWS_T + 400 * DAY_MS);
    const fold = new FoldClock(node);
    const sts = stsClient(node);
    watchAwsTime(sts, fold, "sts");
    await sts.send(new GetCallerIdentityCommand({}));
    sts.destroy();

    const t = foldTime(fold);
    expect(t.skewed).toBe(true);
    expect(t.aws_answers).toBe(1);
    // The kernel's early reading is AWS time; the node's wall clock is only the late bound.
    expect(t.now.early).toBe(AWS_T);

    // An empty fold: the only signal a skewed clock adds is CLOCK_SKEW, and it is the declared high code.
    const empty = { alarms: [], decisions: [], freezes: [], refused: [] } as never;
    const report = { retention_short: [] } as never;
    const raised = authoritySignals(empty, report, t.skewed, null, "123456789012" as never, false);
    expect(raised).toEqual([{ code: "CLOCK_SKEW", account: "123456789012", subject: "authority-fold" }]);
    expect(SELF_CODES.CLOCK_SKEW.band).toEqual(["high", "high"]);
    expect(authoritySignals(empty, report, false, null, "123456789012" as never, false)).toEqual([]);
  });

  it("the run's clock is AWS time, moves with real time, and ignores the node's wall clock", async () => {
    const node = new Node(AWS_T + 400 * DAY_MS);
    const trusted = new TrustedClock(node);
    const sts = stsClient(node);
    watchAwsTime(sts, trusted, "sts");
    await sts.send(new GetCallerIdentityCommand({}));

    const clock = awsTimeClock(trusted, node);
    if (clock === null) throw new Error("an STS answer was read, so the clock exists");
    expect(clock.now()).toBe(AWS_T);

    // A fifteen-minute deadline set from it expires after fifteen minutes, not never.
    const deadline = clock.now() + 15 * 60_000;
    await clock.sleep(14 * 60_000);
    expect(clock.now()).toBeLessThan(deadline);
    await clock.sleep(60_000);
    expect(clock.now()).toBe(deadline);

    // Someone steps the node's clock mid-run. The run's clock does not move; the skew follows the node.
    node.wallMs -= 800 * DAY_MS;
    expect(clock.now()).toBe(deadline);
    expect(trusted.skewMs()).toBe(-400 * DAY_MS);
    sts.destroy();
  });

  it("never runs on node time: no STS answer means no AWS clock", () => {
    const node = new Node(AWS_T + 400 * DAY_MS);
    expect(awsTimeClock(new TrustedClock(node), node)).toBeNull();
  });

  it("an AWS refusal still carries AWS time", async () => {
    const node = new Node(AWS_T + 400 * DAY_MS);
    const trusted = new TrustedClock(node);
    const sts = stsClient(node, 403);
    watchAwsTime(sts, trusted, "sts");
    await expect(sts.send(new GetCallerIdentityCommand({}))).rejects.toMatchObject({ name: "AccessDenied" });
    expect(trusted.awsNow()).toBe(AWS_T);
    expect(trusted.reading().skewed).toBe(true);
    sts.destroy();
  });
});

describe("a node clock that is right", () => {
  it("raises nothing, within the 120-second bound", async () => {
    const node = new Node(AWS_T + CLOCK_SKEW_LIMIT_MS);
    const trusted = new TrustedClock(node);
    const sts = stsClient(node);
    watchAwsTime(sts, trusted, "sts");
    await sts.send(new GetCallerIdentityCommand({}));
    expect(trusted.skewMs()).toBe(CLOCK_SKEW_LIMIT_MS);
    expect(trusted.reading().skewed).toBe(false);
    sts.destroy();
  });
});

describe("the run clock never goes backwards", () => {
  it("holds when a later STS answer puts AWS time a second earlier", () => {
    const node = new Node(AWS_T);
    const trusted = new TrustedClock(node);
    trusted.observe("sts", new Date(AWS_T + 1_000).toUTCString(), trusted.sent());
    const clock = awsTimeClock(trusted, node);
    if (clock === null) throw new Error("an STS answer was read, so the clock exists");
    expect(clock.now()).toBe(AWS_T + 1_000);
    trusted.observe("sts", new Date(AWS_T).toUTCString(), trusted.sent());
    expect(trusted.awsNow()).toBe(AWS_T + 1_000);
    expect(clock.now()).toBe(AWS_T + 1_000);
    // The earlier answer is a looser lower bound, so the anchor keeps the closer one and time carries on from it.
    node.monoMs += 2_000;
    expect(clock.now()).toBe(AWS_T + 3_000);
  });
});

describe("the middleware", () => {
  it("is registered under one name, innermost in the deserialize step", () => {
    const added: { name: string; step: string; priority: string }[] = [];
    watchAwsTime(
      {
        middlewareStack: {
          add: (_m, o) => {
            added.push(o);
          },
        },
      },
      new TrustedClock(new Node(AWS_T)),
      "sts",
    );
    expect(added).toEqual([{ step: "deserialize", priority: "low", name: AWS_DATE_MIDDLEWARE }]);
  });

  it("passes the response through untouched and ignores a header that does not parse", async () => {
    const trusted = new TrustedClock(new Node(AWS_T));
    const response = { statusCode: 200, headers: { Date: "not a date" } };
    const out = { response, output: { a: 1 } };
    const handler = awsDateMiddleware(trusted, "sts")(async () => out);
    expect(await handler({})).toBe(out);
    expect(response.headers).toEqual({ Date: "not a date" });
    expect(trusted.awsNow()).toBeNull();
  });

  it("reads the monotonic clock before it sends, so an answer held in transit widens the bounds", async () => {
    const node = new Node(AWS_T);
    const trusted = new TrustedClock(node);
    const hold = 50 * 60_000;
    // AWS answers at once with its time; the answer is then held 50 minutes on the way back while someone sets the
    // node's wall clock back by the same amount.
    const response = { statusCode: 200, headers: { date: new Date(AWS_T).toUTCString() } };
    const handler = awsDateMiddleware(
      trusted,
      "sts",
    )(() => {
      node.monoMs += hold;
      return Promise.resolve({ response });
    });
    await handler({});
    const r = trusted.reading();
    expect(r.now.late).toBeGreaterThanOrEqual(AWS_T + hold);
    expect(r.skewed).toBe(true);
    expect(r.aws_ms).toBeNull();
    expect(r.slow_readings).toBe(1);
  });

  it("matches the header name without case", async () => {
    const trusted = new TrustedClock(new Node(AWS_T));
    const response = { statusCode: 200, headers: { DATE: new Date(AWS_T).toUTCString() } };
    await awsDateMiddleware(trusted, "sts")(async () => ({ response }))({});
    expect(trusted.awsNow()).toBe(AWS_T);
  });
});

// (W17): the runner itself keeps AWS time, so the run's id, start, step times and finish are AWS's whatever the node's
// wall clock says, and a skew the authority fold did not raise is raised once from src/run/self.ts. The 48-bit time of
// a ULID (Crockford base32, first ten characters).
function decodeTime(id: string): number {
  const A = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  return [...id.slice(0, 10)].reduce((t, ch) => t * 32 + A.indexOf(ch), 0);
}

describe("the run on a node clock 400 days ahead", () => {
  const HUB = "123456789012";
  const probeOf = (node: Node) => async (sink: Parameters<typeof watchAwsTime>[1]) => {
    const sts = stsClient(node);
    watchAwsTime(sts, sink, "sts");
    try {
      await sts.send(new GetCallerIdentityCommand({}));
    } finally {
      sts.destroy();
    }
  };

  it("keeps the run's id, start, step times and finish on AWS time, even when the node's clock is stepped mid-run", async () => {
    const node = new Node(AWS_T + 400 * DAY_MS);
    const paths = makeEstate({ config: `${MINIMAL_CONFIG_YAML}org:\n  mode: none\naccounts:\n  - id: "${HUB}"\n` });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: { AWS_REGION: "us-east-1" },
      paths,
      clock: node,
      localClocks: node,
      awsTime: probeOf(node),
      clients: { destroy: () => undefined } as never,
      broker: {} as never,
      stages: testStages(),
      baseline: idleBaseline,
      // The gate is where a run first waits; someone steps the node's clock back two years while it does.
      gate: async () => {
        node.wallMs -= 800 * DAY_MS;
        await node.sleep(30_000);
        return { run: false, reason: "not_due", sentence: "not due" };
      },
    });
    expect(decodeTime(result.run_id)).toBe(AWS_T);
    expect(result.summary.started).toBe(new Date(AWS_T).toISOString());
    expect(result.steps.map((s) => s.started)).toEqual([new Date(AWS_T).toISOString()]);
    expect(result.summary.finished).toBe(new Date(AWS_T + 30_000).toISOString());
  });

  it("measures the skew, and raises CLOCK_SKEW under run-clock only when the authority fold raised none", async () => {
    const node = new Node(AWS_T + 400 * DAY_MS);
    const time = await readRunTime(probeOf(node), node, node);
    expect(time.source).toBe("aws");
    expect(time.clock.now()).toBe(AWS_T);
    expect(runClockSkewMs(time)).toBe(400 * DAY_MS);
    expect(runClockSignals(time, HUB as never, [])).toEqual([
      { code: "CLOCK_SKEW", account: HUB, subject: "run-clock", facts: { skew_s: 400 * 86_400 } },
    ]);
    // The fold's own CLOCK_SKEW is the one cause's one code.
    expect(runClockSignals(time, HUB as never, [{ code: "CLOCK_SKEW" }])).toEqual([]);
  });

  it("raises nothing on a right clock, and with no AWS time keeps the node's clock and says the skew is unknown", async () => {
    const right = new Node(AWS_T + 1_000);
    const ok = await readRunTime(probeOf(right), right, right);
    expect(runClockSignals(ok, HUB as never, [])).toEqual([]);
    const cut = new Node(AWS_T + 400 * DAY_MS);
    const none = await readRunTime(async () => Promise.reject(new Error("no route")), cut, cut);
    expect(none.source).toBe("local");
    expect(none.clock.now()).toBe(AWS_T + 400 * DAY_MS);
    expect(runClockSkewMs(none)).toBeNull();
    expect(runClockSignals(none, HUB as never, [])).toEqual([]);
  });
});
