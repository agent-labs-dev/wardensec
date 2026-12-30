// biome-ignore lint/style/noRestrictedImports: test only. Generates a temporary certificate for the local HTTPS server.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { join } from "node:path";
import { createServer as createTlsServer, type Server as TlsServer } from "node:tls";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  ACCOUNT,
  type Answer,
  action,
  balancersAnswer,
  type Captured,
  type Certificate,
  type CloudFrontOwners,
  cloudFrontAnswer,
  defaultAnswer,
  denied,
  Harness,
  identityAnswer,
  listenersAnswer,
  NAMES,
  throttled,
  variant,
} from "./__fixtures__/wire.js";
import { productionAuthorities, productionManifest } from "./artifacts.js";
import { abortableSleep, BrokerHalted, exchange, LOCAL_REFUSALS, Meter, outcomeOf, rowRules } from "./broker.js";
import type { Reply, WorkerBinding } from "./contract.js";
import { encodeFrame, FrameReader, serveWorker, strictJson } from "./ipc.js";
import { walkPostQuantum } from "./operations-runtime.js";
import { summarizeLedger } from "./receipts.js";
import { openRelayChannel, productionRelayPorts, publicAddress, serveRelay } from "./relay.js";
import { missingPermissions } from "./viewer-verdict.js";
import { readWorkerReport } from "./worker-schema.js";

function certificate(names: readonly string[]): Certificate {
  const dir = makeTempDir("wd-trial-tls-");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-subj",
      "/CN=fixture",
      "-days",
      "1",
      "-addext",
      `subjectAltName=${names.map((name) => `DNS:${name}`).join(",")}`,
      "-keyout",
      "key.pem",
      "-out",
      "cert.pem",
    ],
    { cwd: dir, stdio: "ignore" },
  );
  return { key: readFileSync(join(dir, "key.pem"), "utf8"), cert: readFileSync(join(dir, "cert.pem"), "utf8") };
}

const tls = certificate(NAMES);
const harnesses: Harness[] = [];
async function started(options: ConstructorParameters<typeof Harness>[1] = {}) {
  const harness = new Harness(tls, options);
  harnesses.push(harness);
  await harness.start();
  return harness;
}
afterEach(async () => {
  await Promise.all(harnesses.splice(0).map((harness) => harness.close()));
});

const completed = (reply: Reply<string, unknown>) => {
  if (reply.kind !== "completed") throw new Error(`expected a completed read, got ${JSON.stringify(reply)}`);
  return reply;
};
const rows = (reply: Reply<string, unknown>) => completed(reply).projection as Record<string, string>[];
const inventory = (harness: Harness) => harness.requests.filter((request) => !request.host.startsWith("sts."));
const tryManifest = variant(productionManifest, (operation) =>
  operation.phase === "inventory" || operation.id === "sts.mfa" ? { commands: ["try", "post-quantum"] } : {},
);
const onlyTry = variant(productionManifest, (operation) =>
  operation.phase === "inventory" ? { commands: ["try", "post-quantum"] } : {},
);
const signedBySession = (request: Captured) =>
  String(request.headers.authorization).includes("Credential=ASIAFIXTURESESSION01/");
const mfaPort = (code: (signal: AbortSignal) => Promise<string | null>) => ({
  serial: `arn:aws:iam::${ACCOUNT}:mfa/fixture`,
  code,
});
const helloOf = (h: Harness): WorkerBinding => ({
  version: 1,
  command: h.command,
  release: h.release,
  scope: { account: ACCOUNT, partition: "aws", region: h.regions[0] ?? "" },
});
const direct = (h: Harness, operation: string, input: Record<string, string> = {}, page: string | null = null) =>
  h.broker.read(helloOf(h), { v: 1, id: 1, operation, region: h.regions[0] ?? "", input, page });
function deferred<T>() {
  let resolve: (value: T) => void = () => undefined;
  const promise = new Promise<T>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}
function answers(socket: Socket): Promise<unknown[]> {
  return new Promise((resolve) => {
    const reader = new FrameReader(4096);
    const seen: unknown[] = [];
    socket.on("data", (chunk: Buffer) => seen.push(...reader.push(chunk)));
    socket.on("close", () => resolve(seen));
  });
}
const rawFrame = (text: string) => {
  const body = Buffer.from(text, "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
};

// The report a worker would hand back, read by the frozen reader against the broker's own ledger.
function readReport(h: Harness) {
  const records = h.broker.records;
  const refusals = h.broker.refusals;
  const bytes = Buffer.from(
    JSON.stringify({
      ...helloOf(h),
      observedAt: "2026-01-01T00:00:00.000Z",
      attempts: records,
      localRefusals: refusals,
      receipts: h.broker.receipts(),
      checks: [],
    }),
  );
  return readWorkerReport(bytes, {
    release: h.release,
    manifestSha256: h.release.manifestSha256,
    manifest: h.manifest,
    admittedScopes: h.regions.map((region) => ({ account: ACCOUNT, partition: "aws" as const, region })),
    ledger: summarizeLedger(records, refusals),
  });
}

it("uses the same frozen wire boundary for either command's admitted read", async () => {
  const observed = [];
  for (const command of ["try", "post-quantum"] as const) {
    const h = await started({ command, manifest: onlyTry });
    const operation = "pq.elbv2.load-balancers";
    const binding = helloOf(h);
    const read = (operationId: string, region: string, input: Record<string, string>) =>
      h.broker.read(binding, { v: 1, id: 1, operation: operationId, region, input, page: null });
    await expect(read(operation, "us-west-2", {})).resolves.toMatchObject({ kind: "refused", reason: "scope" });
    await expect(read(operation, binding.scope.region, { Action: "DeleteLoadBalancer" })).resolves.toMatchObject({
      kind: "refused",
      reason: "input",
    });
    await expect(read("elbv2.delete-load-balancer", binding.scope.region, {})).resolves.toMatchObject({
      kind: "refused",
      reason: "operation",
    });
    expect(inventory(h)).toEqual([]);
    await expect(read(operation, binding.scope.region, {})).resolves.toMatchObject({ kind: "completed" });
    const [request] = inventory(h);
    if (!request) throw new Error("wire capture absent");
    observed.push({ host: request.host, body: request.body, method: request.method, path: request.path });
  }
  expect(observed[0]).toEqual(observed[1]);
});

describe("IPv6 answers the relay admits", () => {
  it("refuses an SRv6, special-purpose, unallocated or IPv4-carrying IPv6 answer alone and among public ones", async () => {
    const special = [
      "5f00::1",
      "2001:2::1",
      "2001:10::1",
      "2001:20::1",
      "4000::1",
      "2600:1f18::5efe:a9fe:a9fe",
      "3ffe::1",
      "3000::1",
    ];
    for (const address of special)
      for (const answer of [
        [{ address, family: 6 as const }],
        [
          { address: "2600:1f18::1", family: 6 as const },
          { address, family: 6 as const },
        ],
      ]) {
        // A paged first page is one item per run, so each answer gets its own run.
        const h = await started();
        h.admit = publicAddress;
        h.resolve = () => answer;
        const before = h.dials;
        const reply = await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null);
        const dials = h.dials - before;
        expect({ answer, reply: reply.kind === "failed" ? reply.reason : reply.kind, dials }).toEqual({
          answer,
          reply: "unavailable",
          dials: 0,
        });
        expect(h.relayEvents.at(-1)).toEqual({ authority: "elasticloadbalancing", outcome: "address" });
      }
  });
});

describe("one start per logical item from the worker", () => {
  it("refuses a replayed regional unpaged read with no send, after a completion and after the broker's own retry", async () => {
    const h = await started();
    let tagCalls = 0;
    h.respond = (request) => {
      if (action(request) === "DescribeTags") {
        tagCalls++;
        return tagCalls === 1 ? throttled : defaultAnswer(request);
      }
      if (action(request) === "DescribeLoadBalancers" && request.body.includes("2012-06-01"))
        return {
          body:
            '<DescribeLoadBalancersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2012-06-01/"><DescribeLoadBalancersResult>' +
            "<LoadBalancerDescriptions><member><LoadBalancerName>classic</LoadBalancerName><ListenerDescriptions><member>" +
            "<Listener><Protocol>HTTPS</Protocol><LoadBalancerPort>443</LoadBalancerPort><InstanceProtocol>HTTP</InstanceProtocol><InstancePort>80</InstancePort></Listener>" +
            "<PolicyNames><member>tls-policy</member></PolicyNames></member></ListenerDescriptions></member></LoadBalancerDescriptions>" +
            "</DescribeLoadBalancersResult></DescribeLoadBalancersResponse>",
        };
      return defaultAnswer(request);
    };
    const [balancer] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const tags = completed(
      await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: balancer?.tagSource ?? "" }, null),
    );
    expect(tags.receipt).toMatchObject({ attempted: 2, completed: 1 });
    const sends = inventory(h).length;
    for (let replay = 0; replay < 3; replay++)
      expect(
        await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: balancer?.tagSource ?? "" }, null),
      ).toMatchObject({ kind: "refused", reason: "budget", receipt: { attempted: 2, outcome: "partial" } });
    expect(inventory(h)).toHaveLength(sends);
    const [classic] = rows(await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null));
    const policies = await h.worker.read(
      "pq.classic.policies",
      "us-east-1",
      { loadBalancer: classic?.loadBalancer ?? "" },
      null,
    );
    expect(policies.kind).toBe("completed");
    const before = inventory(h).length;
    expect(
      await h.worker.read("pq.classic.policies", "us-east-1", { loadBalancer: classic?.loadBalancer ?? "" }, null),
    ).toMatchObject({ kind: "refused", reason: "budget" });
    expect(inventory(h)).toHaveLength(before);
  });
});

describe("the MFA renewal holds inventory", () => {
  it("refuses a second worker's read during the prompt with no send, and signs nothing after it with an earlier generation", async () => {
    const code = deferred<string | null>();
    const prompted = deferred<void>();
    const h = await started({
      command: "try",
      manifest: tryManifest,
      mfa: mfaPort(() => {
        prompted.resolve();
        return code.promise;
      }),
    });
    h.clock.holdTimeouts = true;
    h.respond = (request): Answer =>
      action(request) === "DescribeListeners" && !signedBySession(request) ? denied : defaultAnswer(request);
    const [balancer] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    // A read waiting out its start spacing when the renewal begins.
    const gate = deferred<void>();
    h.clock.gate = gate.promise;
    const waiting = direct(h, "pq.classic.load-balancers");
    const listeners = h.worker.read(
      "pq.elbv2.listeners",
      "us-east-1",
      { loadBalancer: balancer?.loadBalancer ?? "" },
      null,
    );
    await prompted.promise;
    const sends = h.requests.length;
    const second = await h.connectWorker();
    expect(await second.read("pq.cloudfront.distributions", "us-east-1", {}, null)).toMatchObject({
      kind: "refused",
      reason: "phase",
    });
    expect(await direct(h, "pq.elbv2.tag-keys", { loadBalancer: balancer?.tagSource ?? "" })).toMatchObject({
      kind: "refused",
      reason: "phase",
    });
    expect(h.requests).toHaveLength(sends);
    code.resolve("975310");
    expect(rows(await listeners)[0]).toMatchObject({ protocol: "HTTPS" });
    gate.resolve();
    expect((await waiting).kind).toBe("completed");
    const byGeneration = h.broker.records.map(({ operation, generation }) => `${operation} ${generation}`);
    expect(byGeneration).toEqual([
      "sts.identity 1",
      "pq.elbv2.load-balancers 1",
      "pq.elbv2.listeners 1",
      "sts.mfa 1",
      "sts.identity 2",
      "pq.elbv2.listeners 2",
      "pq.classic.load-balancers 2",
    ]);
    const mfaAt = h.requests.findIndex((request) => action(request) === "GetSessionToken");
    expect(h.requests.slice(mfaAt + 1).every(signedBySession)).toBe(true);
    expect(h.requests.slice(0, mfaAt + 1).some(signedBySession)).toBe(false);
  });

  it("keeps the issued session out of use until the fresh identity names the same principal, user id included", async () => {
    const h = await started({
      command: "try",
      manifest: tryManifest,
      mfa: mfaPort(() => Promise.resolve("975310")),
    });
    h.respond = (request) => {
      if (action(request) === "GetCallerIdentity" && signedBySession(request))
        return identityAnswer(undefined, undefined, "AIDAFIXTUREOTHER0001");
      if (action(request) === "DescribeLoadBalancers")
        return signedBySession(request) ? defaultAnswer(request) : denied;
      return defaultAnswer(request);
    };
    await expect(h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).rejects.toMatchObject({
      reason: "halted",
    });
    expect(h.requests.filter((request) => action(request) === "DescribeLoadBalancers")).toHaveLength(1);
    await expect(direct(h, "pq.classic.load-balancers")).rejects.toThrow(BrokerHalted);
  });

  it("resumes a later page denied before MFA at the new generation, and refuses the earlier generation's handles", async () => {
    const h = await started({ command: "try", manifest: tryManifest, mfa: mfaPort(() => Promise.resolve("975310")) });
    h.respond = (request) => {
      if (action(request) !== "DescribeLoadBalancers") return defaultAnswer(request);
      const marker = new URLSearchParams(request.body).get("Marker");
      if (marker === null) return balancersAnswer("us-east-1", ["first"], "m1");
      return signedBySession(request) ? balancersAnswer("us-east-1", ["second"]) : denied;
    };
    const first = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const [earlier] = rows(first);
    const second = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, first.next));
    expect(rows(second).map(({ arn }) => arn?.split("/")[2])).toEqual(["second"]);
    expect(
      h.broker.records.map(
        ({ operation, generation, page, outcome }) => `${operation} ${generation} ${page} ${outcome}`,
      ),
    ).toEqual([
      "sts.identity 1 null complete",
      "pq.elbv2.load-balancers 1 1 complete",
      "pq.elbv2.load-balancers 1 2 denied",
      "sts.mfa 1 null complete",
      "sts.identity 2 null complete",
      "pq.elbv2.load-balancers 2 2 complete",
    ]);
    const sends = h.requests.length;
    expect(
      await h.worker.read("pq.elbv2.listeners", "us-east-1", { loadBalancer: earlier?.loadBalancer ?? "" }, null),
    ).toMatchObject({ kind: "refused", reason: "handle" });
    expect(h.requests).toHaveLength(sends);
  });

  it("never prompts where the MFA read cannot run: another command, too few starts left, or a closed window", async () => {
    let prompts = 0;
    const mfa = mfaPort(() => {
      prompts++;
      return Promise.resolve("975310");
    });
    const pq = await started({ command: "post-quantum", manifest: onlyTry, mfa });
    pq.respond = (request) => (action(request) === "DescribeLoadBalancers" ? denied : defaultAnswer(request));
    expect(await pq.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({ reason: "denied" });
    const capped = { ...tryManifest, limits: { ...tryManifest.limits, attemptStarts: 3 } };
    const short = await started({ command: "try", manifest: capped, mfa });
    short.respond = (request) => (action(request) === "DescribeLoadBalancers" ? denied : defaultAnswer(request));
    expect(await short.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({
      reason: "denied",
    });
    const late = await started({ command: "try", manifest: tryManifest, mfa });
    late.respond = (request) => {
      if (action(request) !== "DescribeLoadBalancers") return defaultAnswer(request);
      late.clock.at += tryManifest.limits.inventoryMs;
      return denied;
    };
    expect(await late.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({
      reason: "denied",
    });
    expect(prompts).toBe(0);
    for (const h of [pq, short, late])
      expect(h.requests.filter((request) => action(request) === "GetSessionToken")).toEqual([]);
  });
});

describe("one deadline per attempt", () => {
  it("cuts an inventory read to what is left of the window, and abandons a dial the relay is still making", async () => {
    const h = await started();
    expect((await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).kind).toBe("completed");
    h.clock.at += productionManifest.limits.inventoryMs - 1300;
    h.stall = true;
    const began = performance.now();
    expect(await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "failed",
      reason: "timeout",
    });
    expect(performance.now() - began).toBeLessThan(3000);
    await vi.waitFor(() => expect(h.abandoned).toBe(1));
  });

  it("cuts both MFA wire calls to the inventory window", async () => {
    const h = await started({ command: "try", manifest: tryManifest, mfa: mfaPort(() => Promise.resolve("975310")) });
    expect((await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).kind).toBe("completed");
    h.respond = (request) => {
      if (action(request) !== "DescribeLoadBalancers" || !request.body.includes("2012-06-01"))
        return defaultAnswer(request);
      h.hold = new Promise(() => undefined);
      return denied;
    };
    h.clock.at += tryManifest.limits.inventoryMs - 1300;
    const began = performance.now();
    expect(await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "failed",
      reason: "denied",
    });
    expect(performance.now() - began).toBeLessThan(3000);
    expect(h.broker.records.map(({ operation, outcome }) => `${operation} ${outcome}`).slice(-2)).toEqual([
      "pq.classic.load-balancers denied",
      "sts.mfa timeout",
    ]);
  });

  it("checks the start spacing again when a slot is claimed, not only before the wait", async () => {
    const clock = { now: () => new Date(0), monotonic: () => 0, sleep: () => Promise.resolve() };
    const meter = new Meter(productionManifest.limits, clock);
    meter.charge();
    meter.release();
    expect(meter.paced()).toBe(false);
    expect(() => meter.charge()).toThrow("METER_REFUSED");
    const h = await started();
    const gate = deferred<void>();
    h.clock.gate = gate.promise;
    const woken = direct(h, "pq.classic.load-balancers");
    expect((await direct(h, "pq.elbv2.load-balancers")).kind).toBe("completed");
    gate.resolve();
    expect((await woken).kind).toBe("completed");
    expect(h.dialTimes.every((at, index) => index === 0 || at - (h.dialTimes[index - 1] ?? 0) >= 500)).toBe(true);
  });

  it("leaves no timer behind when a pause loses its race", async () => {
    vi.useFakeTimers();
    try {
      const stop = new AbortController();
      const slept = abortableSleep(60_000, stop.signal);
      expect(vi.getTimerCount()).toBe(1);
      stop.abort();
      await slept;
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("strict worker frames", () => {
  it("refuses a frame with an own __proto__ input key or a duplicate member, with no send", async () => {
    const h = await started();
    const token = "A".repeat(43);
    const frames = [
      `{"v":1,"id":1,"operation":"pq.elbv2.load-balancers","region":"us-east-1","input":{"__proto__":"${token}"},"page":null}`,
      `{"v":1,"id":1,"operation":"pq.elbv2.load-balancers","region":"us-east-1","input":{"constructor":"${token}"},"page":null}`,
      `{"v":1,"id":1,"operation":"pq.elbv2.listeners","operation":"pq.elbv2.load-balancers","region":"us-east-1","input":{},"page":null}`,
    ];
    for (const text of frames) {
      const socket = await h.rawWorker();
      const answer = answers(socket);
      socket.write(Buffer.concat([encodeFrame(h.hello(), 4096), rawFrame(text)]));
      expect({ text, frames: await answer }).toEqual({ text, frames: [{ v: 1, id: null, rejected: "frame" }] });
    }
    expect(inventory(h)).toEqual([]);
    expect(h.broker.attemptsStarted).toBe(1);
    expect(() => strictJson('{"a":{"b":1,"b":2}}')).toThrow("FRAME_MALFORMED");
    expect(() => strictJson('[{"prototype":1}]')).toThrow("FRAME_MALFORMED");
    expect(() => strictJson('{"a":1} x')).toThrow("FRAME_MALFORMED");
    expect(strictJson('{"a":[1,"\\"b",{"c":null}],"d":true}')).toEqual({ a: [1, '"b', { c: null }], d: true });
  });

  it("closes a worker that writes frames far ahead of its answers, or spends the run's local refusals", async () => {
    const h = await started();
    const socket = await h.rawWorker();
    const answer = answers(socket);
    const request = { v: 1, id: 1, operation: "pq.elbv2.load-balancers", region: "us-east-1", input: {}, page: null };
    socket.write(
      Buffer.concat([
        encodeFrame(h.hello(), 4096),
        ...Array.from({ length: 10 }, (_, id) => encodeFrame({ ...request, id: id + 1 }, 4096)),
      ]),
    );
    expect(await answer).toEqual([{ v: 1, id: null, rejected: "overrun" }]);
    expect(inventory(h)).toEqual([]);
    for (let count = h.broker.refusals.length; count < LOCAL_REFUSALS; count++)
      await direct(h, "ec2.terminate-instances");
    await expect(h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).rejects.toMatchObject({
      reason: "overrun",
    });
    expect(inventory(h)).toEqual([]);
  });
});

describe("provider rows are checked before anything is issued", () => {
  it("has a row rule for every inventory operation of the manifest", () => {
    const inventoryIds = productionManifest.operations.filter(({ phase }) => phase === "inventory").map(({ id }) => id);
    expect(inventoryIds.filter((id) => !Object.hasOwn(rowRules, id))).toEqual([]);
    expect(Object.keys(rowRules).sort()).toEqual([...inventoryIds].sort());
  });

  it.each([
    ["aws:elasticloadbalancing:us-east-1:000000000002:truststore", true],
    ["aws-cn:elasticloadbalancing:us-east-1:000000000002:truststore", false],
    ["aws:elasticloadbalancing:us-west-2:000000000002:truststore", false],
    ["aws:elasticloadbalancing:us-east-1:000000000002:listener", false],
    ["aws:elasticloadbalancing:us-east-1:0002:truststore", false],
  ] as const)("checks a shared trust store reference in %s", async (store, allowed) => {
    const h = await started();
    const [own] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const answer = String(listenersAnswer("us-east-1", "web").body).replace(
      "</SslPolicy>",
      `</SslPolicy><MutualAuthentication><TrustStoreArn>arn:${store}/central/0123456789abcdef</TrustStoreArn></MutualAuthentication>`,
    );
    h.respond = () => ({ body: answer });
    const reply = await h.worker.read(
      "pq.elbv2.listeners",
      "us-east-1",
      { loadBalancer: own?.loadBalancer ?? "" },
      null,
    );
    expect(reply).toMatchObject(allowed ? { kind: "completed" } : { kind: "failed", reason: "protocol" });
  });

  it("refuses a listener ARN from another account even when its parent is local", async () => {
    const h = await started();
    const [own] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    h.respond = () => ({
      body: String(listenersAnswer("us-east-1", "web").body).replace(
        `:${ACCOUNT}:listener/`,
        ":000000000002:listener/",
      ),
    });
    const before = h.broker.issuedHandles;
    expect(
      await h.worker.read("pq.elbv2.listeners", "us-east-1", { loadBalancer: own?.loadBalancer ?? "" }, null),
    ).toMatchObject({ kind: "failed", reason: "protocol" });
    expect(h.broker.issuedHandles).toBe(before);
  });

  it("refuses a listener of another load balancer and a balancer of another account, issuing no handle", async () => {
    for (const answer of [listenersAnswer("us-east-1", "other"), listenersAnswer("us-east-1", "web", "other")]) {
      const fresh = await started();
      const [own] = rows(await fresh.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
      const before = fresh.broker.issuedHandles;
      fresh.respond = (request) => (action(request) === "DescribeListeners" ? answer : defaultAnswer(request));
      expect(
        await fresh.worker.read("pq.elbv2.listeners", "us-east-1", { loadBalancer: own?.loadBalancer ?? "" }, null),
      ).toMatchObject({ kind: "failed", reason: "protocol" });
      expect(fresh.broker.issuedHandles).toBe(before);
      expect(fresh.broker.records.at(-1)).toMatchObject({ operation: "pq.elbv2.listeners", outcome: "protocol" });
    }
    const foreign = await started();
    foreign.respond = (request) =>
      action(request) === "DescribeLoadBalancers"
        ? balancersAnswer("us-east-1", ["web", "theirs"], null, "000000000002")
        : defaultAnswer(request);
    expect(await foreign.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "failed",
      reason: "protocol",
    });
    expect(foreign.broker.issuedHandles).toBe(0);
  });

  it("drops a row a paged chain already read, and refuses a page that brings nothing new under a new marker", async () => {
    const h = await started();
    h.respond = (request) => {
      if (action(request) !== "DescribeLoadBalancers") return defaultAnswer(request);
      const marker = new URLSearchParams(request.body).get("Marker");
      if (marker === null) return balancersAnswer("us-east-1", ["a", "b"], "m1");
      if (marker === "m1") return balancersAnswer("us-east-1", ["b", "c"], "m2");
      return balancersAnswer("us-east-1", ["a", "c"], "m3");
    };
    const first = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const second = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, first.next));
    expect(rows(second).map(({ arn }) => arn?.split("/")[2])).toEqual(["c"]);
    expect(h.broker.issuedHandles).toBe(6);
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, second.next)).toMatchObject({
      kind: "failed",
      reason: "protocol",
    });
    expect(h.broker.issuedHandles).toBe(6);
  });
});

describe("receipts the frozen reader accepts", () => {
  it("reads every broker budget refusal as partial, in the reply and in the report", async () => {
    const limited = variant(productionManifest, (operation) =>
      operation.id === "pq.elbv2.tag-keys" ? { distinctItems: 1 } : {},
    );
    const distinct = await started({ manifest: limited });
    distinct.respond = (request) =>
      action(request) === "DescribeLoadBalancers" ? balancersAnswer("us-east-1", ["a", "b"]) : defaultAnswer(request);
    const [a, b] = rows(await distinct.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    expect(
      (await distinct.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: a?.tagSource ?? "" }, null)).kind,
    ).toBe("completed");
    const overDistinct = await distinct.worker.read(
      "pq.elbv2.tag-keys",
      "us-east-1",
      { loadBalancer: b?.tagSource ?? "" },
      null,
    );
    expect(overDistinct).toMatchObject({
      kind: "refused",
      reason: "budget",
      receipt: { attempted: 1, outcome: "partial" },
    });
    expect(() => readReport(distinct)).not.toThrow();

    const window = await started();
    expect((await window.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).kind).toBe("completed");
    window.clock.at += productionManifest.limits.inventoryMs;
    expect(await window.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "refused",
      reason: "budget",
      receipt: { attempted: 0, outcome: "partial" },
    });
    expect(() => readReport(window)).not.toThrow();

    // Discovery is charged to the run meter but not to the ledger, so the meter is spent first.
    const capped = { ...productionManifest, limits: { ...productionManifest.limits, attemptStarts: 3 } };
    const cap = new Harness(tls, { manifest: capped });
    harnesses.push(cap);
    await cap.listen();
    const identity = await cap.broker.discover();
    await cap.broker.bind(identity.account, identity);
    cap.broker.acknowledge();
    await cap.connectWorker();
    expect((await cap.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).kind).toBe("completed");
    expect(await cap.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "refused",
      reason: "budget",
      receipt: { attempted: 0, outcome: "partial" },
    });
    expect(cap.broker.records).toHaveLength(2);
    expect(() => readReport(cap)).not.toThrow();
  });
});

describe("the broker's order of checks", () => {
  it("spends no distinct-item slot and no start on a request with an unknown, stale or out-of-scope handle", async () => {
    const limited = variant(productionManifest, (operation) =>
      operation.id === "pq.elbv2.tag-keys" ? { distinctItems: 1 } : {},
    );
    const h = await started({ manifest: limited, regions: ["us-east-1", "us-west-2"] });
    h.respond = (request) =>
      action(request) === "DescribeLoadBalancers" ? balancersAnswer("us-east-1", ["a", "b"]) : defaultAnswer(request);
    const [a, b] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const starts = h.broker.attemptsStarted;
    const unknown = "B".repeat(43);
    expect(await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: unknown }, null)).toMatchObject({
      reason: "handle",
    });
    expect(
      await h.worker.read("pq.elbv2.tag-keys", "us-west-2", { loadBalancer: a?.tagSource ?? "" }, null),
    ).toMatchObject({ reason: "handle" });
    expect(h.broker.attemptsStarted).toBe(starts);
    expect(
      (await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: a?.tagSource ?? "" }, null)).kind,
    ).toBe("completed");
    expect(await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: unknown }, null)).toMatchObject({
      reason: "handle",
    });
    expect(
      await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: b?.tagSource ?? "" }, null),
    ).toMatchObject({ reason: "budget" });
    expect(h.broker.refusals.map(({ reason }) => reason)).toEqual(["handle", "handle", "handle", "budget"]);
  });

  it("refuses a request the frozen constructor cannot build as input, before a start is charged", async () => {
    const h = await started();
    h.respond = (request) =>
      action(request) === "DescribeLoadBalancers" && request.body.includes("2012-06-01")
        ? {
            body:
              '<DescribeLoadBalancersResponse xmlns="http://elasticloadbalancing.amazonaws.com/doc/2012-06-01/"><DescribeLoadBalancersResult>' +
              "<LoadBalancerDescriptions><member><LoadBalancerName>plain</LoadBalancerName><ListenerDescriptions><member>" +
              "<Listener><Protocol>HTTP</Protocol><LoadBalancerPort>80</LoadBalancerPort><InstanceProtocol>HTTP</InstanceProtocol><InstancePort>80</InstancePort></Listener>" +
              "</member></ListenerDescriptions></member></LoadBalancerDescriptions>" +
              "</DescribeLoadBalancersResult></DescribeLoadBalancersResponse>",
          }
        : defaultAnswer(request);
    const [plain] = rows(await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null));
    const starts = h.broker.attemptsStarted;
    expect(
      await h.worker.read("pq.classic.policies", "us-east-1", { loadBalancer: plain?.loadBalancer ?? "" }, null),
    ).toMatchObject({ kind: "refused", reason: "input" });
    expect(
      await h.worker.read("pq.classic.policies", "us-east-1", { loadBalancer: "C".repeat(43) }, null),
    ).toMatchObject({
      kind: "refused",
      reason: "handle",
    });
    expect(h.broker.attemptsStarted).toBe(starts);
  });
});

describe("discovery", () => {
  it.each([
    ["InvalidClientTokenId", "expired"],
    ["ExpiredToken", "expired"],
    ["SignatureDoesNotMatch", "expired"],
    ["AccessDenied", "denied"],
  ])("records a fixed identity outcome for %s without provider text", async (code, outcome) => {
    const h = new Harness(tls);
    harnesses.push(h);
    await h.listen();
    h.respond = () => ({
      status: 403,
      body: `<ErrorResponse><Error><Code>${code}</Code><Message>private diagnostic</Message></Error></ErrorResponse>`,
    });
    await expect(h.broker.bind(ACCOUNT, null)).rejects.toThrow(BrokerHalted);
    expect(h.broker.records).toMatchObject([{ operation: "sts.identity", outcome }]);
    expect(JSON.stringify(h.broker.records)).not.toContain("private diagnostic");
  });

  it.each(["ExpiredToken", "SignatureDoesNotMatch", "RequestExpired"])(
    "asks for no IAM permission when ELB and CloudFront reject the session midway: %s",
    async (code) => {
      const h = await started();
      h.respond = () => ({ status: 403, body: `<ErrorResponse><Error><Code>${code}</Code></Error></ErrorResponse>` });
      const roots = ["pq.elbv2.load-balancers", "pq.classic.load-balancers", "pq.cloudfront.distributions"];
      const receipts = [];
      for (const id of roots) {
        const reply = await h.worker.read(id, "us-east-1", {}, null);
        expect(reply, id).toMatchObject({ kind: "failed", reason: "expired" });
        receipts.push(reply.receipt);
      }
      expect(missingPermissions({ command: "try", checks: [], receipts, localRefusals: [] })).toEqual([]);
      expect(() => readReport(h)).not.toThrow();
    },
  );

  it("claims discovery once before it waits, and clears the session when discovery fails", async () => {
    const h = new Harness(tls);
    harnesses.push(h);
    await h.listen();
    const [first, second] = await Promise.allSettled([h.broker.discover(), h.broker.discover()]);
    expect(first.status).toBe("fulfilled");
    expect(second).toMatchObject({ status: "rejected", reason: new Error("DISCOVERY_ALREADY_RAN") });
    expect(h.requests.map(action)).toEqual(["GetCallerIdentity"]);
    const failing = new Harness(tls);
    harnesses.push(failing);
    await failing.listen();
    failing.resolve = () => {
      throw new Error("resolver down");
    };
    await expect(failing.broker.discover()).rejects.toThrow(BrokerHalted);
    failing.resolve = () => [{ address: "127.0.0.1", family: 4 }];
    await expect(failing.broker.bind(ACCOUNT, null)).rejects.toThrow(BrokerHalted);
    expect(failing.requests).toEqual([]);
  });
});

describe("HTTP framing", () => {
  const servers: TlsServer[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
  });

  async function answerWith(raw: string) {
    const server = createTlsServer({ key: tls.key, cert: tls.cert }, (socket) => {
      socket.once("data", () => socket.end(raw));
      socket.on("error", () => undefined);
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const channel = connect({ host: "127.0.0.1", port });
    await new Promise<void>((resolve) => channel.once("connect", () => resolve()));
    const request = {
      method: "POST",
      host: "sts.us-east-1.amazonaws.com",
      path: "/",
      queryString: "",
      headers: {},
      body: Buffer.from("x"),
      maxResponseBytes: 1024,
      deadlineMs: 5000,
    };
    return exchange(
      channel,
      "sts.us-east-1.amazonaws.com",
      request,
      { roots: [tls.cert] },
      AbortSignal.timeout(5000),
    ).then(
      (response) => ({ ok: response.status }),
      (error: unknown) => ({ failed: outcomeOf(error) }),
    );
  }

  it("classifies an upgrade, conflicting lengths, too many header fields and a short body as protocol failures", async () => {
    const fields = Array.from({ length: 65 }, () => "x-amz-a: b\r\n").join("");
    const cases: [string, string][] = [
      ["upgrade", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"],
      [
        "both lengths",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
      ],
      ["bad length", "HTTP/1.1 200 OK\r\nContent-Length: 2x\r\n\r\nok"],
      ["65 fields", `HTTP/1.1 200 OK\r\n${fields}Content-Length: 2\r\n\r\nok`],
      ["short body", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nok"],
    ];
    for (const [name, raw] of cases)
      expect({ name, result: await answerWith(raw) }).toEqual({ name, result: { failed: "protocol" } });
    expect(await answerWith("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")).toEqual({ ok: 200 });
  });
});

const elbNs = "http://elasticloadbalancing.amazonaws.com/doc/2015-12-01/";
const listenerArnOf = (balancer: string, id: string) =>
  `arn:aws:elasticloadbalancing:us-east-1:${ACCOUNT}:listener/app/${balancer}/0123456789abcdef/${id}`;
function listenerPage(ids: readonly string[], next: string | null): Answer {
  const members = ids
    .map(
      (id) =>
        `<member><ListenerArn>${listenerArnOf("web", id)}</ListenerArn>` +
        `<LoadBalancerArn>arn:aws:elasticloadbalancing:us-east-1:${ACCOUNT}:loadbalancer/app/web/0123456789abcdef</LoadBalancerArn>` +
        "<Port>443</Port><Protocol>HTTPS</Protocol></member>",
    )
    .join("");
  return {
    body:
      `<DescribeListenersResponse xmlns="${elbNs}"><DescribeListenersResult><Listeners>${members}</Listeners>` +
      `${next === null ? "" : `<NextMarker>${next}</NextMarker>`}</DescribeListenersResult>` +
      "<ResponseMetadata><RequestId>fixture-request</RequestId></ResponseMetadata></DescribeListenersResponse>",
  };
}
function certificatePage(rows: readonly [string, boolean][], next: string | null = null): Answer {
  const members = rows
    .map(
      ([arn, isDefault]) =>
        `<member><CertificateArn>${arn}</CertificateArn><IsDefault>${isDefault}</IsDefault></member>`,
    )
    .join("");
  return {
    body:
      `<DescribeListenerCertificatesResponse xmlns="${elbNs}"><DescribeListenerCertificatesResult><Certificates>${members}</Certificates>` +
      `${next === null ? "" : `<NextMarker>${next}</NextMarker>`}</DescribeListenerCertificatesResult>` +
      "<ResponseMetadata><RequestId>fixture-request</RequestId></ResponseMetadata></DescribeListenerCertificatesResponse>",
  };
}
const markerOf = (request: Captured) => new URLSearchParams(request.body).get("Marker");

describe("CloudFront identities read from the answer", () => {
  it("reads a same-account distribution, tenant, connection group and load-balancer-backed VPC origin", async () => {
    const h = await started();
    h.respond = (request) => cloudFrontAnswer(request) ?? defaultAnswer(request);
    const report = await walkPostQuantum(h.worker, { region: "us-east-1" }, []);
    expect(report.gaps).toEqual([]);
    expect(report.global).toMatchObject({
      complete: true,
      distributions: [{ id: "EDFDVBD6FIXTURE", origins: [{ kind: "vpc", vpcOriginId: "vo_FIXTURE0001" }] }],
      vpcOrigins: { vo_FIXTURE0001: { arn: expect.stringContaining(":loadbalancer/app/web/") } },
      tenants: { complete: true, items: [{ id: "dt_fixture1" }] },
      groups: { complete: true, items: [{ id: "cg_fixture1" }] },
    });
  });

  it("accepts shared VPC origin and backend references without following the backend ARN", async () => {
    const h = await started();
    const other = "000000000002";
    h.respond = (request) => cloudFrontAnswer(request, { origin: other, backend: other }) ?? defaultAnswer(request);
    const report = await walkPostQuantum(h.worker, { region: "us-east-1" }, []);
    expect(report.gaps).toEqual([]);
    expect(report.global).toMatchObject({ vpcOrigins: { vo_FIXTURE0001: { arn: expect.stringContaining(other) } } });
    expect(h.requests.some((request) => request.body.includes(other) || request.path.includes(other))).toBe(false);
  });

  it("refuses a CloudFront answer naming another account's resource, issuing nothing from it", async () => {
    const other = "000000000002";
    const cases: [keyof CloudFrontOwners, string][] = [
      ["list", "pq.cloudfront.distributions"],
      ["detail", "pq.cloudfront.distribution"],
      ["tenant", "pq.cloudfront.tenants"],
      ["group", "pq.cloudfront.groups"],
    ];
    for (const [field, operation] of cases) {
      const h = await started();
      h.respond = (request) => cloudFrontAnswer(request, { [field]: other }) ?? defaultAnswer(request);
      const report = await walkPostQuantum(h.worker, { region: "us-east-1" }, []);
      expect({ field, gaps: report.gaps }).toEqual({
        field,
        gaps: [{ operation, region: "us-east-1", reason: "protocol" }],
      });
    }
  });

  it("refuses wrong CloudFront resource types and unsupported VPC-origin backends, while accepting NLB and EC2 instances", async () => {
    const wrongTypes: [string, (body: string) => string, string][] = [
      [
        "distribution list type",
        (body) => body.replace(":distribution/EDFDVBD6FIXTURE", ":origin-access-control/EDFDVBD6FIXTURE"),
        "pq.cloudfront.distributions",
      ],
      [
        "tenant type",
        (body) => body.replace(":distribution-tenant/dt_fixture1", ":distribution/dt_fixture1"),
        "pq.cloudfront.tenants",
      ],
      [
        "connection group type",
        (body) => body.replace(":connection-group/cg_fixture1", ":distribution/cg_fixture1"),
        "pq.cloudfront.groups",
      ],
      [
        "vpc-origin partition",
        (body) =>
          body.replace(`arn:aws:cloudfront::${ACCOUNT}:vpcorigin/`, "arn:aws-cn:cloudfront::000000000002:vpcorigin/"),
        "pq.cloudfront.vpc-origin",
      ],
      [
        "backend account format",
        (body) => body.replace(`:${ACCOUNT}:loadbalancer/`, ":002:loadbalancer/"),
        "pq.cloudfront.vpc-origin",
      ],
      [
        "vpc-origin type",
        (body) => body.replace(":vpcorigin/vo_FIXTURE0001", ":distribution/vo_FIXTURE0001"),
        "pq.cloudfront.vpc-origin",
      ],
      [
        "targetgroup backend",
        (body) => body.replace(":loadbalancer/app/web/0123456789abcdef", ":targetgroup/web/0123456789abcdef"),
        "pq.cloudfront.vpc-origin",
      ],
      [
        "security-group backend",
        (body) =>
          body.replace(
            `arn:aws:elasticloadbalancing:us-east-1:${ACCOUNT}:loadbalancer/app/web/0123456789abcdef`,
            `arn:aws:ec2:us-east-1:${ACCOUNT}:security-group/sg-0123456789abcdef0`,
          ),
        "pq.cloudfront.vpc-origin",
      ],
    ];
    for (const [label, mutate, operation] of wrongTypes) {
      const h = await started();
      h.respond = (request) => {
        const answer = cloudFrontAnswer(request);
        return answer && typeof answer.body === "string"
          ? { ...answer, body: mutate(answer.body) }
          : defaultAnswer(request);
      };
      const report = await walkPostQuantum(h.worker, { region: "us-east-1" }, []);
      expect({ label, gaps: report.gaps }).toEqual({
        label,
        gaps: [{ operation, region: "us-east-1", reason: "protocol" }],
      });
    }
    for (const backend of [
      `arn:aws:elasticloadbalancing:us-east-1:${ACCOUNT}:loadbalancer/net/edge/0123456789abcdef`,
      `arn:aws:ec2:us-east-1:${ACCOUNT}:instance/i-0123456789abcdef0`,
    ]) {
      const h = await started();
      h.respond = (request) => {
        const answer = cloudFrontAnswer(request);
        return answer && typeof answer.body === "string"
          ? {
              ...answer,
              body: answer.body.replace(
                `arn:aws:elasticloadbalancing:us-east-1:${ACCOUNT}:loadbalancer/app/web/0123456789abcdef`,
                backend,
              ),
            }
          : defaultAnswer(request);
      };
      const report = await walkPostQuantum(h.worker, { region: "us-east-1" }, []);
      expect(report.gaps).toEqual([]);
      expect(report.global).toMatchObject({ vpcOrigins: { vo_FIXTURE0001: { arn: backend } } });
    }
  });
});

describe("control reads stay the broker's", () => {
  it("refuses a worker's identity read while the trusted one waits, spending no start and no identity allowance", async () => {
    const h = await started({ command: "try", manifest: tryManifest, mfa: mfaPort(() => Promise.resolve("975310")) });
    const gate = deferred<void>();
    h.respond = (request): Answer => {
      if (action(request) === "GetSessionToken") h.clock.gate = gate.promise;
      if (action(request) === "DescribeListeners" && !signedBySession(request)) return denied;
      return defaultAnswer(request);
    };
    const [balancer] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const listeners = h.worker.read(
      "pq.elbv2.listeners",
      "us-east-1",
      { loadBalancer: balancer?.loadBalancer ?? "" },
      null,
    );
    await vi.waitFor(() => expect(h.clock.gated).toBe(1));
    const starts = h.broker.attemptsStarted;
    const records = h.broker.records.length;
    const second = await h.connectWorker();
    for (const operation of ["sts.identity", "sts.mfa"])
      expect(await second.read(operation, "us-east-1", {}, null)).toMatchObject({ kind: "refused", reason: "phase" });
    expect(h.broker.attemptsStarted).toBe(starts);
    expect(h.broker.records).toHaveLength(records);
    gate.resolve();
    expect(rows(await listeners)[0]).toMatchObject({ protocol: "HTTPS" });
    expect(
      h.broker.records.filter(({ operation }) => operation === "sts.identity").map(({ outcome }) => outcome),
    ).toEqual(["complete", "complete"]);
  });
});

describe("the relay's one flight and the channel's settled socket", () => {
  const servers: ReturnType<typeof import("node:net").createServer>[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
  });

  it("starts no lookup or dial for the next connection until the last one's are torn down", async () => {
    const { createServer } = await import("node:net");
    let active = 0;
    let most = 0;
    const order: string[] = [];
    const ports = {
      table: productionAuthorities,
      idleMs: 5_000,
      maxBytes: 1024,
      admit: () => true,
      resolve: (_name: string, signal: AbortSignal) => {
        active++;
        most = Math.max(most, active);
        order.push("resolve");
        return new Promise<never>((_, reject) =>
          signal.addEventListener("abort", () =>
            // A lookup that outlives its cancellation, as an operating-system query can.
            setTimeout(() => {
              active--;
              order.push("settled");
              reject(new Error("abandoned"));
            }, 150),
          ),
        );
      },
      dial: () => Promise.reject(new Error("never reached")),
    };
    const path = join(makeTempDir("wd-flight-"), "r.sock");
    const server = createServer((socket) => serveRelay(socket, ports));
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(path, resolve));
    const request = { v: 1 as const, authority: "sts", partition: "aws" as const, region: "us-east-1" };
    const first = connect(path);
    first.on("error", () => undefined);
    first.write(encodeFrame(request, 1024));
    await vi.waitFor(() => expect(order).toEqual(["resolve"]));
    first.destroy();
    const second = connect(path);
    second.on("error", () => undefined);
    second.write(encodeFrame(request, 1024));
    await vi.waitFor(() => expect(order).toEqual(["resolve", "settled", "resolve"]));
    expect(most).toBe(1);
    second.destroy();
  });

  it("settles a refused admission only after its local socket has closed", async () => {
    const { createServer } = await import("node:net");
    const path = join(makeTempDir("wd-settle-"), "r.sock");
    const server = createServer((socket) =>
      serveRelay(socket, {
        table: productionAuthorities,
        idleMs: 5_000,
        maxBytes: 1024,
        admit: () => true,
        resolve: () => Promise.reject(new Error("down")),
        dial: () => Promise.reject(new Error("never reached")),
      }),
    );
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(path, resolve));
    const socket = connect(path);
    const order: string[] = [];
    socket.once("close", () => order.push("closed"));
    const refused = await openRelayChannel(
      socket,
      { v: 1, authority: "sts", partition: "aws", region: "us-east-1" },
      AbortSignal.timeout(5000),
    ).catch((error: unknown) => {
      order.push("refused");
      return error;
    });
    expect(refused).toMatchObject({ reason: "resolve" });
    expect(order).toEqual(["closed", "refused"]);
  });

  it("cancels a production lookup when its connection goes, well inside the lookup's own bound", async () => {
    const { createSocket } = await import("node:dgram");
    const dnsServer = createSocket("udp4");
    const queries: number[] = [];
    // Minimal DNS reply helper: echoes transaction id and question section, sets RCODE, optional A record answer.
    const questionEnd = (msg: Buffer): number => {
      let i = 12;
      while (i < msg.length && msg[i] !== 0) i += (msg[i] ?? 0) + 1;
      return i + 5;
    };
    const replyDns = (msg: Buffer, rcode: number, ipv4?: [number, number, number, number]): Buffer => {
      const end = questionEnd(msg);
      const header = Buffer.alloc(12);
      msg.copy(header, 0, 0, 2);
      header.writeUInt16BE(0x8180 | (rcode & 0x0f), 2);
      header.writeUInt16BE(1, 4);
      header.writeUInt16BE(ipv4 ? 1 : 0, 6);
      const question = msg.subarray(12, end);
      if (!ipv4) return Buffer.concat([header, question]);
      const answer = Buffer.from([0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, ...ipv4]);
      return Buffer.concat([header, question, answer]);
    };
    let mode: "hold" | "aaaa-servfail" | "aaaa-nxdomain" | "aaaa-nodata" = "hold";
    dnsServer.on("message", (msg, rinfo) => {
      const end = questionEnd(msg);
      const qtype = msg.readUInt16BE(end - 4);
      queries.push(qtype);
      if (mode === "hold") return;
      if (qtype === 1) {
        dnsServer.send(replyDns(msg, 0, [93, 184, 216, 34]), rinfo.port, rinfo.address);
        return;
      }
      if (qtype === 28) {
        const rcode = mode === "aaaa-servfail" ? 2 : mode === "aaaa-nxdomain" ? 3 : 0;
        dnsServer.send(replyDns(msg, rcode), rinfo.port, rinfo.address);
      }
    });
    await new Promise<void>((resolve) => dnsServer.bind(0, "127.0.0.1", resolve));
    const addr = dnsServer.address();
    const serverAddr = `127.0.0.1:${addr.port}`;
    try {
      const ports = productionRelayPorts(productionAuthorities, 4_000, 1024, [serverAddr]);
      // 1. Live in-flight UDP query is genuinely received by stub before abort cancels it.
      const stop = new AbortController();
      const began = performance.now();
      const lookup = ports.resolve("sts.us-east-1.amazonaws.com", stop.signal);
      await vi.waitFor(() => expect(queries.length).toBeGreaterThan(0));
      stop.abort();
      await expect(lookup).rejects.toMatchObject({ reason: "resolve" });
      expect(performance.now() - began).toBeLessThan(2_000);
      for (const response of ["aaaa-servfail", "aaaa-nxdomain", "aaaa-nodata"] as const) {
        mode = response;
        await expect(ports.resolve("sts.us-east-1.amazonaws.com", AbortSignal.timeout(3_000))).resolves.toEqual([
          { address: "93.184.216.34", family: 4 },
        ]);
      }
    } finally {
      await new Promise<void>((resolve) => dnsServer.close(() => resolve()));
    }
  });

  it("holds the next flight until a pending dial settles and closes its socket", async () => {
    const { createServer } = await import("node:net");
    const order: string[] = [];
    let dials = 0;
    const ports = {
      table: productionAuthorities,
      idleMs: 5_000,
      maxBytes: 1024,
      admit: () => true,
      resolve: () => Promise.resolve([{ address: "93.184.216.34", family: 4 as const }]),
      dial: (_target: unknown, signal: AbortSignal) => {
        const index = ++dials;
        order.push(`dial-${index}`);
        return new Promise<Socket>((_, reject) =>
          signal.addEventListener("abort", () =>
            setTimeout(() => {
              order.push(`closed-${index}`);
              reject(new Error("dial-cancelled"));
            }, 120),
          ),
        );
      },
    };
    const path = join(makeTempDir("wd-dial-flight-"), "r.sock");
    const server = createServer((socket) => serveRelay(socket, ports));
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(path, resolve));
    const request = { v: 1 as const, authority: "sts", partition: "aws" as const, region: "us-east-1" };
    const first = connect(path);
    first.on("error", () => undefined);
    first.write(encodeFrame(request, 1024));
    await vi.waitFor(() => expect(order).toEqual(["dial-1"]));
    first.destroy();
    const second = connect(path);
    second.on("error", () => undefined);
    second.write(encodeFrame(request, 1024));
    await vi.waitFor(() => expect(order).toEqual(["dial-1", "closed-1", "dial-2"]));
    second.destroy();
  });

  it("cuts the fresh identity read after MFA to the inventory window too", async () => {
    const h = await started({ command: "try", manifest: tryManifest, mfa: mfaPort(() => Promise.resolve("975310")) });
    expect((await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).kind).toBe("completed");
    h.respond = (request) => {
      if (action(request) === "GetSessionToken") h.hold = new Promise(() => undefined);
      if (action(request) === "DescribeLoadBalancers" && request.body.includes("2012-06-01")) return denied;
      return defaultAnswer(request);
    };
    h.clock.at += tryManifest.limits.inventoryMs - 1800;
    const began = performance.now();
    await expect(h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).rejects.toMatchObject({
      reason: "halted",
    });
    expect(performance.now() - began).toBeLessThan(3000);
    expect(h.broker.records.map(({ operation, outcome }) => `${operation} ${outcome}`).slice(-3)).toEqual([
      "pq.classic.load-balancers denied",
      "sts.mfa complete",
      "sts.identity timeout",
    ]);
  });
});

describe("continuations across an MFA renewal", () => {
  it("goes on to page three of a dependent chain denied on page two, and continues a chain begun before it", async () => {
    const h = await started({ command: "try", manifest: tryManifest, mfa: mfaPort(() => Promise.resolve("975310")) });
    h.respond = (request) => {
      if (action(request) === "DescribeListeners") {
        const marker = markerOf(request);
        if (marker === null) return listenerPage(["0000000000000001"], "l1");
        if (marker === "l1") return signedBySession(request) ? listenerPage(["0000000000000002"], "l2") : denied;
        return listenerPage(["0000000000000003"], null);
      }
      if (action(request) === "DescribeLoadBalancers" && request.body.includes("2015-12-01")) {
        const marker = markerOf(request);
        return marker === null ? balancersAnswer("us-east-1", ["web"], "b1") : balancersAnswer("us-east-1", ["more"]);
      }
      return defaultAnswer(request);
    };
    const firstBalancers = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const [balancer] = rows(firstBalancers);
    const input = { loadBalancer: balancer?.loadBalancer ?? "" };
    const one = completed(await h.worker.read("pq.elbv2.listeners", "us-east-1", input, null));
    const two = completed(await h.worker.read("pq.elbv2.listeners", "us-east-1", input, one.next));
    expect(h.broker.generation).toBe(2);
    const three = completed(await h.worker.read("pq.elbv2.listeners", "us-east-1", input, two.next));
    expect([one, two, three].flatMap((page) => rows(page).map(({ arn }) => arn?.split("/").at(-1)))).toEqual([
      "0000000000000001",
      "0000000000000002",
      "0000000000000003",
    ]);
    expect(three.next).toBeNull();
    const more = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, firstBalancers.next));
    expect(rows(more).map(({ arn }) => arn?.split("/")[2])).toEqual(["more"]);
    expect(await h.worker.read("pq.elbv2.listeners", "us-east-1", input, two.next)).toMatchObject({
      kind: "refused",
      reason: "handle",
    });
  });
});

describe("the retry the renewal was for", () => {
  it("keeps the last starts for the code, the fresh identity and the retry against a competing worker", async () => {
    const capped = { ...tryManifest, limits: { ...tryManifest.limits, attemptStarts: 6 } };
    const h = await started({ command: "try", manifest: capped, mfa: mfaPort(() => Promise.resolve("975310")) });
    const gate = deferred<void>();
    h.respond = (request): Answer => {
      if (action(request) === "GetCallerIdentity" && signedBySession(request)) h.clock.gate = gate.promise;
      if (action(request) === "DescribeListeners" && !signedBySession(request)) return denied;
      return defaultAnswer(request);
    };
    const [balancer] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const listeners = h.worker.read(
      "pq.elbv2.listeners",
      "us-east-1",
      { loadBalancer: balancer?.loadBalancer ?? "" },
      null,
    );
    await vi.waitFor(() => expect(h.clock.gated).toBe(1));
    const second = await h.connectWorker();
    expect(await second.read("pq.classic.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "refused",
      reason: "phase",
    });
    gate.resolve();
    expect(rows(await listeners)[0]).toMatchObject({ protocol: "HTTPS" });
    expect(h.broker.attemptsStarted).toBe(6);
  });

  it("completes the reserved MFA retry and holds the refusal cap even when a competing worker fills external slots or the window expires", async () => {
    const h = await started({ command: "try", manifest: tryManifest, mfa: mfaPort(() => Promise.resolve("975310")) });
    const gate = deferred<void>();
    h.respond = (request): Answer => {
      if (action(request) === "GetCallerIdentity" && signedBySession(request)) h.clock.gate = gate.promise;
      if (action(request) === "DescribeListeners" && !signedBySession(request)) return denied;
      return defaultAnswer(request);
    };
    const [balancer] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const listeners = h.worker.read(
      "pq.elbv2.listeners",
      "us-east-1",
      { loadBalancer: balancer?.loadBalancer ?? "" },
      null,
    );
    await vi.waitFor(() => expect(h.clock.gated).toBe(1));
    const unknown = "F".repeat(43);
    while (h.broker.refusals.length < LOCAL_REFUSALS - 1)
      await direct(h, "pq.elbv2.tag-keys", { loadBalancer: unknown });
    expect(h.broker.refusals).toHaveLength(LOCAL_REFUSALS - 1);
    await expect(direct(h, "pq.elbv2.tag-keys", { loadBalancer: unknown })).rejects.toMatchObject({
      name: "WorkerOverrun",
    });
    gate.resolve();
    expect(rows(await listeners)[0]).toMatchObject({ protocol: "HTTPS" });
    expect(h.broker.refusals).toHaveLength(LOCAL_REFUSALS - 1);
    // Once the reserved retry completes, the final slot returns to normal external accounting and never exceeds the cap.
    expect(await direct(h, "pq.elbv2.tag-keys", { loadBalancer: unknown })).toMatchObject({
      kind: "refused",
      reason: "handle",
    });
    expect(h.broker.refusals).toHaveLength(LOCAL_REFUSALS);
    await expect(direct(h, "pq.elbv2.tag-keys", { loadBalancer: unknown })).rejects.toMatchObject({
      name: "WorkerOverrun",
    });

    // Expired inventory window during the reserved retry: records its budget refusal inside the reserved final slot.
    const expired = await started({
      command: "try",
      manifest: tryManifest,
      mfa: mfaPort(() => Promise.resolve("975310")),
    });
    const expGate = deferred<void>();
    expired.respond = (request): Answer => {
      if (action(request) === "GetCallerIdentity" && signedBySession(request)) expired.clock.gate = expGate.promise;
      if (action(request) === "DescribeListeners" && !signedBySession(request)) return denied;
      return defaultAnswer(request);
    };
    const [expBalancer] = rows(await expired.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const expListeners = expired.worker.read(
      "pq.elbv2.listeners",
      "us-east-1",
      { loadBalancer: expBalancer?.loadBalancer ?? "" },
      null,
    );
    await vi.waitFor(() => expect(expired.clock.gated).toBe(1));
    while (expired.broker.refusals.length < LOCAL_REFUSALS - 1)
      await direct(expired, "pq.elbv2.tag-keys", { loadBalancer: unknown });
    await expect(direct(expired, "sts.identity", {})).rejects.toMatchObject({ name: "WorkerOverrun" });
    expect(expired.broker.refusals).toHaveLength(LOCAL_REFUSALS - 1);
    expired.clock.at += tryManifest.limits.inventoryMs;
    expGate.resolve();
    expect(await expListeners).toMatchObject({ kind: "refused", reason: "budget" });
    expect(expired.broker.refusals).toHaveLength(LOCAL_REFUSALS);
    expect(() => readReport(expired)).not.toThrow();
  });

  it("does not prompt when the denied item's own page cap leaves no room for its retry", async () => {
    let prompts = 0;
    const tight = variant(tryManifest, (operation) =>
      operation.id === "pq.elbv2.load-balancers" ? { pageAttempts: 2 } : {},
    );
    const h = await started({
      command: "try",
      manifest: tight,
      mfa: mfaPort(() => {
        prompts++;
        return Promise.resolve("975310");
      }),
    });
    h.respond = (request) => {
      if (action(request) !== "DescribeLoadBalancers" || !request.body.includes("2015-12-01"))
        return defaultAnswer(request);
      return markerOf(request) === null ? balancersAnswer("us-east-1", ["web"], "b1") : denied;
    };
    const first = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, first.next)).toMatchObject({
      kind: "failed",
      reason: "denied",
    });
    expect(prompts).toBe(0);
  });
});

describe("bounds on what workers can make the broker keep or wait for", () => {
  it("holds the run's refusal cap at the decision itself, whatever connections wait at once", async () => {
    const h = await started();
    const unknown = "D".repeat(43);
    while (h.broker.refusals.length < LOCAL_REFUSALS - 1)
      await direct(h, "pq.elbv2.tag-keys", { loadBalancer: unknown });
    const results = await Promise.allSettled(
      Array.from({ length: 5 }, () => direct(h, "pq.elbv2.tag-keys", { loadBalancer: unknown })),
    );
    expect(results.filter(({ status }) => status === "fulfilled")).toHaveLength(1);
    expect(
      results.filter((result) => result.status === "rejected" && result.reason?.name === "WorkerOverrun"),
    ).toHaveLength(4);
    expect(h.broker.refusals).toHaveLength(LOCAL_REFUSALS);
  });

  it("closes a worker that stops reading its answers once the drain time runs out", async () => {
    const { createServer } = await import("node:net");
    const big = "x".repeat(900 * 1024);
    const endpoint = {
      accept: () => true,
      // An answer far larger than a socket buffer, so the worker's not reading leaves it waiting to drain.
      read: () =>
        Promise.resolve({ kind: "refused", reason: "budget", receipt: { pad: big } } as unknown as Reply<
          string,
          unknown
        >),
    };
    const path = join(makeTempDir("wd-drain-"), "w.sock");
    const served: Promise<void>[] = [];
    const server = createServer((socket) => served.push(serveWorker(socket, endpoint, 1024 * 1024, 200)));
    await new Promise<void>((resolve) => server.listen(path, resolve));
    const peer = connect(path);
    peer.on("error", () => undefined);
    await new Promise<void>((resolve) => peer.once("connect", () => resolve()));
    peer.pause();
    const hello = {
      v: 1,
      hello: {
        version: 1,
        command: "post-quantum",
        release: { release: "r", manifestSha256: "0".repeat(64), authoritySha256: "0".repeat(64) },
        scope: { account: ACCOUNT, partition: "aws", region: "us-east-1" },
      },
    };
    const request = { v: 1, operation: "pq.elbv2.load-balancers", region: "us-east-1", input: {}, page: null };
    peer.write(
      Buffer.concat([
        encodeFrame(hello, 4096),
        encodeFrame({ ...request, id: 1 }, 4096),
        encodeFrame({ ...request, id: 2 }, 4096),
      ]),
    );
    const began = performance.now();
    await vi.waitFor(() => expect(served).toHaveLength(1));
    await served[0];
    expect(performance.now() - began).toBeLessThan(5_000);
    peer.destroy();
    await new Promise((resolve) => server.close(resolve));
  });
});

describe("pages and certificates", () => {
  it("refuses an empty page that names a next one, and keeps an empty last page", async () => {
    const h = await started();
    h.respond = (request) =>
      action(request) === "DescribeLoadBalancers" && request.body.includes("2015-12-01")
        ? balancersAnswer("us-east-1", [], "m1")
        : defaultAnswer(request);
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "failed",
      reason: "protocol",
    });
    expect(completed(await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).projection).toEqual([]);
  });

  it("keeps one certificate in both its roles, on one page and across pages", async () => {
    const h = await started();
    const own = `arn:aws:acm:us-east-1:${ACCOUNT}:certificate/00000000-0000-0000-0000-000000000001`;
    const extra = `arn:aws:acm:us-east-1:${ACCOUNT}:certificate/00000000-0000-0000-0000-000000000002`;
    h.respond = (request) => {
      if (action(request) !== "DescribeListenerCertificates") return defaultAnswer(request);
      return markerOf(request) === null
        ? certificatePage(
            [
              [own, true],
              [own, false],
            ],
            "c1",
          )
        : certificatePage([
            [extra, false],
            [extra, true],
          ]);
    };
    const [balancer] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const [listener] = rows(
      await h.worker.read("pq.elbv2.listeners", "us-east-1", { loadBalancer: balancer?.loadBalancer ?? "" }, null),
    );
    const input = { listener: listener?.listener ?? "" };
    const first = completed(await h.worker.read("pq.elbv2.certificates", "us-east-1", input, null));
    const second = completed(await h.worker.read("pq.elbv2.certificates", "us-east-1", input, first.next));
    expect([...rows(first), ...rows(second)]).toEqual([
      { certificateArn: own, isDefault: true },
      { certificateArn: own, isDefault: false },
      { certificateArn: extra, isDefault: false },
      { certificateArn: extra, isDefault: true },
    ]);
  });
});

describe("the sealed report after refusals it cannot admit", () => {
  it("keeps unknown-operation and out-of-run refusals out of the sealed log, and the report still reads", async () => {
    const h = await started();
    expect((await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).kind).toBe("completed");
    expect(await h.worker.read("ec2.terminate-instances", "us-east-1", {}, null)).toMatchObject({ kind: "refused" });
    expect(await h.worker.read("pq.elbv2.load-balancers", "eu-west-1", {}, null)).toMatchObject({ kind: "refused" });
    expect(await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: "E".repeat(43) }, null)).toMatchObject(
      {
        kind: "refused",
        reason: "handle",
      },
    );
    expect(h.broker.refusals.map(({ operation, reason }) => `${operation} ${reason}`)).toEqual([
      "pq.elbv2.tag-keys handle",
    ]);
    expect(() => readReport(h)).not.toThrow();
  });
});

describe("the relay forwards only after the broker read its answer", () => {
  it("refuses bytes that do not echo the answer's nonce, wherever they arrive, and forwards none of them", async () => {
    const { createServer } = await import("node:net");
    const received: Buffer[] = [];
    const upstream = createServer((socket) => socket.on("data", (chunk: Buffer) => received.push(chunk)));
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const address = upstream.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const opened: string[] = [];
    const path = join(makeTempDir("wd-ack-"), "r.sock");
    const relay = createServer((socket) =>
      serveRelay(
        socket,
        {
          table: productionAuthorities,
          idleMs: 5_000,
          maxBytes: 1 << 20,
          admit: () => true,
          resolve: () => Promise.resolve([{ address: "127.0.0.1", family: 4 }]),
          dial: (target) =>
            new Promise((resolve, reject) => {
              const out = connect({ host: target.address, port }, () => resolve(out));
              out.once("error", reject);
            }),
        },
        (event) => opened.push(event.outcome),
      ),
    );
    await new Promise<void>((resolve) => relay.listen(path, resolve));
    const request = { v: 1 as const, authority: "sts", partition: "aws" as const, region: "us-east-1" };
    const answered = (socket: Socket) => new Promise<void>((resolve) => socket.once("data", () => resolve()));
    const closedSocket = (socket: Socket) => new Promise((resolve) => socket.once("close", resolve));
    // Writes after the answer arrived, without reading it: plain bytes, and an acknowledgment with a guessed nonce.
    for (const after of [Buffer.from("\x16\x03\x01early"), encodeFrame({ v: 1, ack: "A".repeat(22) }, 1024)]) {
      const socket = connect(path);
      socket.on("error", () => undefined);
      const arrived = answered(socket);
      const gone = closedSocket(socket);
      socket.write(encodeFrame(request, 1024));
      await arrived;
      socket.write(after);
      await gone;
    }
    expect(received).toEqual([]);
    expect(opened).toEqual(["frame", "frame"]);
    const good = await openRelayChannel(connect(path), request, AbortSignal.timeout(5000));
    good.write("hello");
    await vi.waitFor(() => expect(Buffer.concat(received).toString()).toBe("hello"));
    good.destroy();
    await new Promise((resolve) => relay.close(resolve));
    await new Promise((resolve) => upstream.close(resolve));
  });
});

describe("the prompt's signal", () => {
  it("cancels the MFA prompt when its pause runs out and when the run closes", async () => {
    const signals: AbortSignal[] = [];
    const port = mfaPort((signal) => {
      signals.push(signal);
      return new Promise(() => undefined);
    });
    const h = await started({ command: "try", manifest: tryManifest, mfa: port });
    h.respond = (request) => (action(request) === "DescribeLoadBalancers" ? denied : defaultAnswer(request));
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({ reason: "denied" });
    expect(signals[0]?.aborted).toBe(true);
    const closing = await started({ command: "try", manifest: tryManifest, mfa: port });
    closing.clock.holdTimeouts = true;
    closing.respond = (request) => (action(request) === "DescribeLoadBalancers" ? denied : defaultAnswer(request));
    const pending = closing.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null);
    await vi.waitFor(() => expect(signals).toHaveLength(2));
    expect(signals[1]?.aborted).toBe(false);
    expect(closing.broker.signal.aborted).toBe(false);
    closing.broker.close();
    expect(closing.broker.signal.aborted).toBe(true);
    expect(signals[1]?.aborted).toBe(true);
    await pending.catch(() => undefined);
  });
});
