// biome-ignore lint/style/noRestrictedImports: test only. Generates a temporary certificate for the local HTTPS server.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { connect, type Socket } from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import {
  ACCOUNT,
  type Answer,
  action,
  balancersAnswer,
  type Captured,
  type Certificate,
  defaultAnswer,
  denied,
  Harness,
  identityAnswer,
  KEY_ID,
  lbArn,
  NAMES,
  SECRET,
  SESSION_SECRET,
  SESSION_TOKEN,
  throttled,
  variant,
} from "./__fixtures__/wire.js";
import { productionManifest } from "./artifacts.js";
import { BrokerHalted, Meter, OtherAccount, singleExchange } from "./broker.js";
import type { Reply } from "./contract.js";
import { encodeFrame, FrameReader } from "./ipc.js";
import { openRelayChannel, publicAddress, RelayRefused } from "./relay.js";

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
function answers(socket: Socket): Promise<unknown[]> {
  return new Promise((resolve) => {
    const reader = new FrameReader(4096);
    const seen: unknown[] = [];
    socket.on("data", (chunk: Buffer) => seen.push(...reader.push(chunk)));
    socket.on("close", () => resolve(seen));
  });
}
const leaks = (harness: Harness) =>
  [SECRET, KEY_ID, SESSION_SECRET, SESSION_TOKEN, "975310"].filter((marker) => harness.exposure().includes(marker));

describe("the local read boundary at the wire", () => {
  it("admits manifest reads, projects facts with receipts and keeps every credential inside the broker", async () => {
    const h = await started();
    const listed = await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null);
    const [balancer] = rows(listed);
    expect(balancer).toMatchObject({ arn: lbArn("us-east-1", "web"), type: "application" });
    expect(balancer?.loadBalancer).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(completed(listed).receipt).toMatchObject({ attempted: 1, completed: 1, pages: 1, outcome: "complete" });
    const listeners = await h.worker.read(
      "pq.elbv2.listeners",
      "us-east-1",
      { loadBalancer: balancer?.loadBalancer ?? "" },
      null,
    );
    expect(rows(listeners)[0]).toMatchObject({ port: 443, protocol: "HTTPS" });
    expect(h.requests.map((request) => [request.host, action(request)])).toEqual([
      ["sts.us-east-1.amazonaws.com", "GetCallerIdentity"],
      ["elasticloadbalancing.us-east-1.amazonaws.com", "DescribeLoadBalancers"],
      ["elasticloadbalancing.us-east-1.amazonaws.com", "DescribeListeners"],
    ]);
    expect(h.requests[1]?.body).toBe("Action=DescribeLoadBalancers&Version=2015-12-01&PageSize=400");
    expect(h.requests[2]?.body).toBe(
      `Action=DescribeListeners&Version=2015-12-01&LoadBalancerArn=${encodeURIComponent(lbArn("us-east-1", "web"))}&PageSize=400`,
    );
    expect(String(h.requests[1]?.headers.authorization)).toContain(
      `Credential=${KEY_ID}/20260101/us-east-1/elasticloadbalancing/aws4_request`,
    );
    for (const request of h.requests) expect(JSON.stringify(request)).not.toContain(SECRET);
    expect(h.relayEvents.map(({ authority, outcome }) => `${authority} ${outcome}`)).toEqual([
      "sts open",
      "elasticloadbalancing open",
      "elasticloadbalancing open",
    ]);
    expect(leaks(h)).toEqual([]);
  });

  it("refuses an operation, phase, parameter, Region or handle the manifest does not admit, with zero sends", async () => {
    const h = await started({ regions: ["us-east-1", "us-west-2"] });
    const [east] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const handle = east?.loadBalancer ?? "";
    const unknown = "A".repeat(43);
    const before = { requests: h.requests.length, dials: h.dials, channels: h.channels };
    const cases: [string, string, Record<string, string>, string | null, string][] = [
      ["ec2.terminate-instances", "us-east-1", {}, null, "operation"],
      ["sts.mfa", "us-east-1", {}, null, "phase"],
      ["sts.identity", "us-east-1", {}, null, "phase"],
      ["pq.elbv2.load-balancers", "us-east-1", { extra: handle }, null, "input"],
      ["pq.elbv2.listeners", "us-east-1", { loadBalancer: handle, extra: handle }, null, "input"],
      ["pq.elbv2.listeners", "us-east-1", { loadBalancer: unknown }, null, "handle"],
      ["pq.elbv2.listeners", "us-west-2", { loadBalancer: handle }, null, "handle"],
      ["pq.elbv2.tag-keys", "us-east-1", { loadBalancer: handle }, null, "handle"],
      ["pq.elbv2.load-balancers", "us-east-1", {}, unknown, "handle"],
      ["pq.elbv2.load-balancers", "us-gov-west-1", {}, null, "operation"],
      ["pq.elbv2.load-balancers", "eu-west-1", {}, null, "scope"],
      ["pq.cloudfront.distributions", "us-west-2", {}, null, "scope"],
    ];
    for (const [operation, region, input, page, reason] of cases) {
      const reply = await h.worker.read(operation, region, input, page);
      expect({ operation, region, reply: reply.kind, reason: reply.kind === "refused" ? reply.reason : null }).toEqual({
        operation,
        region,
        reply: "refused",
        reason,
      });
    }
    expect({ requests: h.requests.length, dials: h.dials, channels: h.channels }).toEqual(before);
    // The sealed log keeps the refusals its reader admits: a manifest operation in a Region of the run.
    const sealed = cases.filter(
      ([operation, region]) =>
        productionManifest.operations.some(({ id }) => id === operation) && h.regions.includes(region),
    );
    expect(h.broker.refusals.map(({ reason }) => reason)).toEqual(sealed.map((item) => item[4]));
    expect(leaks(h)).toEqual([]);
  });

  it("closes a worker that sends a URL, header, endpoint, account, raw marker or an oversized frame", async () => {
    const h = await started();
    const base = { v: 1, id: 1, operation: "pq.elbv2.load-balancers", region: "us-east-1", input: {}, page: null };
    const frames: [string, Buffer][] = [
      ["url", encodeFrame({ ...base, url: "https://169.254.169.254/" }, 1 << 20)],
      ["header", encodeFrame({ ...base, headers: { "x-amz-target": "ec2.TerminateInstances" } }, 1 << 20)],
      ["endpoint", encodeFrame({ ...base, endpoint: "proxy.example.test:3128" }, 1 << 20)],
      ["account", encodeFrame({ ...base, account: "000000000002" }, 1 << 20)],
      ["raw marker", encodeFrame({ ...base, page: "m2" }, 1 << 20)],
      [
        "raw ARN",
        encodeFrame(
          { ...base, operation: "pq.elbv2.listeners", input: { loadBalancer: lbArn("us-east-1", "web") } },
          1 << 20,
        ),
      ],
      ["Region host", encodeFrame({ ...base, region: "us-east-1.example.test" }, 1 << 20)],
      ["oversized", encodeFrame({ ...base, pad: "x".repeat(256 * 1024) }, 1 << 20)],
    ];
    for (const [name, frame] of frames) {
      const socket = await h.rawWorker();
      const answer = answers(socket);
      socket.write(Buffer.concat([encodeFrame(h.hello(), 4096), frame]));
      expect({ name, frames: await answer }).toEqual({ name, frames: [{ v: 1, id: null, rejected: "frame" }] });
    }
    expect(inventory(h)).toEqual([]);
  });

  it("closes a worker whose release or scope differs from the run's", async () => {
    const h = await started();
    for (const change of [
      { release: { ...h.release, manifestSha256: "0".repeat(64) } },
      { scope: { account: "000000000002", partition: "aws", region: "us-east-1" } },
      { command: "try" },
    ]) {
      const socket = await h.rawWorker();
      const answer = answers(socket);
      socket.write(encodeFrame(h.hello(change), 4096));
      expect(await answer).toEqual([{ v: 1, id: null, rejected: "release" }]);
    }
    expect(inventory(h)).toEqual([]);
  });

  it("never follows a redirect: one request, one relay socket, a protocol failure and nothing projected", async () => {
    const h = await started();
    h.respond = (request) =>
      action(request) === "DescribeLoadBalancers"
        ? { status: 302, headers: { location: "https://cloudfront.amazonaws.com/2020-05-31/distribution" }, body: "" }
        : defaultAnswer(request);
    const opened = h.relayEvents.length;
    const reply = await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null);
    expect(reply).toMatchObject({ kind: "failed", reason: "protocol" });
    expect(inventory(h).map((request) => `${request.host} ${action(request)}`)).toEqual([
      "elasticloadbalancing.us-east-1.amazonaws.com DescribeLoadBalancers",
    ]);
    expect(h.relayEvents.length - opened).toBe(1);
  });

  it("refuses the metadata address, private and mixed answers, and any non-admitted authority before a dial", async () => {
    const regions = ["us-east-1", "us-east-2", "us-west-1"];
    const h = await started({ regions });
    h.admit = publicAddress;
    const dials = h.dials;
    const reads = regions.flatMap((region) =>
      ["pq.elbv2.load-balancers", "pq.classic.load-balancers"].map((operation) => [operation, region] as const),
    );
    for (const [index, answer] of [
      [{ address: "169.254.169.254", family: 4 as const }],
      [{ address: "127.0.0.1", family: 4 as const }],
      [{ address: "10.0.0.5", family: 4 as const }],
      [{ address: "::ffff:169.254.169.254", family: 6 as const }],
      [{ address: "fd00:ec2::254", family: 6 as const }],
      [
        { address: "52.94.133.131", family: 4 as const },
        { address: "172.16.0.9", family: 4 as const },
      ],
    ].entries()) {
      h.resolve = () => answer;
      const [operation, region] = reads[index] ?? ["", ""];
      const reply = await h.worker.read(operation, region, {}, null);
      expect(reply).toMatchObject({ kind: "failed", reason: "unavailable" });
      expect(h.relayEvents.at(-1)).toEqual({ authority: "elasticloadbalancing", outcome: "address" });
    }
    expect(h.dials).toBe(dials);
    const relay = (request: Parameters<typeof openRelayChannel>[1]) =>
      openRelayChannel(connect(h.relayPath), request, AbortSignal.timeout(5_000));
    for (const request of [
      { v: 1 as const, authority: "ec2", partition: "aws" as const, region: "us-east-1" },
      { v: 1 as const, authority: "sts", partition: "aws-cn" as const, region: "us-east-1" },
      { v: 1 as const, authority: "cloudfront", partition: "aws" as const, region: "us-east-1" },
      { v: 1 as const, authority: "sts", partition: "aws" as const, region: null },
    ])
      await expect(relay(request)).rejects.toEqual(new RelayRefused("authority"));
    const smuggled = await new Promise<string>((resolve) => {
      const socket = connect(h.relayPath, () =>
        socket.write("CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"),
      );
      const seen: Buffer[] = [];
      socket.on("data", (chunk: Buffer) => seen.push(chunk));
      socket.on("close", () => resolve(Buffer.concat(seen).subarray(4).toString()));
    });
    expect(JSON.parse(smuggled)).toEqual({ v: 1, open: false, reason: "frame" });
    expect(h.dials).toBe(dials);
  });

  it("refuses a TLS peer whose certificate names another host, before any HTTP byte", async () => {
    const h = new Harness(certificate(["other.example.test"]));
    harnesses.push(h);
    await h.listen();
    await expect(h.broker.bind(ACCOUNT, null)).rejects.toThrow(BrokerHalted);
    expect(h.requests).toEqual([]);
    expect(h.relayEvents).toEqual([{ authority: "sts", outcome: "open" }]);
  });

  it("refuses an AWS body over 4 MiB and a projection over the frame limit", async () => {
    const h = await started();
    h.respond = (request) =>
      action(request) === "DescribeLoadBalancers"
        ? { body: Buffer.alloc(4 * 1024 * 1024 + 1, 32) }
        : defaultAnswer(request);
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "failed",
      reason: "protocol",
    });
    const small = variant(productionManifest, () => ({}));
    const tight = { ...small, limits: { ...small.limits, frameBytes: 2048 } };
    const narrow = await started({ manifest: tight });
    narrow.respond = (request) =>
      action(request) === "DescribeLoadBalancers"
        ? balancersAnswer(
            "us-east-1",
            Array.from({ length: 30 }, (_, index) => `lb${index}`),
          )
        : defaultAnswer(request);
    expect(await narrow.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "failed",
      reason: "protocol",
    });
    expect(leaks(h)).toEqual([]);
  });

  it("refuses a cyclic page token and a replayed page handle", async () => {
    const h = await started();
    h.respond = (request) => {
      if (action(request) !== "DescribeLoadBalancers") return defaultAnswer(request);
      const marker = new URLSearchParams(request.body).get("Marker");
      return balancersAnswer("us-east-1", [marker ?? "first"], marker === null ? "m1" : marker === "m1" ? "m2" : "m1");
    };
    const first = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    expect(first.next).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const second = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, first.next));
    const sends = inventory(h).length;
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, first.next)).toMatchObject({
      kind: "refused",
      reason: "handle",
    });
    expect(inventory(h).length).toBe(sends);
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, second.next)).toMatchObject({
      kind: "failed",
      reason: "protocol",
    });
    expect(JSON.stringify(h.workerFrames.map(String))).not.toMatch(/"m[12]"/);
  });

  it("charges every start before the socket: the cap, failures before headers, one in flight, two a second", async () => {
    const capped = { ...productionManifest, limits: { ...productionManifest.limits, attemptStarts: 6 } };
    const regions = ["us-east-1", "us-east-2", "us-west-1", "us-west-2"];
    const h = new Harness(tls, { manifest: capped, regions });
    harnesses.push(h);
    await h.listen();
    const identity = await h.broker.discover();
    await h.broker.bind(identity.account, identity);
    h.broker.acknowledge();
    await h.connectWorker();
    h.resolve = () => {
      throw new Error("resolver down");
    };
    const replies: string[] = [];
    for (const region of regions) {
      for (const operation of ["pq.classic.load-balancers", "pq.elbv2.load-balancers"]) {
        const reply = await h.worker.read(operation, region, {}, null);
        replies.push(reply.kind === "refused" ? `refused ${reply.reason}` : `${reply.kind}`);
      }
    }
    expect(replies).toEqual([...Array(4).fill("failed"), ...Array(4).fill("refused budget")]);
    expect(h.broker.attemptsStarted).toBe(6);
    expect(h.channels).toBe(6);
    expect(h.relayEvents.filter(({ outcome }) => outcome === "resolve")).toHaveLength(4);
    expect(h.dialTimes.every((at, index) => index === 0 || at - (h.dialTimes[index - 1] ?? 0) >= 500)).toBe(true);
    expect(h.broker.records.map(({ outcome }) => outcome)).toEqual(["complete", ...Array(4).fill("unavailable")]);
  });

  it("closes the inventory window 90 seconds after the scope was acknowledged", async () => {
    const h = await started();
    expect((await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).kind).toBe("completed");
    h.clock.at += productionManifest.limits.inventoryMs;
    const sends = h.requests.length;
    expect(await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "refused",
      reason: "budget",
    });
    expect(h.requests).toHaveLength(sends);
  });

  it("refuses a frame whose declared length is over the limit before its body arrives", () => {
    const reader = new FrameReader(productionManifest.limits.frameBytes);
    const header = Buffer.alloc(4);
    header.writeUInt32BE(productionManifest.limits.frameBytes + 1);
    expect(() => reader.push(header)).toThrow("FRAME_BYTES_LIMIT");
    const exact = new FrameReader(16);
    expect(exact.push(encodeFrame("x".repeat(14), 16))).toEqual(["x".repeat(14)]);
    expect(() => encodeFrame("x".repeat(15), 16)).toThrow("FRAME_BYTES_LIMIT");
    expect(() => new FrameReader(64).push(Buffer.from([0, 0, 0, 2, 0x7b, 0xff]))).toThrow("FRAME_MALFORMED");
  });

  it("starts the 101st attempt nowhere: the meter refuses it with the production cap", () => {
    let at = 0;
    const clock = { now: () => new Date(0), monotonic: () => at, sleep: () => Promise.resolve() };
    const meter = new Meter(productionManifest.limits, clock);
    for (let start = 0; start < 100; start++) {
      expect(meter.available(false)).toBe(true);
      meter.charge();
      meter.release();
      at += 500;
    }
    expect(meter.available(false)).toBe(false);
    expect(() => meter.charge()).toThrow("METER_REFUSED");
    expect(meter.started).toBe(100);
    const busy = new Meter(productionManifest.limits, clock);
    busy.charge();
    expect(busy.available(false)).toBe(false);
    expect(() => busy.charge()).toThrow("METER_REFUSED");
    busy.release();
    expect(busy.available(false)).toBe(true);
  });

  it("allows one HTTP exchange per admitted attempt", async () => {
    let sent = 0;
    const once = singleExchange(() => {
      sent++;
      return Promise.resolve({ status: 200, headers: {}, body: Buffer.alloc(0) });
    });
    const request = {
      method: "POST",
      host: "sts.us-east-1.amazonaws.com",
      path: "/",
      queryString: "",
      headers: {},
      body: Buffer.alloc(0),
      maxResponseBytes: 1,
      deadlineMs: 1,
    };
    await once(request);
    await expect(once(request)).rejects.toThrow("one exchange per admitted attempt");
    expect(sent).toBe(1);
  });

  it("keeps one read in flight and refuses a concurrent one without a send", async () => {
    const h = await started();
    let release: () => void = () => undefined;
    h.hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    const hello = {
      version: 1 as const,
      command: "post-quantum" as const,
      release: h.release,
      scope: { account: ACCOUNT, partition: "aws" as const, region: "us-east-1" },
    };
    const first = h.broker.read(hello, {
      v: 1,
      id: 1,
      operation: "pq.elbv2.load-balancers",
      region: "us-east-1",
      input: {},
      page: null,
    });
    while (h.active === 0) await new Promise((resolve) => setTimeout(resolve, 5));
    const second = await h.broker.read(hello, {
      v: 1,
      id: 2,
      operation: "pq.classic.load-balancers",
      region: "us-east-1",
      input: {},
      page: null,
    });
    expect(second).toMatchObject({ kind: "refused", reason: "budget" });
    h.hold = null;
    release();
    expect((await first).kind).toBe("completed");
    expect(h.maxActive).toBe(1);
    expect(inventory(h)).toHaveLength(1);
  });

  it("charges a throttle retry as a new attempt, once, and stops at the 40-page cap", async () => {
    const h = await started();
    let calls = 0;
    h.respond = (request) => {
      if (action(request) !== "DescribeLoadBalancers") return defaultAnswer(request);
      calls++;
      return calls === 1 ? throttled : balancersAnswer("us-east-1", [`lb${calls}`], `m${calls}`);
    };
    let reply = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    expect(reply.receipt).toMatchObject({ attempted: 2, completed: 1 });
    expect(h.broker.records.map(({ outcome, page }) => `${page} ${outcome}`).slice(1)).toEqual([
      "1 throttled",
      "1 complete",
    ]);
    for (let page = 2; page <= 39; page++) {
      reply = completed(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, reply.next));
    }
    const sends = inventory(h).length;
    expect(sends).toBe(40);
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, reply.next)).toMatchObject({
      kind: "refused",
      reason: "budget",
      receipt: { outcome: "partial" },
    });
    expect(inventory(h)).toHaveLength(sends);
    const twice = await started();
    twice.respond = (request) => (action(request) === "DescribeLoadBalancers" ? throttled : defaultAnswer(request));
    expect(await twice.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "failed",
      reason: "throttled",
      receipt: { attempted: 2, completed: 0 },
    });
    expect(inventory(twice)).toHaveLength(2);
  });

  it("caps distinct items per operation and Region", async () => {
    const limited = variant(productionManifest, (operation) =>
      operation.id === "pq.elbv2.tag-keys" ? { distinctItems: 1 } : {},
    );
    const h = await started({ manifest: limited });
    h.respond = (request) =>
      action(request) === "DescribeLoadBalancers" ? balancersAnswer("us-east-1", ["a", "b"]) : defaultAnswer(request);
    const [a, b] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    expect(
      (await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: a?.tagSource ?? "" }, null)).kind,
    ).toBe("completed");
    const sends = inventory(h).length;
    expect(
      await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: b?.tagSource ?? "" }, null),
    ).toMatchObject({
      kind: "refused",
      reason: "budget",
    });
    expect(inventory(h)).toHaveLength(sends);
  });
});

describe("identity, scope and the one MFA retry at the wire", () => {
  const tryManifest = variant(productionManifest, (operation) =>
    operation.phase === "inventory" ? { commands: ["try", "post-quantum"] } : {},
  );
  const signedBySession = (request: Captured) =>
    String(request.headers.authorization).includes("Credential=ASIAFIXTURESESSION01/");

  it("stops before inventory when the account AWS names is not the pinned one", async () => {
    const h = new Harness(tls);
    harnesses.push(h);
    await h.listen();
    const refused = await h.broker.bind("000000000002", null).catch((error: unknown) => error);
    // One identity read, then the halt: it carries the account AWS named and nothing else, and no inventory follows.
    expect(refused).toBeInstanceOf(OtherAccount);
    expect(refused).toMatchObject({ message: "EXPECTED_ACCOUNT_MISMATCH", found: ACCOUNT });
    expect(() => h.broker.acknowledge()).toThrow(BrokerHalted);
    expect(h.requests.map(action)).toEqual(["GetCallerIdentity"]);
  });

  it("binds a discovered run only to the same principal, read again through the ledger", async () => {
    const h = new Harness(tls);
    harnesses.push(h);
    await h.listen();
    const found = await h.broker.discover();
    expect(found).toMatchObject({ account: ACCOUNT, partition: "aws", kind: "iam-user" });
    h.respond = () => identityAnswer(`arn:aws:iam::${ACCOUNT}:user/someone-else`);
    await expect(h.broker.bind(found.account, found)).rejects.toThrow("IDENTITY_CHANGED");
    expect(h.broker.discoveryRecord).toMatchObject({ operation: "sts.identity", outcome: "complete", ordinal: 0 });
    expect(h.broker.records.map(({ operation, ordinal }) => `${ordinal} ${operation}`)).toEqual(["1 sts.identity"]);
  });

  it("retries a denied read once after one MFA code and refuses every handle of the earlier generation", async () => {
    let prompts = 0;
    const h = await started({
      command: "try",
      manifest: tryManifest,
      mfa: {
        serial: `arn:aws:iam::${ACCOUNT}:mfa/fixture`,
        code: () => {
          prompts++;
          return Promise.resolve("975310");
        },
      },
    });
    h.respond = (request): Answer => {
      const name = action(request);
      if (name === "DescribeListeners" || name === "DescribeTags")
        return signedBySession(request) ? defaultAnswer(request) : denied;
      return defaultAnswer(request);
    };
    const [balancer] = rows(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null));
    const stale = balancer?.tagSource ?? "";
    const listeners = await h.worker.read(
      "pq.elbv2.listeners",
      "us-east-1",
      { loadBalancer: balancer?.loadBalancer ?? "" },
      null,
    );
    expect(rows(listeners)[0]).toMatchObject({ protocol: "HTTPS" });
    expect(prompts).toBe(1);
    expect(h.broker.generation).toBe(2);
    expect(
      h.broker.records.map(({ operation, generation, outcome }) => `${operation} ${generation} ${outcome}`),
    ).toEqual([
      "sts.identity 1 complete",
      "pq.elbv2.load-balancers 1 complete",
      "pq.elbv2.listeners 1 denied",
      "sts.mfa 1 complete",
      "sts.identity 2 complete",
      "pq.elbv2.listeners 2 complete",
    ]);
    const mfa = h.requests.find((request) => action(request) === "GetSessionToken");
    expect(mfa?.body).toBe(
      `Action=GetSessionToken&Version=2011-06-15&SerialNumber=${encodeURIComponent(`arn:aws:iam::${ACCOUNT}:mfa/fixture`)}&TokenCode=975310&DurationSeconds=900`,
    );
    expect(String(mfa?.headers.authorization)).toContain(`Credential=${KEY_ID}/`);
    const sends = h.requests.length;
    expect(await h.worker.read("pq.elbv2.tag-keys", "us-east-1", { loadBalancer: stale }, null)).toMatchObject({
      kind: "refused",
      reason: "handle",
    });
    expect(h.requests).toHaveLength(sends);
    h.respond = (request) => (action(request) === "DescribeLoadBalancers" ? denied : defaultAnswer(request));
    expect(await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).toMatchObject({
      kind: "failed",
      reason: "denied",
    });
    expect(prompts).toBe(1);
    expect(leaks(h)).toEqual([]);
  });

  it("asks for a code at most once in a run, and never for a root key", async () => {
    let prompts = 0;
    const mfa = {
      serial: `arn:aws:iam::${ACCOUNT}:mfa/fixture`,
      code: () => {
        prompts++;
        return Promise.resolve(null);
      },
    };
    const h = await started({ command: "try", manifest: tryManifest, mfa });
    h.respond = (request) => (action(request) === "DescribeLoadBalancers" ? denied : defaultAnswer(request));
    expect(await h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({ reason: "denied" });
    expect(await h.worker.read("pq.classic.load-balancers", "us-east-1", {}, null)).toMatchObject({ reason: "denied" });
    expect(prompts).toBe(1);
    expect(h.requests.filter((request) => action(request) === "GetSessionToken")).toEqual([]);
    const root = new Harness(tls, { command: "try", manifest: tryManifest, mfa });
    harnesses.push(root);
    await root.listen();
    root.respond = (request) =>
      action(request) === "DescribeLoadBalancers" ? denied : identityAnswer(`arn:aws:iam::${ACCOUNT}:root`);
    await root.broker.bind(ACCOUNT, null);
    root.broker.acknowledge();
    await root.connectWorker();
    expect(await root.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).toMatchObject({
      reason: "denied",
    });
    expect(prompts).toBe(1);
  });

  it("halts the run when the fresh identity after MFA names another principal", async () => {
    const h = await started({
      command: "try",
      manifest: tryManifest,
      mfa: { serial: `arn:aws:iam::${ACCOUNT}:mfa/fixture`, code: () => Promise.resolve("975310") },
    });
    h.respond = (request) => {
      if (action(request) === "GetCallerIdentity" && signedBySession(request))
        return identityAnswer(`arn:aws:iam::${ACCOUNT}:user/other`);
      if (action(request) === "DescribeLoadBalancers")
        return signedBySession(request) ? defaultAnswer(request) : denied;
      return defaultAnswer(request);
    };
    await expect(h.worker.read("pq.elbv2.load-balancers", "us-east-1", {}, null)).rejects.toMatchObject({
      reason: "halted",
    });
    expect(h.requests.filter((request) => action(request) === "DescribeLoadBalancers")).toHaveLength(1);
  });
});
