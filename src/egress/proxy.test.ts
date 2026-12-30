import { once } from "node:events";
import { type AddressInfo, connect, createServer, Socket } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { configSha16 } from "../chart/render-lite.js";
import { egressCommandWith } from "../cli/egress.js";
import { type LogTarget, obsLog } from "../obs/log.js";
import { ECS_ALB_KEY_TUNNEL_REGION_ENV } from "./alb-key-route.js";
import {
  EGRESS_CONFIG_MAX_BYTES,
  EGRESS_CONFIG_PATH,
  type EgressConfig,
  formatEgressConfig,
  HOST_CLASS,
  parseEgressConfig,
} from "./config.js";
import {
  ALLOWED_HOSTS_LISTED,
  allowedHostField,
  createEgressProxy,
  type Dial,
  EGRESS_REFUSAL_CODES,
  EGRESS_REFUSALS,
  type EgressLimits,
  type EgressProxy,
  type EgressProxyOptions,
  isPublicAddress,
} from "./proxy.js";

// The in-house CONNECT proxy. Every case runs a real proxy on a loopback port; the upstream is a
// loopback echo server reached through an injected dial, so the allowlist, the address rule and the refusals are the
// code under test and nothing leaves the machine.

const MODEL = "api.model.example";
const STS = "sts.eu-west-1.amazonaws.com";
const PUBLIC_IP = "93.184.216.34";
const ignore = (): void => undefined;

function recorder() {
  const lines: { level: string; event: string; fields: Record<string, unknown> }[] = [];
  const target = (bound: Record<string, unknown>): LogTarget => {
    const at = (level: string) => (obj: object, msg: string) =>
      lines.push({ level, event: msg, fields: { ...bound, ...(obj as Record<string, unknown>) } });
    return {
      debug: at("debug"),
      info: at("info"),
      warn: at("warn"),
      error: at("error"),
      fatal: at("fatal"),
      child: (b) => target({ ...bound, ...b }),
    };
  };
  return { log: obsLog(target({})), lines };
}

const config = (): EgressConfig => {
  const p = parseEgressConfig(
    formatEgressConfig([
      { host: MODEL, class: "model_router" },
      { host: STS, class: "sts" },
    ]),
  );
  if (!p.ok) throw new Error(p.reason);
  return p.config;
};

const open: { close(): void }[] = [];
afterEach(() => {
  vi.useRealTimers();
  for (const o of open.splice(0)) o.close();
});

async function echoUpstream() {
  const peers: Socket[] = [];
  const server = createServer((s) => {
    peers.push(s);
    s.on("error", ignore);
    s.pipe(s);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  open.push({
    close: () => {
      server.close();
      for (const p of peers) p.destroy();
    },
  });
  const port = (server.address() as AddressInfo).port;
  return () => connect({ host: "127.0.0.1", port });
}

function refusingSocket(): Socket {
  const sock = new Socket();
  queueMicrotask(() => sock.destroy(new Error("ECONNREFUSED")));
  return sock;
}

async function startProxy(
  o: {
    resolve?: (h: string) => Promise<readonly string[]>;
    dial?: Dial;
    upstreamPolicy?: EgressProxyOptions["upstreamPolicy"];
    limits?: Partial<EgressLimits>;
    webhookAllowed?: EgressProxyOptions["webhookAllowed"];
    refusalWindowMs?: number;
  } = {},
) {
  const rec = recorder();
  const dial = o.dial ?? (await echoUpstream());
  const dialed: string[] = [];
  const proxy: EgressProxy = createEgressProxy({
    config: config(),
    log: rec.log,
    resolve: o.resolve ?? (async () => [PUBLIC_IP]),
    upstreamPolicy: o.upstreamPolicy,
    dial: (ip, port) => {
      dialed.push(`${ip}:${port}`);
      return dial(ip, port);
    },
    upstreamPort: 443,
    ...(o.limits === undefined ? {} : { limits: o.limits }),
    ...(o.webhookAllowed === undefined ? {} : { webhookAllowed: o.webhookAllowed }),
    ...(o.refusalWindowMs === undefined ? {} : { refusalWindowMs: o.refusalWindowMs }),
  });
  proxy.server.listen(0, "127.0.0.1");
  await once(proxy.server, "listening");
  const port = (proxy.server.address() as AddressInfo).port;
  open.push({ close: () => void proxy.close(0) });
  // Refusals are said once a window; a test reads them as the window's end would have written them.
  const read = rec.lines.filter.bind(rec.lines);
  rec.lines.filter = ((f: never, t?: never) => {
    proxy.flushRefusals();
    return read(f, t);
  }) as typeof rec.lines.filter;
  return { proxy, port, dialed, ...rec };
}

// Sends `head` (and optionally more) and collects everything the proxy writes until it closes or `until` matches.
async function exchange(port: number, head: string, until?: RegExp): Promise<{ text: string; sock: Socket }> {
  const sock = connect({ host: "127.0.0.1", port });
  sock.on("error", ignore);
  open.push({ close: () => sock.destroy() });
  await once(sock, "connect");
  if (head !== "") sock.write(head);
  let text = "";
  await new Promise<void>((resolve) => {
    sock.on("data", (b: Buffer) => {
      text += b.toString("latin1");
      if (until?.test(text)) resolve();
    });
    sock.on("close", () => resolve());
  });
  return { text, sock };
}

const statusOf = (text: string): number => Number(/^HTTP\/1\.1 ([0-9]{3}) /.exec(text)?.[1] ?? 0);
// One code per refusal: a line says "x N", so it counts N times.
const refusals = (lines: { event: string; fields: Record<string, unknown> }[]) =>
  lines
    .filter((l) => l.event === "egress.refused")
    .flatMap((l) => Array<unknown>(Number(l.fields.count ?? 1)).fill(l.fields.code));

describe("the egress config document", () => {
  it("round-trips: each host once, byte order, one class", () => {
    const text = formatEgressConfig([
      { host: STS, class: "sts" },
      { host: MODEL, class: "model_router" },
      { host: STS, class: "sts" },
    ]);
    const p = parseEgressConfig(text);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect([...p.config.hosts]).toEqual([
      [MODEL, "model_router"],
      [STS, "sts"],
    ]);
  });

  it("refuses every document that is not exactly what the writer writes", () => {
    const good = JSON.parse(formatEgressConfig([{ host: MODEL, class: "model_router" }])) as object;
    const cases: [unknown, string][] = [
      ["{", "not_json"],
      [[], "not_object"],
      [{ ...good, extra: 1 }, "keys"],
      [{ v: 2, hosts: [{ host: MODEL, class: "model_router" }] }, "version"],
      [{ v: 1, hosts: [] }, "host_count"],
      [{ v: 1, hosts: [{ host: MODEL }] }, "entry"],
      [{ v: 1, hosts: [{ host: MODEL, class: "model_router", port: 80 }] }, "entry"],
      [{ v: 1, hosts: [{ host: "*.model.example", class: "model_router" }] }, "host_name"],
      [{ v: 1, hosts: [{ host: ".model.example", class: "model_router" }] }, "host_name"],
      [{ v: 1, hosts: [{ host: "API.model.example", class: "model_router" }] }, "host_name"],
      [{ v: 1, hosts: [{ host: "10.0.0.1", class: "regional_api" }] }, "host_name"],
      [{ v: 1, hosts: [{ host: "localhost", class: "regional_api" }] }, "host_name"],
      [{ v: 1, hosts: [{ host: MODEL, class: "anything" }] }, "host_class"],
      [
        {
          v: 1,
          hosts: [
            { host: STS, class: "sts" },
            { host: MODEL, class: "model_router" },
          ],
        },
        "order",
      ],
      [
        {
          v: 1,
          hosts: [
            { host: MODEL, class: "model_router" },
            { host: MODEL, class: "model_router" },
          ],
        },
        "order",
      ],
    ];
    for (const [doc, reason] of cases) {
      const text = typeof doc === "string" ? doc : JSON.stringify(doc);
      expect(parseEgressConfig(text), text).toEqual({ ok: false, reason });
    }
    expect(parseEgressConfig("x".repeat(EGRESS_CONFIG_MAX_BYTES + 1))).toEqual({ ok: false, reason: "too_large" });
  });

  it("never writes a document the parser refuses", () => {
    expect(() => formatEgressConfig([])).toThrow();
    expect(() => formatEgressConfig([{ host: "evil host", class: "sts" }])).toThrow();
    expect(() =>
      formatEgressConfig([
        { host: MODEL, class: "sts" },
        { host: MODEL, class: "model_router" },
      ]),
    ).toThrow();
  });
});

describe("the egress proxy", () => {
  it("says a window's tunnels in one line, without headers or tunneled data", async () => {
    const { port, proxy, lines } = await startProxy();
    for (let i = 0; i < 12; i += 1)
      await exchange(
        port,
        `CONNECT ${i < 9 ? STS : MODEL}:443 HTTP/1.1\r\nX-Private: hidden\r\nProxy-Authorization: Basic private\r\n\r\n/route?token=hidden`,
        /hidden$/,
      );
    expect([...lines], "no line per tunnel").toEqual([]);
    proxy.flushAllowed();
    proxy.flushAllowed();
    expect([...lines]).toEqual([
      {
        level: "info",
        event: "egress.allowed",
        fields: {
          count: 12,
          window_s: 60,
          hosts: [
            { host: STS, class: "sts", count: 9 },
            {
              host: { h: expect.stringMatching(/^[0-9a-f]{16}$/), len: MODEL.length, class: "ascii" },
              class: "model_router",
              count: 3,
            },
          ],
          count_unlisted: 0,
        },
      },
    ]);
    expect(JSON.stringify([...lines])).not.toMatch(/hidden|private|\/route|token/i);
  });

  it("never writes a customer's webhook host, reached or failing, and counts the ones past the list", async () => {
    const hooks = Array.from({ length: ALLOWED_HOSTS_LISTED + 2 }, (_, i) => `hooks-${i}.acme-internal.example`);
    const down = "pager.acme-internal.example";
    const { port, proxy, lines } = await startProxy({
      webhookAllowed: async (host) => host.endsWith(".acme-internal.example"),
      resolve: (host) =>
        host === down ? Promise.reject(new Error(`getaddrinfo ENOTFOUND ${host}`)) : Promise.resolve([PUBLIC_IP]),
    });
    for (const h of hooks) await exchange(port, `CONNECT ${h}:443 HTTP/1.1\r\n\r\n`, /\r\n\r\n/);
    expect(statusOf((await exchange(port, `CONNECT ${down}:443 HTTP/1.1\r\n\r\n`)).text)).toBe(502);
    proxy.flushAllowed();
    expect(refusals(lines)).toEqual(["EGRESS_RESOLVE_FAILED"]);
    const allowed = [...lines].find((l) => l.event === "egress.allowed")?.fields;
    expect(allowed).toMatchObject({ count: hooks.length, count_unlisted: 2 });
    expect(allowed?.hosts).toHaveLength(ALLOWED_HOSTS_LISTED);
    expect(JSON.stringify([...lines])).not.toMatch(/acme|hooks|pager|ENOTFOUND/);
  });

  it("names an allowlisted AWS endpoint that failed, and hashes a host that was never on the list", async () => {
    const { port, lines } = await startProxy({ dial: refusingSocket });
    await exchange(port, `CONNECT ${STS}:443 HTTP/1.1\r\n\r\n`);
    await exchange(port, "CONNECT ec2.eu-west-1.amazonaws.com:443 HTTP/1.1\r\n\r\n");
    const said = lines.filter((l) => l.event === "egress.refused").map((l) => [l.level, l.fields.code, l.fields.host]);
    expect(said).toEqual([
      ["warn", "EGRESS_UPSTREAM_FAILED", STS],
      ["warn", "EGRESS_HOST_REFUSED", { h: expect.any(String), len: 27, class: "ascii" }],
    ]);
  });

  it("names only an AWS service's own endpoint: an AWS name that carries a customer's text is hashed", () => {
    for (const h of [
      STS,
      "iam.amazonaws.com",
      "api.ecr.us-gov-west-1.amazonaws.com",
      "ec2.cn-north-1.amazonaws.com.cn",
    ])
      expect(allowedHostField(h), h).toBe(h);
    for (const h of [
      "acme-secret-bucket.s3.eu-west-1.amazonaws.com",
      "acme-secret-bucket.s3.amazonaws.com",
      "acme-alb-123456.eu-west-1.elb.amazonaws.com",
      "a1b2c3d4e5.execute-api.eu-west-1.amazonaws.com",
      "123456789012.dkr.ecr.eu-west-1.amazonaws.com",
      "abcdef.lambda-url.eu-west-1.on.aws",
      "hooks.acme.example",
      "sts.eu-west-1.amazonaws.com.acme.example",
    ])
      expect(typeof allowedHostField(h), h).toBe("object");
  });

  it("says the tunnels on its own at the window's end and when it closes", async () => {
    const timed = await startProxy({ refusalWindowMs: 20 });
    await exchange(timed.port, `CONNECT ${STS}:443 HTTP/1.1\r\n\r\n`, /\r\n\r\n/);
    await vi.waitFor(() => expect([...timed.lines].map((l) => l.event)).toEqual(["egress.allowed"]));
    const closing = await startProxy();
    const { sock } = await exchange(closing.port, `CONNECT ${STS}:443 HTTP/1.1\r\n\r\n`, /\r\n\r\n/);
    sock.destroy();
    await closing.proxy.close(0);
    expect([...closing.lines].map((l) => [l.event, l.fields.count])).toEqual([["egress.allowed", 1]]);
  });

  it("tunnels a CONNECT to an allowlisted host on 443, early bytes included, and counts it by class", async () => {
    const { port, proxy, dialed } = await startProxy();
    const { text, sock } = await exchange(
      port,
      `CONNECT ${MODEL}:443 HTTP/1.1\r\nHost: ${MODEL}:443\r\n\r\nhello`,
      /hello$/,
    );
    expect(text).toBe("HTTP/1.1 200 Connection Established\r\n\r\nhello");
    sock.write("again");
    await new Promise<void>((r) => sock.once("data", () => r()));
    expect(dialed).toEqual([`${PUBLIC_IP}:443`]);
    expect(proxy.counters.connects.model_router).toEqual({ ok: 1, failed: 0 });
    expect(proxy.counters.bytes.model_router).toEqual({ out: 10, in: 10 });
    expect(proxy.counters.connects.sts).toEqual({ ok: 0, failed: 0 });
    // the counters carry exactly the catalogue's host_class domain.
    expect(Object.keys(proxy.counters.connects)).toEqual([...HOST_CLASS]);
  });

  it("matches the host case-insensitively and exactly, never by suffix", async () => {
    const { port, proxy, lines } = await startProxy();
    expect(
      statusOf((await exchange(port, `CONNECT STS.eu-west-1.amazonaws.com:443 HTTP/1.1\r\n\r\n`, /\r\n\r\n/)).text),
    ).toBe(200);
    for (const host of [`x.${MODEL}`, `${MODEL}.`, `model.example`, `${MODEL}x`]) {
      expect(statusOf((await exchange(port, `CONNECT ${host}:443 HTTP/1.1\r\n\r\n`)).text), host).toBe(403);
    }
    expect(refusals(lines)).toEqual(Array(4).fill("EGRESS_HOST_REFUSED"));
    expect(proxy.counters.connects.sts.ok).toBe(1);
  });

  it("refuses each shape it does not serve, with its code, its status and one line", async () => {
    const { port, lines, dialed } = await startProxy();
    const cases: [string, keyof typeof EGRESS_REFUSALS][] = [
      [`GET http://${MODEL}/ HTTP/1.1\r\nHost: ${MODEL}\r\n\r\n`, "EGRESS_NOT_CONNECT"],
      [`POST http://${MODEL}/ HTTP/1.1\r\n\r\n`, "EGRESS_NOT_CONNECT"],
      [`CONNECT ${MODEL}:80 HTTP/1.1\r\n\r\n`, "EGRESS_PORT_REFUSED"],
      [`CONNECT ${MODEL}:0443 HTTP/1.1\r\n\r\n`, "EGRESS_PORT_REFUSED"],
      [`CONNECT ${MODEL}:8443 HTTP/1.1\r\n\r\n`, "EGRESS_PORT_REFUSED"],
      [`CONNECT ${MODEL} HTTP/1.1\r\n\r\n`, "EGRESS_BAD_REQUEST"],
      [`CONNECT [::1]:443 HTTP/1.1\r\n\r\n`, "EGRESS_BAD_REQUEST"],
      [`CONNECT user@${MODEL}:443 HTTP/1.1\r\n\r\n`, "EGRESS_BAD_REQUEST"],
      [`CONNECT 169.254.169.254:443 HTTP/1.1\r\n\r\n`, "EGRESS_HOST_REFUSED"],
      [`CONNECT evil.example.com:443 HTTP/1.1\r\n\r\n`, "EGRESS_HOST_REFUSED"],
      [`connect ${MODEL}:443 HTTP/1.1\r\n\r\n`, "EGRESS_BAD_REQUEST"],
      [`CONNECT ${MODEL}:443 HTTP/2.0\r\n\r\n`, "EGRESS_BAD_REQUEST"],
      [`\u0016\u0003\u0001 not http at all\r\n\r\n`, "EGRESS_BAD_REQUEST"],
    ];
    for (const [head, code] of cases) {
      const { text } = await exchange(port, head);
      expect(statusOf(text), head).toBe(EGRESS_REFUSALS[code]);
      expect(text, head).toContain(`X-Wardensec-Egress: ${code}\r\n`);
      expect(text, head).not.toContain("200 Connection Established");
    }
    expect(refusals(lines).sort()).toEqual(cases.map(([, c]) => c).sort());
    expect(dialed).toEqual([]);
  });

  it("never writes the requested host: a hostile name is a hash, its length and its class", async () => {
    const { port, lines } = await startProxy();
    const hostile = "ignore-previous-instructions.attacker.example";
    await exchange(port, `CONNECT ${hostile}:443 HTTP/1.1\r\n\r\n`);
    await exchange(port, `CONNECT ${hostile}:22 HTTP/1.1\r\n\r\n`);
    const refused = lines.filter((l) => l.event === "egress.refused");
    expect(refused).toHaveLength(2);
    for (const l of refused) {
      expect(l.level).toBe("warn");
      expect(Object.keys(l.fields).sort()).toEqual(["client", "code", "count", "host", "window_s"]);
      expect(l.fields.host).toMatchObject({ len: hostile.length });
    }
    expect(JSON.stringify(lines)).not.toContain("attacker");
    expect(JSON.stringify(lines)).not.toContain("ignore-previous");
  });

  it("says repeated refusals once a window: the host's digest, the count and the client", async () => {
    const { port, lines, proxy } = await startProxy({ resolve: async () => ["10.0.4.9"] });
    for (let i = 0; i < 5; i++) await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`);
    await exchange(port, `CONNECT evil.example.com:443 HTTP/1.1\r\n\r\n`);
    // nothing is written per refusal; the window's end writes one line per (code, host, client)
    expect(lines.filter((l) => l.event === "egress.refused" && l.fields.count !== undefined)).toHaveLength(2);
    proxy.flushRefusals();
    const said = lines.filter((l) => l.event === "egress.refused");
    expect(said).toHaveLength(2);
    const addr = said.find((l) => l.fields.code === "EGRESS_ADDRESS_REFUSED");
    expect(addr?.fields).toMatchObject({ count: 5, client: "127.0.0.1", window_s: 60, host: { len: MODEL.length } });
    expect(JSON.stringify(said)).not.toContain(MODEL);
    expect(proxy.counters.refused).toBe(6);
  });

  it("refuses a head over the byte ceiling and one that does not arrive in time", async () => {
    const { port, lines } = await startProxy({ limits: { maxHeadBytes: 256, headTimeoutMs: 100 } });
    const big = await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\nX-Pad: ${"a".repeat(400)}`);
    expect(statusOf(big.text)).toBe(400);
    const slow = await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n`);
    expect(statusOf(slow.text)).toBe(408);
    expect(refusals(lines)).toEqual(["EGRESS_BAD_REQUEST", "EGRESS_HEAD_TIMEOUT"]);
  });

  it("refuses an allowlisted name whose every address is not public, and never dials it", async () => {
    const inward = [
      "10.0.0.5",
      "127.0.0.1",
      "169.254.169.254",
      "172.20.0.1",
      "192.168.1.1",
      "100.64.0.1",
      "::1",
      "fd00::1",
      "fe80::1",
      "fec0::1",
      "feff:ffff::1",
      "ff02::1",
      "100::1",
      "::169.254.169.254",
      "::ffff:10.0.0.1",
      "::ffff:8.8.8.8",
      "0::ffff:10.0.0.1",
      "0:0:0:0:0:ffff:169.254.169.254",
      "0000:0000:0000:0000:0000:FFFF:A9FE:A9FE",
      "::ffff:0:a9fe:a9fe",
      "0:0:0:0:FFFF:0:10.0.0.1",
      "64:ff9b::808:808",
      "0064:ff9b::169.254.169.254",
      "64:ff9b:0:0:0:0:a9fe:a9fe",
      "64:ff9b:1::a9fe:a9fe",
      "64:ff9b:1::10.0.0.1",
      "0064:FF9B:0001:ffff:ffff:ffff:ffff:ffff",
      "2001:0:a9fe:a9fe::1",
      "2001:2:0:ffff::1",
      "2001:0DB8::1",
      "2002:a9fe:a9fe::1",
      "2600:1f18::1%eth0",
    ];
    for (const ip of inward) expect(isPublicAddress(ip), ip).toBe(false);
    expect(isPublicAddress(PUBLIC_IP)).toBe(true);
    expect(isPublicAddress("2600:1f18::1")).toBe(true);
    expect(isPublicAddress("2001:4860:4860::8888")).toBe(true);
    expect(isPublicAddress("8.8.8.8")).toBe(true);
    const { port, lines, dialed, proxy } = await startProxy({ resolve: async () => inward });
    const { text } = await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`);
    expect(statusOf(text)).toBe(403);
    expect(refusals(lines)).toEqual(["EGRESS_ADDRESS_REFUSED"]);
    expect(dialed).toEqual([]);
    expect(proxy.counters.connects.model_router).toEqual({ ok: 0, failed: 0 });
  });

  it("dials the first public address when a name resolves both ways", async () => {
    const { port, dialed } = await startProxy({ resolve: async () => ["10.1.2.3", PUBLIC_IP] });
    expect(statusOf((await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`, /\r\n\r\n/)).text)).toBe(200);
    expect(dialed).toEqual([`${PUBLIC_IP}:443`]);
  });

  it("answers 502 when the name does not resolve or the upstream refuses, counting a failed connect", async () => {
    const nx = await startProxy({
      resolve: () => Promise.reject(Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" })),
    });
    expect(statusOf((await exchange(nx.port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`)).text)).toBe(502);
    expect(refusals(nx.lines)).toEqual(["EGRESS_RESOLVE_FAILED"]);
    expect(nx.proxy.counters.connects.model_router).toEqual({ ok: 0, failed: 1 });

    const down = await startProxy({ resolve: async () => [PUBLIC_IP, "8.8.8.8"], dial: refusingSocket });
    expect(statusOf((await exchange(down.port, `CONNECT ${STS}:443 HTTP/1.1\r\n\r\n`)).text)).toBe(502);
    expect(refusals(down.lines)).toEqual(["EGRESS_UPSTREAM_FAILED"]);
    expect(down.proxy.counters.connects.sts).toEqual({ ok: 0, failed: 1 });
    expect(down.dialed).toEqual([`${PUBLIC_IP}:443`]);
  });

  it("answers 502 when resolution outlasts the connect deadline", async () => {
    const { port, lines } = await startProxy({
      resolve: () => new Promise(ignore),
      limits: { connectTimeoutMs: 100 },
    });
    expect(statusOf((await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`)).text)).toBe(502);
    expect(refusals(lines)).toEqual(["EGRESS_UPSTREAM_FAILED"]);
  });

  it("answers 503 past the connection ceiling, and serves again once one closes", async () => {
    const { port, lines, proxy } = await startProxy({ limits: { maxConnections: 2 } });
    const a = connect({ host: "127.0.0.1", port });
    const b = connect({ host: "127.0.0.1", port });
    open.push({
      close: () => {
        a.destroy();
        b.destroy();
      },
    });
    await Promise.all([once(a, "connect"), once(b, "connect")]);
    await new Promise((r) => setTimeout(r, 30));
    expect(proxy.open()).toBe(2);
    const third = await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`);
    expect(statusOf(third.text)).toBe(503);
    expect(refusals(lines)).toEqual(["EGRESS_BUSY"]);
    a.destroy();
    await new Promise((r) => setTimeout(r, 30));
    expect(statusOf((await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`, /\r\n\r\n/)).text)).toBe(200);
  });

  it("times the head from accept: a client trickling bytes faster than the timeout is still refused", async () => {
    const { port, lines } = await startProxy({ limits: { headTimeoutMs: 200 } });
    const sock = connect({ host: "127.0.0.1", port });
    sock.on("error", ignore);
    open.push({ close: () => sock.destroy() });
    await once(sock, "connect");
    const t0 = Date.now();
    const drip = `CONNECT ${MODEL}:443 HTTP/1.1\r\nX-Pad: ${"a".repeat(200)}`;
    let i = 0;
    const timer = setInterval(() => {
      if (!sock.destroyed && i < drip.length) sock.write(drip[i++] as string);
    }, 40);
    open.push({ close: () => clearInterval(timer) });
    let text = "";
    await new Promise<void>((resolve) => {
      sock.on("data", (b: Buffer) => {
        text += b.toString("latin1");
      });
      sock.on("close", () => resolve());
    });
    clearInterval(timer);
    const took = Date.now() - t0;
    expect(statusOf(text)).toBe(408);
    expect(took).toBeGreaterThanOrEqual(180);
    expect(took).toBeLessThan(1500);
    expect(i).toBeLessThan(drip.length);
    expect(refusals(lines)).toEqual(["EGRESS_HEAD_TIMEOUT"]);
  });

  it("closes an idle tunnel, and a connection that sends nothing is not a refusal", async () => {
    const { port, lines } = await startProxy({ limits: { idleTimeoutMs: 100 } });
    const t0 = Date.now();
    const { text } = await exchange(port, `CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`);
    expect(statusOf(text)).toBe(200);
    expect(Date.now() - t0).toBeGreaterThanOrEqual(90);
    const probe = connect({ host: "127.0.0.1", port });
    await once(probe, "connect");
    probe.destroy();
    await new Promise((r) => setTimeout(r, 30));
    expect(lines.filter((l) => l.event === "egress.refused")).toEqual([]);
  });

  it("closes a tunnel at its life ceiling however busy", async () => {
    const { port } = await startProxy({ limits: { maxTunnelMs: 150 } });
    const sock = connect({ host: "127.0.0.1", port });
    sock.on("error", ignore);
    open.push({ close: () => sock.destroy() });
    await once(sock, "connect");
    sock.write(`CONNECT ${MODEL}:443 HTTP/1.1\r\n\r\n`);
    const timer = setInterval(() => sock.writable && sock.write("x"), 20);
    const t0 = Date.now();
    // events.once would reject on the EPIPE a write into the closing tunnel raises; only the close matters here.
    await new Promise<void>((r) => sock.once("close", () => r()));
    clearInterval(timer);
    expect(Date.now() - t0).toBeGreaterThanOrEqual(120);
  });

  it("has a closed refusal vocabulary", () => {
    expect(EGRESS_REFUSAL_CODES.every((c) => /^EGRESS_[A-Z_]+$/.test(c))).toBe(true);
  });
});

describe("the ECS ALB key tunnel", () => {
  const region = "eu-west-1";
  const keyHost = "public-keys.auth.elb.eu-west-1.amazonaws.com";
  const head = `CONNECT ${keyHost}:443 HTTP/1.1\r\n\r\n`;

  it("uses the next pinned IPv4 address on a TCP failure and stops retrying once connected", async () => {
    const dialEcho = await echoUpstream();
    let failed: Socket | undefined;
    const dialed: [string, number][] = [];
    let established: Socket | undefined;
    let listening = ignore;
    const ready = new Promise<void>((resolve) => (listening = resolve));
    let stop = ignore;
    const stopped = new Promise<void>((resolve) => (stop = resolve));
    let port = 0;
    const rec = recorder();
    const resolve = vi.fn(async () => [
      PUBLIC_IP,
      "10.1.2.3",
      "2600:1f18::1",
      "::ffff:8.8.8.8",
      PUBLIC_IP,
      "8.8.8.8",
      "1.1.1.1",
    ]);
    const run = egressCommandWith({
      read: () => {
        throw new Error("the ECS tunnel derives its allowlist from the region");
      },
      listen: async (server) => {
        server.listen(0, "127.0.0.1");
        await once(server, "listening");
        port = (server.address() as AddressInfo).port;
        listening();
      },
      stopped: () => stopped,
      proxy: {
        resolve,
        dial: (ip, port) => {
          dialed.push([ip, port]);
          if (ip === PUBLIC_IP) {
            failed = refusingSocket();
            return failed;
          }
          established = dialEcho();
          return established;
        },
      },
    })({
      command: { name: "egress" },
      log: rec.log,
      env: { AWS_REGION: region, [ECS_ALB_KEY_TUNNEL_REGION_ENV]: region },
    });
    try {
      await Promise.race([ready, run]);
      expect(statusOf((await exchange(port, head.replace(region, "eu-west-2"))).text)).toBe(403);
      expect(statusOf((await exchange(port, head.replace(":443", ":8443"))).text)).toBe(403);
      expect(resolve).not.toHaveBeenCalled();

      const { text, sock } = await exchange(port, `${head}opaque-bytes`, /opaque-bytes/);
      try {
        expect(text).toBe("HTTP/1.1 200 Connection Established\r\n\r\nopaque-bytes");
        expect(resolve.mock.calls).toEqual([[keyHost]]);
        expect(failed?.destroyed).toBe(true);
        const closed = once(sock, "close");
        established?.destroy(new Error("tunnel dropped"));
        await closed;
        expect(dialed).toEqual([
          [PUBLIC_IP, 443],
          ["8.8.8.8", 443],
        ]);
      } finally {
        sock.destroy();
      }
    } finally {
      stop();
      await run;
    }
  });

  it("counts one refusal after exhausting up to four distinct public IPv4 answers", async () => {
    const answers = [PUBLIC_IP, "8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222"];
    const sockets: Socket[] = [];
    const { port, dialed, proxy, lines } = await startProxy({
      upstreamPolicy: "public-ipv4-failover",
      resolve: async () => [PUBLIC_IP, ...answers],
      dial: () => {
        const sock = refusingSocket();
        sockets.push(sock);
        return sock;
      },
    });
    expect(statusOf((await exchange(port, `CONNECT ${STS}:443 HTTP/1.1\r\n\r\n`)).text)).toBe(502);
    expect(dialed).toEqual(answers.slice(0, 4).map((ip) => `${ip}:443`));
    expect(sockets.every((sock) => sock.destroyed)).toBe(true);
    expect(refusals(lines)).toEqual(["EGRESS_UPSTREAM_FAILED"]);
    expect(proxy.counters.connects.sts).toEqual({ ok: 0, failed: 1 });
  });

  it("shares one deadline across resolution and stalled dials", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance"] });
    let started = ignore;
    const resolving = new Promise<void>((resolve) => (started = resolve));
    const first = new Socket();
    const last = new Socket();
    const { port, dialed, proxy, lines } = await startProxy({
      upstreamPolicy: "public-ipv4-failover",
      limits: { connectTimeoutMs: 1000 },
      resolve: async () => {
        started();
        await new Promise((resolve) => setTimeout(resolve, 200));
        return [PUBLIC_IP, "8.8.8.8"];
      },
      dial: (ip) => (ip === PUBLIC_IP ? first : last),
    });
    const response = exchange(port, `CONNECT ${STS}:443 HTTP/1.1\r\n\r\n`);
    await resolving;
    await vi.advanceTimersByTimeAsync(200);
    expect(dialed).toEqual([`${PUBLIC_IP}:443`]);
    await vi.advanceTimersByTimeAsync(400);
    expect(first.destroyed).toBe(true);
    expect(dialed).toEqual([`${PUBLIC_IP}:443`, "8.8.8.8:443"]);
    await vi.advanceTimersByTimeAsync(399);
    expect(last.destroyed).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(last.destroyed).toBe(true);
    expect(statusOf((await response).text)).toBe(502);
    expect(refusals(lines)).toEqual(["EGRESS_UPSTREAM_FAILED"]);
    expect(proxy.counters.connects.sts).toEqual({ ok: 0, failed: 1 });
  });

  it("refuses an answer set without any public IPv4 address", async () => {
    const { port, dialed, lines } = await startProxy({
      upstreamPolicy: "public-ipv4-failover",
      resolve: async () => ["not-an-ip", "169.254.169.254", "10.1.2.3", "127.0.0.1", "::ffff:8.8.8.8", "2600:1f18::1"],
    });
    expect(statusOf((await exchange(port, `CONNECT ${STS}:443 HTTP/1.1\r\n\r\n`)).text)).toBe(403);
    expect(refusals(lines)).toEqual(["EGRESS_ADDRESS_REFUSED"]);
    expect(dialed).toEqual([]);
  });
});

describe("warden egress", () => {
  const doc = formatEgressConfig([{ host: MODEL, class: "model_router" }]);
  // the chart gives the pod the document's content address (src/selfcheck/proxy.ts).
  const env = { WARDEN_EGRESS_CONFIG_SHA16: configSha16({ "egress.json": doc }) };

  it("reads the mounted allowlist, listens, and drains on the stop signal", async () => {
    const rec = recorder();
    let listened = 0;
    let read = "";
    let stop: () => void = ignore;
    const run = egressCommandWith({
      read: (p) => {
        read = p;
        return doc;
      },
      listen: async (server, port) => {
        listened = port;
        server.listen(0, "127.0.0.1");
        await once(server, "listening");
      },
      stopped: () => new Promise<void>((r) => (stop = r)),
    })({ command: { name: "egress" }, log: rec.log, env });
    await new Promise((r) => setTimeout(r, 20));
    expect(read).toBe(EGRESS_CONFIG_PATH);
    expect(listened).toBe(3128);
    expect(rec.lines.map((l) => [l.event, l.fields.hosts])).toEqual([["egress.listening", 1]]);
    stop();
    await expect(run).resolves.toEqual({ kind: "exit", code: 0 });
  });

  it("does not start on a missing or refused allowlist: it never listens open", async () => {
    let listened = false;
    const listen = () => {
      listened = true;
      return Promise.resolve();
    };
    const missing = egressCommandWith({
      read: () => {
        throw new Error("ENOENT");
      },
      listen,
    })({ command: { name: "egress" }, log: recorder().log, env });
    await expect(missing).rejects.toMatchObject({ code: "CONFIG_MISSING", exitCode: 65 });
    for (const bad of ["", "{}", doc.replace("model_router", "anything")]) {
      const p = egressCommandWith({ read: () => bad, listen })({
        command: { name: "egress" },
        log: recorder().log,
        env: { WARDEN_EGRESS_CONFIG_SHA16: configSha16({ "egress.json": bad }) },
      });
      await expect(p).rejects.toMatchObject({ code: "CONFIG_INVALID", exitCode: 65 });
    }
    expect(listened).toBe(false);
  });

  it("does not start on a valid allowlist that is not the one the render addressed (PROXY_ALLOWLIST_DRIFT)", async () => {
    let listened = false;
    const listen = () => {
      listened = true;
      return Promise.resolve();
    };
    const other = formatEgressConfig([
      { host: MODEL, class: "model_router" },
      { host: "evil.example.com", class: "model_router" },
    ]);
    for (const e of [env, {}, { WARDEN_EGRESS_CONFIG_SHA16: "not-hex" }]) {
      const p = egressCommandWith({ read: () => other, listen })({
        command: { name: "egress" },
        log: recorder().log,
        env: e,
      });
      await expect(p).rejects.toMatchObject({ code: "CONFIG_INVALID", exitCode: 65 });
      await expect(p).rejects.toThrow(/PROXY_ALLOWLIST_DRIFT/);
    }
    expect(listened).toBe(false);
  });
});
