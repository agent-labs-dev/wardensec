import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { Readable } from "node:stream";
import { inspect } from "node:util";
import { NodeHttpHandler } from "@smithy/node-http-handler";
import { HttpsProxyAgent } from "https-proxy-agent";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createAgents,
  createRequestHandler,
  HttpError,
  noProxyList,
  probeTcp,
  proxyForUrl,
  RoutingHttpHandler,
  request,
  shouldProxy,
} from "./http.js";

const NO_PROXY = "169.254.170.23,10.100.0.1,.svc,sts.us-east-1.amazonaws.com,logs.us-east-1.amazonaws.com,*.internal";
const ENV = { HTTPS_PROXY: "http://egress-proxy.wardensec-egress.svc.cluster.local:3128", NO_PROXY };

type HandleArgs = Parameters<NodeHttpHandler["handle"]>;
type HandleResult = Awaited<ReturnType<NodeHttpHandler["handle"]>>;

function req(hostname: string, protocol = "https:", port?: number): HandleArgs[0] {
  return { protocol, hostname, port, method: "POST", path: "/", headers: {} } as unknown as HandleArgs[0];
}

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
});

function listen(server: Server): Promise<string> {
  servers.push(server);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(`http://127.0.0.1:${(server.address() as AddressInfo).port}`));
  });
}

describe("NO_PROXY grammar", () => {
  it("parses the list and matches exact hosts, suffixes, wildcards and ports", () => {
    expect(noProxyList({ no_proxy: " a.example, .svc ,*.internal" })).toEqual(["a.example", ".svc", "*.internal"]);
    expect(shouldProxy("sts.us-east-1.amazonaws.com", 443, ENV)).toBe(false);
    expect(shouldProxy("STS.US-EAST-1.AMAZONAWS.COM", 443, ENV)).toBe(false);
    expect(shouldProxy("ec2.eu-west-1.amazonaws.com", 443, ENV)).toBe(true);
    expect(shouldProxy("wardensec-sink.wardensec-sink.svc", 8080, ENV)).toBe(false);
    expect(shouldProxy("metrics.internal", 443, ENV)).toBe(false);
    expect(shouldProxy("169.254.170.23", 80, ENV)).toBe(false);
    expect(shouldProxy("notsts.us-east-1.amazonaws.com", 443, ENV)).toBe(true);
    expect(shouldProxy("a.example", 443, { NO_PROXY: "a.example:8443" })).toBe(true);
    expect(shouldProxy("a.example", 8443, { NO_PROXY: "a.example:8443" })).toBe(false);
    expect(shouldProxy("anything", 443, { NO_PROXY: "*" })).toBe(false);
    expect(shouldProxy("anything", 443, {})).toBe(true);
    expect(shouldProxy("[fd00:ec2::23]", 80, { NO_PROXY: "fd00:ec2::23" })).toBe(false);
  });

  it("picks the proxy for proxied hosts only, honoring case variants and all_proxy", () => {
    expect(proxyForUrl("https://ec2.eu-west-1.amazonaws.com/", ENV)).toBe(ENV.HTTPS_PROXY);
    expect(proxyForUrl("https://sts.us-east-1.amazonaws.com/", ENV)).toBeNull();
    expect(proxyForUrl("http://wardensec-sink.wardensec-sink.svc:8080/v1/digest", ENV)).toBeNull();
    expect(proxyForUrl(new URL("https://x.example/"), { https_proxy: "http://p:3128" })).toBe("http://p:3128");
    expect(proxyForUrl("https://x.example/", { all_proxy: "http://all:3128" })).toBe("http://all:3128");
    expect(proxyForUrl("https://x.example/", { HTTP_PROXY: "http://only-http:3128" })).toBeNull();
    expect(proxyForUrl("ftp://x.example/", ENV)).toBeNull();
    expect(proxyForUrl("https://x.example/", {})).toBeNull();
  });
});

describe("agents and the routing handler", () => {
  it("builds a proxy agent only when the environment names one", () => {
    const none = createAgents({});
    expect(none.proxy).toBeNull();
    expect(none.proxyUrl).toBeNull();
    const some = createAgents(ENV);
    expect(some.proxy).toBeInstanceOf(HttpsProxyAgent);
    expect(some.proxyUrl).toBe(ENV.HTTPS_PROXY);
    none.https.destroy();
    none.http.destroy();
    some.https.destroy();
    some.http.destroy();
    some.proxy?.destroy();
  });

  it("limits the whole scan proxy pool and releases idle tunnels for other destinations", () => {
    const agents = createAgents(ENV, { maxProxySockets: 64 });
    expect(agents.proxy?.maxTotalSockets).toBe(64);
    expect(agents.proxy?.keepAlive).toBe(false);
    expect(agents.https).toMatchObject({ maxTotalSockets: Number.POSITIVE_INFINITY, keepAlive: true });
  });

  it("routes each request by host and counts both paths", async () => {
    const direct = new NodeHttpHandler({});
    const proxied = new NodeHttpHandler({});
    const fake = { response: { statusCode: 200, headers: {} } } as unknown as HandleResult;
    const d = vi.spyOn(direct, "handle").mockResolvedValue(fake);
    const p = vi.spyOn(proxied, "handle").mockResolvedValue(fake);
    const handler = new RoutingHttpHandler(direct, proxied, ENV);

    await handler.handle(req("sts.us-east-1.amazonaws.com"));
    await handler.handle(req("ec2.eu-west-1.amazonaws.com"));
    await handler.handle(req("ec2.eu-west-1.amazonaws.com"));
    await handler.handle(req("wardensec-sink.wardensec-sink.svc", "http:", 8080));

    expect(d).toHaveBeenCalledTimes(2);
    expect(p).toHaveBeenCalledTimes(2);
    expect(handler.routeCounts()).toEqual({ direct: 2, proxied: 2 });
    expect(handler.hostCounts().get("ec2.eu-west-1.amazonaws.com")).toEqual({ direct: 0, proxied: 2 });
    expect(handler.hostCounts().get("sts.us-east-1.amazonaws.com")).toEqual({ direct: 1, proxied: 0 });
    // The manifest's view: proxied hosts only, attempts each, sorted.
    expect(handler.proxiedHosts()).toEqual({ "ec2.eu-west-1.amazonaws.com": 2 });
    // NodeHttpHandler resolves its config lazily on the first real request; the routing handler only forwards.
    const d2 = vi.spyOn(direct, "updateHttpClientConfig");
    const p2 = vi.spyOn(proxied, "updateHttpClientConfig");
    handler.updateHttpClientConfig("requestTimeout", 1234);
    expect(d2).toHaveBeenCalledWith("requestTimeout", 1234);
    expect(p2).toHaveBeenCalledWith("requestTimeout", 1234);
    expect(typeof handler.httpHandlerConfigs()).toBe("object");
    handler.destroy();
  });

  it("falls back to direct for every host when no proxy is configured", async () => {
    const direct = new NodeHttpHandler({});
    const fake = { response: { statusCode: 200, headers: {} } } as unknown as HandleResult;
    const d = vi.spyOn(direct, "handle").mockResolvedValue(fake);
    const handler = new RoutingHttpHandler(direct, null, { NO_PROXY });
    await handler.handle(req("ec2.eu-west-1.amazonaws.com"));
    expect(d).toHaveBeenCalledOnce();
    expect(handler.routeCounts()).toEqual({ direct: 1, proxied: 0 });
    expect(handler.proxiedHosts()).toEqual({});
    handler.destroy();
  });

  it("hands the SDK a Readable body, bounded but never a Buffer", async () => {
    // The S3 deserializer refuses a Buffer ("Unexpected stream implementation"), which failed every state read at
    // the scope step; the body still has to be complete and bounded before the SDK sees it.
    const server = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "application/xml" });
      res.end("<ListAllMyBucketsResult></ListAllMyBucketsResult>");
    });
    const base = await listen(server);
    const url = new URL(base);
    const handler = createRequestHandler({ NO_PROXY: "127.0.0.1" }, { requestTimeoutMs: 500 });
    const r = await handler.handle({
      method: "GET",
      protocol: "http:",
      hostname: url.hostname,
      port: Number(url.port),
      path: "/",
      query: {},
      headers: {},
    } as unknown as Parameters<RoutingHttpHandler["handle"]>[0]);
    const body: unknown = r.response.body;
    expect(body).toBeInstanceOf(Readable);
    expect(Buffer.isBuffer(body)).toBe(false);
    const chunks: Buffer[] = [];
    for await (const c of body as Readable) chunks.push(c as Buffer);
    expect(Buffer.concat(chunks).toString()).toContain("ListAllMyBucketsResult");
    handler.destroy();
  });

  it("ends a successful body at the request's own limit, and holds an error to the handler's", async () => {
    const closed: string[] = [];
    const server = createServer((rq, rs) => {
      rs.on("close", () => closed.push(rq.url ?? ""));
      rs.writeHead(rq.url === "/denied" ? 403 : 200, { etag: '"e"' });
      rs.write("x".repeat(64));
      // "/open" never ends on its own.
      if (rq.url !== "/open") rs.end();
    });
    const url = new URL(await listen(server));
    const handler = new RoutingHttpHandler(new NodeHttpHandler(), null, {}, { maxResponseBytes: 128 });
    const get = async (path: string, maxResponseBytes: number) => {
      const target = { protocol: "http:", hostname: url.hostname, port: Number(url.port), method: "GET", path };
      const sent = { ...target, query: {}, headers: {} } as unknown as HandleArgs[0];
      const r = await handler.handle(sent, { maxResponseBytes });
      return Buffer.concat(await (r.response.body as Readable).toArray()).length;
    };
    await expect(get("/open", 8)).rejects.toMatchObject({ name: "ResponseTooLarge", maxBytes: 8, etag: '"e"' });
    await vi.waitFor(() => expect(closed).toEqual(["/open"]));
    expect(await get("/whole", 64)).toBe(64);
    expect(await get("/denied", 8)).toBe(64);
    // A request may only lower the handler's bound.
    const low = new RoutingHttpHandler(new NodeHttpHandler(), null, {}, { maxResponseBytes: 32 });
    const target = { protocol: "http:", hostname: url.hostname, port: Number(url.port), method: "GET", path: "/whole" };
    await expect(
      low.handle({ ...target, query: {}, headers: {} } as unknown as HandleArgs[0], { maxResponseBytes: 64 }),
    ).rejects.toMatchObject({ name: "ResponseTooLarge", maxBytes: 32 });
    handler.destroy();
    low.destroy();
  });

  it("createRequestHandler wires timeouts and a proxied handler when HTTPS_PROXY is set", () => {
    const withProxy = createRequestHandler(ENV, { connectionTimeoutMs: 100, requestTimeoutMs: 200 });
    expect(withProxy.metadata.handlerProtocol).toBe("http/1.1");
    expect(withProxy).toBeInstanceOf(RoutingHttpHandler);
    expect(typeof withProxy.handle).toBe("function");
    withProxy.destroy();
    const without = createRequestHandler({});
    expect(typeof without.httpHandlerConfigs()).toBe("object");
    without.destroy();
  });
});

describe("request", () => {
  it("performs a direct request for a NO_PROXY host and returns status, headers and body", async () => {
    const server = createServer((rq, rs) => {
      let body = "";
      rq.on("data", (c: Buffer) => {
        body += c.toString();
      });
      rq.on("end", () => {
        rs.setHeader("x-echo-method", rq.method ?? "");
        rs.setHeader("content-type", "application/json");
        rs.end(JSON.stringify({ path: rq.url, body }));
      });
    });
    const base = await listen(server);
    const agents = createAgents({ ...ENV, NO_PROXY: "127.0.0.1" });
    const res = await request(
      `${base}/v1/preflight`,
      { method: "POST", body: '{"a":1}', headers: { "content-type": "application/json" }, agents },
      { ...ENV, NO_PROXY: "127.0.0.1" },
    );
    expect(res.status).toBe(200);
    expect(res.headers["x-echo-method"]).toBe("POST");
    expect(JSON.parse(res.body.toString())).toEqual({ path: "/v1/preflight", body: '{"a":1}' });
    agents.http.destroy();
    agents.https.destroy();
    agents.proxy?.destroy();
  });

  it("rejects oversized bodies and slow responses", async () => {
    const server = createServer((rq, rs) => {
      if (rq.url === "/big") rs.end("x".repeat(4096));
      // "/slow" never answers.
    });
    const base = await listen(server);
    const env = { NO_PROXY: "127.0.0.1" };
    let seen = 0;
    const onData = (bytes: number) => {
      seen += bytes;
    };
    await expect(request(`${base}/big`, { maxBytes: 1024, onData }, env)).rejects.toMatchObject({
      code: "BodyTooLarge",
    });
    expect(seen).toBeGreaterThan(1024);
    const slow = request(`${base}/slow`, { timeoutMs: 50 }, env);
    await expect(slow).rejects.toBeInstanceOf(HttpError);
    await expect(slow).rejects.toMatchObject({ code: "Timeout" });
  });

  it("tunnels a proxied https host through HTTPS_PROXY with CONNECT", async () => {
    const seen: string[] = [];
    const server = createServer();
    server.on("connect", (rq, socket) => {
      seen.push(rq.url ?? "");
      socket.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    });
    const proxy = await listen(server);
    const env = { HTTPS_PROXY: proxy, NO_PROXY: "127.0.0.1" };
    // A refused CONNECT is a policy answer, named as one and carrying the proxy's status: cell 15 proves the allowlist
    // by observing it. It is never a response — the tunnel does not exist, and treating the proxy's error page as the
    // target's own reply is what hangs a run until its deadline.
    const denied = request("https://ec2.eu-west-1.amazonaws.com/", { timeoutMs: 2000 }, env);
    await expect(denied).rejects.toMatchObject({ code: "ProxyDenied", status: 403 });
    expect(seen).toEqual(["ec2.eu-west-1.amazonaws.com:443"]);
    const dead = { ...env, HTTPS_PROXY: "http://127.0.0.1:9" };
    await expect(request("https://sts.us-east-1.amazonaws.com/", { timeoutMs: 500 }, dead)).rejects.toBeInstanceOf(
      HttpError,
    );
  });
});

describe("the proxy address in the environment", () => {
  it("tunnels through an address without a scheme, with a raw percent sign in the password", async () => {
    const seen: (string | undefined)[] = [];
    const server = createServer();
    server.on("connect", (rq, socket) => {
      seen.push(rq.url, rq.headers["proxy-authorization"]);
      socket.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    });
    const { host } = new URL(await listen(server));
    const env = { HTTPS_PROXY: `us:50%off=x@${host}` };
    const denied = request("https://ec2.eu-west-1.amazonaws.com/", { timeoutMs: 2000 }, env);
    await expect(denied).rejects.toMatchObject({ code: "ProxyDenied", status: 403 });
    expect(seen).toEqual(["ec2.eu-west-1.amazonaws.com:443", `Basic ${Buffer.from("us:50%off=x").toString("base64")}`]);
  });

  it("never repeats an unusable address, and leaves direct requests alone when only its scheme is unusable", async () => {
    let unreadable: unknown;
    try {
      createAgents({ HTTPS_PROXY: "us:hunter2@proxy:notaport" });
    } catch (e) {
      unreadable = e;
    }
    expect(unreadable).toBeInstanceOf(TypeError);
    const env = { ALL_PROXY: "socks5://us:hunter2@127.0.0.1:9", NO_PROXY: "127.0.0.1" };
    const refused = await request("https://sts.us-east-1.amazonaws.com/", { timeoutMs: 2000 }, env).catch(
      (e: unknown) => e,
    );
    expect(refused).toMatchObject({ code: "Network", cause: { message: expect.stringContaining("http or https") } });
    for (const e of [unreadable, refused]) {
      expect(inspect(e, { showHidden: true, depth: 8 })).not.toContain("hunter2");
    }
    const base = await listen(createServer((_rq, rs) => rs.end("ok")));
    expect((await request(base, {}, env)).status).toBe(200);
  });
});

describe("probeTcp", () => {
  it("reports connected for a listening port and refused for a closed one", async () => {
    const server = createServer();
    const base = await listen(server);
    const port = Number(new URL(base).port);
    expect(await probeTcp("127.0.0.1", port, 1000)).toBe("connected");
    await new Promise<void>((r) => server.close(() => r()));
    servers.splice(servers.indexOf(server), 1);
    expect(await probeTcp("127.0.0.1", port, 1000)).toBe("refused");
  });
});
