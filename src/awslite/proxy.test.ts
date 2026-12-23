import { createServer, type Server, type Socket } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { awsProxyFor, ConnectTunnelAgent, TunnelRefused } from "./proxy.js";

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(() => r(null)))));
});

async function proxyAnswering(
  reply: string,
  seen?: (head: string) => void,
): Promise<{ port: number; sockets: Socket[] }> {
  const sockets: Socket[] = [];
  const server = createServer((s) => {
    sockets.push(s);
    s.once("data", (d) => {
      seen?.(d.toString("latin1"));
      s.write(reply);
    });
    s.on("error", () => undefined);
  });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  return { port: (server.address() as { port: number }).port, sockets };
}

function open(url: string): Promise<Error | null> {
  const agent = new ConnectTunnelAgent(url, 5000, { keepAlive: false, maxSockets: 1 });
  return new Promise((resolve) => {
    agent.createConnection({ host: "lambda.us-east-1.amazonaws.com", port: 443 }, (err, stream) => {
      stream?.destroy();
      resolve(err);
    });
  });
}

describe("ConnectTunnelAgent", () => {
  it("answers at once, and drops the proxy socket, when bytes follow a 200 reply", async () => {
    const p = await proxyAnswering("HTTP/1.1 200 OK\r\n\r\nGARBAGE");
    const err = await Promise.race([
      open(`http://127.0.0.1:${p.port}`),
      new Promise<"hung">((r) => setTimeout(() => r("hung"), 2000)),
    ]);
    expect(err).toBeInstanceOf(TunnelRefused);
    expect((err as TunnelRefused).causeCode).toBe("BAD_REPLY");
    await new Promise((r) => setTimeout(r, 50));
    expect(p.sockets[0]?.destroyed).toBe(true);
  });

  it("refuses a status other than 200 with the status", async () => {
    const p = await proxyAnswering("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
    const err = await open(`http://127.0.0.1:${p.port}`);
    expect(err).toBeInstanceOf(TunnelRefused);
    expect((err as TunnelRefused).status).toBe(407);
  });

  it("sends user:pass from the proxy URL as Basic proxy credentials", async () => {
    let head = "";
    const p = await proxyAnswering("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", (h) => (head = h));
    await open(`http://us%40er:p%3Ass@127.0.0.1:${p.port}`);
    expect(head).toContain(`Proxy-Authorization: Basic ${Buffer.from("us@er:p:ss").toString("base64")}\r\n`);
  });
});

describe("awsProxyFor", () => {
  it("falls back to http_proxy for an https target, and honours NO_PROXY", () => {
    const url = "https://lambda.us-east-1.amazonaws.com/";
    expect(awsProxyFor(url, { HTTP_PROXY: "http://p:3128" })).toBe("http://p:3128");
    expect(awsProxyFor(url, { https_proxy: "http://a:1", http_proxy: "http://b:2" })).toBe("http://a:1");
    expect(awsProxyFor(url, { http_proxy: "http://b:2", no_proxy: ".amazonaws.com" })).toBeNull();
    expect(awsProxyFor(url, {})).toBeNull();
  });
});
