import { createServer, type Server, type Socket } from "node:net";
import { inspect } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import { awsProxyFor, ConnectTunnelAgent, parseProxyUrl, TunnelRefused } from "./proxy.js";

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

// Resolves once the socket has closed. The guard only ends the wait for a socket that never closes.
async function closed(socket: Socket): Promise<void> {
  if (socket.destroyed) return;
  let guard: NodeJS.Timeout | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      guard = setTimeout(() => reject(new Error("The proxy socket stayed open")), 10_000);
      socket.once("close", () => resolve());
    });
  } finally {
    clearTimeout(guard);
  }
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
    const socket = p.sockets[0];
    if (socket === undefined) throw new Error("The proxy accepted no socket");
    await closed(socket);
    expect(socket.destroyed).toBe(true);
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

describe("the proxy address", () => {
  it("dials an address without a scheme over plain http", async () => {
    let head = "";
    const p = await proxyAnswering("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", (h) => (head = h));
    for (const address of [`127.0.0.1:${p.port}`, `localhost:${p.port}`, `user:pass@127.0.0.1:${p.port}`]) {
      head = "";
      expect(await open(address), address).toMatchObject({ status: 407 });
      expect(head, address).toContain("CONNECT lambda.us-east-1.amazonaws.com:443 HTTP/1.1\r\n");
    }
  });

  it.each([
    ["proxy.corp:3128", "http:", "proxy.corp:3128"],
    ["10.0.0.5:3128", "http:", "10.0.0.5:3128"],
    ["proxy.corp", "http:", "proxy.corp"],
    ["[fd00::5]:3128", "http:", "[fd00::5]:3128"],
    ["http://proxy.corp:3128", "http:", "proxy.corp:3128"],
    ["https://proxy.corp:3128", "https:", "proxy.corp:3128"],
  ])("reads %s", (value, protocol, host) => {
    expect(parseProxyUrl(value)).toMatchObject({ protocol, host });
  });

  it.each([
    ["us:50%off", "us:50%off"],
    ["us:100%", "us:100%"],
    ["us:50%off%3Dx", "us:50%off=x"],
    ["us:50%off=x", "us:50%off=x"],
    ["us:%ff", "us:%ff"],
    ["us%40er:p%25ss", "us@er:p%ss"],
  ])("sends the credentials %s as %s", async (written, sent) => {
    let head = "";
    const p = await proxyAnswering("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", (h) => (head = h));
    await open(`http://${written}@127.0.0.1:${p.port}`);
    expect(head).toContain(`Proxy-Authorization: Basic ${Buffer.from(sent).toString("base64")}\r\n`);
  });

  it.each(["ftp://us:hunter2@proxy:3128", "socks5://us:hunter2@proxy:1080", "us:hunter2@proxy:notaport"])(
    "refuses an unusable address without repeating it: %#",
    (value) => {
      let error: unknown;
      try {
        new ConnectTunnelAgent(value, 5000, { keepAlive: false, maxSockets: 1 });
      } catch (e) {
        error = e;
      }
      expect(error).toBeInstanceOf(TypeError);
      expect(inspect(error, { showHidden: true, depth: 5 })).not.toContain("hunter2");
    },
  );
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
