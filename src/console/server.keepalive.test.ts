import type { Server } from "node:http";
import { type AddressInfo, connect, type Socket } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { browserHeaders, consoleHarness, type Harness, VIEWER } from "./__fixtures__/signing.js";
import { html } from "./http.js";
import { createConsoleServer } from "./server.js";
import type { Route } from "./types.js";

// The load balancer keeps a connection to the console open for 90 idle seconds (idle_timeout in wardensec-edge.yaml)
// and may send the next request on it at any moment until then. A console that hangs up first turns that request into a
// 502. These tests hold real sockets open, because the limits under test are Node's own timers.

const ALB_IDLE_MS = 90_000;
/** Past headersTimeout (15 s), so a header timer that kept running between requests would have cut the socket. */
const IDLE_MS = 17_000;

interface Wire {
  readonly socket: Socket;
  /** Everything received so far. */
  readonly text: () => string;
  readonly closed: Promise<void>;
  readonly isClosed: () => boolean;
  readonly until: (wanted: string, count?: number) => Promise<void>;
}

let h: Harness;
let server: Server;
let sockets: Socket[];
let entered: () => void;
let started: Promise<void>;
let finish: () => void;

function route(path: string, handle: Route["handle"]): Route {
  return { method: "GET", pattern: new RegExp(`^${path}$`), template: path, role: "viewer", handle };
}

beforeEach(async () => {
  h = await consoleHarness();
  sockets = [];
  started = new Promise((resolve) => {
    entered = resolve;
  });
  const held = new Promise<void>((resolve) => {
    finish = resolve;
  });
  server = createConsoleServer({ ...h.deps }, [
    route("/ready", () => Promise.resolve(html(200, "<p>ready</p>"))),
    route("/held", async () => {
      entered();
      await held;
      return html(200, "<p>held</p>");
    }),
  ]);
  // Node looks for expired requests every 30 s by default: a 17 s test would end before the first look. Looking every
  // half second is what makes the header limit act inside this test. The limits themselves are the console's own.
  Object.assign(server, { connectionsCheckingInterval: 500 });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
});

afterEach(async () => {
  finish();
  for (const socket of sockets) socket.destroy();
  if (server.listening) await new Promise<void>((resolve) => server.close(() => resolve()));
});

function wire(): Wire {
  const socket = connect((server.address() as AddressInfo).port, "127.0.0.1");
  sockets.push(socket);
  let text = "";
  let gone = false;
  const closed = new Promise<void>((resolve) => {
    socket.on("close", () => {
      gone = true;
      resolve();
    });
  });
  socket.setEncoding("latin1");
  socket.on("data", (chunk: string) => {
    text += chunk;
  });
  socket.on("error", () => undefined);
  return {
    socket,
    text: () => text,
    closed,
    isClosed: () => gone,
    until: async (wanted, count = 1) => {
      while (text.split(wanted).length <= count) {
        if (gone) throw new Error(`the console closed the connection before ${count} of ${wanted}`);
        await sleep(5);
      }
    },
  };
}

function asked(path: string): string {
  const fields = Object.entries(browserHeaders(h.deps.identity, VIEWER, "GET", path));
  return [`GET ${path} HTTP/1.1`, ...fields.map(([name, value]) => `${name}: ${value}`), "", ""].join("\r\n");
}

const heads = (text: string) => text.match(/HTTP\/1\.1 \d{3}/g) ?? [];

describe("a connection the load balancer keeps open", () => {
  it("outlives the load balancer's own idle limit", () => {
    expect(server.keepAliveTimeout).toBeGreaterThan(ALB_IDLE_MS);
  });

  it("answers a second request after 17 idle seconds, and still cuts a header that never ends", async () => {
    const reused = wire();
    const slow = wire();
    const opened = performance.now();
    let cut = Number.POSITIVE_INFINITY;
    void slow.closed.then(() => {
      cut = performance.now() - opened;
    });
    reused.socket.write(asked("/ready"));
    slow.socket.write("GET /ready HTTP/1.1\r\nhost: slow.example.com\r\n");
    await reused.until("<p>ready</p>");
    await sleep(IDLE_MS);
    // The header limit acted on the slow connection, so the idle one was looked at under the same limit and kept.
    expect(cut).toBeGreaterThan(IDLE_MS - 4_000);
    expect(cut).toBeLessThan(IDLE_MS);
    expect(heads(slow.text())).toEqual(["HTTP/1.1 408"]);
    expect(reused.isClosed()).toBe(false);
    reused.socket.write(asked("/ready"));
    await reused.until("<p>ready</p>", 2);
    expect(heads(reused.text())).toEqual(["HTTP/1.1 200", "HTTP/1.1 200"]);
  }, 45_000);
});

describe("a console that was told to stop", () => {
  const stop = () => new Promise<void>((resolve) => server.close(() => resolve()));

  it("says connection: close on a response that finishes after the stop, and ends with it", async () => {
    const open = wire();
    open.socket.write(asked("/held"));
    await started;
    const stopped = stop();
    finish();
    await stopped;
    await open.closed;
    expect(heads(open.text())).toEqual(["HTTP/1.1 200"]);
    expect(open.text()).toMatch(/\r\nconnection: close\r\n/i);
    expect(open.text()).toContain("<p>held</p>");
  });

  it("leaves a response on a running console open for the next request", async () => {
    const open = wire();
    open.socket.write(asked("/ready"));
    await open.until("<p>ready</p>");
    expect(open.text()).not.toMatch(/\r\nconnection: close\r\n/i);
  });
});
