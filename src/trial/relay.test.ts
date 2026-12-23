import { Resolver } from "node:dns/promises";
import { connect, createServer, type Server, type Socket } from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { productionAuthorities } from "./artifacts.js";
import { encodeFrame } from "./ipc.js";
import {
  openRelayChannel,
  productionRelayPorts,
  publicAddress,
  type RelayEvent,
  type RelayPorts,
  serveRelay,
} from "./relay.js";

describe("production relay resolution", () => {
  const lookup = () =>
    productionRelayPorts(productionAuthorities, 1_000, 1024).resolve(
      "relay.example.test",
      new AbortController().signal,
    );
  const v4 = "52.94.133.131";
  const v6 = "2600:1f18::1";

  it.each(["ESERVFAIL", "ETIMEOUT", "ENOTFOUND", "EREFUSED"])("keeps public IPv4 on AAAA %s", async (code) => {
    vi.spyOn(Resolver.prototype, "resolve4").mockResolvedValue([v4]);
    vi.spyOn(Resolver.prototype, "resolve6").mockRejectedValue({ code });
    await expect(lookup()).resolves.toEqual([{ address: v4, family: 4 }]);
  });

  it("keeps public IPv6 when A fails", async () => {
    vi.spyOn(Resolver.prototype, "resolve4").mockRejectedValue({ code: "ETIMEOUT" });
    vi.spyOn(Resolver.prototype, "resolve6").mockResolvedValue([v6]);
    await expect(lookup()).resolves.toEqual([{ address: v6, family: 6 }]);
  });

  it("refuses failed and empty answers", async () => {
    vi.spyOn(Resolver.prototype, "resolve4").mockRejectedValueOnce({ code: "ETIMEOUT" }).mockResolvedValueOnce([]);
    vi.spyOn(Resolver.prototype, "resolve6").mockRejectedValueOnce({ code: "ESERVFAIL" }).mockResolvedValueOnce([]);
    for (let i = 0; i < 2; i++) await expect(lookup()).rejects.toMatchObject({ reason: "resolve" });
  });
});

describe("the relay's address rule", () => {
  it("admits only well-formed global unicast addresses", () => {
    const refused = [
      "169.254.169.254",
      "169.254.170.2",
      "127.0.0.1",
      "127.1.2.3",
      "0.0.0.0",
      "10.1.2.3",
      "100.64.0.1",
      "172.16.0.1",
      "172.31.255.255",
      "192.0.0.8",
      "192.0.2.10",
      "192.88.99.1",
      "192.168.1.1",
      "198.18.0.1",
      "198.51.100.7",
      "203.0.113.9",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "::ffff:169.254.169.254",
      "::ffff:a9fe:a9fe",
      "::ffff:127.0.0.1",
      "::169.254.169.254",
      "64:ff9b::a9fe:a9fe",
      "64:ff9b:1::1",
      "100::1",
      "2001::1",
      "2001:db8::1",
      "2002:a9fe:a9fe::1",
      "3fff::1",
      "fc00::1",
      "fd00:ec2::254",
      "fe80::1",
      "fe80::1%eth0",
      "fec0::1",
      "ff02::1",
      "5f00::1",
      "5f00:1:2::3",
      "3ffe::1",
      "3ffe:1::1",
      "3000::1",
      "3fff::1",
      "2d00::1",
      "2e00::1",
      "2001::1",
      "2001:100::1",
      "2001:c000::1",
      "2002::1",
      "2004::1",
      "23ff:ffff::1",
      "2420::1",
      "2640::1",
      "2001:2::1",
      "2001:3::1",
      "2001:4:112::1",
      "2001:10::1",
      "2001:20::1",
      "2001:30::1",
      "2620:4f:8000::1",
      "4000::1",
      "8000::1",
      "1000::1",
      "2600:1f18::5efe:a9fe:a9fe",
      "2600:1f18::200:5efe:a9fe:a9fe",
      "64:ff9b::1.2.3.4",
      "192.31.196.1",
      "192.52.193.1",
      "192.175.48.1",
      "01.2.3.4",
      "1.2.3",
      "1.2.3.4.5",
      "256.1.1.1",
      "example.test",
      "",
    ];
    const admitted = [
      "52.94.133.131",
      "3.5.140.2",
      "172.32.0.1",
      "100.128.0.1",
      "2600:1f18::1",
      "2a05:d018::1",
      "2406:da00:ff00::1",
      "2410::1",
      "241f:ffff::1",
      "2001:200::1",
      "2001:4860:4860::8888",
      "2a00:1450::1",
      "2c0f:fb50::1",
    ];
    expect(refused.filter(publicAddress)).toEqual([]);
    expect(admitted.filter((address) => !publicAddress(address))).toEqual([]);
  });
});

describe("the relay's single admission", () => {
  const servers: Server[] = [];
  const sockets: Socket[] = [];
  afterEach(async () => {
    for (const socket of sockets.splice(0)) socket.destroy();
    await Promise.all(servers.splice(0).map((server) => new Promise((resolve) => server.close(resolve))));
  });

  async function relay(overrides: Partial<RelayPorts> = {}) {
    const dir = makeTempDir("wd-relay-");
    const events: RelayEvent[] = [];
    const dials: string[] = [];
    const upstream = createServer((socket) => {
      sockets.push(socket);
      socket.on("data", (chunk) => socket.write(chunk));
    });
    servers.push(upstream);
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve));
    const address = upstream.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const ports: RelayPorts = {
      table: productionAuthorities,
      idleMs: 5_000,
      maxBytes: 64,
      admit: (candidate) => candidate === "127.0.0.1",
      resolve: () => Promise.resolve([{ address: "127.0.0.1", family: 4 }]),
      dial: (target) =>
        new Promise((resolve, reject) => {
          dials.push(target.address);
          const socket = connect({ host: target.address, port }, () => resolve(socket));
          sockets.push(socket);
          socket.once("error", reject);
        }),
      ...overrides,
    };
    const server = createServer((socket) => {
      sockets.push(socket);
      serveRelay(socket, ports, (event) => events.push(event));
    });
    servers.push(server);
    const path = join(dir, "r.sock");
    await new Promise<void>((resolve) => server.listen(path, resolve));
    const client = () => {
      const socket = connect(path);
      sockets.push(socket);
      socket.on("error", () => socket.destroy());
      return socket;
    };
    return { events, dials, client };
  }

  const sts = { v: 1 as const, authority: "sts", partition: "aws" as const, region: "us-east-1" };

  it.each([
    { v4: ["52.94.133.131", "10.0.0.1"], v6: [] },
    { v4: ["52.94.133.131"], v6: ["::1"] },
    { v4: ["10.0.0.1"], v6: ["2600:1f18::1"] },
    { v4: ["10.0.0.1"], v6: ["::1"] },
  ])("refuses the whole DNS answer before dialing when any address is private ($v4, $v6)", async ({ v4, v6 }) => {
    vi.spyOn(Resolver.prototype, "resolve4").mockResolvedValue(v4);
    vi.spyOn(Resolver.prototype, "resolve6").mockResolvedValue(v6);
    const { resolve, admit } = productionRelayPorts(productionAuthorities, 1_000, 1024);
    const dial = vi.fn(() => Promise.reject(new Error("unexpected dial")));
    const { client, events } = await relay({ resolve, admit, dial });
    await expect(openRelayChannel(client(), sts, AbortSignal.timeout(5_000))).rejects.toMatchObject({
      reason: "address",
    });
    expect(events).toEqual([{ authority: "sts", outcome: "address" }]);
    expect(dial).not.toHaveBeenCalled();
  });

  it("opens one socket for a signed row, carries bytes both ways and stops at its byte bound", async () => {
    const { events, dials, client } = await relay();
    const channel = await openRelayChannel(client(), sts, AbortSignal.timeout(5_000));
    const echoed = new Promise<string>((resolve) => channel.once("data", (chunk: Buffer) => resolve(String(chunk))));
    channel.write("ping");
    expect(await echoed).toBe("ping");
    const closed = new Promise((resolve) => channel.once("close", resolve));
    channel.write("x".repeat(80));
    await closed;
    expect(events).toEqual([{ authority: "sts", outcome: "open" }]);
    expect(dials).toEqual(["127.0.0.1"]);
  });

  it("refuses bytes sent before its answer, a second request, an oversized request and a failed peer check", async () => {
    const { events, dials, client } = await relay();
    const answer = (socket: Socket) =>
      new Promise<string>((resolve) => {
        const seen: Buffer[] = [];
        socket.on("data", (chunk: Buffer) => seen.push(chunk));
        socket.on("close", () => resolve(Buffer.concat(seen).subarray(4).toString()));
      });
    const early = client();
    const earlyAnswer = answer(early);
    early.write(Buffer.concat([encodeFrame(sts, 1024), Buffer.from("\x16\x03\x01")]));
    expect(JSON.parse(await earlyAnswer)).toEqual({ v: 1, open: false, reason: "frame" });
    const twice = client();
    const twiceAnswer = answer(twice);
    twice.write(Buffer.concat([encodeFrame(sts, 1024), encodeFrame(sts, 1024)]));
    expect(JSON.parse(await twiceAnswer)).toEqual({ v: 1, open: false, reason: "frame" });
    const large = client();
    const largeAnswer = answer(large);
    large.write(encodeFrame({ ...sts, pad: "x".repeat(2000) }, 4096));
    expect(JSON.parse(await largeAnswer)).toEqual({ v: 1, open: false, reason: "frame" });
    const extra = client();
    const extraAnswer = answer(extra);
    extra.write(encodeFrame({ ...sts, port: 80 }, 1024));
    expect(JSON.parse(await extraAnswer)).toEqual({ v: 1, open: false, reason: "frame" });
    expect(dials).toEqual([]);
    expect(events.map(({ outcome }) => outcome)).toEqual(["frame", "frame", "frame", "frame"]);
    const moved = await relay({
      dial: (target) =>
        new Promise((resolve) => {
          const socket = connect({ host: "127.0.0.1", port: 9 });
          sockets.push(socket);
          socket.on("error", () => undefined);
          Object.defineProperty(socket, "remoteAddress", { value: "127.0.0.2" });
          resolve(socket);
          void target;
        }),
    });
    await expect(openRelayChannel(moved.client(), sts, AbortSignal.timeout(5_000))).rejects.toMatchObject({
      reason: "peer",
    });
  });

  // A dial that completes only when told to, and records whether it was abandoned.
  function heldDial() {
    const state = { abandoned: 0, dialed: 0, finish: (): void => undefined };
    const dial: RelayPorts["dial"] = (target, signal) =>
      new Promise((resolve, reject) => {
        state.dialed++;
        signal.addEventListener("abort", () => {
          state.abandoned++;
          reject(new Error("abandoned"));
        });
        state.finish = () => {
          const socket = connect({ host: target.address, port: 9 });
          sockets.push(socket);
          socket.on("error", () => undefined);
          resolve(socket);
        };
      });
    return { state, dial };
  }

  it("refuses bytes written separately while its dial is pending and abandons the dial; a close abandons it too", async () => {
    const early = heldDial();
    const { events, client } = await relay({ dial: early.dial });
    const socket = client();
    const answer = new Promise<string>((resolve) => {
      const seen: Buffer[] = [];
      socket.on("data", (chunk: Buffer) => seen.push(chunk));
      socket.on("close", () => resolve(Buffer.concat(seen).subarray(4).toString()));
    });
    socket.write(encodeFrame(sts, 1024));
    await vi.waitFor(() => expect(early.state.dialed).toBe(1));
    socket.write(Buffer.from("\x16\x03\x01"));
    expect(JSON.parse(await answer)).toEqual({ v: 1, open: false, reason: "frame" });
    expect(early.state.abandoned).toBe(1);
    expect(events).toEqual([{ authority: null, outcome: "frame" }]);
    const closing = heldDial();
    const second = await relay({ dial: closing.dial });
    const gone = second.client();
    gone.write(encodeFrame(sts, 1024));
    await vi.waitFor(() => expect(closing.state.dialed).toBe(1));
    gone.destroy();
    await vi.waitFor(() => expect(closing.state.abandoned).toBe(1));
    expect(second.events).toEqual([]);
  });

  it("counts each chunk before it writes it: a chunk over the bound reaches neither side", async () => {
    const received: Buffer[] = [];
    const greeting = "y".repeat(80);
    const { client } = await relay({
      maxBytes: 64,
      dial: (target) =>
        new Promise((resolve, reject) => {
          const upstream = createServer((socket) => {
            sockets.push(socket);
            socket.on("data", (chunk: Buffer) => received.push(chunk));
          });
          servers.push(upstream);
          upstream.listen(0, "127.0.0.1", () => {
            const address = upstream.address();
            const port = typeof address === "object" && address ? address.port : 0;
            const socket = connect({ host: target.address, port }, () => resolve(socket));
            sockets.push(socket);
            socket.once("error", reject);
          });
        }),
    });
    const channel = await openRelayChannel(client(), sts, AbortSignal.timeout(5_000));
    const closed = new Promise((resolve) => channel.once("close", resolve));
    channel.write("x".repeat(80));
    await closed;
    expect(Buffer.concat(received).length).toBe(0);
    const echo = await relay({
      maxBytes: 64,
      dial: (target) =>
        new Promise((resolve, reject) => {
          const upstream = createServer((socket) => {
            sockets.push(socket);
            socket.write(greeting);
          });
          servers.push(upstream);
          upstream.listen(0, "127.0.0.1", () => {
            const address = upstream.address();
            const port = typeof address === "object" && address ? address.port : 0;
            const socket = connect({ host: target.address, port }, () => resolve(socket));
            sockets.push(socket);
            socket.once("error", reject);
          });
        }),
    });
    const seen: Buffer[] = [];
    const down = await openRelayChannel(echo.client(), sts, AbortSignal.timeout(5_000));
    down.on("data", (chunk: Buffer) => seen.push(chunk));
    await new Promise((resolve) => down.once("close", resolve));
    expect(Buffer.concat(seen).toString()).not.toContain("y");
  });
});
