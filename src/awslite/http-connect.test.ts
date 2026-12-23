import { EventEmitter } from "node:events";
import { expect, it, vi } from "vitest";
import { httpsTransport } from "./http.js";

const outgoing = Object.assign(new EventEmitter(), { end: vi.fn(), destroy: vi.fn() });
vi.mock("node:https", async (original) => ({
  ...(await original<typeof import("node:https")>()),
  request: () => outgoing,
}));

it("retires the proxy connect timer when a connecting socket takes over", async () => {
  vi.useFakeTimers();
  try {
    const send = httpsTransport({ env: { HTTPS_PROXY: "http://proxy.example.test" } });
    const response = send({
      method: "GET",
      host: "service.example.test",
      path: "/",
      queryString: "",
      headers: {},
      body: Buffer.alloc(0),
      maxResponseBytes: 1024,
      deadlineMs: 5000,
      connectDeadlineMs: 200,
    }).catch((error: unknown) => error);
    const socket = Object.assign(new EventEmitter(), {
      connecting: true,
      getProtocol: () => null,
      setTimeout: vi.fn().mockReturnThis(),
      setKeepAlive: vi.fn(),
    });
    outgoing.emit("socket", socket);
    expect(socket.setTimeout).toHaveBeenCalledWith(0);
    socket.emit("secureConnect");
    await vi.advanceTimersByTimeAsync(201);
    expect(outgoing.destroy).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(4799);
    expect(await response).toMatchObject({ failure: "deadline" });
    expect(outgoing.destroy).toHaveBeenCalledOnce();
  } finally {
    vi.useRealTimers();
  }
});
