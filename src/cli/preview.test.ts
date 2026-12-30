import { beforeEach, expect, it, vi } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { runPreviewJob } from "../preview/job.js";
import { stateSource } from "../preview/source.js";
import { ESTATE_CONFIG_YAML } from "../run/__fixtures__/estate.js";
import { hubStackIn } from "../run/agents/ports.js";
import { startHealthBeat } from "../runtime/health-beat.js";
import { makePreviewCommand, previewCommand } from "./preview.js";

const destroy = vi.hoisted(() => vi.fn());
vi.mock("../aws/clients.js", () => ({
  ClientFactory: class {
    destroy = destroy;
    client() {
      return {};
    }
  },
}));
vi.mock("../aws/identity.js", () => ({
  CredentialBroker: class {
    hub() {
      return Promise.resolve({ account: "123456789012" });
    }
  },
}));
vi.mock("../run/scope.js", () => ({
  resolveOrg: () => Promise.resolve({}),
  resolveAccounts: () => ({ accounts: [] }),
}));
vi.mock("../run/agents/ports.js", async (original) => ({
  ...(await original<typeof import("../run/agents/ports.js")>()),
  hubStackIn: vi.fn(),
}));
const stopBeat = vi.hoisted(() => vi.fn());
vi.mock("../runtime/health-beat.js", () => ({ startHealthBeat: vi.fn(() => stopBeat) }));
vi.mock("../preview/source.js", () => ({ stateSource: vi.fn() }));
vi.mock("../preview/job.js", () => ({ runPreviewJob: vi.fn(async () => ({ kind: "idle" })) }));

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(hubStackIn).mockResolvedValue({ parameters: {}, outputs: {} });
});

function context() {
  const config = loadConfig({
    paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }),
    env: {},
    needs: NEEDS_RUN,
  });
  return { config, env: { AWS_REGION: "us-east-1" }, log: {} as never };
}

it.each(["", "V2", "unread"])("preview uses the installed deploy generation %s", async (suffix) => {
  if (suffix === "unread") vi.mocked(hubStackIn).mockRejectedValueOnce(new Error("unavailable"));
  else vi.mocked(hubStackIn).mockResolvedValueOnce({ parameters: { DeployRoleSuffix: suffix }, outputs: {} });
  vi.mocked(stateSource).mockClear();
  const beforeTerm = process.listenerCount("SIGTERM");
  const beforeInt = process.listenerCount("SIGINT");
  await previewCommand({ command: { name: "preview" }, ...context() });
  expect(destroy).toHaveBeenCalledOnce();
  expect(stateSource).toHaveBeenCalledOnce();
  expect(vi.mocked(stateSource).mock.calls[0]?.[0].signal).toBeInstanceOf(AbortSignal);
  expect(vi.mocked(stateSource).mock.calls[0]?.[0].events.installDeploy).toBe(
    suffix === "unread" ? undefined : `arn:aws:iam::123456789012:role/Wardensec-Deploy${suffix}`,
  );
  expect(process.listenerCount("SIGTERM")).toBe(beforeTerm);
  expect(process.listenerCount("SIGINT")).toBe(beforeInt);
});

it("closes each watch poll before the next one and on shutdown", async () => {
  const before = process.listeners("SIGTERM");
  vi.mocked(runPreviewJob)
    .mockResolvedValueOnce({ kind: "idle" })
    .mockImplementationOnce(() => {
      expect(destroy).toHaveBeenCalledOnce();
      const stop = process.listeners("SIGTERM").find((fn) => !before.includes(fn));
      if (!stop) throw new Error("Missing shutdown listener");
      stop("SIGTERM");
      return Promise.resolve({ kind: "idle" });
    });
  await makePreviewCommand({ pollIntervalMs: 1 })({ command: { name: "preview", watch: true }, ...context() });
  expect(destroy).toHaveBeenCalledTimes(2);
});

it.each(["build", "job"])("closes the poll clients after a %s error", async (stage) => {
  const failure = new Error("preview failed");
  if (stage === "build")
    vi.mocked(stateSource).mockImplementationOnce(() => {
      throw failure;
    });
  else vi.mocked(runPreviewJob).mockRejectedValueOnce(failure);
  await expect(previewCommand({ command: { name: "preview" }, ...context() })).rejects.toBe(failure);
  expect(destroy).toHaveBeenCalledOnce();
});

it("shows a sign of life from before the first poll until the worker returns or fails", async () => {
  vi.mocked(runPreviewJob).mockImplementationOnce(() => {
    expect(startHealthBeat).toHaveBeenCalledOnce();
    expect(stopBeat).not.toHaveBeenCalled();
    return Promise.resolve({ kind: "idle" });
  });
  await previewCommand({ command: { name: "preview" }, ...context() });
  expect(stopBeat).toHaveBeenCalledOnce();

  vi.mocked(runPreviewJob).mockRejectedValueOnce(new Error("preview failed"));
  await expect(previewCommand({ command: { name: "preview" }, ...context() })).rejects.toThrow("preview failed");
  expect(startHealthBeat).toHaveBeenCalledTimes(2);
  expect(stopBeat).toHaveBeenCalledTimes(2);
});
