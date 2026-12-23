import { expect, it, vi } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { stateSource } from "../preview/source.js";
import { ESTATE_CONFIG_YAML } from "../run/__fixtures__/estate.js";
import { hubStackIn } from "../run/agents/ports.js";
import { StateStore } from "../state/s3.js";
import { previewCommand } from "./preview.js";

vi.mock("../aws/clients.js", () => ({
  ClientFactory: class {
    destroy = vi.fn();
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
vi.mock("../run/agents/ports.js", async (original) => ({
  ...(await original<typeof import("../run/agents/ports.js")>()),
  hubStackIn: vi.fn(),
}));
vi.mock("../preview/source.js", () => ({ stateSource: vi.fn() }));
vi.mock("../preview/job.js", () => ({ runPreviewJob: () => Promise.resolve({ kind: "idle" }) }));

it.each(["management", "member", "none", "unobserved", "first", "mismatch", "disabled", "denied", "throttled"])(
  "uses organization membership from the matching full scan for ECS preview (%s)",
  async (role) => {
    const local = role === "disabled" ? 'accounts: [{id: "123456789012"}]\norg: {mode: none}\n' : "";
    const config = loadConfig({
      paths: makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML + local }),
      env: {},
      needs: NEEDS_RUN,
    });
    const accounts = ["123456789012", "444455556666"];
    const head = {
      instance_id: config.config.instance_id,
      profile: "full",
      state: "COMPLETE",
      run_id: "run",
      chain_hash: "chain",
    };
    const ledger = vi
      .spyOn(StateStore.prototype, "getLedgerHead")
      .mockResolvedValue(role === "first" ? null : (head as never));
    const manifest = vi.spyOn(StateStore.prototype, "getManifest").mockResolvedValue({
      ...head,
      run_id: role === "mismatch" ? "other" : head.run_id,
      coverage: { accounts, organization: { role: role === "mismatch" || role === "disabled" ? "management" : role } },
    } as never);
    if (role === "denied" || role === "throttled") {
      const name = role === "denied" ? "AccessDenied" : "ThrottlingException";
      manifest.mockRejectedValueOnce(Object.assign(new Error("manifest read failed"), { name }));
    }
    try {
      vi.mocked(hubStackIn).mockResolvedValueOnce({ parameters: { DeployRoleSuffix: "V2" }, outputs: {} });
      vi.mocked(stateSource).mockClear();
      const run = previewCommand({
        command: { name: "preview" },
        config: { ...config, hosting: "ecs" },
        env: { AWS_REGION: "eu-west-1" },
        log: {} as never,
      });
      if (role === "throttled") {
        await expect(run).rejects.toMatchObject({ name: "ThrottlingException" });
        expect(stateSource).not.toHaveBeenCalled();
        return;
      }
      await run;
      const events = vi.mocked(stateSource).mock.calls[0]?.[0].events;
      expect(events?.orgAccounts).toEqual(new Set(role === "member" || role === "management" ? accounts : []));
      expect(ledger).toHaveBeenCalledTimes(role === "disabled" ? 0 : 1);
      expect(manifest).toHaveBeenCalledTimes(role === "first" || role === "disabled" ? 0 : 1);
    } finally {
      ledger.mockRestore();
      manifest.mockRestore();
    }
  },
);
