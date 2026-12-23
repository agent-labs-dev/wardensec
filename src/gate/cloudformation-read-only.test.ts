import { describe, expect, it, vi } from "vitest";
import type { HttpRequest, Transport } from "../awslite/http.js";
import { FIXTURE_ROOT_1 } from "../release/__fixtures__/root-1.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/license-keys.js";
import { CONTEXT, ENV, HeadWorld, startingValues } from "./__fixtures__/head-world.js";
import { stackEvidenceTransport } from "./cloudformation-read-only.js";
import { invokeGate } from "./handler.js";

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((key) => ({ ...key })),
    }),
  };
});

const request = (action: string): HttpRequest => ({
  method: "POST",
  host: "cloudformation.us-east-1.amazonaws.com",
  path: "/",
  queryString: "",
  headers: {},
  body: Buffer.from(new URLSearchParams({ Action: action }).toString()),
  maxResponseBytes: 1024,
  deadlineMs: 1000,
});

describe("the Gate AWS transport", () => {
  it("refuses stack writes even when called outside the deployment port", async () => {
    const send = vi.fn<Transport>();
    const head = stackEvidenceTransport(send);
    for (const action of [
      "CreateChangeSet",
      "ExecuteChangeSet",
      "DeleteChangeSet",
      "ContinueUpdateRollback",
      "SetStackPolicy",
      "UpdateStackInstances",
      "DeleteStack",
      "UpdateTerminationProtection",
      "CreateStackRefactor",
    ]) {
      await expect(head(request(action))).rejects.toMatchObject({ code: "MutationRequiresApplier" });
    }
    await expect(head({ ...request("DescribeStacks"), queryString: "Action=DeleteStack" })).rejects.toMatchObject({
      code: "MutationRequiresApplier",
    });
    expect(send).not.toHaveBeenCalled();

    await head(request("DescribeStacks"));
    await head({ ...request("Invoke"), host: "lambda.us-east-1.amazonaws.com" });
    expect(send).toHaveBeenCalledTimes(2);
  });

  it("does not make a change set when a deployed head gets an old writable plan request", async () => {
    const w = new HeadWorld();
    w.stack("hub", startingValues("hub", { ProxiedRegions: "eu-west-1" }));
    w.genesis();
    const result = await invokeGate(
      { op: "plan", release_sha256: w.rel.sha, index_chain: [], stack: "wardensec-hub", keeper_params: {} },
      CONTEXT,
      ENV,
      {
        transport: w.transport,
        allowTestRoots: true,
        builtInRoot: FIXTURE_ROOT_1,
        now: () => w.L.t + 60_000,
        sleep: () => Promise.resolve(),
      },
    );
    expect(result).toMatchObject({
      ok: true,
      plan: { change_set_arn: null, refusals: [expect.objectContaining({ code: expect.any(String) })] },
    });
    expect(w.operations()).toContain("DescribeStacks");
    expect(w.operations()).not.toContain("CreateChangeSet");
  });
});
