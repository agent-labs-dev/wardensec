import { describe, expect, it, vi } from "vitest";
import { AwsError } from "../../awslite/http.js";
import { StackDoesNotExist } from "../../awslite/query.js";
import { cloudFormationClient, type Stack } from "../../awslite/svc/cloudformation.js";
import { serviceOptions, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import type { FootprintRead } from "../pages/footprint.js";
import type { RequestContext } from "../types.js";
import { hubParameterReader, verifiedParameterStacks } from "./footprint.js";

const stack = (stackName: string, install = "abcdefgh"): Stack => ({
  stackId: `arn:aws:cloudformation:us-east-1:111111111111:stack/${stackName}/fixture`,
  creationTime: new Date(0),
  lastUpdatedTime: null,
  changeSetId: null,
  roleArn: null,
  enableTerminationProtection: false,
  driftStatus: null,
  capabilities: [],
  outputs: [],
  tags: [],
  stackName,
  stackStatus: "UPDATE_COMPLETE",
  parameters: [{ key: "InstallId", value: install }],
});
const absent = () => new StackDoesNotExist("cloudformation", "DescribeStacks", "client", 400, "ValidationError", null);

describe("parameter stack evidence", () => {
  it("confirms the running hub before a full scan", async () => {
    const describeStacks = vi.fn((name: string) => {
      if (name === "wardensec-hub") return Promise.resolve({ items: [stack(name)], next: null });
      return Promise.reject(absent());
    });
    const ctx = {
      deps: { hubParameterStack: hubParameterReader({ describeStacks }, "abcdefgh", () => 0) },
    } as RequestContext;
    expect(await verifiedParameterStacks(ctx, { kind: "none" })).toEqual({
      stacks: new Set(["hub"]),
      live: new Map([["hub.InstallId", "abcdefgh"]]),
    });
    expect(describeStacks).toHaveBeenCalledWith("wardensec-hub", null);
  });

  it("warns that the install inventory was not read only on unread, never before the first scan", async () => {
    const describeStacks = vi.fn((name: string) => {
      if (name === "wardensec-hub") return Promise.resolve({ items: [stack(name)], next: null });
      return Promise.reject(absent());
    });
    const ctx = {
      deps: { hubParameterStack: hubParameterReader({ describeStacks }, "abcdefgh", () => 0) },
    } as RequestContext;
    const none = await verifiedParameterStacks(ctx, { kind: "none" });
    expect(none.warning).toBeUndefined();
    const unread = await verifiedParameterStacks(ctx, { kind: "unread" });
    expect(unread.stacks).toEqual(new Set(["hub"]));
    expect(unread.warning).toBe(
      "The install inventory was not read, so wardensec-base, wardensec-hub-global, wardensec-address, wardensec-org, wardensec-defend, wardensec-defend-cluster are not confirmed and their parameters stay paused. The result is incomplete. Check the resource inventory in Install. Reload to retry after 1 Jan 1970, 00:00 UTC.",
    );
  });

  it("names the missing read, stack and next retry", async () => {
    const describeStacks = vi.fn().mockRejectedValue(new Error("denied"));
    const ctx = {
      deps: { hubParameterStack: hubParameterReader({ describeStacks }, "abcdefgh", () => 0) },
    } as RequestContext;
    const result = await verifiedParameterStacks(ctx, { kind: "unread" });
    expect(result.stacks?.has("hub")).toBe(false);
    expect(result.warning).toContain("DescribeStacks for wardensec-hub");
    expect(result.warning).toContain("1 Jan 1970, 00:00 UTC");
  });

  it("reads every stack the console may describe itself, and names each failed read and each stack left unconfirmed", async () => {
    const describeStacks = vi.fn((name: string) => {
      if (name === "wardensec-hub") return Promise.resolve({ items: [stack(name)], next: null });
      if (name === "wardensec-edge") return Promise.resolve({ items: [stack(name)], next: null });
      if (name === "wardensec-gate")
        return Promise.reject(new AwsError("cloudformation", "DescribeStacks", "denied", 403, "AccessDenied", null));
      if (name === "wardensec-cluster") return Promise.resolve({ items: [stack(name, "otherins")], next: null });
      return Promise.reject(absent());
    });
    const ctx = {
      deps: { hubParameterStack: hubParameterReader({ describeStacks }, "abcdefgh", () => 0) },
    } as RequestContext;
    // The inventory lists the gate and the cluster, but their own reads decide: neither is confirmed.
    const inventory = {
      kind: "inventory",
      inventory: {
        rows: ["gate", "cluster", "address"].map((part) => ({
          part,
          state: "present",
          origin: `stack:wardensec-${part}`,
          quarantined: false,
        })),
      },
    } as unknown as FootprintRead;
    const read = await verifiedParameterStacks(ctx, inventory);
    expect(read.stacks).toEqual(new Set(["hub", "edge", "address"]));
    expect(read.warning).toContain("DescribeStacks for wardensec-gate: AccessDenied");
    expect(read.warning).toContain("DescribeStacks for wardensec-cluster: The stack InstallId does not match");
    expect(read.warning).not.toContain("inventory was not read");
    // What a verified stack holds is carried for the comparison with what was signed; an unconfirmed stack's is not.
    expect(read.live?.get("edge.InstallId")).toBe("abcdefgh");
    expect(read.live?.has("cluster.InstallId")).toBe(false);
    // With no inventory, the stacks no direct read covers are named, never one blanket sentence.
    const unread = await verifiedParameterStacks(ctx, { kind: "unread" });
    expect(unread.stacks).toEqual(new Set(["hub", "edge"]));
    expect(unread.warning).toContain(
      "The install inventory was not read, so wardensec-base, wardensec-hub-global, wardensec-address, wardensec-org, wardensec-defend, wardensec-defend-cluster are not confirmed",
    );
    expect(describeStacks.mock.calls.map((c) => c[0]).sort()).toEqual([
      "wardensec-cluster",
      "wardensec-edge",
      "wardensec-gate",
      "wardensec-hub",
    ]);
  });

  it("treats a non-missing ValidationError as a failed read and keeps empty parameters as the empty string", async () => {
    const client = cloudFormationClient(
      serviceOptions((req) => {
        const body = new URLSearchParams(Buffer.from(req.body ?? []).toString("utf8"));
        const name = body.get("StackName") ?? "";
        if (name === "wardensec-hub") {
          return Promise.resolve(
            xmlAnswer(
              `<DescribeStacksResponse><DescribeStacksResult><Stacks><member>
              <StackId>arn:aws:cloudformation:us-east-1:111111111111:stack/wardensec-hub/00000000-0000-4000-8000-000000000001</StackId>
              <StackName>wardensec-hub</StackName>
              <StackStatus>UPDATE_COMPLETE</StackStatus>
              <CreationTime>2026-01-01T00:00:00Z</CreationTime>
              <Parameters>
                <member><ParameterKey>InstallId</ParameterKey><ParameterValue>abcdefgh</ParameterValue></member>
                <member><ParameterKey>FlowLogBucket</ParameterKey></member>
              </Parameters>
            </member></Stacks></DescribeStacksResult></DescribeStacksResponse>`,
            ),
          );
        }
        if (name === "wardensec-edge") {
          return Promise.resolve({
            status: 400,
            headers: { "content-type": "text/xml" },
            body: Buffer.from(
              `<ErrorResponse><Error><Code>ValidationError</Code><Message>Value 'bad' at 'stackName' failed to satisfy constraint</Message></Error><RequestId>req-1</RequestId></ErrorResponse>`,
            ),
          });
        }
        return Promise.resolve({
          status: 400,
          headers: { "content-type": "text/xml" },
          body: Buffer.from(
            `<ErrorResponse><Error><Code>ValidationError</Code><Message>Stack with id ${name} does not exist</Message></Error><RequestId>req-2</RequestId></ErrorResponse>`,
          ),
        });
      }),
    );
    const ctx = {
      deps: { hubParameterStack: hubParameterReader(client, "abcdefgh", () => 0) },
    } as RequestContext;
    const read = await verifiedParameterStacks(ctx, { kind: "none" });
    expect(read.stacks).toEqual(new Set(["hub"]));
    expect(read.live?.get("hub.FlowLogBucket")).toBe("");
    expect(read.warning).toContain("DescribeStacks for wardensec-edge: ValidationError");
    expect(read.warning).not.toContain("wardensec-gate");
    expect(read.warning).not.toContain("wardensec-cluster");
  });
});

it.each([
  ["AccessDenied", "lacks permission"],
  ["SlowDown", "throttled"],
  ["TimeoutError", "timed out"],
])("retains %s in transport failures and individual failed stack checks", async (name, why) => {
  const fail = () => Promise.reject(Object.assign(new Error("internal message"), { name }));
  for (const read of [fail, hubParameterReader({ describeStacks: fail }, "abcdefgh", () => 0)]) {
    const ctx = { deps: { hubParameterStack: read, log: { debug: () => undefined } } } as unknown as RequestContext;
    const { warning } = await verifiedParameterStacks(ctx, { kind: "none" });
    expect(warning).toContain(why);
    expect(warning).not.toContain("internal message");
  }
});
