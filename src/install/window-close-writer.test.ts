import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { markerKey, markerValue, type WindowPort } from "./deploy-window.js";
import { closeTerminalBytes } from "./window-close-writer.js";
import { serialStackRequestBytes } from "./window-context.js";

const claimBytes = (ref: unknown, action: string) =>
  Buffer.from(
    canon({ ref, request: Buffer.from(canon({ action, region: "us-east-1", input: {} })).toString("base64") }),
  );

describe("close terminal evidence", () => {
  it("refuses to close when a saved claim request cannot be read", async () => {
    const port = {
      blobs: {
        get: () => Promise.resolve(Buffer.from("this is not a saved claim request")),
        save: () => Promise.resolve(""),
      },
    };
    const raw = {
      stackStatus: () => Promise.resolve(null),
      stackOperation: () => Promise.resolve(null),
    } as unknown as WindowPort;
    await expect(
      closeTerminalBytes(port, raw, { epochs: ["epoch"], requests: ["a".repeat(64)], pairs: [] }),
    ).rejects.toThrow("A saved deploy window claim request could not be read before closing.");
  });

  it.each([
    ["region", { stack: "wardensec-ecs", token: "wardensec-remove-ecs123456" }],
    ["token", { region: "us-east-1", stack: "wardensec-ecs" }],
  ])("refuses a claim whose ref is missing its %s, instead of classifying it undispatched", async (_field, ref) => {
    const bytes = claimBytes(ref, "DeleteStack");
    const port = { blobs: { get: () => Promise.resolve(bytes), save: () => Promise.resolve("") } };
    const raw = {
      stackStatus: () => Promise.resolve("DELETE_COMPLETE"),
      stackOperation: () => Promise.resolve("wardensec-remove-ecs123456"),
    } as unknown as WindowPort;
    await expect(
      closeTerminalBytes(port, raw, { epochs: ["epoch"], requests: ["a".repeat(64)], pairs: [] }),
    ).rejects.toThrow("A saved deploy window claim request could not be read before closing.");
  });

  it("refuses a claim whose decoded request has no action", async () => {
    const ref = { region: "us-east-1", stack: "wardensec-ecs", token: "wardensec-remove-ecs123456" };
    const bytes = Buffer.from(
      canon({ ref, request: Buffer.from(canon({ region: "us-east-1", input: {} })).toString("base64") }),
    );
    const port = { blobs: { get: () => Promise.resolve(bytes), save: () => Promise.resolve("") } };
    const raw = {
      stackStatus: () => Promise.resolve("DELETE_COMPLETE"),
      stackOperation: () => Promise.resolve("wardensec-remove-ecs123456"),
    } as unknown as WindowPort;
    await expect(
      closeTerminalBytes(port, raw, { epochs: ["epoch"], requests: ["a".repeat(64)], pairs: [] }),
    ).rejects.toThrow("A saved deploy window claim request could not be read before closing.");
  });

  it("refuses to close over a dispatched claim whose terminal token does not verify", async () => {
    const ref = {
      region: "us-east-1",
      stack: "wardensec-ecs",
      token: "wardensec-remove-ecs123456",
      exact: {
        stackId:
          "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-ecs/00000000-0000-4000-8000-000000000001",
        owner: "abcd2345",
      },
    };
    const bytes = claimBytes(ref, "DeleteStack");
    const port = { blobs: { get: () => Promise.resolve(bytes), save: () => Promise.resolve("") } };
    const raw = {
      stackStatus: () => Promise.resolve("DELETE_COMPLETE"),
      stackOperation: () => Promise.resolve("wardensec-remove-other000001"),
    } as unknown as WindowPort;
    await expect(
      closeTerminalBytes(port, raw, {
        epochs: ["epoch"],
        requests: ["a".repeat(64)],
        pairs: [[markerKey(ref), markerValue(ref)]],
      }),
    ).rejects.toThrow("A retained stack marker no longer verifies its terminal operation token.");
  });

  it("refuses an ARN-sent claim whose saved reference lost its exact stack id", async () => {
    const arn =
      "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-ecs/00000000-0000-4000-8000-000000000001";
    const full = {
      region: "us-east-1",
      stack: "wardensec-ecs",
      token: "wardensec-remove-ecs123456",
      exact: { stackId: arn, owner: "abcd2345" },
    };
    const withoutExact = { region: full.region, stack: full.stack, token: full.token };
    const request = serialStackRequestBytes("us-east-1", "DeleteStack", {
      StackName: arn,
      ClientRequestToken: full.token,
    });
    const bytes = Buffer.from(canon({ ref: withoutExact, request: Buffer.from(request).toString("base64") }));
    const port = { blobs: { get: () => Promise.resolve(bytes), save: () => Promise.resolve("") } };
    const raw = {
      stackStatus: () => Promise.resolve("DELETE_COMPLETE"),
      stackOperation: () => Promise.resolve("wardensec-remove-other000001"),
    } as unknown as WindowPort;
    await expect(
      closeTerminalBytes(port, raw, {
        epochs: ["epoch"],
        requests: ["a".repeat(64)],
        pairs: [[markerKey(full), markerValue(full)]],
      }),
    ).rejects.toThrow("A saved deploy window claim request could not be read before closing.");
  });

  it("closes over a readable dispatched claim whose operation token verifies", async () => {
    const ref = {
      region: "us-east-1",
      stack: "wardensec-ecs",
      token: "wardensec-remove-ecs123456",
      exact: {
        stackId:
          "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-ecs/00000000-0000-4000-8000-000000000001",
        owner: "abcd2345",
      },
    };
    const bytes = claimBytes(ref, "DeleteStack");
    const port = { blobs: { get: () => Promise.resolve(bytes), save: () => Promise.resolve("") } };
    const raw = {
      stackStatus: () => Promise.resolve("DELETE_COMPLETE"),
      stackOperation: () => Promise.resolve("wardensec-remove-ecs123456"),
    } as unknown as WindowPort;
    const key = markerKey(ref);
    const value = markerValue(ref);
    const out = await closeTerminalBytes(port, raw, {
      epochs: ["epoch"],
      requests: ["a".repeat(64)],
      pairs: [[key, value]],
    });
    expect(out.length).toBeGreaterThan(0);
  });
});
