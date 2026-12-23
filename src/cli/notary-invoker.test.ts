import { beforeEach, describe, expect, it, vi } from "vitest";

const calls: { op: string; input: { body: unknown } }[] = [];
vi.mock("../awslite/restjson.js", () => ({
  restPath: (t: string) => t,
  restJsonClient: () => ({
    call: (op: string, input: { body: unknown }) => {
      calls.push({ op, input });
      return Promise.resolve({ headers: {}, value: { outcome: "landed" } });
    },
  }),
}));
vi.mock("../aws/clients.js", () => ({
  ClientFactory: class {
    destroy(): void {
      // nothing to release
    }
    client() {
      return { config: { credentials: () => Promise.resolve({ accessKeyId: "test-id", secretAccessKey: "s" }) } };
    }
  },
}));

import { notaryInvoker } from "./authority.js";

describe("notaryInvoker", () => {
  beforeEach(() => {
    calls.length = 0;
  });

  it("sends the door beside the record when there is one, and only op and record when there is not", async () => {
    const invoke = await notaryInvoker({ AWS_REGION: "us-east-1" }, { warn: () => undefined } as never);
    await invoke({ op: "submit", record: "R" });
    await invoke({ op: "submit", record: "R", door: "a@b.example" });
    expect(calls.map((c) => c.input.body)).toEqual([
      { op: "submit", record: "R" },
      { op: "submit", record: "R", door: "a@b.example" },
    ]);
  });
});
