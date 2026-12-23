import type { AccessAnalyzerClient, ListAnalyzersCommand } from "@aws-sdk/client-accessanalyzer";
import { describe, expect, it, vi } from "vitest";
import { accessDenied, HOME_REGION, makeCtx } from "./__fixtures__/context.js";
import { collectAccessAnalyzers } from "./access-analyzer.js";

describe("regional external-access analyzer inventory", () => {
  it("distinguish unused access from paged external access", async () => {
    const { ctx, pages, sink } = makeCtx({ region: HOME_REGION });
    const send = vi.fn((cmd: ListAnalyzersCommand) =>
      Promise.resolve(
        cmd.input.nextToken === undefined
          ? {
              nextToken: "page-2",
              analyzers: [{ type: "ACCOUNT_UNUSED_ACCESS", status: "ACTIVE", name: "private-name" }],
            }
          : { analyzers: [{ type: "ACCOUNT", status: "ACTIVE" }] },
      ),
    );
    const receipt = await collectAccessAnalyzers(ctx, { send } as unknown as AccessAnalyzerClient, sink);
    expect(receipt.status).toBe("OK");
    expect(pages.map((p) => p.body)).toMatchObject([
      { active_external: 0, unused: 1, complete: false },
      { active_external: 1, unused: 0, complete: true },
    ]);
    expect(JSON.stringify(pages)).not.toContain("private-name");
  });

  it("never substitutes empty inventory for a refused read", async () => {
    const { ctx, pages, sink } = makeCtx({ region: HOME_REGION });
    const send = vi.fn().mockRejectedValue(accessDenied());
    const receipt = await collectAccessAnalyzers(ctx, { send } as unknown as AccessAnalyzerClient, sink);
    expect(receipt.status).toBe("FAILED");
    expect(pages).toEqual([]);
  });
});
