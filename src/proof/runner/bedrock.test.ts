import { describe, expect, it } from "vitest";
import type { HttpRequest } from "../../awslite/http.js";
import { Fake, jsonAnswer, REQUEST_ID } from "../../testing/__fixtures__/awslite-fake.js";
import { bedrockSeam } from "./bedrock.js";
import { TURN_SCHEMA } from "./swarm.js";

const R2 = {
  accessKeyId: "ASIAEXAMPLEEXAMPLE77",
  secretAccessKey: "r".repeat(40),
  sessionToken: "r2-token-0000000000",
};
const MODEL = "us.anthropic.claude-sonnet-4-6";

describe("the executor's Converse transport", () => {
  it("sends the swarm's turn to Bedrock in the order's Region, signed as R2, and hands back the turn and usage", async () => {
    const fake = new Fake(() =>
      jsonAnswer(
        {
          output: {
            message: {
              role: "assistant",
              content: [
                {
                  toolUse: {
                    toolUseId: "tu-1",
                    name: "turn",
                    input: { note: "map", call: { service: "iam", op: "ListRoles", as: "f2" } },
                  },
                },
              ],
            },
          },
          stopReason: "tool_use",
          usage: { inputTokens: 1200, outputTokens: 80, totalTokens: 1280 },
          metrics: { latencyMs: 900 },
        },
        200,
        "application/json",
      ),
    );
    const seam = bedrockSeam({
      region: "us-east-1",
      credentials: () => R2,
      transport: fake.transport,
      now: () => new Date("2026-10-30T12:00:00Z"),
    });
    const r = await seam.converse({
      modelId: MODEL,
      mode: "tool",
      schema: TURN_SCHEMA,
      system: [{ kind: "text", text: "system" }],
      messages: [
        { role: "user", content: [{ kind: "text", text: "goal" }] },
        { role: "assistant", content: [{ kind: "turn", id: "tu-0", input: { note: "", call: { op: "x" } } }] },
        { role: "user", content: [{ kind: "result", id: "tu-0", text: "refused", error: true }] },
      ],
      maxTokens: 4096,
    });
    expect(r).toEqual({
      turn: { note: "map", call: { service: "iam", op: "ListRoles", as: "f2" } },
      turnStatus: "ok",
      turnId: "tu-1",
      stopReason: "tool_use",
      usage: { inputTokens: 1200, outputTokens: 80 },
      requestId: REQUEST_ID,
    });
    const req = fake.requests[0] as HttpRequest;
    expect(req.host).toBe("bedrock-runtime.us-east-1.amazonaws.com");
    expect(decodeURIComponent(req.path)).toBe(`/model/${MODEL}/converse`);
    expect(req.headers.authorization).toMatch(/Credential=ASIAEXAMPLEEXAMPLE77\/20261030\/us-east-1\/bedrock\//);
    const body = JSON.parse(req.body.toString("utf8")) as { messages: { content: unknown[] }[] };
    expect(body.messages).toHaveLength(3);
    expect(body.messages[1]?.content[0]).toMatchObject({ toolUse: { toolUseId: "tu-0", name: "turn" } });
    expect(body.messages[2]?.content[0]).toMatchObject({ toolResult: { toolUseId: "tu-0", status: "error" } });
  });
});
