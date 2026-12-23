import { describe, expect, it } from "vitest";
import { MAX_PAYLOAD_BYTES, payloadBytes, type SlackMessage } from "./blocks.js";
import { DigestThread, MAX_REPLIES, type ThreadReply } from "./types.js";

const FID = "f/9Qa2Ttz7Kx";

function msg(text: string): SlackMessage {
  return {
    text,
    blocks: [{ type: "section", text: { type: "mrkdwn", text } }],
    unfurl_links: false,
    unfurl_media: false,
  };
}

function replies(n: number): ThreadReply[] {
  return Array.from({ length: n }, (_, i) => ({ finding_id: FID, message: msg(`reply ${i}`) }));
}

describe("digest thread", () => {
  it("takes the parent and the reply cap, and refuses one reply past it", () => {
    expect(MAX_REPLIES).toBe(24);
    const parent = msg("3 findings, 1 new");
    expect(DigestThread.safeParse({ parent, replies: replies(MAX_REPLIES) }).success).toBe(true);
    expect(DigestThread.safeParse({ parent, replies: replies(MAX_REPLIES + 1) }).success).toBe(false);
  });

  it("keeps the replies in the order given", () => {
    const parsed = DigestThread.parse({ parent: msg("2 findings"), replies: replies(2) });
    expect(parsed.replies.map((r) => r.message.text)).toEqual(["reply 0", "reply 1"]);
  });

  it("allows a parent with no replies: a quiet run stands alone", () => {
    expect(DigestThread.safeParse({ parent: msg("all clear"), replies: [] }).success).toBe(true);
  });

  it("binds every reply to a finding id and carries nothing else", () => {
    const parent = msg("1 finding");
    const bad = [{ finding_id: "V-001", message: msg("x") }];
    expect(DigestThread.safeParse({ parent, replies: bad }).success).toBe(false);
    expect(
      DigestThread.safeParse({ parent, replies: [{ finding_id: FID, message: msg("x"), note: "hi" }] }).success,
    ).toBe(false);
    expect(DigestThread.safeParse({ parent, replies: replies(1), ts: "1757390000.000100" }).success).toBe(false);
  });

  it("bounds each reply by the message payload cap", () => {
    const big = msg("oversized");
    big.blocks = Array.from({ length: 12 }, () => ({
      type: "section" as const,
      text: { type: "mrkdwn" as const, text: "x".repeat(2900) },
    }));
    expect(payloadBytes(big)).toBeGreaterThan(MAX_PAYLOAD_BYTES);
    expect(DigestThread.safeParse({ parent: msg("ok"), replies: [{ finding_id: FID, message: big }] }).success).toBe(
      false,
    );
    expect(DigestThread.safeParse({ parent: big, replies: [] }).success).toBe(false);
  });
});
