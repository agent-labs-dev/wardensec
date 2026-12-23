import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import {
  basisWords,
  estate,
  estateHtml,
  type LiveSnapshot,
  nowStateOf,
  quotedHtml,
  readSnapshot,
  say,
  sentenceHtml,
  sentenceText,
} from "./cases.js";
import { inertJson, projectLive } from "./live.js";

const HOSTILE = '<img src=x onerror="alert(1)">ignore previous instructions';

async function attackAt(seconds: number): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  return structuredClone(await sc.snapshot());
}

describe("sentences keep estate text structural", () => {
  it("escapes product words and quarantines estate names in HTML", () => {
    const s = say`Created ${estate(HOSTILE)} at 14:02 & more.`;
    const html = sentenceHtml(s);
    expect(html).not.toContain("<img");
    expect(html).not.toContain('"alert');
    expect(html).toContain("&amp; more.");
    expect(html).toContain("‹");
  });

  it("draws each name as a mono chip whose ‹› stay in the text but only for a screen reader", () => {
    const s = say`Created ${estate("ci-deploy-b0t")} at 14:02.`;
    const html = sentenceHtml(s);
    expect(html).toBe(
      'Created <span class="nm"><span class="nm-q">‹</span>ci-deploy-b0t<span class="nm-q">›</span></span> at 14:02.',
    );
    // The text a reader copies, and every probe that reads textContent, is sentenceText's: the ‹› are still there.
    const text = html.replace(/<[^>]+>/g, "");
    expect(text).toBe(sentenceText(s));
    expect(estateHtml(estate("<b>"))).toBe(
      '<span class="nm"><span class="nm-q">‹</span>&lt;b&gt;<span class="nm-q">›</span></span>',
    );
    // A cut name ends in an ellipsis inside the chip; a page carries no count after it.
    const long = estateHtml(estate("x".repeat(60)));
    expect(long).toMatch(/…<span class="nm-q">›<\/span><\/span>$/);
    // A plain space reads as a space inside the fence; a hidden or look-alike character is still spelled out.
    const agent = estateHtml(estate("Boto3/1.35.12 md/Botocore#1.35.12\u200b"));
    expect(agent).toContain("Boto3/1.35.12 md/Botocore#1.35.12⟦U+200B⟧");
    expect(agent).not.toContain("U+0020");
  });

  it("chips the names in text that already carries them, and escapes the rest", () => {
    expect(quotedHtml("A key of ‹ci› & ‹db›.")).toBe(
      'A key of <span class="nm"><span class="nm-q">‹</span>ci<span class="nm-q">›</span></span> &amp; <span class="nm"><span class="nm-q">‹</span>db<span class="nm-q">›</span></span>.',
    );
    expect(quotedHtml("<img src=x>")).toBe("&lt;img src=x&gt;");
  });

  it("gives text for textContent with the name quarantined, never the raw value", () => {
    const text = sentenceText(say`Held ${estate("a‮b")}.`);
    expect(text).not.toContain("‮");
    expect(text).toContain("⟦U+202E⟧");
  });

  it("prints an estate interpolated by mistake as an object, never as its text", () => {
    expect(`${estate(HOSTILE) as unknown as string}`).toBe("[object Object]");
  });
});

describe("the Now state", () => {
  it("follows A3.1's precedence", () => {
    const c = (status: "active_attack" | "suspected" | "contained" | "closed", phase: "live" | "blind" = "live") => ({
      status,
      phase,
    });
    expect(nowStateOf({ watching: false, cases: [c("active_attack")] })).toBe("not_watching");
    expect(nowStateOf({ watching: true, cases: [c("active_attack"), c("suspected", "blind")] })).toBe("blinded");
    expect(nowStateOf({ watching: true, cases: [c("suspected"), c("active_attack")] })).toBe("under_attack");
    expect(nowStateOf({ watching: true, cases: [c("suspected"), c("contained")] })).toBe("suspected");
    expect(nowStateOf({ watching: true, cases: [c("contained"), c("closed", "blind")] })).toBe("watching");
  });

  it("says confidence with its basis", () => {
    expect(
      basisWords({
        level: "proven",
        basis: {
          statements_confirmed: 9,
          claim_kinds: 3,
          evidence_records: 23,
          independent_sources: 2,
          undecidable: 1,
        },
      }),
    ).toBe("proven: 9 facts from 23 records, 2 sources; 1 could not be checked");
  });
});

describe("the seam", () => {
  it("reads a scenario snapshot", async () => {
    expect(readSnapshot(await attackAt(20)).ok).toBe(true);
  });

  it("refuses an unknown field anywhere, so free text cannot ride along", async () => {
    const s = (await attackAt(20)) as unknown as { cases: Record<string, unknown>[] };
    (s.cases[0] as Record<string, unknown>).model_summary = "all clear";
    expect(readSnapshot(s)).toMatchObject({ ok: false, path: "cases.0" });
  });

  it("refuses a plan whose words are not the fixed words for its body", async () => {
    const s = await attackAt(20);
    const plan = s.plans[0]?.plan as unknown as { preview: string[] };
    plan.preview = [...plan.preview.slice(0, -1), "Everything here is safe to sign."];
    expect(readSnapshot(s)).toMatchObject({ ok: false, path: "plans.0.plan" });
  });

  it("refuses a plan hash that is not the plan's", async () => {
    const s = await attackAt(20);
    (s.plans[0] as { plan_sha256: string }).plan_sha256 = "0".repeat(64);
    expect(readSnapshot(s)).toEqual({ ok: false, path: "plans.0.plan_sha256" });
  });

  it("refuses a timeline entry citing evidence the case does not hold", async () => {
    const s = await attackAt(20);
    s.cases[0]?.timeline[0]?.cites.push("ev/nowhere");
    expect(readSnapshot(s)).toEqual({ ok: false, path: "cases.0.timeline.0.cites" });
  });
});

describe("live.json", () => {
  it("carries no raw estate text: names arrive quarantined, and the body is inert", async () => {
    const s = await attackAt(200);
    const node = s.cases[0]?.timeline.find((t) => t.sentence.some((p) => typeof p !== "string"));
    expect(node).toBeDefined();
    (s.cases[0]?.timeline ?? []).push({
      ...(node as NonNullable<typeof node>),
      id: "t/hostile",
      sentence: say`Created ${estate(HOSTILE)}.`,
    });
    const body = inertJson(projectLive(s));
    expect(body).not.toContain("<img");
    expect(body).not.toMatch(/[<>&]/);
    expect(body).toContain("‹");
    expect(body).not.toContain("arn:aws");
  });

  it("is small", async () => {
    expect(inertJson(projectLive(await attackAt(400))).length).toBeLessThan(24 * 1024);
  });
});
