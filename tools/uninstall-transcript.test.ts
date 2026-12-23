import { describe, expect, it } from "vitest";
import { SESSION_LEFT_MIN, uninstallTranscript } from "./uninstall-transcript.js";

// The removal's printed text the statement checks read without a live uninstall: it runs to the end on both hostings,
// its card is what was printed before the install id was asked, and a session shorter than the removal is warned.

describe.each(["eks", "ecs"] as const)("the %s uninstall transcript", (hosting) => {
  it("runs the removal to its end and keeps the plan, the card, the closing list and what stays", async () => {
    const t = await uninstallTranscript(hosting);
    expect(t.exit, t.terminal.join("\n")).toBe(0);
    expect(t.plan.length).toBeGreaterThan(10);
    expect(t.plan.some((line) => line.includes("Delete stack wardensec-defend "))).toBe(true);
    expect
      .soft(t.plan.at(-1))
      .toMatch(/Run warden footprint --after-uninstall to check what still carries the install's tag\.$/);
    expect
      .soft(t.terminal.some((line) => /^\d+\. Search for anything left with the install's tag: done$/.test(line)))
      .toBe(true);
    expect.soft(t.terminal.join("\n")).not.toContain("‹warden?footprint?--after-uninstall›");
    expect.soft(t.plan.filter((line) => line.includes("Each bucket is removed with its contents"))).toHaveLength(1);
    if (hosting === "ecs") {
      const prefix = "Deregister and delete approved revisions of task definition ";
      const families = t.plan
        .filter((line) => line.includes(prefix))
        .map((line) => line.split(prefix)[1]?.split(" ")[0]);
      expect
        .soft(families.sort())
        .toEqual(["wardensec-console", "wardensec-egress", "wardensec-lane", "wardensec-preview", "wardensec-scanner"]);
      expect
        .soft(t.plan.filter((line) => line.includes("AWS keeps an inactive ECS cluster record after deletion")))
        .toHaveLength(1);
    }
    expect(t.card.at(-1)).toMatch(/^To remove this install, type its id: {2}[a-z0-9]{8}$/);
    // The card is the head of the terminal text, as the administrator saw it before typing.
    expect(t.terminal.slice(0, t.card.length)).toEqual(t.card);
    const end = t.terminal.slice(t.terminal.lastIndexOf("Uninstall finished."));
    if (hosting === "ecs") {
      expect(end[1]).toBe(
        "The removal session confirmed that every writer stopped at 2026-10-23T10:00:45.000Z. Removal attempts: 1.",
      );
    }
    expect(end[hosting === "ecs" ? 2 : 1]).toBe("What stays, and why:");
    if (hosting === "eks") {
      expect(t.afterUninstall.k8s).toContainEqual({ kind: "Lease", name: "wardensec-lane" });
      expect.soft(end.join("\n")).toContain("may still hold Lease wardensec-lane");
    }
    expect
      .soft(t.terminal.some((l) => /^After uninstall: \d+ left; \d+ of them should not be there/.test(l)))
      .toBe(true);
    // The session left at launch is shorter than the removal, so the warning a short session gets is printed.
    expect.soft(t.terminal.join("\n")).toContain(`your AWS session ends in 1 h 0 min`);
    expect(SESSION_LEFT_MIN).toBe(60);
    expect(t.runFacts).toEqual({
      uninstall_launches: 1,
      signed_kinds: ["install.decommission"],
      session_left_min_at_launch: SESSION_LEFT_MIN,
      observed_removal_max_min: 80,
    });
  }, 120_000);

  it("omits Defend's stack when it was never created", async () => {
    const t = await uninstallTranscript(hosting, false);
    expect(t.exit, t.terminal.join("\n")).toBe(0);
    expect(t.afterScan.stacks["wardensec-defend"]).toBe("ABSENT");
    expect(t.plan.join("\n")).not.toContain("Delete stack wardensec-defend ");
    expect(t.card.join("\n")).not.toContain("Delete stack wardensec-defend ");
  }, 120_000);
});
