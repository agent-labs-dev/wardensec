import { describe, expect, it } from "vitest";
import { mergeVerdictIntoStatus } from "../pages/verdict-banner.js";
import { type VerdictFacts, verdictOf } from "./verdict.js";

const NOW_MS = Date.parse("2026-12-07T12:00:00Z");

function healthyFacts(over: Partial<VerdictFacts> = {}): VerdictFacts {
  return {
    nowMs: NOW_MS,
    asOf: "2026-12-07T11:58:00Z",
    firstScanDone: true,
    installWindow: { kind: "closed", readAt: "2026-12-07T11:58:00Z" },
    criticalAlarmFiring: false,
    storeReadFailed: false,
    lane: { state: "ok", lastCycleAt: "2026-12-07T11:58:00Z", oldestAgeS: 12 },
    forwarding: { receiving: 16, total: 16 },
    defend: { state: "protecting", readAt: "2026-12-07T11:58:00Z" },
    ...over,
  };
}

describe("verdictOf", () => {
  it("returns Working when all lanes, Regions, Defend, and install window are healthy", () => {
    const v = verdictOf(healthyFacts());
    expect(v.kind).toBe("working");
    expect(v.label).toBe("Working");
    expect(v.summary).toBe("Warden is working.");
    expect(v.gaps).toEqual([]);
    expect(v.liveDetectionDegraded).toBe(false);
    expect(v.strip.map((s) => `${s.label}:${s.value}`)).toEqual([
      "Live events:Working",
      "Regions forwarding:16/16",
      "Defend:Protecting",
      "Install window:Closed",
    ]);
  });

  it("names the same coverage gap in the strip and the remedy for quiet Regions", () => {
    const v = verdictOf(healthyFacts({ forwarding: { receiving: 1, covered: 15, total: 17 } }));
    expect(v.strip[1].value).toBe("15/17");
    expect(v.gaps.find((g) => g.key === "regions")?.impact).toContain("15 of 17 watched Regions");
  });

  it("counts quiet forwarders as covered even when only one Region has sent events", () => {
    const v = verdictOf(healthyFacts({ forwarding: { receiving: 1, covered: 17, total: 17 } }));
    expect(v.strip[1].value).toBe("17/17");
    expect(v.gaps).toEqual([]);
    expect(v.liveDetectionDegraded).toBe(false);
  });

  it("returns Working with gaps when only 1 of 16 non-home Regions is forwarding", () => {
    const v = verdictOf(healthyFacts({ forwarding: { receiving: 1, total: 16 } }));
    expect(v.kind).toBe("working_with_gaps");
    expect(v.label).toBe("Working with gaps");
    expect(v.summary).toContain("partly working");
    expect(v.liveDetectionDegraded).toBe(true);
    expect(v.strip[1].value).toBe("1/16");
    expect(v.gaps.some((g) => g.key === "regions" && g.impact.includes("1 of 16"))).toBe(true);
  });

  it("returns Working with gaps with detection impact when live-event lane is incomplete or stalled", () => {
    const inc = verdictOf(healthyFacts({ lane: { state: "incomplete", lastCycleAt: "2026-12-07T11:55:00Z" } }));
    expect(inc.kind).toBe("working_with_gaps");
    expect(inc.liveDetectionDegraded).toBe(true);
    expect(inc.gaps[0]?.impact).toContain("Gaps in live events");
    expect(inc.gaps[0]?.impact).toContain("scheduled");

    const stalled = verdictOf(healthyFacts({ lane: { state: "stalled", lastCycleAt: "2026-12-07T11:00:00Z" } }));
    expect(stalled.kind).toBe("working_with_gaps");
    expect(stalled.liveDetectionDegraded).toBe(true);
    expect(stalled.gaps[0]?.impact).toContain("Live detection has stopped");
  });

  it("returns Working with gaps when Defend is licensed but not deployed", () => {
    const v = verdictOf(healthyFacts({ defend: { state: "licensed_not_deployed" } }));
    expect(v.kind).toBe("working_with_gaps");
    expect(v.strip[2].value).toBe("Licensed (not deployed)");
    expect(v.gaps.some((g) => g.key === "defend" && g.impact.includes("licensed but not deployed"))).toBe(true);
    expect(v.primaryAction?.href).toBe("/defend");
  });

  it("returns Action needed when the install window is live-open, an alarm fires, or a store read fails", () => {
    const open = verdictOf(healthyFacts({ installWindow: { kind: "open", readAt: "2026-12-07T11:58:00Z" } }));
    expect(open.kind).toBe("action_needed");
    expect(open.label).toBe("Action needed");
    expect(open.strip[3].value).toBe("Open");
    expect(open.gaps[0]?.key).toBe("install_window");

    const alarm = verdictOf(healthyFacts({ criticalAlarmFiring: true, alarmNames: ["wardensec-deadman"] }));
    expect(alarm.kind).toBe("action_needed");
    expect(alarm.gaps[0]?.key).toBe("alarm");

    const unread = verdictOf(healthyFacts({ storeReadFailed: true }));
    expect(unread.kind).toBe("action_needed");
    expect(unread.gaps[0]?.key).toBe("store_read");
  });

  it("shows an expired window with the marker still at yes as Action needed", () => {
    const expired = verdictOf(healthyFacts({ installWindow: { kind: "expired_marker_unclosed", liveValue: "yes" } }));
    expect(expired.kind).toBe("action_needed");
    expect(expired.strip[3].value).toBe("Expired · setting still on");
    expect(expired.gaps[0]?.impact).toContain("Unsigned setup access expired");
  });

  it("returns Not yet watching on a fresh install before the first full scan completes", () => {
    const v = verdictOf(
      healthyFacts({
        firstScanDone: false,
        lane: { state: "unknown", lastCycleAt: null },
        forwarding: { receiving: 0, total: 0 },
        defend: { state: "not_included" },
      }),
    );
    expect(v.kind).toBe("not_yet_watching");
    expect(v.label).toBe("Not yet watching");
    expect(v.summary).toContain("not watching yet");
    expect(v.primaryAction?.href).toBe("/runs");
  });
});

it("a gate read failure alone changes the verdict and the action band overrides a healthy scan", () => {
  const gate = verdictOf(healthyFacts({ installWindow: { kind: "read_failed", readAt: null } }));
  expect(gate.kind).toBe("working_with_gaps");
  const alarm = verdictOf(healthyFacts({ criticalAlarmFiring: true, alarmNames: ["wardensec-deadman"] }));
  const html = mergeVerdictIntoStatus('<section class="verdict-band verdict-healthy" id="status"></section>', alarm);
  expect(html).toContain('class="verdict-band verdict-failing"');
  expect(html).not.toContain("verdict-healthy");
});
