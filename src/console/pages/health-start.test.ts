import { describe, expect, it } from "vitest";
import { LICENSE_LOOK_DAYS, licenseCheckStatus } from "../../obs/health.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { licenseOf } from "../../run/telemetry-record.js";
import { HEALTH_NONE, HEALTH_TILES, tileRow } from "./health.js";

// Health on a new install: before the first verdict each tile says whether its check is not due yet or already judged;
// every check the verdict can count as one Warden cannot judge has a tile; a new 30-day license is not something to
// look at, and it reads one day count everywhere.

const tiles = (row: string): { name: string; state: string }[] =>
  [
    ...row.matchAll(
      /<span class="tile-name">([^<]*)<\/span><span class="tile-state">([\s\S]*?)<\/span>(?=<span class="tile-note">|<\/a>)/g,
    ),
  ].map((m) => ({ name: m[1] ?? "", state: (m[2] ?? "").replace(/<[^>]+>/g, "").trim() }));

describe("the Health tiles before the first full scan has written a verdict", () => {
  it("says not due yet for each check the first scan answers, and judges the license the console reads itself", () => {
    const row = tileRow(HEALTH_NONE, "pass");
    const shown = tiles(row);
    expect(shown.find((t) => t.name === "License")?.state).toBe("OK");
    for (const t of shown.filter((x) => x.name !== "License")) expect(t.state, t.name).toBe("Not due yet");
    expect(row).not.toContain("no data");
    // A license the console could not read is not judged: not due, never OK.
    expect(tiles(tileRow(HEALTH_NONE, null)).find((t) => t.name === "License")?.state).toBe("Not due yet");
  });

  it("keeps no data for a verdict that could not be read", () => {
    const row = tileRow(null, "pass");
    expect(row).toContain("no data");
    expect(row).not.toContain("Not due yet");
  });
});

describe("every check Warden can say it cannot judge sits on a tile", () => {
  it("puts whether the install is still set up as signed on Approvals and settings", () => {
    expect(HEALTH_TILES.find((t) => t.id === "authority")?.checks).toContain("assurance.drift");
  });
});

describe("the license on a new install", () => {
  it("is not a look while more than the look days are left, whatever the license's own state", () => {
    expect(licenseCheckStatus("valid", 300)).toBe("pass");
    expect(licenseCheckStatus("expiring", 30)).toBe("pass");
    expect(licenseCheckStatus("expiring", LICENSE_LOOK_DAYS + 1)).toBe("pass");
    expect(licenseCheckStatus("expiring", LICENSE_LOOK_DAYS)).toBe("attention");
    expect(licenseCheckStatus("expiring", null)).toBe("attention");
    expect(licenseCheckStatus("expired", 0)).toBe("attention");
    expect(licenseCheckStatus("unlicensed", null)).toBe("attention");
  });

  it("counts a one-hour-old 30-day license as 30 days left, as the console's pill counts it", () => {
    const issued = Date.parse("2026-11-13T04:04:00Z");
    const expires = new Date(issued + 30 * 86_400_000).toISOString();
    const held = {
      state: "expiring",
      license: { expires_at: expires, kid: "wd1-0123456789abcdef", hub_account_id: null },
    };
    const read = licenseOf({ authority: { held: { license: held } } } as never, issued + 3600_000);
    expect(read.days_left).toBe(30);
  });
});

describe("a self code's words on a new install", () => {
  it("never says Warden can no longer read what it may never have read", () => {
    expect(CHECK_COPY["V-025::Organizations delegation missing"]?.label).toBe(
      "Warden cannot read the organization's list of accounts",
    );
  });
});
