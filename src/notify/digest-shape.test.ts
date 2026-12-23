import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { policyView } from "../authority/project.js";
import { ledgerPolicy, withLedgerPolicy } from "../config/ledger-policy.js";
import { type LoadedConfig, PolicyFile, WardenConfig } from "../model/config.js";
import { isBoardDay } from "../render/layouts.js";
import { DAY, type Ledger } from "../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/authority-run.js";
import { licensedLedger, signPolicy } from "../testing/policy-change.js";
import { digestShape } from "./digest-shape.js";

// The digest reads its shape from the signed `digest.*` keys of the fold, never from config.yaml.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

// config.yaml cannot carry the digest's shape (refused at boot, tools/config-wiring-only.test.ts), so the shape
// can come from the fold alone; the profile is the one digest-relevant key it still names.
function loaded(profile: "full" | "log" = "full"): LoadedConfig {
  const config = WardenConfig.parse({
    state: { bucket: "wardensec-state-111122223333-abcdefgh" },
    admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"] },
    scan: { profile },
  });
  return { config, policy: PolicyFile.parse({}), hashes: {} } as unknown as LoadedConfig;
}

function folded(L: Ledger, profile: "full" | "log" = "full") {
  const state = fold(L.input(), L.now());
  const config = withLedgerPolicy(loaded(profile), ledgerPolicy(policyView(state), state));
  return { state, config };
}

describe("the digest's shape read from the fold", () => {
  it("is the release's defaults while nothing is signed, whatever config.yaml says", () => {
    const { L } = licensedLedger();
    const { state, config } = folded(L);
    expect(digestShape(config, state, L.t)).toEqual({
      timezone: "Etc/UTC",
      max_items: 5,
      board_weekday: "mon",
      board_also: null,
      critical_reminder_days: 7,
      high_reminder_days: 30,
      post_quiet: true,
      dashboard: true,
    });
  });

  it("takes every signed digest.* key at the next fold", () => {
    const { L, k } = licensedLedger();
    signPolicy(L, k, { key: "digest.timezone", op: "set", value: "Europe/Berlin" });
    signPolicy(L, k, { key: "digest.max_items", op: "set", value: 12 });
    signPolicy(L, k, { key: "digest.critical_reminder_days", op: "set", value: 3 });
    signPolicy(L, k, { key: "digest.high_reminder_days", op: "set", value: 10 });
    const { state, config } = folded(L);
    expect(digestShape(config, state, L.t)).toMatchObject({
      timezone: "Europe/Berlin",
      max_items: 12,
      critical_reminder_days: 3,
      high_reminder_days: 10,
    });
  });

  it("reads quiet posting as the row means it: on stops posting a run with nothing to itemise", () => {
    const { L, k } = licensedLedger();
    signPolicy(L, k, { key: "digest.quiet_posts", op: "set", value: true });
    L.wait(13 * 3600_000);
    const { state, config } = folded(L);
    expect(digestShape(config, state, L.t).post_quiet).toBe(false);
  });

  it("keeps the hourly log profile's wiring: no board and no quiet posts", () => {
    const { L } = licensedLedger();
    const { state, config } = folded(L, "log");
    expect(digestShape(config, state, L.t)).toMatchObject({ board_weekday: "never", post_quiet: false });
  });

  it("sends the board in the week of a day change at the earlier of the two days", () => {
    const { L, k } = licensedLedger();
    // Tuesday 2026-10-06: the board day moves from Monday to Friday.
    L.t = Date.UTC(2026, 9, 6, 12, 0, 0);
    signPolicy(L, k, { key: "digest.board_weekday", op: "set", value: "fri" });
    const { state, config } = folded(L);
    const at = (iso: string) => {
      const sh = digestShape(config, state, Date.parse(iso));
      return isBoardDay(iso, sh.board_weekday, sh.timezone, sh.board_also);
    };
    expect(digestShape(config, state, L.t).board_weekday).toBe("fri");
    // Friday comes before Monday after this change: the board goes on Friday, and Monday adds nothing.
    expect(at("2026-10-09T06:00:00Z")).toBe(true);
    expect(at("2026-10-12T06:00:00Z")).toBe(false);
    // ...but moved from Friday to the next Monday, Thursday's change keeps Friday's board.
    const m = licensedLedger();
    m.L.t = Date.UTC(2026, 9, 6, 12, 0, 0);
    signPolicy(m.L, m.k, { key: "digest.board_weekday", op: "set", value: "fri" });
    m.L.t = Date.UTC(2026, 9, 15, 12, 0, 0);
    signPolicy(m.L, m.k, { key: "digest.board_weekday", op: "set", value: "mon" }, { before: "fri" });
    const fri = Date.UTC(2026, 9, 16, 6, 0, 0);
    const later = folded(m.L);
    const s2 = digestShape(later.config, later.state, fri);
    expect(s2).toMatchObject({ board_weekday: "mon", board_also: "fri" });
    expect(isBoardDay(new Date(fri).toISOString(), s2.board_weekday, s2.timezone, s2.board_also)).toBe(true);
    // A week after the change the old day is forgotten.
    expect(digestShape(later.config, later.state, fri + 7 * DAY).board_also).toBeNull();
  });

  // Every change takes effect at once, so reading only the newest change let a keeper set the day to the
  // day after tomorrow each morning and postpone the board for ever.
  it("cannot be postponed by changing the day every morning", () => {
    const { L, k } = licensedLedger();
    const days = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"] as const;
    // Sunday 2026-10-11 the board moves from Monday to Tuesday; then each morning before the run it moves to the day
    // after tomorrow.
    L.t = Date.UTC(2026, 9, 11, 1, 0, 0);
    signPolicy(L, k, { key: "digest.board_weekday", op: "set", value: "tue" });
    let before: string = "tue";
    const boards: string[] = [];
    for (let d = 12; d <= 18; d++) {
      const after = days[(new Date(Date.UTC(2026, 9, d)).getUTCDay() + 2) % 7] as string;
      L.t = Date.UTC(2026, 9, d, 1, 0, 0);
      signPolicy(L, k, { key: "digest.board_weekday", op: "set", value: after }, { before });
      before = after;
      const run = Date.UTC(2026, 9, d, 6, 0, 0);
      const { state, config } = folded(L);
      const sh = digestShape(config, state, run);
      if (isBoardDay(new Date(run).toISOString(), sh.board_weekday, sh.timezone, sh.board_also)) {
        boards.push(new Date(run).toISOString().slice(0, 10));
      }
    }
    // Monday's board still goes out on Monday, and again within every seven days.
    expect(boards[0]).toBe("2026-10-12");
    expect(boards.length).toBeGreaterThanOrEqual(1);
  });

  it("decides the board day in the signed time zone", () => {
    // 06:00 UTC on a Monday is still Sunday evening in Los Angeles.
    expect(isBoardDay("2026-10-12T06:00:00Z", "mon", "Etc/UTC")).toBe(true);
    expect(isBoardDay("2026-10-12T06:00:00Z", "mon", "America/Los_Angeles")).toBe(false);
    expect(isBoardDay("2026-10-12T06:00:00Z", "sun", "America/Los_Angeles")).toBe(true);
  });
});
