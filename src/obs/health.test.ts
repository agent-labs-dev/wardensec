import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { consoleHeadline, firstHealthCheck, needRows, pillState } from "../console/pages/health.js";
import { installActionRows } from "../console/pages/health-links.js";
import { homeNotices } from "../console/pages/now.js";
import type { ConsoleHealthRead } from "../console/types.js";
import { STATUS_WORDS } from "../console/words/status.js";
import { RUN_LATE_GRACE_S } from "../plane/constants.js";
import { ASSURANCE_ROWS } from "../rules/selfcodes/core.js";
import { DeadlineExceeded } from "../run/budgets.js";
import type { TrustedTime } from "../time/trusted.js";
import { baseDraft, iso, lcg, T0, ulid, witnessView } from "./__fixtures__/telemetry.js";
import { errorInfo } from "./errors.js";
import {
  type CheckStatus,
  CORE_CHECKS,
  defendDeployingTold,
  defendSetupOf,
  defendSweepNotDue,
  defendSweepState,
  type HealthInput,
  healthOf,
  INTEGRITY_CHECKS,
  isAdvisory,
  isClockSkewed,
  pagingAlarms,
  recentRunOf,
  stepOverruns,
  unansweredOf,
  verdictFrom,
  withChangeCheckCodes,
} from "./health.js";
import { HEALTH_CHECK_IDS } from "./labels.js";
import { buildTelemetry, errorInfoWire, HealthVerdict, RunTelemetry, type RunTelemetryDraft } from "./telemetry.js";
import {
  CHECK_WORDS,
  checkRowSentence,
  checkRunbook,
  checkSentence,
  type HealthCheckId,
  headlineText,
  stepBudgetSentence,
} from "./words.js";

// healthOf (.1, 3.6.2): boundaries of each check, the rules in order, and the three properties. Time is AWS time, an
// argument; nothing here reads a clock.

const HOUR = 3600;
const INTERVAL = 6 * HOUR;
const FINISH = T0 + 600_000; // the fixture's sealed_at
const RUNBOOKS = fileURLToPath(new URL("../../runbooks/", import.meta.url));

function telemetry(
  edit: (d: RunTelemetryDraft) => void = () => undefined,
  profile: "full" | "log" = "full",
): RunTelemetry {
  const d = baseDraft();
  d.profile = profile;
  if (profile === "log") d.run_id = ulid(2);
  d.collect.status.OK = 900;
  d.collect.cells_expected = 900;
  d.alarms_read_at = iso(T0);
  d.integrity.authority = { seq: 1, ok: true, refused_new: 0, pending_locked: 0, active_quiet: 0, keepers: 2 };
  edit(d);
  return buildTelemetry(d, { scopeSize: 50 });
}

function time(aws_ms: number | null, local_ms = aws_ms ?? T0): TrustedTime {
  return {
    local_ms,
    aws_ms,
    skew_ms: aws_ms === null ? null : local_ms - aws_ms,
    now: { early: aws_ms ?? local_ms, late: aws_ms ?? local_ms },
    skewed: false,
    slow_readings: 0,
  };
}

// A healthy estate, ten minutes after the full run finished.
function healthy(edit: (i: HealthInput) => void = () => undefined): HealthInput {
  const full = telemetry();
  const log = telemetry(() => undefined, "log");
  const w = witnessView();
  w.at = iso(FINISH + 300_000);
  w.heads = { full: full.run_id, log: log.run_id };
  const input: HealthInput = {
    telemetry: { full, log, orders: null },
    heads: {
      full: { run_id: full.run_id, state: "COMPLETE", finished_at: iso(FINISH), ingested_at: iso(FINISH + 5_000) },
      log: { run_id: log.run_id, state: "COMPLETE", finished_at: iso(FINISH), ingested_at: iso(FINISH + 5_000) },
      orders: null,
    },
    recent_full: [recentRunOf(full)],
    orders_on: false,
    witness: w,
    witness_prev: null,
    witness_absent: false,
    intervals_s: { full: INTERVAL, log: HOUR },
    exports: [],
    scrape: null,
    projection_at: null,
    filters: "match",
    rollups: { missing: 0, unsealed: 0 },
    now: time(FINISH + 600_000),
    // the assurance panel read, with no row departed from what was signed.
    assurance: { rows: ASSURANCE_ROWS.map((id) => ({ id, drift: false })) },
  };
  edit(input);
  return input;
}

const status = (v: HealthVerdict, id: HealthCheckId): CheckStatus | undefined =>
  v.checks.find((c) => c.id === id)?.status;
const RANK = { healthy: 0, attention: 1, failing: 2, unknown: 2 } as const;

describe("the verdict", () => {
  it("is healthy, with every check, a parseable record and a filled headline, on a healthy environment", () => {
    const v = healthOf(healthy(), "full");
    expect(v.checks.filter((c) => c.status !== "pass").map((c) => [c.id, c.status])).toEqual([]);
    expect(v.verdict).toBe("healthy");
    expect(v.driver).toBe("none");
    expect(v.checks.map((c) => c.id)).toEqual([...HEALTH_CHECK_IDS]);
    expect(HealthVerdict.parse(v)).toEqual(v);
    expect(v.slots).toMatchObject({ full_ago_s: 600, ok: 900, wanted: 900, witness_ago_s: 300 });
    expect(headlineText(v)).toBe(
      "Watching. Full scan 10 minutes ago. Change check 10 minutes ago. The Watchdog agreed 5 minutes ago.",
    );
  });

  it("ages the headline to the reader's now, so a later page never says an older check was minutes ago", () => {
    const v = healthOf(healthy(), "full");
    // Read four minutes after the verdict was computed: every age moves on by four minutes, together.
    expect(headlineText(v, 240)).toBe(
      "Watching. Full scan 14 minutes ago. Change check 14 minutes ago. The Watchdog agreed 9 minutes ago.",
    );
    // A reader whose clock is behind the verdict, or unknown, keeps the verdict's own ages.
    expect(headlineText(v, -30)).toBe(headlineText(v));
    expect(headlineText(v, Number.NaN)).toBe(headlineText(v));
  });

  it("is unknown when no full telemetry and no verified Watchdog statement exist (rule 1)", () => {
    const v = healthOf(
      healthy((i) => {
        i.telemetry.full = null;
        i.witness = null;
      }),
      "full",
    );
    expect(v.verdict).toBe("unknown");
    expect(v.headline).toBe("unknown");
    expect(headlineText(v)).toContain("cannot tell whether it is watching");
    const unverified = healthOf(
      healthy((i) => {
        i.telemetry.full = null;
        if (i.witness) i.witness.verified = false;
      }),
      "full",
    );
    expect(unverified.verdict).toBe("unknown");
  });

  it("makes any unknown core check attention and names it in the headline (rule 2)", () => {
    expect(CORE_CHECKS).toEqual([
      "cadence.full",
      "run.state",
      "coverage.reads",
      "chain.run",
      "witness.fresh",
      "obs.telemetry",
    ]);
    const v = healthOf(
      healthy((i) => {
        i.heads.full = null;
      }),
      "full",
    );
    expect(status(v, "run.state")).toBe("unknown");
    expect(v.verdict).toBe("attention");
    expect(v.slots.check).toBe("run.state");
    expect(headlineText(v)).toBe(
      "Watching, with 1 thing to look at. First: Warden cannot tell how the newest full run ended.",
    );
  });

  it("does not raise the verdict for an unknown check outside the core", () => {
    const v = healthOf(
      healthy((i) => (i.rollups = null)),
      "full",
    );
    expect(status(v, "obs.rollup")).toBe("unknown");
    expect(v.verdict).toBe("healthy");
  });
});

describe("the clock rule (rule 3)", () => {
  it("uses AWS time, never the local clock", () => {
    const v = healthOf(
      healthy((i) => (i.now = time(FINISH + 600_000, FINISH + 30 * 86_400_000))),
      "full",
    );
    expect(v.verdict).toBe("healthy");
    expect(v.as_of).toBe(iso(FINISH + 600_000));
  });

  it("evaluates no lateness without AWS time", () => {
    const v = healthOf(
      healthy((i) => (i.now = time(null, FINISH + 99 * 86_400_000))),
      "full",
    );
    expect(status(v, "cadence.full")).toBe("unknown");
    expect(status(v, "witness.fresh")).toBe("unknown");
    expect(v.verdict).toBe("attention");
  });

  it("reports skew past 120 s and still judges by AWS time", () => {
    const skewed = healthy((i) => (i.now = time(FINISH + 600_000, FINISH + 600_000 + 120_001)));
    expect(isClockSkewed(skewed)).toBe(true);
    expect(isClockSkewed(healthy((i) => (i.now = time(FINISH + 600_000, FINISH + 600_000 + 120_000))))).toBe(false);
    expect(healthOf(skewed, "full").verdict).toBe("healthy");
  });

  it("fails a dead scanner whose last record said healthy, driver clock", () => {
    const at = FINISH + (INTERVAL + RUN_LATE_GRACE_S + 1) * 1000;
    const v = healthOf(
      healthy((i) => {
        i.now = time(at);
        if (i.witness) i.witness.at = iso(at - 60_000);
        i.telemetry.log = null;
        i.heads.log = null;
      }),
      "full",
    );
    expect(status(v, "cadence.full")).toBe("fail");
    expect(v.verdict).toBe("failing");
    expect(v.driver).toBe("clock");
    expect(v.slots.since).toBe(iso(FINISH + (INTERVAL + RUN_LATE_GRACE_S) * 1000));
    expect(headlineText(v)).toBe(
      `A check Warden runs on itself is failing. No full run has finished since it was due. Since ${iso(FINISH + (INTERVAL + RUN_LATE_GRACE_S) * 1000)}.`,
    );
  });
});

describe("cadence boundaries", () => {
  const at = (s: number) =>
    healthOf(
      healthy((i) => {
        i.now = time(FINISH + s * 1000);
        if (i.witness) i.witness.at = iso(FINISH + s * 1000);
        i.telemetry.log = null;
        i.heads.log = null;
      }),
      "full",
    );
  it("passes to interval + 15 min, attends to interval + the late grace, fails after", () => {
    expect(status(at(INTERVAL + 900), "cadence.full")).toBe("pass");
    expect(status(at(INTERVAL + 901), "cadence.full")).toBe("attention");
    expect(status(at(INTERVAL + RUN_LATE_GRACE_S), "cadence.full")).toBe("attention");
    expect(status(at(INTERVAL + RUN_LATE_GRACE_S + 1), "cadence.full")).toBe("fail");
  });

  it("attends to a boot delay over 10 minutes twice in 7 days", () => {
    const late = { ...recentRunOf(telemetry()), boot_delay_s: 601 };
    const twice = healthy((i) => (i.recent_full = [late, { ...late, at: iso(FINISH - 6 * 86_400_000) }]));
    expect(status(healthOf(twice, "full"), "cadence.full")).toBe("attention");
    const once = healthy((i) => (i.recent_full = [late, { ...late, boot_delay_s: 600 }]));
    expect(status(healthOf(once, "full"), "cadence.full")).toBe("pass");
    const old = healthy((i) => (i.recent_full = [late, { ...late, at: iso(FINISH - 8 * 86_400_000) }]));
    expect(status(healthOf(old, "full"), "cadence.full")).toBe("pass");
  });

  it("fails the hourly profile after 90 minutes, and passes a profile that never ran", () => {
    const v = (s: number) =>
      healthOf(
        healthy((i) => {
          i.now = time(FINISH + s * 1000);
          if (i.witness) i.witness.at = iso(FINISH + s * 1000);
        }),
        "full",
      );
    expect(status(v(5400), "cadence.log")).toBe("pass");
    expect(status(v(5401), "cadence.log")).toBe("fail");
    const never = healthy((i) => {
      i.telemetry.log = null;
      i.heads.log = null;
    });
    expect(status(healthOf(never, "full"), "cadence.log")).toBe("pass");
  });

  it("fails the orders profile after 15 minutes only while it is on", () => {
    const orders = (on: boolean, s: number | null) =>
      healthy((i) => {
        i.orders_on = on;
        i.heads.orders =
          s === null
            ? null
            : { run_id: ulid(3), state: "COMPLETE", finished_at: iso(FINISH + 600_000 - s * 1000), ingested_at: null };
      });
    expect(status(healthOf(orders(true, 900), "full"), "cadence.orders")).toBe("pass");
    expect(status(healthOf(orders(true, 901), "full"), "cadence.orders")).toBe("fail");
    expect(status(healthOf(orders(true, null), "full"), "cadence.orders")).toBe("fail");
    expect(status(healthOf(orders(false, null), "full"), "cadence.orders")).toBe("pass");
  });
});

describe("run and coverage boundaries", () => {
  it("fails FAILED and DIED, attends to PARTIAL, DEGRADED and FAILED_POST", () => {
    for (const [state, want] of [
      ["COMPLETE", "pass"],
      ["PARTIAL", "attention"],
      ["DEGRADED", "attention"],
      ["FAILED_POST", "attention"],
      ["FAILED", "fail"],
      ["DIED", "fail"],
    ] as const) {
      const v = healthOf(
        healthy((i) => {
          if (i.heads.full) i.heads.full.state = state;
        }),
        "full",
      );
      expect(status(v, "run.state"), state).toBe(want);
    }
  });

  it("counts died runs in the last 24 hours", () => {
    const died = (n: number, ageS = 3600) =>
      healthOf(
        healthy((i) => {
          i.telemetry.full = telemetry((d) => {
            d.died = Array.from({ length: n }, (_, k) => ({
              v: 1 as const,
              run_id: ulid(10 + k),
              profile: "full" as const,
              started: iso(FINISH + 600_000 - ageS * 1000),
              found_by: ulid(1),
              cause: "oom_killed" as const,
              job_found: true,
            }));
          });
        }),
        "full",
      );
    expect(status(died(0), "run.died")).toBe("pass");
    expect(status(died(1), "run.died")).toBe("attention");
    expect(status(died(2), "run.died")).toBe("fail");
    expect(status(died(2, 86_401), "run.died")).toBe("pass");
  });

  it("fails reads below 0.90, attends below 0.98 and to any gap-class cell", () => {
    const reads = (ok: number, other: Partial<Record<"FAILED" | "DENIED", number>> = {}) =>
      status(
        healthOf(
          healthy((i) => {
            i.telemetry.full = telemetry((d) => {
              d.collect.status.OK = ok;
              d.collect.status.FAILED = other.FAILED ?? 1000 - ok;
              d.collect.status.DENIED = other.DENIED ?? 0;
            });
          }),
          "full",
        ),
        "coverage.reads",
      );
    expect(reads(1000)).toBe("pass");
    expect(reads(980)).toBe("pass");
    expect(reads(979)).toBe("attention");
    expect(reads(900)).toBe("attention");
    expect(reads(899)).toBe("fail");
    expect(reads(999, { FAILED: 0, DENIED: 1 })).toBe("attention");
  });

  it("fails one place with more than half its cells not OK, which the environment ratio hides", () => {
    const v = healthOf(
      healthy((i) => {
        i.telemetry.full = telemetry((d) => {
          d.collect.status.OK = 995;
          d.collect.status.DENIED = 5;
          const cols = d.collect.by_collector ? Object.keys(d.collect.by_collector).length : 0;
          d.collect.by_scope = [
            {
              account: "111111111111",
              region: "us-east-1",
              cluster: null,
              status_by_collector: Array.from({ length: cols }, (_, k) => (k < 3 ? 6 : -1)),
              expected: 3,
              ok: 0,
              worst: "DENIED",
              error_class: "access_denied",
            },
          ];
        });
      }),
      "full",
    );
    expect(status(v, "coverage.reads")).toBe("fail");
  });

  it("fails a new place outside scope and attends to a known one", () => {
    const places = (accounts: number, fresh: number) =>
      status(
        healthOf(
          healthy((i) => {
            i.telemetry.full = telemetry((d) => {
              d.collect.unwatched = { accounts, regions: 0, clusters: 0, new_since_prev: fresh };
            });
          }),
          "full",
        ),
        "coverage.places",
      );
    expect(places(0, 0)).toBe("pass");
    expect(places(1, 0)).toBe("attention");
    expect(places(1, 1)).toBe("fail");
  });

  it("fails a family unobserved in three consecutive full runs", () => {
    const run = (fams: string[]) => ({ ...recentRunOf(telemetry()), unobserved: fams });
    const v = (runs: ReturnType<typeof run>[]) =>
      status(
        healthOf(
          healthy((i) => (i.recent_full = runs)),
          "full",
        ),
        "coverage.families",
      );
    expect(v([run(["iam"]), run(["iam"])])).toBe("attention");
    expect(v([run(["iam"]), run(["iam"]), run(["iam"])])).toBe("fail");
    expect(v([run(["iam"]), run(["s3"]), run(["iam"])])).toBe("attention");
  });

  it("fails trail lag over an hour and attends over 20 minutes", () => {
    const lag = (s: number) =>
      status(
        healthOf(
          healthy((i) => {
            i.telemetry.full = telemetry((d) => {
              d.collect.trail = { delivery_lag_s_max: s, window_shortfall_s: null, stream_lag_s: null };
            });
          }),
          "full",
        ),
        "freshness.trail",
      );
    expect(lag(1200)).toBe("pass");
    expect(lag(1201)).toBe("attention");
    expect(lag(3600)).toBe("attention");
    expect(lag(3601)).toBe("fail");
  });
});

describe("the Watchdog rule (rule 4)", () => {
  const witness = (edit: (i: HealthInput) => void) => healthOf(healthy(edit), "full");

  it("fails a statement older than 20 minutes, driver watchdog", () => {
    expect(
      status(
        witness((i) => {
          if (i.witness) i.witness.at = iso(FINISH + 600_000 - 1_200_000);
        }),
        "witness.fresh",
      ),
    ).toBe("pass");
    const old = witness((i) => {
      if (i.witness) i.witness.at = iso(FINISH + 600_000 - 1_201_000);
    });
    expect(old.verdict).toBe("failing");
    expect(old.driver).toBe("witness");
  });

  it("fails an unverifiable statement and an absent Watchdog", () => {
    expect(
      witness((i) => {
        if (i.witness) i.witness.verified = false;
      }).driver,
    ).toBe("witness");
    const absent = witness((i) => {
      i.witness = null;
      i.witness_absent = true;
    });
    expect(status(absent, "witness.fresh")).toBe("fail");
    expect(
      status(
        witness((i) => (i.witness = null)),
        "witness.fresh",
      ),
    ).toBe("unknown");
  });

  it("keeps a failing Watchdog check failing whatever the scanner wrote", () => {
    const v = witness((i) => {
      if (i.witness) i.witness.integrity.chain = "FAIL";
    });
    expect(v.verdict).toBe("failing");
    expect(v.driver).toBe("witness");
    expect(
      healthOf(
        healthy((i) => {
          if (i.witness) i.witness.integrity.chain = "FAIL";
        }),
        "integrity",
      ).verdict,
    ).toBe("failing");
  });

  it("attends to an integrity check unread in two statements, not one", () => {
    const once = witness((i) => {
      if (i.witness) i.witness.integrity.copy = "UNREAD";
    });
    expect(status(once, "witness.checks")).toBe("pass");
    const twice = witness((i) => {
      if (i.witness) i.witness.integrity.copy = "UNREAD";
      i.witness_prev = witnessView();
      i.witness_prev.integrity.copy = "UNREAD";
    });
    expect(status(twice, "witness.checks")).toBe("attention");
    expect(twice.verdict).toBe("attention");
  });
});

describe("model trouble and the license never make failing (rule 5)", () => {
  it("reaches attention at most", () => {
    const v = healthOf(
      healthy((i) => {
        i.telemetry.full = telemetry((d) => {
          d.intel.model_state = "tripped";
          d.intel.day_usd_micros = 9_000_000;
          d.intel.day_cap_micros = 10_000_000;
          d.intel.canary.hits = [{ subject: "decoy", kind: "hit" }];
          d.license = { state: "expired", days_left: null, kid: null, bound: false };
        });
      }),
      "full",
    );
    expect(status(v, "model.canary")).toBe("attention");
    expect(status(v, "model.spend")).toBe("attention");
    expect(status(v, "license")).toBe("attention");
    expect(v.verdict).toBe("attention");
  });
});

describe("the integrity scope (rule 6)", () => {
  it("evaluates only the integrity checks", () => {
    expect([...INTEGRITY_CHECKS].sort()).toEqual(
      [
        "cadence.full",
        "cadence.log",
        "run.state",
        "run.died",
        "coverage.reads",
        "coverage.places",
        "coverage.families",
        "freshness.trail",
        "chain.run",
        "chain.authority",
        "witness.fresh",
        "witness.checks",
        "license",
        "obs.telemetry",
        "obs.filters",
        "log.override",
        // a departure from a signed assurance row is an integrity failure.
        "assurance.drift",
      ].sort(),
    );
    const v = healthOf(healthy(), "integrity");
    expect(v.scope).toBe("integrity");
    expect(v.checks.map((c) => c.id).every((id) => INTEGRITY_CHECKS.has(id))).toBe(true);
    expect(HealthVerdict.parse(v)).toEqual(v);
  });

  it("does not show a detection-side failure outside the console", () => {
    const input = healthy((i) => {
      i.telemetry.full = telemetry((d) => {
        d.self_codes = [{ code: "RULE_ERROR", band: "critical", since: iso(T0), first_this_run: true }];
      });
    });
    expect(healthOf(input, "full").verdict).toBe("failing");
    expect(healthOf(input, "integrity").verdict).toBe("healthy");
  });

  it("counts the signed records chain only when it fails", () => {
    const pending = healthy((i) => {
      i.telemetry.full = telemetry((d) => {
        d.integrity.authority = { seq: 4, ok: true, refused_new: 1, pending_locked: 0, active_quiet: 0, keepers: 2 };
      });
    });
    expect(healthOf(pending, "full").verdict).toBe("attention");
    expect(healthOf(pending, "integrity").verdict).toBe("healthy");
    const broken = healthy((i) => {
      i.telemetry.full = telemetry((d) => {
        d.integrity.authority = { seq: 4, ok: false, refused_new: 0, pending_locked: 0, active_quiet: 0, keepers: 2 };
      });
    });
    expect(healthOf(broken, "integrity").verdict).toBe("failing");
  });
});

describe("the integrity scope reads only integrity signals", () => {
  it("shows a fail-only check as pass outside the console while it only needs attention", () => {
    const pending = healthy((i) => {
      i.telemetry.full = telemetry((d) => {
        d.integrity.authority = { seq: 4, ok: true, refused_new: 0, pending_locked: 1, active_quiet: 0, keepers: 2 };
      });
    });
    expect(status(healthOf(pending, "full"), "chain.authority")).toBe("attention");
    expect(status(healthOf(pending, "integrity"), "chain.authority")).toBe("pass");
  });

  it("ignores detection-class Watchdog codes and detection-side checks", () => {
    const input = healthy((i) => {
      if (i.witness) i.witness.open = [{ band: "critical", class: "detection", n: 3 }];
      i.telemetry.full = telemetry((d) => {
        d.intel.model_state = "tripped";
        d.collect.status.FAILED = 0;
        d.steps = [];
        d.delivery_prev = { run_id: ulid(5), email: "failed", webhooks: [] };
      });
      i.exports = [{ sink: "files", enabled: true, backlog_since: iso(T0 - 30 * 86_400_000) }];
    });
    expect(healthOf(input, "full").verdict).toBe("attention");
    const v = healthOf(input, "integrity");
    expect(v.verdict).toBe("healthy");
    expect(v.checks.map((c) => c.id)).not.toContain("model.canary");
    expect(v.checks.map((c) => c.id)).not.toContain("export.lag");
  });

  it("fails on the clock and on the Watchdog exactly as the full scope does", () => {
    const at = FINISH + (INTERVAL + RUN_LATE_GRACE_S + 1) * 1000;
    const dead = healthy((i) => {
      i.now = time(at);
      if (i.witness) i.witness.at = iso(at);
      i.telemetry.log = null;
      i.heads.log = null;
    });
    expect(healthOf(dead, "integrity")).toMatchObject({ verdict: "failing", driver: "clock" });
    const witness = healthy((i) => {
      if (i.witness) i.witness.integrity.release = "FAIL";
    });
    expect(healthOf(witness, "integrity")).toMatchObject({ verdict: "failing", driver: "witness" });
  });

  it("matches the verdict the full record's integrity checks imply", () => {
    const cases: ((i: HealthInput) => void)[] = [
      () => undefined,
      (i) => {
        if (i.heads.full) i.heads.full.state = "PARTIAL";
      },
      (i) => {
        i.filters = null;
      },
      (i) => {
        i.telemetry.full = telemetry((d) => {
          d.self_codes = [{ code: "RULE_ERROR", band: "high", since: iso(T0), first_this_run: true }];
          d.license = { state: "expiring", days_left: 3, kid: null, bound: true };
        });
      },
    ];
    for (const f of cases) {
      const input = healthy(f);
      const full = healthOf(input, "full");
      const integrity = healthOf(input, "integrity");
      expect(integrity.verdict).toBe(verdictFrom(full.checks, "integrity").verdict);
      expect(RANK[integrity.verdict]).toBeLessThanOrEqual(RANK[full.verdict]);
    }
  });
});

describe("the properties", () => {
  const STATUSES: CheckStatus[] = ["pass", "attention", "fail", "unknown"];
  const random = lcg(7);
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(random() * xs.length)] as T;
  const vectors = Array.from({ length: 400 }, () =>
    HEALTH_CHECK_IDS.map((id) => ({ id, status: random() < 0.7 ? ("pass" as CheckStatus) : pick(STATUSES) })),
  );

  it("adding a failing condition never improves a verdict", () => {
    for (const checks of vectors) {
      const before = verdictFrom(checks, "full").verdict;
      const k = Math.floor(random() * checks.length);
      const worse = checks.map((c, j) => (j === k ? { ...c, status: "fail" as CheckStatus } : c));
      expect(RANK[verdictFrom(worse, "full").verdict]).toBeGreaterThanOrEqual(RANK[before]);
    }
  });

  // Read against rule 2: unknown never counts better than pass, and a core check that cannot be read is at least
  // attention whatever it would have been. Read literally ("better than whatever it was"), the property would
  // contradict rule 2, which makes an unreadable core check attention and leaves other unknowns out of the verdict.
  it("replacing any check's status with unknown never improves it", () => {
    for (const checks of vectors) {
      for (let k = 0; k < checks.length; k++) {
        const c = checks[k] as (typeof checks)[number];
        const asPass = checks.map((x, j) => (j === k ? { ...x, status: "pass" as CheckStatus } : x));
        const vague = checks.map((x, j) => (j === k ? { ...x, status: "unknown" as CheckStatus } : x));
        const v = verdictFrom(vague, "full").verdict;
        expect(RANK[v]).toBeGreaterThanOrEqual(RANK[verdictFrom(asPass, "full").verdict]);
        if (CORE_CHECKS.includes(c.id as never)) expect(RANK[v]).toBeGreaterThanOrEqual(RANK.attention);
      }
    }
  });

  it("makes adding a failing input condition never improve healthOf", () => {
    const worsen: ((i: HealthInput) => void)[] = [
      (i) => {
        if (i.heads.full) i.heads.full.state = "FAILED";
      },
      (i) => {
        if (i.witness) i.witness.verified = false;
      },
      (i) => (i.now = time(FINISH + 30 * 86_400_000)),
      (i) => (i.filters = "differ"),
      (i) => (i.telemetry.full = telemetry((d) => (d.log_level_override = true))),
      (i) =>
        (i.telemetry.full = telemetry(
          (d) => (d.integrity.rc = d.integrity.rc === null ? null : { ...d.integrity.rc, verified: false }),
        )),
    ];
    for (const scope of ["full", "integrity"] as const) {
      for (const f of worsen) {
        expect(RANK[healthOf(healthy(f), scope).verdict]).toBeGreaterThanOrEqual(
          RANK[healthOf(healthy(), scope).verdict],
        );
      }
    }
  });

  it("never makes the integrity verdict better than the full verdict's integrity checks imply", () => {
    for (const checks of vectors) {
      const full = verdictFrom(checks, "full");
      const implied = verdictFrom(
        checks.filter((c) => INTEGRITY_CHECKS.has(c.id)),
        "integrity",
      );
      const integrity = verdictFrom(checks, "integrity");
      expect(integrity.verdict).toBe(implied.verdict);
      expect(RANK[integrity.verdict]).toBeLessThanOrEqual(RANK[full.verdict]);
    }
  });
});

describe("the words", () => {
  it("has a fixed sentence for every check and status, and one runbook that exists", () => {
    for (const id of HEALTH_CHECK_IDS) {
      for (const s of ["pass", "attention", "fail", "unknown"] as const)
        expect(checkSentence(id, s)).toMatch(/^[A-Z].*\.$/);
      expect(existsSync(`${RUNBOOKS}${checkRunbook(id)}.md`), id).toBe(true);
    }
    expect(Object.keys(CHECK_WORDS).sort()).toEqual([...HEALTH_CHECK_IDS].sort());
  });

  it("carries no text from a record into a verdict or a headline", () => {
    const input = healthy((i) => {
      i.telemetry.full = telemetry((d) => {
        d.rulepack_version = "zz-record-text";
        d.license = { state: "invalid", days_left: null, kid: "wd1-0123456789abcdef", bound: false };
        d.collect.status.FAILED = 500;
      });
      i.heads.full = { run_id: ulid(1), state: "PARTIAL", finished_at: iso(FINISH), ingested_at: null };
    });
    for (const scope of ["full", "integrity"] as const) {
      const v = healthOf(input, scope);
      const text = `${JSON.stringify(v)} ${headlineText(v)}`;
      for (const leak of ["zz-record-text", "wd1-0123456789abcdef", "wardensec-1.4.0", ulid(1)]) {
        expect(text).not.toContain(leak);
      }
      // The only strings in slots are a closed check id and an ISO time.
      for (const value of Object.values(v.slots)) expect(["number", "string"]).toContain(typeof value);
      if (v.slots.check !== undefined) expect(HEALTH_CHECK_IDS).toContain(v.slots.check);
      if (v.slots.since !== undefined)
        expect(v.slots.since).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/);
    }
  });
});

// a record that says nothing about its chain or its license is unknown on those checks, never a fail.
describe("a run record that did not read its chain or its license", () => {
  it("is unknown on chain.run and license", () => {
    const t = buildTelemetry(baseDraft(), { scopeSize: 0 });
    const silent = { ...t, integrity: { ...t.integrity, rc: null }, license: { ...t.license, state: null } };
    const v = healthOf({ ...healthy(() => undefined), telemetry: { full: silent, log: null, orders: null } }, "full");
    for (const id of ["chain.run", "license"]) expect(v.checks.find((c) => c.id === id)?.status, id).toBe("unknown");
  });
});

describe("a Watchdog the signed ledger never bound", () => {
  const noWitness = (expected?: boolean) =>
    healthy((i) => {
      i.witness = null;
      i.witness_prev = null;
      if (expected !== undefined) i.witness_expected = expected;
    });

  it("is unknown by default when no statement was read, and passes only when no Watchdog is expected", () => {
    expect(status(healthOf(noWitness(), "full"), "witness.fresh")).toBe("unknown");
    expect(status(healthOf(noWitness(true), "full"), "witness.fresh")).toBe("unknown");
    expect(status(healthOf(noWitness(false), "full"), "witness.fresh")).toBe("pass");
    expect(healthOf(noWitness(false), "full").verdict).toBe("healthy");
  });

  it("still fails when a Watchdog is expected and declared absent", () => {
    const v = healthOf(
      healthy((i) => {
        i.witness = null;
        i.witness_absent = true;
        i.witness_expected = false;
      }),
      "full",
    );
    expect(status(v, "witness.fresh")).toBe("fail");
  });
});

// a late render cannot change what the scan read, so it never flips the headline to "Not watching properly".
// neither can any step that overran and still wrote its results: its row says so as advisory attention and the verdict,
// the headline and Needs you leave it out. Only an overrun that cut a step fails.
describe("steps.budget: an overrun that wrote its results is advisory", () => {
  type Name = "render" | "rules" | "cases" | "collect_aws" | "collect_k8s" | "vulns";
  const step = (name: Name, outcome: "ok" | "breached", duration_ms = 25_000, wall_ms = 20_000, cut = false) => ({
    step: name,
    span_id: "00000000000000aa",
    start_ms: 0,
    duration_ms,
    wall_ms,
    outcome,
    ...(cut ? { error: errorInfoWire(errorInfo(new DeadlineExceeded(name, wall_ms))) } : {}),
    heap_peak_mb: 300,
    rss_peak_mb: 500,
  });
  const withSteps = (steps: ReturnType<typeof step>[]) =>
    healthy((i) => {
      i.telemetry.full = telemetry((d) => {
        d.steps = steps;
      });
    });
  const row = (v: HealthVerdict) => v.checks.find((c) => c.id === "steps.budget");

  it("a breached render alone is attention, never fail", () => {
    expect(status(healthOf(withSteps([step("render", "breached")]), "full"), "steps.budget")).toBe("attention");
    expect(checkSentence("steps.budget", "attention")).toContain("the scan's results are complete");
  });

  // A run marked down only because a step returned past its budget read and wrote everything: steps.budget says the
  // overrun, and how the run ended is complete, not "did not read or finish everything".
  it("a run whose only marks are steps that returned late ended complete; steps.budget names the step", () => {
    const late = (marks: readonly string[] | undefined, cut = false) =>
      healthOf(
        healthy((i) => {
          i.telemetry.full = telemetry((d) => {
            d.steps = [step("vulns", "breached", 165_600, 150_000, cut)];
          });
          if (i.heads.full) i.heads.full.state = "DEGRADED";
          if (marks !== undefined) i.full_marks = marks;
        }),
        "full",
      );
    expect(status(late(["STEP_VULNS_OVERRAN"]), "run.state")).toBe("pass");
    expect(status(late(["STEP_VULNS_OVERRAN"]), "steps.budget")).toBe("attention");
    // Inverted: a step that never returned, any other mark, a cut step, or no marks read keep attention.
    expect(status(late(["STEP_VULNS_BREACHED"]), "run.state")).toBe("attention");
    expect(status(late(["STEP_VULNS_OVERRAN", "COLLECT_PARTIAL"]), "run.state")).toBe("attention");
    expect(status(late(["STEP_VULNS_OVERRAN"], true), "run.state")).toBe("attention");
    expect(status(late(undefined), "run.state")).toBe("attention");
    expect(status(late([]), "run.state")).toBe("attention");
  });

  it("the cases step 1.2 s over with its results written is advisory, and the verdict says watching", () => {
    const input = withSteps([step("cases", "breached", 11_233, 10_000)]);
    const v = healthOf(input, "full");
    expect(status(v, "steps.budget")).toBe("attention");
    expect(row(v)?.value).toBeCloseTo(11.233);
    expect(row(v)?.target).toBe(10);
    expect(v.verdict).toBe("healthy");
    expect(headlineText(v)).toBe(headlineText(healthOf(healthy(), "full")));
    expect(stepOverruns(input.telemetry.full as RunTelemetry)).toEqual([
      { step: "cases", duration_ms: 11_233, wall_ms: 10_000, cut: false },
    ]);
    expect(stepBudgetSentence({ step: "cases", duration_ms: 11_233, wall_ms: 10_000, cut: false })).toBe(
      "The cases step took 11.2 s, 1.2 s past its 10 s budget; its results are complete.",
    );
  });

  it("a step the deadline stopped before it wrote its results fails, and the cut step leads", () => {
    const input = withSteps([step("render", "breached"), step("rules", "breached", 16_000, 15_000, true)]);
    const v = healthOf(input, "full");
    expect(status(v, "steps.budget")).toBe("fail");
    expect(v.verdict).toBe("failing");
    expect(row(v)?.target).toBe(15);
    const first = stepOverruns(input.telemetry.full as RunTelemetry)[0];
    expect(first).toEqual({ step: "rules", duration_ms: 16_000, wall_ms: 15_000, cut: true });
    expect(stepBudgetSentence(first as NonNullable<typeof first>)).toBe(
      "The rules step ran out of its 15 s budget at 16 s and was stopped.",
    );
  });

  it("a render the deadline stopped fails: its digest was not written", () => {
    const input = withSteps([step("render", "breached", 25_000, 20_000, true)]);
    expect(status(healthOf(input, "full"), "steps.budget")).toBe("fail");
  });

  it("an overrun of under 0.1 s still reads as one", () => {
    expect(stepBudgetSentence({ step: "cases", duration_ms: 10_040, wall_ms: 10_000, cut: false })).toBe(
      "The cases step took 10 s, under 0.1 s past its 10 s budget; its results are complete.",
    );
  });

  // A collect step stops itself at its wall and returns PARTIAL with no error (run/collect.breach.test.ts): what it cut
  // is the reads its wall left unvisited or in flight, from the run's own record.
  const collectCut = (name: "collect_aws" | "collect_k8s", unvisited: number, inflight: number) =>
    healthy((i) => {
      i.telemetry.full = telemetry((d) => {
        d.steps = [step(name, "breached", 612_000, 600_000)];
        d.collect.unvisited = unvisited;
        d.collect.inflight_at_wall = inflight;
      });
    });

  it("an AWS read that abandoned reads at its wall fails with no error recorded, and names what is missing", () => {
    const input = collectCut("collect_aws", 9, 5);
    const v = healthOf(input, "full");
    expect(status(v, "steps.budget")).toBe("fail");
    expect(v.verdict).toBe("failing");
    const first = stepOverruns(input.telemetry.full as RunTelemetry)[0];
    expect(first).toEqual({ step: "collect_aws", duration_ms: 612_000, wall_ms: 600_000, cut: true, missing: 14 });
    expect(stepBudgetSentence(first as NonNullable<typeof first>)).toBe(
      "The AWS read step ran out of its 600 s budget at 612 s and stopped with 14 reads not made; the scan's results are missing them.",
    );
  });

  it("a Kubernetes read cut with one read in flight fails too", () => {
    expect(status(healthOf(collectCut("collect_k8s", 0, 1), "full"), "steps.budget")).toBe("fail");
  });

  it("a collect step that ran late but left nothing undone is advisory", () => {
    const input = collectCut("collect_aws", 0, 0);
    expect(status(healthOf(input, "full"), "steps.budget")).toBe("attention");
    expect(healthOf(input, "full").verdict).toBe("healthy");
    expect(stepOverruns(input.telemetry.full as RunTelemetry)[0]?.cut).toBe(false);
  });

  it("several steps over with their results written stay advisory", () => {
    const input = withSteps([step("render", "breached"), step("rules", "breached", 16_000, 15_000)]);
    expect(status(healthOf(input, "full"), "steps.budget")).toBe("attention");
    expect(healthOf(input, "full").verdict).toBe("healthy");
  });

  // The read the console builds from both verdicts (console/readers.ts), and what Home, Needs you and the rail say of it.
  const consoleOf = (input: HealthInput): ConsoleHealthRead => ({
    full: healthOf(input, "full") as ConsoleHealthRead["full"],
    integrity: healthOf(input, "integrity") as ConsoleHealthRead["integrity"],
    reads: { ok: 900, wanted: 900, unwatched: 0 },
    defend_on: false,
    overruns: input.telemetry.full === null ? [] : stepOverruns(input.telemetry.full),
  });
  const notices = (read: ConsoleHealthRead) =>
    homeNotices({ health: pillState(read), healthCheck: firstHealthCheck(read) }).join("");

  it("a scan that read everything with one step 95 s of a 90 s budget is healthy everywhere but its own row", () => {
    const input = withSteps([step("rules", "breached", 95_000, 90_000)]);
    const read = consoleOf(input);
    const v = read.full;
    expect(v.verdict).toBe("healthy");
    expect(v.checks.filter((c) => c.status !== "pass").map((c) => [c.id, c.status])).toEqual([
      ["steps.budget", "attention"],
    ]);
    expect(isAdvisory(row(v) as NonNullable<ReturnType<typeof row>>)).toBe(true);
    expect(row(v)?.value).toBe(95);
    expect(row(v)?.target).toBe(90);
    // The pill says OK; Home and Needs you carry no Health notice; the headline counts nothing to look at.
    expect(pillState(read)).toBe(STATUS_WORDS.ok);
    expect(notices(read)).not.toContain('data-key="health"');
    expect(consoleHeadline(read)).toBe(headlineText(v));
    expect(consoleHeadline(read)).not.toMatch(/look at|failing|Not watching/i);
    // Install still lists the overrun, apart from what needs a person.
    const { rows, limits } = installActionRows(needRows(read), null);
    expect(rows.map((r) => r.check)).toEqual([]);
    expect(limits.map((r) => [r.check, r.kind])).toEqual([["steps.budget", "look"]]);
  });

  it("the same step cut by its budget still fails, on the pill, Home and Needs you", () => {
    const input = withSteps([step("rules", "breached", 95_000, 90_000, true)]);
    const read = consoleOf(input);
    expect(read.full.verdict).toBe("failing");
    expect(status(read.full, "steps.budget")).toBe("fail");
    expect(pillState(read)).toBe(STATUS_WORDS.failing);
    expect(notices(read)).toContain("A Health check is failing.");
    expect(firstHealthCheck(read)).toBe("steps.budget");
    expect(installActionRows(needRows(read), null).rows.map((r) => [r.check, r.kind])).toEqual([
      ["steps.budget", "fail"],
    ]);
  });

  it("beside a reader an hour behind and an unread alarm list, the overrun is neither Failing nor the first need", () => {
    const input = withSteps([step("rules", "breached", 95_000, 90_000)]);
    const t = (profile: "full" | "log") =>
      telemetry((d) => {
        if (profile === "full") d.steps = [step("rules", "breached", 95_000, 90_000)];
        d.collect.trail.delivery_lag_s_max = 3_600;
        d.alarms_read_at = null;
      }, profile);
    input.telemetry.full = t("full");
    input.telemetry.log = t("log");
    const read = consoleOf(input);
    expect(status(read.full, "freshness.trail")).toBe("attention");
    expect(status(read.full, "alarms.pager")).toBe("unknown");
    expect(status(read.full, "steps.budget")).toBe("attention");
    // The verdict is the reader's Look alone: the overrun is not one of the checks it counts.
    expect(read.full.verdict).toBe("attention");
    expect(read.full.slots).toMatchObject({ check: "freshness.trail", n: 1 });
    const { rows, limits } = installActionRows(needRows(read), null);
    expect(rows.map((r) => r.check)).toEqual(expect.arrayContaining(["freshness.trail", "alarms.pager"]));
    expect(rows.map((r) => r.check)).not.toContain("steps.budget");
    expect(limits.map((r) => r.check)).toEqual(["steps.budget"]);
    expect(firstHealthCheck(read)).not.toBe("steps.budget");
    expect(consoleHeadline(read)).not.toContain("budget");
  });

  // Every other check at every status: an advisory overrun beside it never changes the verdict; a cut one fails it.
  it("never raises the verdict beside any other check at any status, in either scope", () => {
    const STATUSES = ["pass", "attention", "fail", "unknown"] as const;
    for (const id of HEALTH_CHECK_IDS.filter((x) => x !== "steps.budget")) {
      for (const other of STATUSES) {
        const rows = (budget: CheckStatus) =>
          HEALTH_CHECK_IDS.map((c) => ({
            id: c,
            status: c === id ? other : c === "steps.budget" ? budget : ("pass" as const),
          }));
        for (const scope of ["full", "integrity"] as const) {
          expect(verdictFrom(rows("attention"), scope), `${id} ${other} ${scope}`).toEqual(
            verdictFrom(rows("pass"), scope),
          );
        }
        expect(verdictFrom(rows("fail"), "full").verdict, `${id} ${other}`).toBe("failing");
      }
    }
  });
});

// a code the daily run raised while Defend's stacks were being created clears at the next change check.
describe("the Defend codes and numbers a change check answers", () => {
  const defend = { seq: 0, live: 0, applied_24h: 0, reverted_24h: 0, refused_24h: 0, paused: false, tick_age_s: 0 };
  const code = (c: "DEFEND_DEPLOYING" | "DEFEND_VERIFIER_SILENT" | "DEFEND_DRIFT", band: "high" | "critical") => ({
    code: c,
    band,
    since: iso(T0),
    first_this_run: true,
  });
  const full = telemetry((d) => {
    d.integrity.defend = { ...defend, tick_age_s: 2_147_483_647 };
    d.self_codes = [code("DEFEND_DEPLOYING", "high"), code("DEFEND_DRIFT", "critical")];
  });
  const later = (edit: (d: RunTelemetryDraft) => void) =>
    telemetry((d) => {
      d.sealed_at = iso(T0 + 2 * 3_600_000);
      d.integrity.defend = { ...defend, tick_age_s: 30 };
      edit(d);
    }, "log");

  it("a newer change check whose Defend proof read takes over Defend's deployment, silence and numbers only", () => {
    const t = withChangeCheckCodes(
      full,
      later(() => undefined),
    );
    expect(t.self_codes.map((c) => c.code)).toEqual(["DEFEND_DRIFT"]);
    expect(t.integrity.defend?.tick_age_s).toBe(30);
    const silent = withChangeCheckCodes(
      full,
      later((d) => {
        d.self_codes = [code("DEFEND_VERIFIER_SILENT", "critical")];
      }),
    );
    expect(silent.self_codes.map((c) => c.code).sort()).toEqual(["DEFEND_DRIFT", "DEFEND_VERIFIER_SILENT"]);
  });

  it("a role a change check reads still absent past the window adds drift where the daily run held it", () => {
    const deploying = telemetry((d) => {
      d.integrity.defend = { ...defend, tick_age_s: 2_147_483_647 };
      d.self_codes = [code("DEFEND_DEPLOYING", "high")];
    });
    const t = withChangeCheckCodes(
      deploying,
      later((d) => {
        d.self_codes = [code("DEFEND_DRIFT", "critical")];
      }),
    );
    expect(t.self_codes.map((c) => c.code)).toEqual(["DEFEND_DRIFT"]);
    // The daily run's own drift is kept once, never twice.
    const both = withChangeCheckCodes(
      full,
      later((d) => {
        d.self_codes = [code("DEFEND_DRIFT", "critical")];
      }),
    );
    expect(both.self_codes.map((c) => c.code)).toEqual(["DEFEND_DRIFT"]);
  });

  it("an older change check, or one whose Defend proof did not read, changes nothing", () => {
    const older = telemetry((d) => {
      d.sealed_at = iso(T0 - 3_600_000);
      d.integrity.defend = defend;
    }, "log");
    expect(withChangeCheckCodes(full, older)).toBe(full);
    const unread = later((d) => {
      d.integrity.defend = null;
    });
    expect(withChangeCheckCodes(full, unread)).toBe(full);
    expect(withChangeCheckCodes(full, null)).toBe(full);
  });

  it("a verifier that has not ticked while Defend is being deployed is attention on defend.sweep, never failing", () => {
    const sweep = (t: RunTelemetry) =>
      healthOf(
        healthy((i) => {
          i.telemetry = { ...i.telemetry, full: t };
        }),
        "full",
      ).checks.find((c) => c.id === "defend.sweep")?.status;
    expect(sweep(full)).toBe("attention");
    const silent = telemetry((d) => {
      d.integrity.defend = { ...defend, tick_age_s: 2_147_483_647 };
    });
    expect(sweep(silent)).toBe("fail");
  });
});

// A young Defend: the newest read found no healthy sweep yet while Defend was being deployed. Inside Defend's window it
// is not due yet, said once on defend.sweep; past the window, or not told the window, it is a look of its own words. A
// pause, a silence with Defend standing, and a role read gone while the verifier sweeps keep their own states.
describe("defend.sweep for a young Defend", () => {
  const defend = { seq: 0, live: 0, applied_24h: 0, reverted_24h: 0, refused_24h: 0, paused: false, tick_age_s: 0 };
  const deploying = { code: "DEFEND_DEPLOYING" as const, band: "high" as const, since: iso(T0), first_this_run: true };
  const NOW = FINISH + 600_000;
  const input = (tick: number, paused: boolean, codes: readonly (typeof deploying)[], until?: number | null) =>
    healthy((i) => {
      const full = telemetry((d) => {
        d.integrity.defend = { ...defend, tick_age_s: tick, paused };
        d.self_codes = [...codes];
      });
      i.telemetry = { ...i.telemetry, full };
      if (until !== undefined) i.defend_deploy_until = until;
    });
  const row = (i: HealthInput, id: HealthCheckId) => healthOf(i, "full").checks.find((c) => c.id === id);
  const SILENT = 2_147_483_647;

  it("no healthy sweep yet inside the window is not due until the window ends, and DEFEND_DEPLOYING is no look", () => {
    const i = input(SILENT, false, [deploying], NOW + 3_600_000);
    expect(row(i, "defend.sweep")?.status).toBe("unknown");
    expect(unansweredOf(i, healthOf(i, "full"))).toContainEqual({
      id: "defend.sweep",
      kind: "not_due",
      due: iso(NOW + 3_600_000),
    });
    expect(row(i, "self.critical")?.status).toBe("pass");
    expect(defendSweepNotDue(i)).toBe(true);
  });

  it("past the window, or not told it, the same reading is a look in its own words, never a pause", () => {
    for (const until of [NOW - 1, null, undefined]) {
      const i = input(SILENT, false, [deploying], until);
      const c = row(i, "defend.sweep");
      expect(c?.status, String(until)).toBe("attention");
      // Past the window defend.sweep's own row tells the deployment; not told the window, DEFEND_DEPLOYING stays a row.
      expect(row(i, "self.critical")?.status, String(until)).toBe(until === NOW - 1 ? "pass" : "attention");
      expect(defendSweepState(i), String(until)).toBe(until === NOW - 1 ? "window" : "unknown");
      expect(unansweredOf(i, healthOf(i, "full")).map((u) => u.id)).not.toContain("defend.sweep");
      const said = checkRowSentence(c as NonNullable<typeof c>);
      expect(said).toContain("had made no healthy sweep when Warden last read it");
      expect(said).not.toContain("paused");
    }
  });

  it("a silence with Defend standing fails inside the window too", () => {
    const i = input(SILENT, false, [], NOW + 3_600_000);
    const c = row(i, "defend.sweep");
    expect(c?.status).toBe("fail");
    expect(checkRowSentence(c as NonNullable<typeof c>)).toBe(CHECK_WORDS["defend.sweep"].fail);
    expect(defendSweepNotDue(i)).toBe(false);
  });

  it("a signed pause in force is a look that says paused, and only paused", () => {
    const i = input(30, true, [], NOW + 3_600_000);
    const c = row(i, "defend.sweep");
    expect(c?.status).toBe("attention");
    expect(checkRowSentence(c as NonNullable<typeof c>)).toBe("Defend is paused.");
  });

  // The run raises DEFEND_VERIFIER_SILENT beside DEFEND_DEPLOYING only for a verifier that swept since Defend came on:
  // a stack deleted after the first sweep. That silence fails, and the roles' row stays.
  it("DEFEND_DEPLOYING beside DEFEND_VERIFIER_SILENT inside the window fails, with the roles' row kept", () => {
    const silent = { ...deploying, code: "DEFEND_VERIFIER_SILENT", band: "critical" } as unknown as typeof deploying;
    const i = input(SILENT, false, [deploying, silent], NOW + 3_600_000);
    const c = row(i, "defend.sweep");
    expect(c?.status).toBe("fail");
    expect(checkRowSentence(c as NonNullable<typeof c>)).toBe(CHECK_WORDS["defend.sweep"].fail);
    expect(defendSweepState(i)).toBeNull();
    expect(defendDeployingTold(i)).toBe(false);
    expect(unansweredOf(i, healthOf(i, "full")).map((u) => u.id)).not.toContain("defend.sweep");
  });

  // "Not due yet" ends at the first read that is surely too late: one whose run started more than the dead-man settle
  // time after Defend first reported. A healthy install's first full scan starts before Defend reports.
  it("is a look once a run that started 15 minutes after the first report still found no healthy sweep", () => {
    const at = (reported: number) => {
      const i = input(SILENT, false, [deploying], NOW + 3_600_000);
      i.defend_reported_at = reported;
      return i;
    };
    // The full scan started at T0: a report at T0 - 15 min - 1 s makes it late; one at T0 - 15 min does not.
    const late = at(T0 - 15 * 60_000 - 1_000);
    expect(defendSweepState(late)).toBe("late");
    expect(row(late, "defend.sweep")?.status).toBe("attention");
    expect(row(late, "self.critical")?.status).toBe("attention");
    const young = at(T0 - 15 * 60_000);
    expect(defendSweepState(young)).toBe("young");
    expect(unansweredOf(young, healthOf(young, "full"))).toContainEqual({
      id: "defend.sweep",
      kind: "not_due",
      due: iso(T0),
    });
    // A newer change check that read Defend is the read: its own start decides.
    const checked = at(T0 + 60_000);
    expect(defendSweepState(checked)).toBe("young");
    checked.telemetry = {
      ...checked.telemetry,
      log: telemetry((d) => {
        d.started = iso(T0 + 20 * 60_000);
        d.sealed_at = iso(T0 + 25 * 60_000);
        d.integrity.defend = { ...defend, tick_age_s: SILENT };
      }, "log"),
    };
    expect(defendSweepState(checked)).toBe("late");
  });

  it("a signed pause in force says paused before the first healthy sweep too", () => {
    const i = input(SILENT, true, [deploying], NOW + 3_600_000);
    const c = row(i, "defend.sweep");
    expect(c?.status).toBe("attention");
    expect(checkRowSentence(c as NonNullable<typeof c>)).toBe("Defend is paused.");
    expect(defendSweepState(i)).toBeNull();
  });

  it("DEFEND_DEPLOYING with the verifier sweeping is a role read gone: still a look inside the window", () => {
    const i = input(30, false, [deploying], NOW + 3_600_000);
    expect(row(i, "defend.sweep")?.status).toBe("pass");
    expect(row(i, "self.critical")?.status).toBe("attention");
    expect(defendSweepNotDue(i)).toBe(false);
  });
});

// Defend on and a read its numbers need refused: the record names the read and why, and Health says it cannot tell,
// never OK. A ledger that was read verified as a chain, so it passes unless a ledger code is open.
describe("Defend on whose reads were refused", () => {
  const defend = { seq: 3, live: 0, applied_24h: 0, reverted_24h: 0, refused_24h: 0, paused: false, tick_age_s: 30 };
  const check = (t: RunTelemetry, id: HealthCheckId) =>
    status(
      healthOf(
        healthy((i) => {
          i.telemetry = { ...i.telemetry, full: t };
        }),
        "full",
      ),
      id,
    );
  const refused = (read: "tick" | "ledger", reason: "AccessDenied" | "tampered" | "ledger_broken") =>
    telemetry((d) => {
      d.integrity.defend = null;
      d.integrity.defend_unread = { read, reason };
    });

  it("a refused ledger or tick read is cannot tell on both Defend checks", () => {
    for (const read of ["ledger", "tick"] as const) {
      const t = refused(read, "AccessDenied");
      expect(check(t, "defend.sweep"), read).toBe("unknown");
    }
    expect(check(refused("ledger", "AccessDenied"), "chain.defend")).toBe("unknown");
    expect(check(refused("tick", "AccessDenied"), "chain.defend")).toBe("pass");
  });

  it("a ledger that read as tampered or broken fails the chain", () => {
    expect(check(refused("ledger", "tampered"), "chain.defend")).toBe("fail");
    expect(check(refused("ledger", "ledger_broken"), "chain.defend")).toBe("fail");
  });

  it("a ledger that was read passes, and fails while a ledger code is open", () => {
    const read = telemetry((d) => {
      d.integrity.defend = defend;
    });
    expect(check(read, "chain.defend")).toBe("pass");
    expect(check(read, "defend.sweep")).toBe("pass");
    const tampered = telemetry((d) => {
      d.integrity.defend = defend;
      d.self_codes = [{ code: "DEFEND_LEDGER_TAMPERED", band: "critical", since: iso(T0), first_this_run: true }];
    });
    expect(check(tampered, "chain.defend")).toBe("fail");
  });

  it("Defend off, with nothing unread, passes both", () => {
    const off = telemetry((d) => {
      d.integrity.defend = null;
    });
    expect(check(off, "chain.defend")).toBe("pass");
    expect(check(off, "defend.sweep")).toBe("pass");
  });

  it("a newer change check that could not read takes over from the daily run's numbers, and one that read clears it", () => {
    const full = telemetry((d) => {
      d.integrity.defend = defend;
    });
    const later = (edit: (d: RunTelemetryDraft) => void) =>
      telemetry((d) => {
        d.sealed_at = iso(T0 + 2 * 3_600_000);
        edit(d);
      }, "log");
    const unread = withChangeCheckCodes(
      full,
      later((d) => {
        d.integrity.defend = null;
        d.integrity.defend_unread = { read: "ledger", reason: "AccessDenied" };
      }),
    );
    expect(unread.integrity.defend).toBeNull();
    expect(unread.integrity.defend_unread).toEqual({ read: "ledger", reason: "AccessDenied" });
    const refusedFull = refused("ledger", "AccessDenied");
    const cleared = withChangeCheckCodes(
      refusedFull,
      later((d) => {
        d.integrity.defend = defend;
      }),
    );
    expect(cleared.integrity.defend).toEqual(defend);
    expect(cleared.integrity.defend_unread).toBeUndefined();
    // A newer check that says nothing about Defend leaves the daily run's refused read standing.
    const silent = later((d) => {
      d.integrity.defend = null;
    });
    expect(withChangeCheckCodes(refusedFull, silent)).toBe(refusedFull);
  });

  it("the record admits the field, and an older record without it still reads", () => {
    expect(RunTelemetry.safeParse(refused("ledger", "AccessDenied")).success).toBe(true);
    const bad = { ...refused("ledger", "AccessDenied") };
    (bad.integrity as { defend_unread: unknown }).defend_unread = { read: "lane", reason: "AccessDenied" };
    expect(RunTelemetry.safeParse(bad).success).toBe(false);
    const older = telemetry((d) => {
      d.integrity.defend = null;
    });
    expect("defend_unread" in older.integrity).toBe(false);
    expect(RunTelemetry.safeParse(older).success).toBe(true);
  });
});

// A dead-man alarm counts finished runs per hour with missing data as breaching: on a fresh install it is in alarm before
// the first full run has finished, and the first run reads it so. That is a start, not a stop; the next run decides.
describe("alarms.pager: a paging alarm named as itself at its newest read, and a dead-man alarm that has not yet counted the first run", () => {
  type Alarm = RunTelemetryDraft["alarms"][number];
  const withAlarms = (alarms: Alarm[], runs = 1, log: { alarms: Alarm[]; at: number } | null = null) =>
    healthy((i) => {
      const full = telemetry((d) => {
        d.alarms = alarms;
      });
      i.telemetry.full = full;
      i.telemetry.log =
        log === null
          ? null
          : telemetry((d) => {
              d.alarms = log.alarms;
              d.alarms_read_at = iso(log.at);
            }, "log");
      i.recent_full = Array.from({ length: runs }, () => recentRunOf(full));
    });
  const before = iso(T0 - 3_600_000); // before the fixture run started (T0)
  const after = iso(T0 + 60_000);
  const readAt = iso(T0); // the fixture full run's alarms_read_at
  const page = (i: HealthInput) => pagingAlarms(i.telemetry.full, i.telemetry.log, i.recent_full.length, i.intervals_s);

  // The change checks' dead-man alarm counts change checks, not full scans: it settles within a change check and its
  // own two one-hour windows of the first full scan's start, not by the next full scan.
  it("judges the change checks' dead-man alarm by the change checks' own pace, not the next full scan", () => {
    const started = T0; // the fixture full run's start
    const settle = started + (HOUR + 2 * HOUR) * 1000;
    const early = withAlarms([{ alarm: "deadman_full", state: "OK", since: before }], 1, {
      alarms: [{ alarm: "deadman_log", state: "ALARM", since: before }],
      at: started + 30 * 60_000,
    });
    expect(page(early)).toEqual([
      { alarm: "deadman_log", since: before, read_at: iso(started + 30 * 60_000), starting: true },
    ]);
    const v = healthOf(early, "full");
    expect(status(v, "alarms.pager")).toBe("unknown");
    expect(unansweredOf(early, v)).toEqual([{ id: "alarms.pager", kind: "not_due", due: iso(settle) }]);
    // Read in alarm after that, with the full scan's next read still hours away: change checks have stopped.
    const late = withAlarms([{ alarm: "deadman_full", state: "OK", since: before }], 1, {
      alarms: [{ alarm: "deadman_log", state: "ALARM", since: before }],
      at: settle + 60_000,
    });
    expect(page(late)[0]?.starting).toBe(false);
    expect(status(healthOf(late, "full"), "alarms.pager")).toBe("fail");
  });

  it("gives both starting alarms the later of their two due times", () => {
    const input = withAlarms([{ alarm: "deadman_full", state: "ALARM", since: before }], 1, {
      alarms: [
        { alarm: "deadman_full", state: "ALARM", since: before },
        { alarm: "deadman_log", state: "ALARM", since: before },
      ],
      at: T0 + 30 * 60_000,
    });
    expect(page(input).map((a) => [a.alarm, a.starting])).toEqual([
      ["deadman_full", true],
      ["deadman_log", true],
    ]);
    expect(unansweredOf(input, healthOf(input, "full"))).toEqual([
      { id: "alarms.pager", kind: "not_due", due: iso(T0 + INTERVAL * 1000) },
    ]);
  });

  it("reads the first run's dead-man alarm in alarm since before that run started as starting: not due until the next full scan", () => {
    const input = withAlarms([{ alarm: "deadman_full", state: "ALARM", since: before }]);
    expect(page(input)).toEqual([{ alarm: "deadman_full", since: before, read_at: readAt, starting: true }]);
    const v = healthOf(input, "full");
    expect(status(v, "alarms.pager")).toBe("unknown");
    expect(v.verdict).toBe("healthy");
    const started = Date.parse(input.telemetry.full?.started ?? "");
    expect(unansweredOf(input, v)).toEqual([
      { id: "alarms.pager", kind: "not_due", due: iso(started + INTERVAL * 1000) },
    ]);
    // Once the next full scan is due and the alarm has still not settled, the console cannot tell.
    const late = { ...input, now: time(started + INTERVAL * 1000 + 1) };
    expect(unansweredOf(late, healthOf(late, "full")).map((u) => u.id)).not.toContain("alarms.pager");
  });

  it("fails on the same alarm when it went into alarm after the run started, since the alarm went into alarm", () => {
    const input = withAlarms([{ alarm: "deadman_full", state: "ALARM", since: after }]);
    expect(page(input)[0]?.starting).toBe(false);
    const v = healthOf(input, "full");
    expect(status(v, "alarms.pager")).toBe("fail");
    expect(v.checks.find((c) => c.id === "alarms.pager")?.since).toBe(after);
    expect(unansweredOf(input, v)).toEqual([]);
  });

  it("fails on it when it is still in alarm at a later full run", () => {
    const input = withAlarms([{ alarm: "deadman_full", state: "ALARM", since: before }], 2);
    expect(page(input)[0]?.starting).toBe(false);
    expect(status(healthOf(input, "full"), "alarms.pager")).toBe("fail");
  });

  it("fails on a confirmed Warden integrity alarm, whenever it began", () => {
    const input = withAlarms([{ alarm: "unexpected_write", state: "ALARM", since: before }]);
    expect(page(input)).toEqual([{ alarm: "unexpected_write", since: before, read_at: readAt, starting: false }]);
    expect(status(healthOf(input, "full"), "alarms.pager")).toBe("fail");
  });

  it("keeps a shared-network DNS alarm visible without treating it as a Warden failure", () => {
    const input = withAlarms([{ alarm: "dns_long_qname", state: "ALARM", since: before }]);
    expect(page(input)).toEqual([{ alarm: "dns_long_qname", since: before, read_at: readAt, starting: false }]);
    expect(status(healthOf({ ...input, dns_scope: "shared" }, "full"), "alarms.pager")).toBe("attention");
    expect(status(healthOf({ ...input, dns_scope: "dedicated" }, "full"), "alarms.pager")).toBe("fail");
    expect(status(healthOf(input, "full"), "alarms.pager")).toBe("fail");
  });

  it("passes when the alarm is OK, and names none", () => {
    const input = withAlarms([{ alarm: "deadman_full", state: "OK", since: before }]);
    expect(page(input)).toEqual([]);
    expect(status(healthOf(input, "full"), "alarms.pager")).toBe("pass");
  });

  it("takes the change check's newer read over the full run's: an alarm it read OK is no longer named", () => {
    const input = withAlarms([{ alarm: "deadman_full", state: "ALARM", since: before }], 1, {
      alarms: [{ alarm: "deadman_full", state: "OK", since: iso(T0 + 90 * 60_000) }],
      at: T0 + 2 * 3_600_000,
    });
    expect(page(input)).toEqual([]);
    expect(status(healthOf(input, "full"), "alarms.pager")).toBe("pass");
  });

  it("names an alarm only the change check's newer read found firing, with that read's time", () => {
    const at = T0 + 2 * 3_600_000;
    const input = withAlarms([{ alarm: "deadman_full", state: "OK", since: before }], 1, {
      alarms: [{ alarm: "deadman_log", state: "ALARM", since: after }],
      at,
    });
    expect(page(input)).toEqual([{ alarm: "deadman_log", since: after, read_at: iso(at), starting: false }]);
    expect(status(healthOf(input, "full"), "alarms.pager")).toBe("fail");
  });

  it("keeps the full run's read where the change check's is older", () => {
    const input = withAlarms([{ alarm: "deadman_full", state: "ALARM", since: after }], 1, {
      alarms: [{ alarm: "deadman_full", state: "OK", since: before }],
      at: T0 - 3_600_000,
    });
    expect(page(input).map((a) => a.alarm)).toEqual(["deadman_full"]);
  });
});

// Defend's dead-man alarm comes with Defend's own stack and is in alarm until the verifier's first healthy tick, which
// cannot come before that stack stands. While the console's fold has Defend on and its first self-check is not due yet
// (no heartbeat, the deployment window open), that alarm is the set-up; read at or after the due time, or once Defend
// has reported, it fails as any paging alarm does. Chosen with the set-up step not run, it is bounded by its own time in
// alarm and the window.
describe("alarms.pager: Defend's dead-man alarm while Defend is still being set up", () => {
  type Alarm = RunTelemetryDraft["alarms"][number];
  const WINDOW = 2 * 3_600_000;
  const since = T0 + 9 * 60_000; // after the full run started (T0): Defend came on while it ran
  const due = T0 + WINDOW; // Defend came on at T0
  const input = (
    fold: HealthInput["defend_fold"],
    firstDue: number | null | undefined,
    readAt = since + 60_000,
    alarms: Alarm[] = [{ alarm: "defend_deadman", state: "ALARM", since: iso(since) }],
  ) =>
    healthy((i) => {
      const full = telemetry((d) => {
        d.alarms = alarms;
        d.alarms_read_at = iso(readAt);
      });
      i.telemetry.full = full;
      i.telemetry.log = null;
      i.recent_full = [recentRunOf(full)];
      i.defend_fold = fold;
      i.defend_first_due = firstDue;
      i.now = time(readAt + 60_000);
    });
  const page = (i: HealthInput) =>
    pagingAlarms(
      i.telemetry.full,
      i.telemetry.log,
      i.recent_full.length,
      i.intervals_s,
      defendSetupOf(i.defend_fold, i.defend_first_due),
    );

  it("says Defend is being set up from the fold and when its first self-check is due", () => {
    expect(defendSetupOf("on", due)).toEqual({ kind: "deploying", due });
    expect(defendSetupOf("owed", null)).toEqual({ kind: "owed" });
    expect(defendSetupOf("on", null)).toBeNull();
    expect(defendSetupOf("on", undefined)).toBeNull();
    expect(defendSetupOf("on", Number.NaN)).toBeNull();
    expect(defendSetupOf("off", due)).toBeNull();
    expect(defendSetupOf(null, due)).toBeNull();
    expect(defendSetupOf(undefined, due)).toBeNull();
  });

  it("is the set-up, not firing, while Defend's first self-check is not due: not due until then", () => {
    const i = input("on", due);
    expect(page(i)).toEqual([
      {
        alarm: "defend_deadman",
        since: iso(since),
        read_at: iso(since + 60_000),
        starting: false,
        defend_setup: { kind: "deploying", due: iso(due) },
      },
    ]);
    const v = healthOf(i, "full");
    expect(status(v, "alarms.pager")).toBe("unknown");
    expect(v.verdict).not.toBe("failing");
    expect(unansweredOf(i, v)).toEqual([{ id: "alarms.pager", kind: "not_due", due: iso(due) }]);
  });

  it("fails once Defend has reported or its window has passed (no first due), at once", () => {
    const i = input("on", null);
    expect(page(i)[0]?.defend_setup).toBeUndefined();
    const v = healthOf(i, "full");
    expect(status(v, "alarms.pager")).toBe("fail");
    expect(v.checks.find((c) => c.id === "alarms.pager")?.since).toBe(iso(since));
  });

  it("fails when the fold has Defend off or was not read", () => {
    for (const fold of ["off", null, undefined] as const) {
      const i = input(fold, due);
      expect(page(i)[0]?.defend_setup).toBeUndefined();
      expect(status(healthOf(i, "full"), "alarms.pager")).toBe("fail");
    }
  });

  it("fails when read at the time its first self-check is due, and not a millisecond before", () => {
    const before = input("on", due, due - 1);
    expect(page(before)[0]?.defend_setup?.kind).toBe("deploying");
    expect(status(healthOf(before, "full"), "alarms.pager")).toBe("unknown");
    const at = input("on", due, due);
    expect(page(at)[0]?.defend_setup).toBeUndefined();
    expect(status(healthOf(at, "full"), "alarms.pager")).toBe("fail");
  });

  it("holds Defend's alarm only: another paging alarm in alarm beside it still fails", () => {
    const i = input("on", due, since + 60_000, [
      { alarm: "defend_deadman", state: "ALARM", since: iso(since) },
      { alarm: "unexpected_write", state: "ALARM", since: iso(since) },
    ]);
    expect(page(i).map((a) => [a.alarm, a.defend_setup?.kind ?? null])).toEqual([
      ["unexpected_write", null],
      ["defend_deadman", "deploying"],
    ]);
    expect(status(healthOf(i, "full"), "alarms.pager")).toBe("fail");
  });

  it("is the chosen-and-not-run set-up when the fold has Defend owed, bounded by its own time in alarm", () => {
    const i = input("owed", null);
    expect(page(i)[0]?.defend_setup).toEqual({ kind: "owed", due: iso(since + WINDOW) });
    expect(status(healthOf(i, "full"), "alarms.pager")).toBe("unknown");
    const late = input("owed", null, since + WINDOW);
    expect(status(healthOf(late, "full"), "alarms.pager")).toBe("fail");
    const undated = input("owed", null, since + 60_000, [{ alarm: "defend_deadman", state: "ALARM", since: null }]);
    expect(status(healthOf(undated, "full"), "alarms.pager")).toBe("fail");
  });

  it("gives the set-up and a dead-man alarm that has not counted the first scan the later of their due times", () => {
    const i = input("on", due, since + 60_000, [
      { alarm: "defend_deadman", state: "ALARM", since: iso(since) },
      { alarm: "deadman_full", state: "ALARM", since: iso(T0 - 3_600_000) },
    ]);
    expect(page(i).map((a) => [a.alarm, a.starting, a.defend_setup?.kind ?? null])).toEqual([
      ["deadman_full", true, null],
      ["defend_deadman", false, "deploying"],
    ]);
    expect(unansweredOf(i, healthOf(i, "full"))).toEqual([
      { id: "alarms.pager", kind: "not_due", due: iso(Math.max(T0 + INTERVAL * 1000, due)) },
    ]);
  });
});

// A check with no answer says why when that is known: nothing on this install feeds it, or its first input is not due.
// Every other unknown check should have had an input: the console says it cannot tell.
describe("unansweredOf: why an unknown check has no answer", () => {
  it("names the checks nothing on this install feeds: no Watchdog bound, inputs the reader never reads, no trail stream", () => {
    const input = healthy((i) => {
      i.witness = null;
      i.witness_prev = null;
      i.witness_expected = false;
      i.filters = null;
      i.rollups = null;
      i.not_read = ["filters", "rollups"];
      i.telemetry.full = telemetry((d) => {
        d.collect.event_source = "lookup_events";
        d.collect.trail = { delivery_lag_s_max: null, window_shortfall_s: null, stream_lag_s: null };
      });
    });
    const v = healthOf(input, "full");
    expect(unansweredOf(input, v)).toEqual(
      ["freshness.trail", "witness.checks", "obs.rollup", "obs.filters"].map((id) => ({ id, kind: "not_run" })),
    );
  });

  it("names none when the input should have come: a reader that reads it, a bound Watchdog, a trail stream", () => {
    const input = healthy((i) => {
      i.witness = null;
      i.filters = null;
      i.rollups = null;
      i.telemetry.full = telemetry((d) => {
        d.collect.event_source = "trail_stream";
        d.collect.trail = { delivery_lag_s_max: null, window_shortfall_s: null, stream_lag_s: null };
      });
    });
    const v = healthOf(input, "full");
    expect(v.checks.filter((c) => c.status === "unknown").map((c) => c.id)).toEqual(
      expect.arrayContaining(["freshness.trail", "witness.checks", "obs.rollup", "obs.filters"]),
    );
    expect(unansweredOf(input, v)).toEqual([]);
  });

  it("says a bound Watchdog the reader does not read cannot tell, never not checked on this install", () => {
    const input = healthy((i) => {
      i.witness = null;
      i.witness_prev = null;
      i.witness_expected = true;
      i.not_read = ["filters", "rollups"];
    });
    const v = healthOf(input, "full");
    expect(status(v, "witness.checks")).toBe("unknown");
    expect(unansweredOf(input, v).map((u) => u.id)).not.toContain("witness.checks");
  });
});

// A self code a change check reads exactly as the full scan does is the newest change check's answer once it started
// after the full scan sealed: one it carries is its row, one its board resolved after the seal is gone, any other stays.
describe("the self codes a change check answers in place of the full scan", () => {
  const row = (
    c: "DEADMAN_UNSUBSCRIBED" | "DEFEND_CONFIRM_UNSUBSCRIBED" | "AUTHORITY_PENDING_LOCKED" | "ORG_DELEGATION_MISSING",
  ) => ({ code: c, band: "high" as const, since: iso(T0), first_this_run: false });
  const full = telemetry((d) => {
    d.self_codes = [
      row("DEADMAN_UNSUBSCRIBED"),
      row("DEFEND_CONFIRM_UNSUBSCRIBED"),
      row("AUTHORITY_PENDING_LOCKED"),
      row("ORG_DELEGATION_MISSING"),
    ];
  });
  const check = (startedMs: number, codes: Parameters<typeof row>[0][]) =>
    telemetry((d) => {
      d.started = iso(startedMs);
      d.sealed_at = iso(startedMs + 300_000);
      d.self_codes = codes.map(row);
    }, "log");
  const codes = (t: RunTelemetry) => t.self_codes.map((c) => c.code).sort();
  const later = T0 + 3_600_000;

  it("clears only what the check's board resolved, keeps what it carries, and never a code it does not read the same way", () => {
    const gone = new Set(["DEFEND_CONFIRM_UNSUBSCRIBED", "ORG_DELEGATION_MISSING"]);
    const t = withChangeCheckCodes(full, check(later, ["AUTHORITY_PENDING_LOCKED"]), gone);
    expect(codes(t)).toEqual(["AUTHORITY_PENDING_LOCKED", "DEADMAN_UNSUBSCRIBED", "ORG_DELEGATION_MISSING"]);
  });

  it("changes nothing when the check neither carries a code nor resolved it", () => {
    expect(codes(withChangeCheckCodes(full, check(later, [])))).toEqual(codes(full));
  });

  it("keeps the full scan's answer when the check started before the full scan sealed", () => {
    const t = withChangeCheckCodes(full, check(T0 + 60_000, []), new Set(["DEFEND_CONFIRM_UNSUBSCRIBED"]));
    expect(codes(t)).toEqual(codes(full));
  });

  it("keeps the full scan's answer when the check is older than it", () => {
    const older = telemetry((d) => {
      d.started = iso(T0 - 3_600_000);
      d.sealed_at = iso(T0 - 3_300_000);
      d.self_codes = [];
    }, "log");
    expect(codes(withChangeCheckCodes(full, older, new Set(["DEFEND_CONFIRM_UNSUBSCRIBED"])))).toEqual(codes(full));
  });
});
