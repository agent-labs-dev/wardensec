import { describe, expect, it } from "vitest";
import { baseDraft, healthVerdict, iso, T0 } from "../../obs/__fixtures__/telemetry.js";
import { pagingAlarms } from "../../obs/health.js";
import type { HealthVerdict } from "../../obs/telemetry.js";
import { buildTelemetry } from "../../obs/telemetry.js";
import { CONSOLE_CSS } from "../css.js";
import type { ConsoleHealthRead } from "../types.js";
import { ALARM_MEANING, INSTALL_PAGE } from "../words/install.js";
import {
  afterNeeds,
  alarmsBlock,
  consoleHeadline,
  healthChrome,
  healthRows,
  needsPerson,
  tileRow,
  validDetail,
  validHealth,
  verdictLine,
} from "./health.js";

// Install's Health as a person reads it twenty minutes after installing: the status line counts what the list shows by
// kind; each row is one sentence and one action, with since or first due only when known; a check that cannot have had
// its first input is not due yet, and one nothing on the install feeds is named once, not listed.

type Full = Extract<HealthVerdict, { scope: "full" }>;
type Check = Full["checks"][number];

function full(over: Partial<Full> = {}, rows: Partial<Record<Check["id"], Partial<Check>>> = {}): Full {
  const base = healthVerdict("full");
  return {
    ...base,
    ...over,
    checks: base.checks.map((c) => ({ ...c, since: null, ...(rows[c.id] ?? {}) })),
  };
}

// The live install's verdict at twenty minutes: three to look at, five unknown checks.
const NEW_INSTALL: Full = full(
  { verdict: "attention", driver: "scanner", headline: "attention", slots: { n: 3, check: "run.state" } },
  {
    "run.state": { status: "attention" },
    "self.critical": { status: "attention" },
    license: { status: "attention" },
    "freshness.trail": { status: "unknown" },
    "witness.checks": { status: "unknown" },
    "assurance.drift": { status: "unknown" },
    "obs.rollup": { status: "unknown" },
    "obs.filters": { status: "unknown" },
    "alarms.pager": { status: "unknown" },
  },
);
const DUE = iso(T0 + 6 * 3_600_000);

function read(over: Partial<ConsoleHealthRead> = {}): ConsoleHealthRead {
  return {
    full: NEW_INSTALL,
    integrity: healthVerdict("integrity"),
    reads: { ok: 393, wanted: 397, unwatched: 0 },
    defend_on: false,
    self_codes: [
      { code: "DEADMAN_UNSUBSCRIBED", band: "high" },
      { code: "EVENT_READ_FLOODED", band: "high" },
      { code: "ORG_DELEGATION_MISSING", band: "high" },
    ],
    license: { state: "unlicensed", days_left: null },
    unanswered: [
      { id: "freshness.trail", kind: "not_run" },
      { id: "witness.checks", kind: "not_run" },
      { id: "obs.rollup", kind: "not_run" },
      { id: "obs.filters", kind: "not_run" },
      { id: "alarms.pager", kind: "not_due", due: DUE },
    ],
    ...over,
  };
}

const text = (html: string): string => html.replace(/<[^>]+>/g, "").replace(/&#39;/g, "'");

describe("Needs a person on a new install", () => {
  it("ranks missing delivery as failing above a DNS alarm", () => {
    const block = needsPerson(
      read({
        full: full(NEW_INSTALL, { "alarms.pager": { status: "attention" }, "self.critical": { status: "fail" } }),
        paging: [{ alarm: "dns_nxdomain", since: iso(T0), read_at: iso(T0), starting: false }],
      }),
    );
    const failure = block.indexOf('class="need need-fail"');
    const dns = block.indexOf("A DNS alarm fired.");
    expect(failure).toBeGreaterThan(-1);
    expect(dns).toBeGreaterThan(failure);
    expect(block.slice(failure, dns)).toContain('data-code="DEADMAN_UNSUBSCRIBED"');
  });
  it("says since only when a time is known, and never 'an unknown time'", () => {
    const block = needsPerson(read());
    expect(block).not.toContain("unknown time");
    expect(block).not.toMatch(/since\s*<\/span>/);
    const known = needsPerson(
      read({ full: full(NEW_INSTALL, { "run.state": { status: "attention", since: iso(T0) } }) }),
    );
    const row = known.slice(known.indexOf('data-check="run.state"'));
    expect(row.slice(0, row.indexOf("</li>"))).toContain(`Since <time datetime="${iso(T0)}">`);
  });

  it("gives each row one plain sentence and one action in words: no runbook id and no 'self code'", () => {
    const block = needsPerson(read());
    expect(text(block)).not.toMatch(/R-\d\d|R-missed-run/);
    expect(block).not.toContain("<code");
    expect(text(block)).not.toMatch(/self code/i);
    const rows = [...block.matchAll(/<li class="need[^"]*"[^>]*>(.*?)<\/li>/g)].map((m) => m[1] ?? "");
    for (const r of rows) {
      expect(r.match(/<span class="need-text">/g)).toHaveLength(1);
      expect(r.match(/<a /g)?.length ?? 0).toBeLessThanOrEqual(1);
    }
    expect(text(block)).toContain("See what it missed on Runs");
  });

  it("names each open check Warden makes on its own install in a reader's words, one row each", () => {
    const block = needsPerson(read());
    expect(block.match(/data-code=/g)).toHaveLength(3);
    expect(text(block)).toContain("The alarm for Warden going silent reaches nobody.");
    expect(text(block)).not.toContain("Dead-man alarm has no confirmed subscription");
  });

  it("names the one license state, never the list of possible ones", () => {
    const block = text(needsPerson(read()));
    expect(block).toContain("No license is installed.");
    expect(block).not.toContain("expiring, expired");
    const soon = text(needsPerson(read({ license: { state: "expiring", days_left: 12 } })));
    expect(soon).toContain("The license expires in 12 days.");
  });

  it("says Not due yet with when it is first due, distinct from Not checked", () => {
    const block = needsPerson(read());
    const row = block.slice(block.indexOf('data-check="alarms.pager"'));
    const li = row.slice(0, row.indexOf("</li>"));
    expect(li).toContain("Not due yet");
    expect(li).toContain(`First due <time datetime="${DUE}">`);
    expect(li).not.toContain("Not checked");
    // Without a known reason the same unknown check still cannot tell.
    const plain = needsPerson(read({ unanswered: [] }));
    const r2 = plain.slice(plain.indexOf('data-check="alarms.pager"'));
    expect(r2.slice(0, r2.indexOf("</li>"))).toContain("Not checked");
  });

  it("lists no check that nothing on this install feeds, and names those once under the list", () => {
    const block = needsPerson(read());
    for (const id of ["freshness.trail", "witness.checks", "obs.rollup", "obs.filters"]) {
      expect(block).not.toContain(`data-check="${id}"`);
    }
    expect(block.match(/Not checked on this install/g)).toHaveLength(1);
    expect(text(block)).toContain("Not checked on this install: how fresh the trail is,");
  });
});

describe("the status line on a new install", () => {
  it("counts what the list shows, by kind, and links to it", () => {
    const line = verdictLine(read());
    expect(line).toContain(
      '<a href="#needs">1 failing; 4 to look at; 1 check Warden cannot judge; 1 check not due yet</a>',
    );
    expect(line).not.toContain("First:");
    expect(text(needsPerson(read()))).toContain("The newest full run did not read or finish everything.");
    expect(healthChrome(read()).healthHeadline).toBe(
      "Watching, with 1 failing; 4 to look at; 1 check Warden cannot judge; 1 check not due yet. First: The newest full run did not read or finish everything.",
    );
    expect(healthChrome(read()).healthHeadline).toBe(consoleHeadline(read()));
  });

  it("says a healthy install is watching, with only what is not due yet counted after it", () => {
    const healthy = full({}, { "alarms.pager": { status: "unknown" } });
    const line = consoleHeadline(read({ full: healthy, self_codes: [], license: undefined }));
    expect(line).toMatch(/^Watching\. Full scan .*\. 1 check not due yet\.$/);
  });
});

describe("the tiles", () => {
  it("shows the failing signed chain on Chains and opens the Ledger list from the stray row", () => {
    const v = read({
      full: full(
        {},
        { "chain.run": { status: "pass" }, "chain.authority": { status: "fail" }, "self.critical": { status: "fail" } },
      ),
      self_codes: [{ code: "AUTHORITY_STRAY", band: "critical" }],
    });
    expect(tileRow(v)).toContain('class="tile tile-fail" href="/ledger"');
    expect(needsPerson(v)).toContain('href="/ledger#unknown-files"');
  });
  it("carry their state as a class, a word and a colour; an input nothing feeds does not make a tile Not checked", () => {
    const row = tileRow(read());
    expect(/<a class="tile [^>]*data-state="(\w+)"[^>]*><span class="tile-name">Reads</.exec(row)?.[1]).toBe("ok");
    expect(row).toContain('class="tile tile-look" href="/settings#licence" data-state="look"');
    expect(row).toContain('data-state="due"');
    // No Watchdog on this install: no Watchdog tile.
    expect(row).not.toContain(">Watchdog<");
    for (const rule of [".tile-look{border-left:3px solid var(--look)}", ".tile-look .tile-state{color:var(--fg-3)}"]) {
      expect(CONSOLE_CSS).toContain(rule);
    }
    expect(CONSOLE_CSS).toContain(".tile-due{border-style:dashed");
  });
});

describe("Install's sections", () => {
  it("lead with Health, then Footprint, then where it lives", () => {
    expect(INSTALL_PAGE.sections.slice(0, 3).map((s) => s.id)).toEqual(["health", "footprint", "where"]);
  });
});

describe("Warden's own alarms in alarm", () => {
  const INTERVALS = { full: 6 * 3600, log: 3600 };
  // One full run that started at T0 and read the alarms at T0 (the fixture), with these alarms.
  const block = (
    alarms: {
      alarm: "runs_incomplete" | "deadman_full" | "deadman_log" | "error_burst";
      since: number;
      state?: "ALARM" | "OK";
    }[],
  ) => {
    const d = baseDraft();
    d.alarms_read_at = iso(T0);
    d.alarms = alarms.map((a) => ({ alarm: a.alarm, state: a.state ?? "ALARM", since: iso(a.since) }));
    const t = buildTelemetry(d, { scopeSize: 50 });
    const html = alarmsBlock(validDetail({ runs: [t], self: null }), pagingAlarms(t, null, 1, INTERVALS));
    return (a: string) => {
      const r = html.slice(html.indexOf(`data-alarm="${a}"`));
      return r.slice(0, r.indexOf("</tr>"));
    };
  };

  it("each say in one line what that means and what to do", () => {
    const row = block([
      { alarm: "runs_incomplete", since: T0 - 60_000 },
      { alarm: "deadman_log", since: T0 + 60_000 },
      { alarm: "error_burst", since: T0 - 60_000, state: "OK" },
    ]);
    expect(text(row("runs_incomplete"))).toContain("did not read or write everything");
    expect(text(row("deadman_log"))).toContain("See Runs for the newest change check.");
    expect(row("error_burst")).not.toContain("alarm-means");
  });

  it("says a dead-man alarm that has not yet counted the install's first run is starting, never that runs stopped", () => {
    const row = block([
      { alarm: "deadman_full", since: T0 - 60_000 },
      { alarm: "deadman_log", since: T0 - 60_000 },
    ]);
    expect(text(row("deadman_full"))).not.toContain("has finished on time");
    expect(text(row("deadman_log"))).not.toContain("has finished on time");
    expect(text(row("deadman_full"))).toContain(
      "It counts finished full scans and settles once it has counted the first one.",
    );
    expect(text(row("deadman_log"))).toContain(
      "It counts finished change checks and settles once it has counted the first one.",
    );
  });

  it("gives a pager alarm's meaning only by its newest read: none where a newer read has it out of alarm", () => {
    const d = baseDraft();
    d.alarms_read_at = iso(T0);
    d.alarms = [{ alarm: "deadman_full", state: "ALARM", since: iso(T0 + 60_000) }];
    const html = alarmsBlock(validDetail({ runs: [buildTelemetry(d, { scopeSize: 50 })], self: null }), []);
    expect(html).not.toContain("alarm-means");
  });
});

// One partial full scan is one cause: its run state, its missed reads and the code for a scope read in part are one row
// that names the reads as the cause. The status line counts every row the list shows, the advisory fetch's included.
describe("one cause is one row, and the count is the rows shown", () => {
  const partial = full(
    { verdict: "attention", driver: "scanner", headline: "attention", slots: { n: 3, check: "run.state" } },
    {
      "run.state": { status: "attention" },
      "coverage.reads": { status: "attention" },
      "self.critical": { status: "attention" },
    },
  );
  const scan = read({
    full: partial,
    self_codes: [
      { code: "COVERAGE_GAP", band: "high" },
      { code: "EVENT_READ_FLOODED", band: "high" },
    ],
    unanswered: [],
  });
  const looks = (html: string) => [...html.matchAll(/class="need need-look"/g)].length;

  it("folds the partial run, its missed reads and the scope read in part into one row naming the reads", () => {
    const t = text(needsPerson(scan));
    expect(t).toContain("The newest full run did not read everything: some of its reads did not complete.");
    expect(t).not.toContain("The newest full run did not read or finish everything.");
    expect(t).not.toContain("The newest full run missed some reads.");
    expect(t).not.toContain("An account, region or cluster went partly unread on this run.");
    expect(t).toContain("See which reads failed on Coverage");
    expect(looks(needsPerson(scan))).toBe(2);
  });

  it("keeps the partial run's own row when no read went missing", () => {
    const stepOnly = read({ full: full({}, { "run.state": { status: "attention" } }), self_codes: [], unanswered: [] });
    expect(text(needsPerson(stepOnly))).toContain("The newest full run did not read or finish everything.");
  });

  it("the status line counts the rows the list shows; the refused advisory fetch is a fact under the tiles, not a row", () => {
    const sentence = "Warden has tried to fetch the advisory list.";
    const fetch = { failing: true, sentence } as never;
    const html = needsPerson(scan, fetch);
    // High-band EVENT_READ_FLOODED signals a tamper-family flood and stays in Needs a person.
    const [listed, limits] = afterNeeds(html);
    expect(looks(listed)).toBe(2);
    expect(limits).not.toContain('id="own-limits"');
    expect(listed).toContain('data-code="EVENT_READ_FLOODED"');
    expect(verdictLine(scan, [], fetch)).toContain('<a href="#needs">2 to look at</a>');
    const rows = healthRows(
      scan,
      null,
      "24h",
      null,
      undefined,
      undefined,
      undefined,
      undefined,
      null,
      null,
      null,
      fetch,
    );
    const needs = /<section class="card" id="needs">.*?<\/section>/s.exec(rows)?.[0] ?? "";
    expect(needs).not.toBe("");
    expect(text(needs)).not.toContain(sentence);
    expect(text(rows.replace(needs, ""))).toContain(sentence);
  });
});

// The change check's tile is never OK when its newest check read only part of what it reads.
describe("the change check's tile", () => {
  const tile = (over: Partial<ConsoleHealthRead>) =>
    /<a class="tile tile-(\w+)"[^>]*><span class="tile-name">Change check<\/span>(.*?)<\/a>/.exec(
      tileRow(read({ full: full(), ...over })),
    );
  it("reads Look, with when and that it did not read everything, when its newest check was partly read", () => {
    const t = tile({ change_read: { at: iso(T0), partial: iso(T0) } });
    expect(t?.[1]).toBe("look");
    expect(text(t?.[2] ?? "")).toMatch(
      /Its newest check, at .+ UTC, did not read everything; the limits are named above\./,
    );
  });
  it("reads OK when its newest check read everything", () => {
    expect(tile({ change_read: { at: iso(T0) } })?.[1]).toBe("ok");
  });
  it("keeps a worse tile as it is, and refuses a partly-read time that is not one", () => {
    const late = full({}, { "cadence.log": { status: "fail" } });
    expect(tile({ full: late, change_read: { at: iso(T0), partial: iso(T0) } })?.[1]).toBe("fail");
    expect(validHealth(read({ change_read: { at: iso(T0), partial: "soon" } }))).toBeNull();
    expect(validHealth(read({ change_read: { at: iso(T0), partial: iso(T0) } }))?.change_read?.partial).toBe(iso(T0));
  });
});

describe("the words a row and the status line use", () => {
  it("names which alarm is not due yet: the change checks' one by itself", () => {
    const paging = [{ alarm: "deadman_log" as const, since: iso(T0 - 60_000), read_at: iso(T0), starting: true }];
    const t = text(needsPerson(read({ paging })));
    expect(t).toContain("The alarm that pages when change checks stop has not yet counted the first one");
    expect(t).not.toContain("full scan settles it");
  });

  it("says Defend being set up in its one sentence, alone or beside a dead-man alarm that has not counted the first scan", () => {
    const setup = {
      alarm: "defend_deadman" as const,
      since: iso(T0 + 9 * 60_000),
      read_at: iso(T0 + 10 * 60_000),
      starting: false,
      defend_setup: { kind: "deploying" as const, due: iso(T0 + 129 * 60_000) },
    };
    const alone = text(needsPerson(read({ paging: [setup], defend_setup: "deploying" })));
    expect(alone).toMatch(
      /Defend is still being set up: when Warden read it at \d+ \w+ \d{4}, \d\d:\d\d UTC, its alarm wardensec-defend-deadman was on/,
    );
    expect(alone).not.toContain("has not yet counted the first one");
    expect(alone).not.toContain("was firing");
    const both = text(
      needsPerson(
        read({
          paging: [{ alarm: "deadman_log", since: iso(T0 - 60_000), read_at: iso(T0), starting: true }, setup],
          defend_setup: "deploying",
        }),
      ),
    );
    expect(both).toContain("The alarm that pages when change checks stop has not yet counted the first one");
    expect(both).toContain("Defend is still being set up");
    // Health's Alarms block says it once, above the table, and gives the table row no second meaning.
    const d = baseDraft();
    d.alarms_read_at = setup.read_at;
    d.alarms = [{ alarm: "defend_deadman", state: "ALARM", since: setup.since }];
    const block = text(alarmsBlock(validDetail({ runs: [buildTelemetry(d, { scopeSize: 50 })], self: null }), [setup]));
    expect(block.match(/Defend is still being set up/g)?.length).toBe(1);
    expect(block).not.toContain("was firing");
    expect(block).not.toContain(ALARM_MEANING.defend_deadman);
  });

  it("reads the Defend tile as not due yet while Defend is set up, never OK; a tile that is worse stays worse", () => {
    const passing = full({}, { "chain.defend": { status: "pass" }, "defend.sweep": { status: "pass" } });
    const state = (over: Partial<ConsoleHealthRead>) =>
      /<a class="tile tile-(\w+)"[^>]*><span class="tile-name">Defend<\/span>/.exec(
        tileRow(read({ full: passing, defend_on: true, ...over })),
      )?.[1];
    expect(state({})).toBe("ok");
    expect(state({ defend_setup: "deploying" })).toBe("due");
    const looking = full({}, { "chain.defend": { status: "pass" }, "defend.sweep": { status: "attention" } });
    expect(state({ full: looking, defend_setup: "deploying" })).toBe("look");
  });

  it("keeps a valid set-up and refuses a health read with a set-up it does not know", () => {
    const setup = { kind: "deploying", due: iso(T0) };
    const paging = [
      { alarm: "defend_deadman", since: iso(T0), read_at: iso(T0), starting: false, defend_setup: setup },
    ];
    expect(validHealth(read({ defend_setup: "deploying", paging } as never))?.defend_setup).toBe("deploying");
    expect(validHealth(read({ defend_setup: "deployed" } as never))).toBeNull();
    const bad = [{ ...paging[0], defend_setup: { kind: "later", due: iso(T0) } }];
    expect(validHealth(read({ paging: bad } as never))).toBeNull();
    const undated = [{ ...paging[0], defend_setup: { kind: "owed", due: "soon" } }];
    expect(validHealth(read({ paging: undated } as never))).toBeNull();
  });

  it("says today for a license that ends today, and counts what cannot be told without reading as one Warden", () => {
    expect(text(needsPerson(read({ license: { state: "expiring", days_left: 0 } })))).toContain(
      "The license expires today.",
    );
    expect(text(needsPerson(read({ license: { state: "expired", days_left: 0 } })))).toContain(
      "The license expired today.",
    );
    expect(text(verdictLine(read()))).not.toMatch(/\b1 Warden\b/);
    expect(text(needsPerson(read()))).toMatch(/First due [^.]*\d\d:\d\d UTC/);
  });
});

// Approvals and settings while a row of the assurance panel was not read: it cannot tell, and both the tile and the row
// name the rows not read; read rows that held are never the whole answer, and an unread row never counts as held.
describe("Approvals and settings with a row not read", () => {
  const unread = read({ unread_rows: ["defend_code"] });
  const authority = (html: string) => {
    const at = html.indexOf('href="/keepers"');
    return text(html.slice(at, html.indexOf("</a>", at)));
  };

  it("keeps Not checked and names the row on the tile and on its row", () => {
    expect(authority(tileRow(unread))).toContain("Not checked");
    expect(authority(tileRow(unread))).toContain(
      "The newest full scan could not read this setting, so it is not counted as held: Who can change Defend's code.",
    );
    const block = needsPerson(unread);
    const row = block.slice(block.indexOf('data-check="assurance.drift"'));
    const li = text(row.slice(0, row.indexOf("</li>")));
    expect(li).toContain("Not checked");
    expect(li).toContain(
      "The newest full scan could not read this setting, so it is not counted as held: Who can change Defend's code.",
    );
  });

  it("names nothing when no row is named, and a tile that is not Not checked carries no such note", () => {
    expect(authority(tileRow(read()))).not.toContain("not read:");
    const held = read({
      unread_rows: ["defend_code"],
      full: full(NEW_INSTALL, { "assurance.drift": { status: "pass" } }),
    });
    expect(authority(tileRow(held))).not.toContain("not read:");
  });

  it("refuses a row id the panel does not have", () => {
    expect(validHealth(read({ unread_rows: ["nope" as never] }))).toBeNull();
    expect(validHealth(unread)?.unread_rows).toEqual(["defend_code"]);
  });
});

// The setting this release keeps no list for is not checked by it: named once among what is not checked on this install,
// and no part of Approvals and settings, which shows what was read and held.
describe("Approvals and settings beside the setting this release does not check", () => {
  const held = full(NEW_INSTALL, { "assurance.drift": { status: "pass" } });
  const v = read({ full: held, unchecked_rows: ["defend_code"] });
  const authority = (html: string) => {
    const at = html.indexOf('href="/keepers"');
    return text(html.slice(at, html.indexOf("</a>", at)));
  };

  it("reads OK on the tile, has no row in Needs a person, and is named among what is not checked", () => {
    expect(authority(tileRow(v))).toContain("OK");
    expect(authority(tileRow(v))).not.toContain("Not checked");
    expect(needsPerson(v)).not.toContain('data-check="assurance.drift"');
    expect(text(needsPerson(v))).toContain("Not checked on this install: how fresh the trail is,");
    expect(text(needsPerson(v))).toMatch(/and who can change Defend's code\.$|who can change Defend's code\./);
  });
});

// defend.sweep's row in each state of a young Defend: not due with its bound, a look by the bound that ended it, the
// window's clause only when the window is known.
describe("Defend's sweep row", () => {
  const SILENT = 2_147_483_647;
  const sweepRow = (over: Partial<ConsoleHealthRead>, status: "attention" | "unknown") => {
    const v = read({
      defend_on: true,
      full: full(NEW_INSTALL, { "defend.sweep": { status, value: SILENT, target: 600 } }),
      ...over,
    });
    const block = needsPerson(v);
    const at = block.indexOf('data-check="defend.sweep"');
    return text(block.slice(at, block.indexOf("</li>", at)));
  };

  it("says each state in its own words", () => {
    const due = iso(T0 + 15 * 60_000);
    expect(
      sweepRow({ defend_sweep: "young", unanswered: [{ id: "defend.sweep", kind: "not_due", due }] }, "unknown"),
    ).toContain(
      "Defend's verifier has reported; Warden's newest read found no healthy check yet. Each change check reads it again; one that starts after",
    );
    expect(sweepRow({ defend_sweep: "late" }, "attention")).toContain(
      "Defend's verifier has reported, and a check that started more than 15 minutes later still found no healthy check.",
    );
    expect(sweepRow({ defend_sweep: "window" }, "attention")).toContain("two hours to finish deploying have passed");
    const unknown = sweepRow({ defend_sweep: "unknown" }, "attention");
    expect(unknown).toContain("Defend's verifier had made no healthy sweep when Warden last read it.");
    expect(unknown).not.toContain("two hours");
  });
});
