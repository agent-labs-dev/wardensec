import { describe, expect, it } from "vitest";
import { EVENT_FAMILIES, type EventRecord, type Finding, familyOf } from "../../model/index.js";
import { laneCarries } from "../../model/lane-forward.js";
import { BURST_NAMES, burstEvents, DAVE_H, dayZeroEstate, SELF_ROLE_H, SELF_SESSION_H } from "../__fixtures__/V-043.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { BURST_DISTINCT_NAMES, BURST_WINDOW_MINUTES, V043 } from "./V-043.js";

// The enumeration burst needs no history: many distinct IAM listings from one principal within a few minutes.

function run(events: EventRecord[]): Finding[] {
  return runEngine([V043], buildRuleCtx(RuleCtxInput.parse(dayZeroEstate(events))), "detect").findings;
}
const shift = (iso: string, seconds: number): string => new Date(Date.parse(iso) + seconds * 1000).toISOString();
const bursts = (fs: readonly Finding[]) => fs.filter((f) => f.facts.check === "ENUMERATION_BURST");

describe("V-043 ENUMERATION_BURST on an install with no history", () => {
  it("reads the IAM listings as their own lookup family, which the lane never carries", () => {
    for (const name of BURST_NAMES) expect(familyOf("iam.amazonaws.com", name)).toBe("iam_recon");
    for (const name of EVENT_FAMILIES.iam_recon) {
      expect(V043.eventWatch).toContain(name);
      expect(laneCarries(name, false)).toBe(false);
    }
    // The cognito pool's own ListUsers stays in its family: the same name, another service.
    expect(familyOf("cognito-idp.amazonaws.com", "ListUsers")).toBe("cognito");
  });

  it("files fifteen distinct listings by one principal within five minutes, with the events cited", () => {
    const events = burstEvents();
    const out = bursts(run(events));
    expect(out).toHaveLength(1);
    const [f] = out;
    expect(f?.title).toBe("A principal listed the account's identities and permissions in a burst");
    expect(f?.severity.assigned).toBe("medium");
    expect(f?.facts).toMatchObject({
      check: "ENUMERATION_BURST",
      principal_h: DAVE_H,
      distinct_names: 15,
      window_minutes: BURST_WINDOW_MINUTES,
      events: 15,
    });
    expect(f?.evidence.map((e) => e.ref).sort()).toEqual(events.map((e) => e.tid).sort());
    expect(V043.fingerprint(f as Finding)).toBe(f?.fingerprint);
  });

  it("files at the threshold and not one name under it", () => {
    expect(bursts(run(burstEvents(BURST_NAMES.slice(0, BURST_DISTINCT_NAMES))))).toHaveLength(1);
    expect(bursts(run(burstEvents(BURST_NAMES.slice(0, BURST_DISTINCT_NAMES - 1))))).toEqual([]);
  });

  it("holds the window at five minutes exactly: the twelfth name on the fifth minute counts, a second later not", () => {
    const twelve = (lastSeconds: number): EventRecord[] => {
      const events = burstEvents(BURST_NAMES.slice(0, BURST_DISTINCT_NAMES), 1);
      const last = events.at(-1) as EventRecord;
      last.time = new Date(Date.parse(events[0]?.time ?? "") + lastSeconds * 1000).toISOString();
      return events;
    };
    expect(bursts(run(twelve(BURST_WINDOW_MINUTES * 60)))).toHaveLength(1);
    expect(bursts(run(twelve(BURST_WINDOW_MINUTES * 60 + 1)))).toEqual([]);
  });

  it("counts names inside one window: the same listings spread over an hour raise nothing", () => {
    // 15 names 30 s apart span seven minutes, and any five minutes of them still hold eleven: one under.
    expect(bursts(run(burstEvents(BURST_NAMES, 30)))).toEqual([]);
    // 15 names 21 s apart: the first twelve fall inside five minutes (11 x 21 s = 231 s).
    expect(bursts(run(burstEvents(BURST_NAMES, 21)))).toHaveLength(1);
    expect(bursts(run(burstEvents(BURST_NAMES, 240)))).toEqual([]);
  });

  it("cites the first call of each name in the latest of two bursts, and counts both", () => {
    const first = burstEvents(BURST_NAMES, 5);
    const later = burstEvents(BURST_NAMES, 5).map((e) => ({ ...e, time: shift(e.time, 3600) }));
    const again = later.map((e) => ({ ...e, tid: `${e.tid.slice(0, -2)}ff`, time: shift(e.time, 1) }));
    const [f] = bursts(run([...first, ...later, ...again]));
    expect(f?.evidence.map((e) => e.ref).sort()).toEqual(later.map((e) => e.tid).sort());
    expect(f?.facts).toMatchObject({ distinct_names: 15, events: 15, bursts: 2 });
  });

  it("counts distinct names: a single ListRoles, or the same listing many times, raises nothing", () => {
    expect(bursts(run(burstEvents(["ListRoles"])))).toEqual([]);
    expect(bursts(run(burstEvents(Array(40).fill("ListRoles"), 2)))).toEqual([]);
  });

  it("counts refused listings: a principal probing what it may list is enumerating", () => {
    const out = bursts(run(burstEvents(BURST_NAMES, 5, { error_code: "AccessDenied" })));
    expect(out).toHaveLength(1);
    expect(out[0]?.facts.distinct_names).toBe(15);
  });

  it("judges each principal alone: two principals sharing the listings raise nothing", () => {
    const half = Math.ceil(BURST_NAMES.length / 2);
    const other = burstEvents(BURST_NAMES.slice(half), 20, { principal_h: SELF_SESSION_H });
    expect(bursts(run([...burstEvents(BURST_NAMES.slice(0, half)), ...other]))).toEqual([]);
  });

  it("judges a role across its sessions, and an Identity Center session as its person", () => {
    const ROLE_H = SELF_SESSION_H.replace(/^./, "0");
    const session = (n: number, names: readonly string[], o: Partial<EventRecord["principal"]> = {}) =>
      burstEvents(names, 5, { type: "AssumedRole", session_issuer_h: ROLE_H }).map((e) => ({
        ...e,
        principal: { ...e.principal, arn_h: `${ROLE_H.slice(0, -1)}${n}`, ...o },
      }));
    // One role split over two sessions, six listings each: one burst, keyed by the role.
    const split = [...session(1, BURST_NAMES.slice(0, 6)), ...session(2, BURST_NAMES.slice(6, 12))];
    const [f] = bursts(run(split));
    expect(f?.facts).toMatchObject({ principal_h: ROLE_H, distinct_names: 12 });
    // A fresh session name each run keeps the finding's identity.
    const [g] = bursts(run(session(3, BURST_NAMES)));
    expect(g?.fingerprint).toBe(f?.fingerprint);
    // Two people on one Identity Center permission set stay apart.
    const sso = { sso: true as const };
    expect(
      bursts(run([...session(4, BURST_NAMES.slice(0, 6), sso), ...session(5, BURST_NAMES.slice(6, 12), sso)])),
    ).toEqual([]);
    expect(bursts(run(session(6, BURST_NAMES, sso)))[0]?.facts.principal_h).toBe(`${ROLE_H.slice(0, -1)}6`);
  });

  describe("on day 0, against the window's own history", () => {
    const at = (iso: string, minutes: number) => new Date(Date.parse(iso) + minutes * 60_000).toISOString();
    const burstAt = (minutes: number): EventRecord[] =>
      burstEvents(BURST_NAMES, 5).map((e) => ({ ...e, time: at(e.time, minutes) }));
    const runAt = (events: EventRecord[], watched?: string, board: readonly Finding[] = []): Finding[] => {
      const input = dayZeroEstate(events);
      const parsed = RuleCtxInput.parse({
        ...input,
        run: { ...input.run, ...(watched === undefined ? {} : { watching_since: watched }) },
        history: { baseline: [...board], resolved: [] },
      });
      return bursts(runEngine([V043], buildRuleCtx(parsed), "detect").findings);
    };
    const T0 = burstEvents()[0]?.time ?? "";
    const DAY = 24 * 60;
    // Bursts every `every` minutes, the last at `last` minutes from 04:00, `n` of them.
    const paced = (n: number, every: number, last = 0): EventRecord[] =>
      Array.from({ length: n }, (_, k) => last - (n - 1 - k) * every).flatMap(burstAt);
    const cites = (f: Finding | undefined) => f?.evidence.map((e) => e.ref).sort();
    const tids = (events: readonly EventRecord[]) => events.map((e) => e.tid).sort();

    it("knows a lister Warden has watched list at a steady pace, six sittings or more, as a schedule", () => {
      const day = at(T0, -DAY);
      // Six sittings an hour apart, all watched: a schedule, never filed.
      expect(runAt(paced(6, 60), day)).toEqual([]);
      // Five are not yet one: filed.
      expect(runAt(paced(5, 60), day)).toHaveLength(1);
      // Bursts closer than the schedule's spacing are one sitting, not a schedule: filed.
      expect(runAt(paced(12, 10), day)).toHaveLength(1);
      // A sitting exactly the spacing after the last counts; one that begins exactly at the watch start was watched.
      expect(runAt(paced(6, 45), day)).toEqual([]);
      expect(runAt(paced(6, 60), at(T0, -300))).toEqual([]);
      // Two bursts are not yet a schedule.
      expect(runAt(paced(2, 60), day)).toHaveLength(1);
      // Steady: the longest gap of the last six sittings at most one and a half times the shortest.
      expect(runAt([-330, -270, -210, -150, -90, 0].flatMap(burstAt), day)).toEqual([]);
      expect(runAt([-331, -271, -211, -151, -91, 0].flatMap(burstAt), day)).toHaveLength(1);
      // Only the last six count: an uneven start long before them does not break a steady pace.
      expect(runAt([-900, -330, -270, -210, -150, -90, 0].flatMap(burstAt), day)).toEqual([]);
      // The bursts keep the pace too: one between two sittings, sooner than the spacing after the last, breaks it.
      expect(runAt([...paced(8, 60, -60), ...burstAt(-40)], day)).toHaveLength(1);
      // One sitting that lists without pause for hours, then a pause of hours: the sittings' pace is broken.
      const long = Array.from({ length: 60 }, (_, k) => -600 + 4 * k).flatMap(burstAt);
      expect(runAt([...long, ...burstAt(0)], day)).toHaveLength(1);
    });

    it("counts no sitting as watched while the watch start is not known", () => {
      expect(runAt(paced(6, 60))).toHaveLength(1);
      expect(runAt(paced(20, 60))).toHaveLength(1);
    });

    it("never takes a schedule from what a lister did before the install watched", () => {
      // A day of hourly listings before the watch start, then the first burst after it: filed at medium, citing it.
      const before = paced(15, 60, -360);
      const after = burstAt(0);
      const [f] = runAt([...before, ...after], at(T0, -30));
      expect(f?.severity.assigned).toBe("medium");
      expect(f?.facts.before_install).toBe(false);
      expect(cites(f)).toEqual(tids(after));
      // Five sittings watched after that day are still five: filed. The sixth makes the schedule.
      expect(runAt([...before, ...paced(5, 60, 0)], at(T0, -270))).toHaveLength(1);
      // A sitting already under way at the watch start is not one Warden watched begin.
      expect(runAt([...before, ...paced(6, 60, 0)], at(T0, -299))).toHaveLength(1);
      expect(runAt([...before, ...paced(6, 60, 0)], at(T0, -330))).toEqual([]);
      // The same day wholly before the watch start is history: one row, at INFO, never above it.
      const old = runAt([...before, ...after], at(T0, 30));
      expect(old).toHaveLength(1);
      expect(old[0]?.severity.assigned).toBe("info");
      expect(old[0]?.facts.before_install).toBe(true);
    });

    it("files an attacker who bursts three times an hour apart and then enumerates, read late or with its row open", () => {
      const primes = paced(3, 60, -60);
      const enumeration = burstAt(0);
      for (const watched of [undefined, at(T0, -DAY)]) {
        // One read that holds all four.
        const [f] = runAt([...primes, ...enumeration], watched);
        expect(f?.severity.assigned).toBe("medium");
        expect(cites(f)).toEqual(tids(enumeration));
        expect(f?.facts.bursts).toBe(4);
        // The row its first burst opened, on the board.
        const board = runAt(burstAt(-180), watched);
        const [g] = runAt([...primes, ...enumeration], watched, board);
        expect(g?.finding_id).toBe(board[0]?.finding_id);
        expect(cites(g)).toEqual(tids(enumeration));
      }
    });

    it("keeps an inventory tool Warden has watched list every hour for days quiet, its row open or not", () => {
      // Watched for three days; the read holds its last twenty hours.
      const tool = paced(20, 60);
      expect(runAt(tool, at(T0, -3 * DAY))).toEqual([]);
      // The row of its first watched hours still open on the board stays, on the pace: the lifecycle tells nothing.
      const board = runAt(paced(2, 60, -18 * 60), at(T0, -3 * DAY));
      expect(board).toHaveLength(1);
      const [kept] = runAt(tool, at(T0, -3 * DAY), board);
      expect(kept).toMatchObject({ finding_id: board[0]?.finding_id, facts: { on_pace: true } });
      // Back after half a day's silence, off its pace: filed.
      expect(runAt([...paced(8, 60, -12 * 60), ...burstAt(0)], at(T0, -3 * DAY))).toHaveLength(1);
    });

    it("keeps the silence of a schedule that stopped while its last sittings age out of the read", () => {
      // The read opens at 04:45 the day before; the tool's last five sittings are its first hours, then nothing.
      const stopped = [-1380, -1320, -1260, -1200, -1140];
      expect(runAt(stopped.flatMap(burstAt), at(T0, -3 * DAY))).toEqual([]);
      expect(runAt(stopped.slice(0, 3).flatMap(burstAt), at(T0, -3 * DAY))).toEqual([]);
      // Watched only from after the read opened, the read cut nothing: five sittings are filed.
      expect(runAt(stopped.flatMap(burstAt), at(T0, -1390))).toHaveLength(1);
      // Its first sitting exactly the steady bound after the read opened is cut; past the bound, the pace was not.
      expect(runAt([-1305, -1245, -1185].flatMap(burstAt), at(T0, -3 * DAY))).toEqual([]);
      expect(runAt([-1260, -1200, -1140].flatMap(burstAt), at(T0, -3 * DAY))).toHaveLength(1);
      // With a row open the row's own count decides: two sittings it counted are not a schedule.
      const board = runAt(stopped.slice(0, 1).flatMap(burstAt), at(T0, -3 * DAY));
      expect(runAt(stopped.slice(0, 2).flatMap(burstAt), at(T0, -3 * DAY), board)[0]?.facts.on_pace).toBeUndefined();
    });

    it("reports a two-burst lister on a 25h01m install with bursts at -600m and 0m", () => {
      const dayAndMinute = at(T0, -(25 * 60 + 1));
      expect(runAt([-600, 0].flatMap(burstAt), dayAndMinute)).toHaveLength(1);
      expect(runAt([-600, 0].flatMap(burstAt), at(T0, -1396))).toHaveLength(1);
      // Even three bursts at a 10-hour pace cannot have had six sittings watched before the first on a 25h01m install.
      expect(runAt([-1200, -600, 0].flatMap(burstAt), dayAndMinute)).toHaveLength(1);
      // Watched long enough before the first sitting to hold six sittings at that 10-hour pace: silent.
      expect(runAt([-1200, -600, 0].flatMap(burstAt), at(T0, -4 * DAY))).toEqual([]);
    });

    it("reports a two-burst lister on a three-day install with bursts at -1380m and -1320m", () => {
      expect(runAt([-1380, -1320].flatMap(burstAt), at(T0, -3 * DAY))).toHaveLength(1);
    });

    it("counts across reads only the sittings the open row watched, and needs three in the read", () => {
      // Five watched sittings on the row, then two more in a later read: seven counted, but two in the read are no pace.
      const day = at(T0, -DAY);
      const watchedRow = runAt(paced(5, 60, -600), day);
      expect(watchedRow[0]?.facts.bursts).toBe(5);
      expect(runAt([-120, 0].flatMap(burstAt), day, watchedRow)[0]?.facts.on_pace).toBeUndefined();
      expect(runAt([-240, -120, 0].flatMap(burstAt), day, watchedRow)[0]?.facts.on_pace).toBe(true);
      // Five sittings before the watch start on the row are history, not watched: three more after it are three.
      const historyRow = runAt(paced(5, 60, -600), at(T0, -300));
      expect(historyRow[0]?.facts.before_install).toBe(true);
      const [later] = runAt([-240, -180, -120].flatMap(burstAt), at(T0, -300), historyRow);
      expect(later?.facts.bursts).toBe(8);
      expect(later?.facts.on_pace).toBeUndefined();
    });

    it("judges the pace of the bursts it watched only, not of the history before the watch start", () => {
      const watched = at(T0, -400);
      const before = [-1300, -1000, -450].flatMap(burstAt);
      const [row] = runAt([...before, ...[-360, -300, -240].flatMap(burstAt)], watched);
      const board = [{ ...(row as Finding), facts: { ...row?.facts, watched_sittings: 5 } }];
      const [next] = runAt([...before, ...[-360, -300, -240, -180].flatMap(burstAt)], watched, board);
      expect(next?.facts).toMatchObject({ watched_sittings: 6, on_pace: true });
    });

    it("files a principal's first burst after the install watched, at medium", () => {
      const [f] = runAt(burstAt(0), at(T0, -30));
      expect(f?.severity.assigned).toBe("medium");
      expect(f?.facts.before_install).toBe(false);
      // An earlier burst before the install does not hide the first one after it.
      const after = burstAt(0);
      const [g] = runAt([...burstAt(-120), ...after], at(T0, -30));
      expect(g?.facts.before_install).toBe(false);
      expect(g?.evidence.map((e) => e.ref).sort()).toEqual(after.map((e) => e.tid).sort());
    });

    it("shows a burst found only in history before the install at INFO, which never pages", () => {
      const [f] = runAt(burstAt(0), at(T0, 30));
      expect(f?.severity.assigned).toBe("info");
      expect(f?.facts.before_install).toBe(true);
    });
  });

  it("never files the install's own read role, AWS services or service-linked roles", () => {
    const own = burstEvents(BURST_NAMES, 5, {
      principal_h: SELF_SESSION_H,
      type: "AssumedRole",
      session_issuer_h: SELF_ROLE_H,
    });
    expect(bursts(run(own))).toEqual([]);
    // The same session issued by any other role is filed.
    expect(bursts(run(burstEvents(BURST_NAMES, 5, { principal_h: SELF_SESSION_H, type: "AssumedRole" })))).toHaveLength(
      1,
    );
    expect(bursts(run(burstEvents(BURST_NAMES, 5, { type: "AWSService" })))).toEqual([]);
    const slr = burstEvents().map((e) => ({ ...e, principal: { ...e.principal, slr: true as const } }));
    expect(bursts(run(slr))).toEqual([]);
  });

  it("shows setup's installer reading IAM at INFO, never paged; any other role is filed", () => {
    const SETUP_H = SELF_ROLE_H.replace(/.$/, (c) => (c === "0" ? "1" : "0")) as typeof SELF_ROLE_H;
    const events = burstEvents(BURST_NAMES, 5, {
      principal_h: SELF_SESSION_H,
      type: "AssumedRole",
      session_issuer_h: SETUP_H,
    });
    const input = dayZeroEstate(events);
    const ctx = { ...input, run: { ...input.run, self_setup_h: [SETUP_H] } };
    const [f] = bursts(runEngine([V043], buildRuleCtx(RuleCtxInput.parse(ctx)), "detect").findings);
    expect(f?.severity.assigned).toBe("info");
    expect(f?.facts.setup_role).toBe(true);
    expect(bursts(run(events))[0]?.severity.assigned).toBe("medium");
  });

  it("never files a console session opening the IAM pages, judged by AWS's own console flag", () => {
    const fromConsole = (events: EventRecord[]): EventRecord[] =>
      events.map((e) => ({
        ...e,
        ua_class: "console" as const,
        conn: { vpce: false, key: "temporary" as const, console: true },
      }));
    expect(bursts(run(fromConsole(burstEvents(BURST_NAMES, 5))))).toEqual([]);
    // Console credentials driven by a command line (CloudShell, or a session replayed with tooling) are judged.
    const shell = fromConsole(burstEvents(BURST_NAMES, 5)).map((e) => ({ ...e, ua_class: "aws_cli" as const }));
    expect(bursts(run(shell))).toHaveLength(1);
    // A client that only calls itself a browser is still judged.
    const claimed = burstEvents(BURST_NAMES, 5, { ua_class: "console" });
    expect(bursts(run(claimed))).toHaveLength(1);
  });

  it("reads the window's events only: a write or another service's listing is not an IAM listing", () => {
    const writes = burstEvents(BURST_NAMES, 5, { read_only: false, name: "CreateUser" });
    expect(bursts(run(writes))).toEqual([]);
    const s3 = burstEvents(BURST_NAMES, 5, { source: "s3.amazonaws.com" });
    expect(bursts(run(s3))).toEqual([]);
  });
});
