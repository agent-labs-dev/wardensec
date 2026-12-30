import { describe, expect, it } from "vitest";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { dashboardInput, dashFid } from "../../render/__fixtures__/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { V025 } from "../../rules/core/V-025.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { codeOfTitle, floodSaid, ownLooks, ownNotes, resolvedSelfCodes } from "../model/own-health.js";
import type { ConsoleHealthRead } from "../types.js";
import { OVERVIEW_WORDS } from "../words/overview.js";
import { needRows, needsPerson, selfCodeWords, validHealth } from "./health.js";

// Warden's own self codes below high leave the estate's Findings; Install's Needs a person names each under its list,
// in the reader's words, as a link to its own page. The high ones stay rows of the list.

function read(): ConsoleHealthRead {
  return {
    full: healthVerdict("full"),
    integrity: healthVerdict("integrity"),
    reads: { ok: 10, wanted: 10, unwatched: 0 },
    defend_on: false,
    self_codes: [],
  };
}

function boardWith(rows: { title: string; severity: "high" | "medium" | "info"; state?: "NEW" | "RESOLVED" }[]) {
  const base = DashboardInput.parse(dashboardInput());
  const like = base.findings[0] as DashboardInput["findings"][number];
  const own = rows.map((r, i) => ({
    ...like,
    fid: dashFid(30 + i),
    rule_id: "V-025",
    title: r.title,
    severity: r.severity,
    state: r.state ?? "NEW",
  }));
  return { ...base, findings: [...base.findings, ...own] };
}

const text = (html: string): string => html.replace(/<[^>]+>/g, "").replace(/&#39;/g, "'");

describe("Warden's own notes on Install", () => {
  it("notes each open informational one below high, worst first, with a link to its page", () => {
    const board = boardWith([
      { title: "A change signed by the only approver is waiting out its solo lock", severity: "info" },
      { title: "The first signature verified, with the choices it carried", severity: "info" },
      { title: "A signed record was refused", severity: "medium" },
      { title: "Dead-man alarm has no confirmed subscription", severity: "high" },
      { title: "A license is expiring", severity: "info", state: "RESOLVED" },
    ]);
    const notes = ownNotes(board);
    expect(notes.map((n) => n.fid)).toEqual([dashFid(30), dashFid(31)]);
    const block = needsPerson(read(), null, notes);
    // One count for every own row, graded: the two notes are listed under it.
    expect(text(block)).toContain("Warden's checks on itself: 2 rows open (2 info).");
    expect(text(block)).not.toContain("nothing urgent");
    expect(block).toContain(`<a href="/${dashFid(30)}">`);
    // A refused signed record cuts what Warden can prove: it is looked at, never only noted.
    const looks = ownLooks(board).map((n) => n.code);
    expect(looks).toEqual(expect.arrayContaining(["DEADMAN_UNSUBSCRIBED", "AUTHORITY_REFUSED"]));
    expect(looks).not.toContain("AUTHORITY_SOLO_PENDING");
    expect(looks).not.toContain("AUTHORITY_GENESIS");
  });

  it("makes a row to look at of each code below high that takes away detection or integrity", () => {
    const v = { ...read(), look_codes: [{ code: "COVERAGE_GAP" }, { code: "EVENT_READ_FLOODED" }] };
    const rows = needRows(v).filter((r) => r.code !== null);
    expect(rows.map((r) => [r.kind, r.code])).toEqual([
      ["look", "COVERAGE_GAP"],
      ["look", "EVENT_READ_FLOODED"],
    ]);
    expect(rows[0]?.text).toBe(selfCodeWords("COVERAGE_GAP"));
    expect(text(needsPerson(v))).toContain(selfCodeWords("EVENT_READ_FLOODED"));
  });

  it("names the boards' self codes when health could not be read, the high ones as rows", () => {
    const board = boardWith([
      { title: "Dead-man alarm has no confirmed subscription", severity: "high" },
      { title: "A change signed by the only approver is waiting out its solo lock", severity: "info" },
    ]);
    const block = needsPerson(null, null, ownNotes(board), ownLooks(board));
    expect(text(block)).toContain("Health was not read");
    expect(text(block)).toContain(`${selfCodeWords("DEADMAN_UNSUBSCRIBED")}`);
    expect(block).toContain('data-code="DEADMAN_UNSUBSCRIBED"');
    // The high ones are rows above, counted once with the note and not listed twice.
    expect(text(block)).toContain("Warden's checks on itself: 3 rows open (2 high, 1 info).");
    expect(text(block)).toContain("2 are listed above; the rest are here.");
  });

  it("takes what a later change check found and drops what it resolved", () => {
    const solo = "A change signed by the only approver is waiting out its solo lock";
    const full = boardWith([{ title: "The first signature verified, with the choices it carried", severity: "info" }]);
    const later = (state: "NEW" | "RESOLVED") => {
      const b = boardWith([
        { title: "The first signature verified, with the choices it carried", severity: "info", state },
        { title: solo, severity: "info" },
      ]);
      const started = new Date(Date.parse(full.run.finished) + 3_600_000).toISOString();
      return { ...b, run: { ...b.run, started } };
    };
    expect(ownNotes(full, later("NEW")).map((n) => n.fid)).toEqual([dashFid(30), dashFid(31)]);
    expect(ownNotes(full, later("RESOLVED")).map((n) => n.fid)).toEqual([dashFid(31)]);
    // A change check older than the full scan says nothing over it.
    const older = { ...later("RESOLVED"), run: { ...full.run, started: "2020-01-01T00:00:00Z" } };
    expect(ownNotes(full, older).map((n) => n.fid)).toEqual([dashFid(30)]);
  });

  it("looks at a row whose title names no code, and at any high row whatever its code declares", () => {
    const board = boardWith([
      { title: "A self check this console does not know", severity: "medium" },
      { title: "A change signed by the only approver is waiting out its solo lock", severity: "high" },
    ]);
    const looks = ownLooks(board).map((n) => n.fid);
    expect(looks).toEqual(expect.arrayContaining([dashFid(30), dashFid(31)]));
    expect(ownNotes(board).map((n) => n.fid)).toEqual([]);
  });

  it("finds the code of every title rule V-025 files under", () => {
    const titles = V025.titles ?? [];
    expect(titles.length).toBeGreaterThan(0);
    for (const title of titles) expect(codeOfTitle(title), title).not.toBeNull();
  });

  it("notes a row whose title names no code at info, and makes the change checks' boards one note, not two rows", () => {
    const board = boardWith([
      { title: "A self check this console does not know", severity: "info" },
      { title: "Earlier change checks' boards not read whole: a finding may be announced twice", severity: "medium" },
    ]);
    expect(ownNotes(board).map((n) => n.fid)).toEqual([dashFid(30)]);
    const looks = ownLooks(board).filter((n) => n.fid === dashFid(31));
    expect(looks.map((n) => n.code)).toEqual(["COVERAGE_GAP"]);
    // With health read, the coverage gap is a row from the telemetry alone, never a second one from the board.
    const v = { ...read(), look_codes: [{ code: "COVERAGE_GAP" }] };
    const html = needsPerson(v, null, ownNotes(board), ownLooks(board));
    expect(html.match(/data-code="COVERAGE_GAP"/g)).toHaveLength(1);
  });

  it("finds a code by the title it files under for a grade, and notes it at info", () => {
    // CRD_GROUPS_UNREADABLE files its info grade under the plural title.
    const board = boardWith([{ title: "Configured CRD groups unreadable", severity: "info" }]);
    expect(ownNotes(board).map((n) => n.code)).toEqual(["CRD_GROUPS_UNREADABLE"]);
  });

  it("never shows a row whose title names no code twice, when the telemetry already names its sentence", () => {
    const board = boardWith([
      { title: "An account, region or cluster went partly unread on this run", severity: "medium" },
    ]);
    const v = { ...read(), look_codes: [{ code: "COVERAGE_GAP" }] };
    const html = needsPerson(v, null, ownNotes(board), ownLooks(board));
    expect(html.match(/went partly unread on this run/g)?.length).toBe(1);
  });

  it("shows a row whose title names no code even when health was read", () => {
    const board = boardWith([{ title: "A self check this console does not know", severity: "medium" }]);
    const block = needsPerson(read(), null, ownNotes(board), ownLooks(board));
    expect(block.replace(/<[^>]+>/g, "")).toContain("A self check this console does not know.");
  });

  it("keeps a degrading code at info a note, not a row", () => {
    const board = boardWith([{ title: "Configured CRD group unreadable", severity: "info" }]);
    expect(ownNotes(board).map((n) => n.code)).toEqual(["CRD_GROUPS_UNREADABLE"]);
    expect(ownLooks(board).map((n) => n.code)).not.toContain("CRD_GROUPS_UNREADABLE");
  });

  it("lists a row to look at once, however often it is named, and refuses a read naming an unknown code", () => {
    const v = { ...read(), look_codes: [{ code: "COVERAGE_GAP" }, { code: "COVERAGE_GAP" }] };
    expect(needRows(v).filter((r) => r.code === "COVERAGE_GAP")).toHaveLength(1);
    expect(validHealth({ ...read(), look_codes: [{ code: "NOT_A_SELF_CODE" }] })).toBeNull();
    expect(validHealth({ ...read(), look_codes: [{ code: "COVERAGE_GAP" }] })).not.toBeNull();
  });

  it("says nothing more when there are none", () => {
    expect(needsPerson(read(), null, [])).not.toContain("data-own-notes");
    expect(needsPerson(read(), null, ownNotes(null))).not.toContain("data-own-notes");
  });

  it("takes the codes a change check's own findings resolved after the full scan sealed", () => {
    const at = (code: string, state: "RESOLVED" | "PERSISTING", resolved_at?: string) => ({
      rule_id: "V-025",
      state,
      facts: { code },
      ...(resolved_at === undefined ? {} : { resolved_at }),
    });
    const got = resolvedSelfCodes(
      [
        at("DEFEND_CONFIRM_UNSUBSCRIBED", "RESOLVED", "2026-11-13T05:36:00Z"),
        at("AUTHORITY_PENDING_LOCKED", "RESOLVED", "2026-11-13T04:00:00Z"),
        at("DEADMAN_UNSUBSCRIBED", "PERSISTING"),
        // Open again on that board: whatever time it once carried, it is not resolved.
        at("KEEPER_KEY_FROZEN", "PERSISTING", "2026-11-13T05:36:00Z"),
      ] as never,
      "2026-11-13T04:27:00Z",
    );
    expect([...got]).toEqual(["DEFEND_CONFIRM_UNSUBSCRIBED"]);
  });
});

describe("Install's row for an event name flooded past its page cap", () => {
  const flood = (facts: Record<string, unknown>, state = "NEW") => ({
    rule_id: "V-025",
    state,
    region: "us-east-1",
    facts: { code: "EVENT_READ_FLOODED", subject: "rest", names_flooded: 1, top_name_rows: 900, ...facts },
  });

  it("names the event name and the region the record holds", () => {
    const said = floodSaid([flood({ top_name: "ListRolePolicies" })] as never);
    expect(said).toBe("The name was ListRolePolicies, in us-east-1.");
    const v = { ...read(), self_codes: [{ code: "EVENT_READ_FLOODED", band: "high" as const }] };
    v.full = {
      ...v.full,
      checks: v.full.checks.map((c) => (c.id === "self.critical" ? { ...c, status: "attention" as const } : c)),
    };
    const looks = [
      { fid: dashFid(40), text: "x", severity: "high" as const, code: "EVENT_READ_FLOODED" as const, said },
    ];
    const block = text(needsPerson(v, null, [], looks));
    expect(block).toContain(`${selfCodeWords("EVENT_READ_FLOODED")} The name was ListRolePolicies, in us-east-1.`);
  });

  it("adds nothing when the record names no event name, or the flood was resolved", () => {
    expect(floodSaid([flood({})] as never)).toBeNull();
    expect(floodSaid([flood({ top_name: "AssumeRole" }, "RESOLVED")] as never)).toBeNull();
  });
});

it("Overview merges later checks and excludes the settled full-scan check", async () => {
  const h = await consoleHarness([]);
  const full = boardWith([
    { title: "The first signature verified, with the choices it carried", severity: "high" },
    { title: "A signed record was refused", severity: "high" },
  ]);
  const later = boardWith([
    { title: "A change signed by the only approver is waiting out its solo lock", severity: "high" },
  ]);
  full.findings = full.findings.slice(-2);
  later.findings = later.findings.slice(-1);
  later.run.started = new Date(Date.parse(full.run.finished) + 3600000).toISOString();
  h.deps.store.dashboard = () => Promise.resolve(full);
  h.deps.store.hourly = () => Promise.resolve({ history: null, board: later });
  h.deps.health = () => Promise.resolve({ ...read(), settled: ["AUTHORITY_GENESIS", "AUTHORITY_REFUSED"] });
  const html = (await h.get(VIEWER, "/overview")).body;
  // Warden's own checks are not among the problems of the accounts: Overview has one link to them.
  expect(html.match(/<p class="own-checks">.*?<\/p>/)?.[0]).toContain(`>${OVERVIEW_WORDS.checks_link}</a>`);
  const scan = html.split("<summary>Scan findings by severity</summary>")[1]?.split("</details>")[0];
  expect(scan).toContain("1 row open (1 high)");
});
