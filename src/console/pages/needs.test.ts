import { describe, expect, it } from "vitest";
import type { ExceptionView } from "../../authority/kernel/fold.js";
import { FOLD_ALARMS, type FoldState, fold, type StanddownView } from "../../authority/kernel/fold.js";
import { exceptionHashes } from "../../authority/kernel/kinds/exceptions.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/escape.js";
import { checkWarrant, fillDraftForm, placeDraftSubmission } from "../../signer/__fixtures__/draft-roundtrip.js";
import { RP_ID } from "../../testing/authority-ledger.js";
import { ALICE, BOB, consoleHarness, HIGH, HOSTILE_TITLE, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { PASS_EXTEND_WORDS } from "../words/exceptions.js";
import { PARAMS_WORDS } from "../words/params.js";
import { SETTING_HEADLINES } from "../words/settings.js";
import { bodiesOf, DAY, invite, K1, K2, K3, Ledger, newKey, run, twoKeepers } from "./__fixtures__/authority.js";
import {
  ALARM_WORDS,
  baseUnapplied,
  NEED_GROUPS,
  type NeedRow,
  NOTHING_NEEDS_YOU,
  needsBody,
  needsYou,
} from "./needs.js";
import type { Signing } from "./pending.js";

// failures first, then stand-downs inside their countermand window, decisions waiting for this keeper, keepers waiting
// for confirmation, new CRITICALs, review dates within 30 days and quiet decisions ending within 14 days. "Nothing
// needs you" only when every read was made and nothing is there.

const board = (findings: DashboardInput["findings"]): DashboardInput => ({ findings }) as unknown as DashboardInput;

/** A fold with nothing in it to raise: no alarm, a valid license. */
function quiet(s: FoldState): FoldState {
  return { ...s, alarms: [], license: { state: "valid" } };
}

const CRITICAL = {
  ...(dashboardInput().findings[0] as DashboardInput["findings"][number]),
  severity: "critical" as const,
};

const groups = (rows: readonly NeedRow[]) => rows.map((r) => r.group);

describe("a record approved by two takes effect at once", () => {
  it("leaves the list of what waits for this approver, since no veto of it would count", () => {
    const t = twoKeepers();
    const inv = invite(t.L, t.a, K3);
    const signing: Signing = { keeper: K2, intent: "i", bodies: new Map() };
    const listed = (s: FoldState, nowMs: number) =>
      needsYou({ state: s, board: board([]), nowMs, signing }).filter((r) => r.group === "decision");
    const pending = quiet(run(t.L));
    const p = pending.decisions.find((x) => x.body_sha256 === inv.body_sha256);
    expect(p?.status).toBe("pending");
    expect(listed(pending, t.L.t)).toHaveLength(1);
    t.L.put("approve", K2, Ledger.ref(inv), { key: t.b });
    const s = quiet(run(t.L));
    const d = s.decisions.find((x) => x.body_sha256 === inv.body_sha256);
    expect(d?.status).toBe("applied");
    expect(listed(s, t.L.t)).toHaveLength(0);
  });
});

// Settings › People and the owner's notice send the approver who invited a viewer here to cancel it during the
// viewer hold: the row is listed for its own signer, with Cancel and the deadline, until the hold ends.
describe("a viewer's invitation in its hold, for the approver who signed it", () => {
  it("is listed with its veto deadline and Cancel before the hold ends, and leaves at the printed minute", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const viewer = L.put("people.set", K1, { email_hmac: "c".repeat(64), display: "Cam", role: "viewer" }, { key: a });
    const s = quiet(run(L));
    const d = s.decisions.find((x) => x.body_sha256 === viewer.body_sha256);
    expect(d?.status).toBe("locked");
    const body = await bodiesOf(L)(viewer.body_sha256);
    const signing: Signing = { keeper: K1, intent: "i", bodies: new Map([[viewer.body_sha256, body ?? ""]]) };
    const ends = Math.floor((d?.effective_at ?? 0) / 60_000) * 60_000;
    const at = (nowMs: number) =>
      needsYou({ state: s, board: board([]), nowMs, signing }).filter((r) => r.group === "decision");
    const open = at(ends - 1);
    expect(open).toHaveLength(1);
    expect(open[0]?.html).toContain("Any approver may veto it before");
    expect(open[0]?.html).toContain('action="/authority/withdraw/draft"');
    expect(open[0]?.html).not.toContain('action="/authority/veto/draft"');
    // Inverted: from the end of the hold no veto counts, so nothing is listed.
    expect(at(ends)).toHaveLength(0);
  });
});

describe("what needs you", () => {
  it("is nothing when the ledger and the findings were read and nothing is there", () => {
    const t = twoKeepers();
    const rows = needsYou({ state: quiet(run(t.L)), board: board([]), nowMs: t.L.t, signing: null });
    expect(rows).toEqual([]);
    expect(needsBody(rows)).toContain(NOTHING_NEEDS_YOU);
  });

  it("hides an empty live badge above governance rows while preserving the live count", () => {
    const rows: NeedRow[] = [{ group: "review", html: "<li>Setup is still open.</li>" }];
    const html = needsBody(rows, "", 0);
    expect(html).toContain("Setup is still open.");
    expect(html).toMatch(/<h1>Needs you <span [^>]*hidden[^>]*data-count="needs_you">0<\/span><\/h1>/);
    expect(needsBody([], "", 0)).toContain('<span class="cnt" data-count="needs_you">0</span>');
    expect(needsBody(rows, "Live", 2)).toContain('<span class="cnt" data-count="needs_you">2</span>');
  });

  it("offers the first signature while setup is still open", () => {
    const ledger = new Ledger();
    const rows = needsYou({ state: run(ledger), board: board([]), nowMs: ledger.t, signing: null });
    expect(needsBody(rows)).toContain("Your first signature is pending.");
    expect(needsBody(rows)).toContain('href="/genesis">Finish setup');
  });

  it("never says nothing needs you over a ledger or a board it could not read", () => {
    const rows = needsYou({ state: null, board: null, nowMs: Date.now(), signing: null });
    expect(groups(rows)).toEqual(["failure", "review"]);
    expect(needsBody(rows)).not.toContain(NOTHING_NEEDS_YOU);
  });

  it("has a fixed sentence for every fold alarm, and raises only critical and high ones", () => {
    for (const code of Object.keys(FOLD_ALARMS)) expect(ALARM_WORDS[code as keyof typeof ALARM_WORDS]).toBeTruthy();
    const t = twoKeepers();
    const s: FoldState = {
      ...quiet(run(t.L)),
      alarms: [
        { code: "AUTHORITY_SOLO_PENDING", severity: "info" },
        { code: "WITNESS_SILENT", severity: "high" },
        { code: "AUTHORITY_STRAY", severity: "critical", index: 0 },
        { code: "AUTHORITY_STRAY", severity: "critical", index: 1 },
      ],
    };
    const rows = needsYou({ state: s, board: board([]), nowMs: t.L.t, signing: null });
    const text = needsBody(rows);
    expect(groups(rows)).toEqual(["failure", "failure"]);
    // Critical before high, and two strays are one row.
    expect(text.indexOf(ALARM_WORDS.AUTHORITY_STRAY)).toBeLessThan(text.indexOf(ALARM_WORDS.WITNESS_SILENT));
    for (const code of Object.keys(FOLD_ALARMS) as (keyof typeof FOLD_ALARMS)[]) {
      const severity = FOLD_ALARMS[code];
      if (severity !== "high" && severity !== "critical") continue;
      const [alarm] = needsYou({
        state: { ...s, alarms: [{ code, severity }] },
        board: board([]),
        nowMs: t.L.t,
        signing: null,
      });
      expect(alarm?.html, code).toContain('<a href="/');
    }
    expect(text).toContain("(2 times)");
    expect(text).not.toContain(ALARM_WORDS.AUTHORITY_SOLO_PENDING);
  });

  it("lists everything in the design's order", () => {
    const t = twoKeepers();
    invite(t.L, t.a, K3);
    // A third keeper who accepted and waits for confirmation.
    const inv4 = invite(t.L, t.a, "k_01HZX3J8K9M2N4P6Q8R0S1T2V4", "Dee");
    t.L.put("approve", K2, Ledger.ref(inv4), { key: t.b });
    t.L.wait(DAY + 10 * 60_000);
    t.L.enrolling("keeper.accept", "k_01HZX3J8K9M2N4P6Q8R0S1T2V4", Ledger.ref(inv4), [
      newKey("k_01HZX3J8K9M2N4P6Q8R0S1T2V4"),
    ]);
    const real = run(t.L);
    expect(real.roster.keepers.some((k) => k.state === "pending_confirm")).toBe(true);
    const stand: StanddownView = {
      kind: "defend.pause",
      solo: false,
      withdrawals: [],
      author: K1,
      lm: t.L.t,
      body_sha256: "c".repeat(64),
      cosigned: false,
      countermanded_at: null,
      countermandable: true,
    };
    const s: FoldState = {
      ...real,
      alarms: [{ code: "WITNESS_DISAGREES", severity: "critical" }],
      license: { state: "expiring", license: { expires_at: new Date(t.L.t + 10 * DAY).toISOString() } as never },
      standdowns: [stand],
      decisions: [
        ...real.decisions,
        {
          ...(real.decisions[0] as FoldState["decisions"][number]),
          body_sha256: "d".repeat(64),
          kind: "suppress",
          cls: "quiet.narrow",
          status: "applied",
          expires_ms: t.L.t + 5 * DAY,
        },
      ],
    };
    const rows = needsYou({ state: s, board: board([{ ...CRITICAL, state: "NEW" }]), nowMs: t.L.t, signing: null });
    const seen = groups(rows);
    expect(seen).toEqual(
      expect.arrayContaining(["failure", "standdown", "decision", "keeper", "critical", "review", "ending"]),
    );
    const order = seen.map((g) => NEED_GROUPS.indexOf(g));
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });

  it("lists the ledger-rules turn-on with the review rows, after a critical row, and nowhere else in the list", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    // Folded as the running release (the genesis one), so its trust resolves and the turn-on is on offer.
    const state = quiet(
      fold(
        L.input({
          trust: { models: [], release: { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) } },
        }),
        L.now(),
      ),
    );
    expect(state.trust.current).toBe(true);
    const rows = needsYou({
      state,
      board: board([{ ...CRITICAL, state: "NEW" }]),
      nowMs: L.t,
      signing: null,
    });
    const at = rows.findIndex((r) => r.html.includes("ledger rules that came with this release"));
    const critical = rows.findIndex((r) => r.group === "critical");
    expect(at).toBeGreaterThan(-1);
    expect(rows[at]?.group).toBe("review");
    expect(critical).toBeGreaterThan(-1);
    expect(at).toBeGreaterThan(critical);
    expect(rows.filter((r) => r.html.includes("ledger rules"))).toHaveLength(1);
    const order = groups(rows).map((g) => NEED_GROUPS.indexOf(g));
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });

  it("escapes a finding's title and links the finding", () => {
    const t = twoKeepers();
    const rows = needsYou({
      state: quiet(run(t.L)),
      board: board([{ ...CRITICAL, state: "NEW", title: HOSTILE_TITLE }]),
      nowMs: t.L.t,
      signing: null,
    });
    const text = needsBody(rows);
    expect(text).not.toContain("<on ");
    expect(text).toContain("&lt;on &quot;prod&quot;&gt;");
    expect(text).toContain(`href="/${CRITICAL.fid}"`);
  });

  it("offers a stand-down's countermand button, naming exactly its body", () => {
    const t = twoKeepers();
    const target = invite(t.L, t.a, K3);
    const s = quiet(run(t.L));
    const stand: StanddownView = {
      kind: "defend.pause",
      solo: false,
      withdrawals: [],
      author: K2,
      lm: t.L.t,
      body_sha256: target.body_sha256,
      cosigned: false,
      countermanded_at: null,
      countermandable: true,
    };
    const signing: Signing = { keeper: K1, intent: "tok", bodies: new Map([[target.body_sha256, target.body_c14n]]) };
    const rows = needsYou({ state: { ...s, standdowns: [stand] }, board: board([]), nowMs: t.L.t, signing });
    const text = needsBody(rows);
    expect(text).toContain('action="/authority/countermand/draft"');
    expect(text).toContain('name="class" value="countermand"');
    // Once countermanded it needs nobody.
    const done = needsYou({
      state: { ...s, standdowns: [{ ...stand, countermanded_at: t.L.t }] },
      board: board([]),
      nowMs: t.L.t,
      signing,
    });
    expect(groups(done)).not.toContain("standdown");
  });

  it("shows an approver only what waits for them: not their own record's veto", () => {
    const t = twoKeepers();
    invite(t.L, t.a, K3);
    const s = quiet(run(t.L));
    const mine: Signing = { keeper: K1, intent: "x", bodies: new Map() };
    const theirs: Signing = { keeper: K2, intent: "x", bodies: new Map() };
    expect(groups(needsYou({ state: s, board: board([]), nowMs: t.L.t, signing: mine }))).not.toContain("decision");
    expect(groups(needsYou({ state: s, board: board([]), nowMs: t.L.t, signing: theirs }))).toContain("decision");
  });
});

// A signed wardensec-base value the gate read as another value in the live base is the administrator's step, still
// owed: keepers see it here, beside the step on Install › Parameters.
describe("a signed base value an AWS administrator has not applied", () => {
  const p = (by: string | null) =>
    ({
      stack: "base",
      name: "InstallerPrincipals",
      value_sha256: "1".repeat(64),
      shown: null,
      by,
      until_ms: null,
    }) as const;
  it("counts only the base records the install service's newest reconcile read as another value", () => {
    const t = twoKeepers();
    const s0 = quiet(run(t.L));
    const s: FoldState = {
      ...s0,
      install_records: { ...s0.install_records, params: [p("a".repeat(64)), p("b".repeat(64)), p(null)] },
    };
    const journal = [
      { record_sha256: "a".repeat(64), outcome: "refused" as const, refusal: "GATE_BASE_ADMIN_ACT" },
      { record_sha256: "b".repeat(64), outcome: "applied" as const },
      { record_sha256: "c".repeat(64), outcome: "refused" as const, refusal: "GATE_BASE_ADMIN_ACT" },
    ];
    expect(baseUnapplied(s, journal)).toBe(1);
    expect(baseUnapplied(s, null)).toBe(0);
    expect(baseUnapplied(s, [])).toBe(0);
  });

  it("is a review row that points at the step, and nothing when none is owed", () => {
    const t = twoKeepers();
    const s = quiet(run(t.L));
    const rows = needsYou({ state: s, board: board([]), nowMs: t.L.t, signing: null, baseUnapplied: 2 });
    expect(groups(rows)).toEqual(["review"]);
    expect(needsBody(rows)).toContain(escHtml(PARAMS_WORDS.base_unapplied(2)));
    expect(needsBody(rows)).toContain('href="/install#parameters"');
    expect(needsYou({ state: s, board: board([]), nowMs: t.L.t, signing: null, baseUnapplied: 0 })).toEqual([]);
  });
});

describe("the Needs you route", () => {
  it("serves the rows, with the second approver's buttons", async () => {
    const t = twoKeepers();
    invite(t.L, t.a, K3);
    const h = await consoleHarness();
    h.clock.now = new Date(t.L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(t.L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === BOB ? K2 : null),
      outcomes: new SignOutcomes(),
      body: bodiesOf(t.L),
    };
    const res = await h.get(BOB, "/needs");
    expect(res.status).toBe(200);
    expect(res.body).toContain('action="/authority/approve/draft"');
    const viewer = await h.get(VIEWER, "/needs");
    expect(viewer.status).toBe(200);
    expect(viewer.body).not.toContain('action="/authority/approve/draft"');
  });

  it("says the ledger could not be read when there is no reader", async () => {
    const h = await consoleHarness();
    const res = await h.get(VIEWER, "/needs");
    expect(res.status).toBe(200);
    expect(res.body).toContain("could not read the ledger");
    expect(res.body).not.toContain(NOTHING_NEEDS_YOU);
  });
});

// A class pass at its exact ceiling meets a new matching resource. Needs you shows the one row for that finding
// and, for a keeper, the form that drafts pass.extend for it; the kernel decides.
describe("a new resource matches an existing pass", () => {
  // A class binds whole facts the kernel can canonicalise: whole numbers, so HIGH's ratio is left out.
  const SEEN: Finding = { ...HIGH, facts: { check: "imds_v1", weak_count: 5, launch_template: true } };
  const FRESH_FP = fingerprintFor("V-013a", 1, ["eid-fresh"]);
  const FRESH: Finding = { ...SEEN, finding_id: findingIdFor(FRESH_FP), fingerprint: FRESH_FP };
  const passView = (t: ReturnType<typeof twoKeepers>, over: Partial<ExceptionView> = {}): ExceptionView => ({
    seq: 7,
    kind: "accept_class",
    body_sha256: "a".repeat(64),
    cls: "quiet",
    author: K1,
    signers: [K1],
    effective_at: t.L.t - DAY,
    expires_ms: t.L.t + 30 * DAY,
    accept: { rule_id: SEEN.rule_id, facts: SEEN.facts as never, max_severity: "high" },
    ceiling: 1,
    quiets: [SEEN.finding_id.slice(2)],
    basis_run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
    ...over,
  });
  const withPass = (t: ReturnType<typeof twoKeepers>, over: Partial<ExceptionView> = {}): FoldState => ({
    ...quiet(run(t.L)),
    exceptions: [passView(t, over)],
  });
  const signing: Signing = { keeper: K1, intent: "intent-1", bodies: new Map() };

  it("shows the row only for the finding a matching pass left loud, with the form for an approver", () => {
    const t = twoKeepers();
    const s = withPass(t);
    const rows = needsYou({ state: s, board: board([]), nowMs: t.L.t, signing, findings: [SEEN, FRESH] });
    expect(groups(rows)).toEqual(["pass"]);
    const html = rows[0]?.html ?? "";
    expect(html).toContain(PASS_EXTEND_WORDS.row);
    expect(html).toContain(`href="/${FRESH.finding_id}"`);
    expect(html).not.toContain(`href="/${SEEN.finding_id}"`);
    expect(html).toContain('action="/authority/pass.extend/draft"');
    expect(html).toContain(`name="finding" value="${FRESH.finding_id}"`);
    expect(html).toContain('name="pass" value="7"');
    // No form for someone who signs nothing here.
    const viewer = needsYou({ state: s, board: board([]), nowMs: t.L.t, signing: null, findings: [SEEN, FRESH] });
    expect(viewer[0]?.html).not.toContain("<form");
    // Nothing when the pass counts it, when it has ended, or when there is no pass.
    const counted = withPass(t, { ceiling: 2, quiets: [SEEN.finding_id.slice(2), FRESH.finding_id.slice(2)] });
    expect(needsYou({ state: counted, board: board([]), nowMs: t.L.t, signing, findings: [SEEN, FRESH] })).toEqual([]);
    const ended = withPass(t, { expires_ms: t.L.t - 1 });
    expect(needsYou({ state: ended, board: board([]), nowMs: t.L.t, signing, findings: [SEEN, FRESH] })).toEqual([]);
    expect(needsYou({ state: quiet(run(t.L)), board: board([]), nowMs: t.L.t, signing, findings: [FRESH] })).toEqual(
      [],
    );
  });

  it("says a signed extension is waiting, with no second form, while it waits out its lock", () => {
    const t = twoKeepers();
    const s = withPass(t);
    const waiting = (status: "pending" | "locked" | "applied", pass = "a".repeat(64), id = FRESH.finding_id.slice(2)) =>
      ({
        ...s,
        decisions: [
          ...s.decisions,
          {
            source: "hub",
            seq: 9,
            lm: t.L.t,
            body_sha256: "9".repeat(64),
            kind: "pass.extend",
            cls: "quiet.narrow",
            author: K1,
            subject: null,
            counted: [K1],
            need: 1,
            solo: true,
            active_ms: t.L.t,
            lock_s: 3600,
            status,
            extension: { pass, finding_id: id },
          },
        ],
      }) as FoldState;
    for (const status of ["pending", "locked"] as const) {
      const rows = needsYou({
        state: waiting(status),
        board: board([]),
        nowMs: t.L.t,
        signing,
        findings: [SEEN, FRESH],
      });
      const html = rows
        .filter((r) => r.group === "pass")
        .map((r) => r.html)
        .join("");
      expect(html, status).toContain(PASS_EXTEND_WORDS.waiting);
      expect(html, status).toContain(`href="/${FRESH.finding_id}"`);
      expect(html, status).not.toContain('action="/authority/pass.extend/draft"');
    }
    // One for another pass or another finding leaves the row and its form as they are.
    for (const other of [waiting("locked", "b".repeat(64)), waiting("locked", undefined, "0000000000")]) {
      const rows = needsYou({ state: other, board: board([]), nowMs: t.L.t, signing, findings: [SEEN, FRESH] });
      const html = rows
        .filter((r) => r.group === "pass")
        .map((r) => r.html)
        .join("");
      expect(html).toContain('action="/authority/pass.extend/draft"');
      expect(html).not.toContain(PASS_EXTEND_WORDS.waiting);
    }
  });

  // An allowlist pass the run held over its ceiling: the board lists what it would have quieted.
  const BUCKETS = "allowlists.intentionally_public_buckets";
  const allowlistPass = (t: ReturnType<typeof twoKeepers>, carried: boolean): FoldState => ({
    ...quiet(run(t.L)),
    policy_changes: {
      [BUCKETS]: [
        {
          change: { key: BUCKETS, op: "add", value: "public-site" },
          class: "quiet",
          seq: carried ? 0 : 7,
          ...(carried ? { carried_seq: 4 } : {}),
          expires_ms: t.L.t + 30 * DAY,
          quiet: {
            run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
            report_hash: "e".repeat(64),
            quiets: [SEEN.finding_id.slice(2)],
            quiets_total: 1,
            ceiling: 1,
          },
        } as never,
      ],
    },
    policy_by: { [BUCKETS]: [carried ? null : "c".repeat(64)] },
  });
  const heldOn = (carried: boolean) => [
    {
      key: BUCKETS,
      seq: carried ? 0 : 7,
      ...(carried ? { carried: true as const } : {}),
      quieted: [SEEN.finding_id.slice(2), FRESH.finding_id.slice(2)].sort(),
      quieted_total: 2,
    },
  ];

  it("offers pass.extend for a finding the run measured a held allowlist pass would quiet", () => {
    const t = twoKeepers();
    const s = allowlistPass(t, false);
    const rows = needsYou({
      state: s,
      board: board([]),
      nowMs: t.L.t,
      signing,
      findings: [SEEN, FRESH],
      held: heldOn(false),
    });
    expect(groups(rows)).toEqual(["pass"]);
    const html = rows[0]?.html ?? "";
    expect(html).toContain(PASS_EXTEND_WORDS.row);
    expect(html).toContain(escHtml(PASS_EXTEND_WORDS.detail_allowlist(SETTING_HEADLINES[BUCKETS] ?? BUCKETS, 7)));
    expect(html).toContain(`name="finding" value="${FRESH.finding_id}"`);
    expect(html).toContain('name="pass" value="7"');
    expect(html).not.toContain(`value="${SEEN.finding_id}"`);
    // Without the run's measurement there is nothing to offer.
    expect(needsYou({ state: s, board: board([]), nowMs: t.L.t, signing, findings: [SEEN, FRESH] })).toEqual([]);
  });

  it("shows a held carried pass as carried, with the way out, and offers no form", () => {
    const t = twoKeepers();
    const s = allowlistPass(t, true);
    const rows = needsYou({
      state: s,
      board: board([]),
      nowMs: t.L.t,
      signing,
      findings: [SEEN, FRESH],
      held: heldOn(true),
    });
    expect(groups(rows)).toEqual(["pass"]);
    const html = rows[0]?.html ?? "";
    expect(html).toContain(escHtml(PASS_EXTEND_WORDS.carried_row));
    expect(html).toContain("cannot be widened");
    expect(html).toContain("sign it again from the latest run");
    expect(html).toContain(`href="/${FRESH.finding_id}"`);
    expect(html).toContain('href="/settings#');
    expect(html).not.toContain("<form");
  });

  it("never says nothing needs you over findings it could not read while a pass is in force", () => {
    const t = twoKeepers();
    const rows = needsYou({ state: withPass(t), board: board([]), nowMs: t.L.t, signing, findings: null });
    expect(groups(rows)).toEqual(["pass"]);
    expect(needsBody(rows)).not.toContain(NOTHING_NEEDS_YOU);
  });

  it("serves the row from the run's own board, and the form drafts pass.extend for that pass and finding", async () => {
    // A real pass on a one-keeper ledger, signed against SEEN alone and in force past its lock.
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const cls = { rule_id: SEEN.rule_id, facts: SEEN.facts, max_severity: "high" };
    const pass = L.put(
      "accept_class",
      K1,
      {
        class: cls as unknown as Json,
        reason: "Known launch templates",
        expires: new Date(Math.floor((L.t + 60 * DAY) / 1000) * 1000).toISOString().replace(".000Z", "Z"),
        effect: {
          class: "quiet",
          ...exceptionHashes(cls as never),
          basis: { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", report_hash: "e".repeat(64) },
          quiets: [SEEN.finding_id.slice(2)],
          quiets_total: 1,
          ceiling: 1,
        },
      },
      { key: a },
    );
    L.wait(DAY);
    const s = quiet(run(L));
    expect(s.exceptions.map((x) => x.seq)).toEqual([pass.seq]);
    const h = await consoleHarness([SEEN, FRESH], { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(s),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
    };
    const res = await h.get(ALICE, "/needs");
    expect(res.status).toBe(200);
    expect(res.body).toContain(PASS_EXTEND_WORDS.row);
    expect(res.body).toContain('action="/authority/pass.extend/draft"');
    const viewer = await h.get(VIEWER, "/needs");
    expect(viewer.body).toContain(PASS_EXTEND_WORDS.row);
    expect(viewer.body).not.toContain('action="/authority/pass.extend/draft"');
    const values = fillDraftForm(res.body, "pass.extend", { note: "A new role" });
    const draft = await h.post(ALICE, "/authority/pass.extend/draft", values);
    expect(draft.status).toBe(200);
    // The review leads with the kernel's own sentence for the kind, the one the signing page prints.
    expect(draft.body).toContain(`Let one more finding, ${FRESH.finding_id.slice(2)}, pass under record ${pass.seq}.`);
    const signed = await checkWarrant("pass.extend", draft, L.t, a, "console.wd.example.test");
    const placed = placeDraftSubmission(L, signed, values);
    expect(run(L).head?.hash).toBe(placed.hash);
    // The finding the pass already counts is refused.
    const counted = await h.post(
      ALICE,
      "/authority/pass.extend/draft",
      { finding: SEEN.finding_id, pass: String(pass.seq), note: "A new role" },
      "authority-draft",
    );
    expect(counted.status).toBe(422);
  });
});
