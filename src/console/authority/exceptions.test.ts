import { describe, expect, it } from "vitest";
import { HEADER_FIELDS } from "../../authority/kernel/body.js";
import { describeWarrant } from "../../authority/kernel/describe.js";
import { MAX_QUIETS } from "../../authority/kernel/effect.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { ExceptionReasonCode } from "../../authority/kernel/kinds/exceptions.js";
import { NEVER_QUIET } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { finding, RUN_ID } from "../../model/__fixtures__/samples.js";
import { type Finding, findingIdFor } from "../../model/index.js";
import { DASH_ACCT_A, dashboardInput, emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import { databaseFinding, protectedInputs } from "../../rules/__fixtures__/finding-admission.js";
import { checkDraft, fillDraftForm, fillPostForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { RP_ID } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness, HIGH, seedBoard } from "../__fixtures__/signing.js";
import { renderBulkRenewSection } from "../findings-query.js";
import { bodiesOf, K1, Ledger, newKey, run } from "../pages/__fixtures__/authority.js";
import { renderFindings } from "../pages/findings.js";
import { exceptionsSection } from "../pages/settings/exceptions.js";
import { EXCEPTION_REFUSAL_WORDS, EXCEPTIONS_SECTION, FINDING_EXCEPTION_WORDS } from "../words/exceptions.js";
import { SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";
import {
  type BoardBasis,
  CLASS_MAX_DAYS,
  draftAcceptClass,
  draftEnd,
  draftNextRenewStep,
  draftPassExtend,
  draftRenew,
  draftRenewBatch,
  draftSuppress,
  type ExceptionDraftOutcome,
  RENEW_AHEAD_MS,
  reasonCodeOf,
  renewableExceptionsOn,
  renewalMaxDays,
  renewDue,
  suppressDaysFor,
  suppressMaxDays,
} from "./exceptions.js";

// Not a problem, Accept all like this, Renew and End are kernel records the console drafts from the newest board. Each
// draft here is put on a ledger with its own fields and folded: the kernel recomputes the class, the effect and the
// ceiling, so a draft the kernel would refuse fails these tests.

const AHASH = "a".repeat(64);
const high = (over: Partial<Finding> = {}): Finding => ({
  ...finding(),
  severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
  ...over,
});

function basis(findings: readonly Finding[]): BoardBasis {
  return { run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", report_hash: "e".repeat(64), findings };
}

function setup() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  return { L, a, now: () => new Date(L.t + 30_000) };
}

/** The signer's blast line for a draft: what the page the passkey signs on says it quiets. */
function blastOf(out: ExceptionDraftOutcome): string | null {
  if (!out.ok) throw new Error(`not drafted: ${out.refusal}`);
  const w = describeWarrant(out.exception.draft.text, out.exception.draft.facts);
  if (!w.ok) throw new Error(w.reason);
  return w.warrant.blast_line;
}

/** Puts a drafted body on the ledger as the signer and notary would, then folds past every lock. */
function land(t: ReturnType<typeof setup>, out: ExceptionDraftOutcome, waitMs = 13 * 3600_000): FoldState {
  if (!out.ok) throw new Error(`not drafted: ${out.refusal}`);
  const body = JSON.parse(out.exception.draft.text) as Record<string, Json>;
  const own = Object.fromEntries(
    Object.entries(body).filter(([k]) => !(HEADER_FIELDS as readonly string[]).includes(k)),
  );
  const placed = t.L.put(out.exception.draft.kind, K1, own, {
    key: t.a,
    created: Date.parse(body.created as string),
    ...(out.exception.draft.floating ? { link: "anchor" as const } : {}),
  });
  t.L.wait(waitMs);
  const s = run(t.L);
  expect(s.refused.find((r) => r.body_sha256 === placed.body_sha256)?.reason).toBeUndefined();
  return s;
}

describe("a contested proposal's tick box is in the signed body", () => {
  const draft = (t: ReturnType<typeof setup>, f: Finding, readCounterEvidence?: boolean) =>
    draftSuppress(
      run(t.L),
      {
        finding: f,
        ahash: AHASH,
        basis: basis([f]),
        days: 7,
        note: "Known batch job",
        actor: K1,
        ...(readCounterEvidence === undefined ? {} : { readCounterEvidence }),
      },
      t.now(),
    );

  it("writes read_counter_evidence: true into the body when ticked, and the kernel takes the record", () => {
    const t = setup();
    const f = high();
    const out = draft(t, f, true);
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(JSON.parse(out.exception.draft.text)).toMatchObject({ read_counter_evidence: true });
    expect(land(t, out).exceptions.map((x) => x.kind)).toEqual(["suppress"]);
  });

  it("leaves the field out when not ticked, so an uncontested body is what it was", () => {
    const t = setup();
    for (const v of [undefined, false]) {
      const out = draft(t, high(), v);
      if (!out.ok) throw new Error("not drafted");
      expect(Object.keys(JSON.parse(out.exception.draft.text))).not.toContain("read_counter_evidence");
    }
  });

  it("changes the body, so the signature over a ticked body is not a signature over an unticked one", () => {
    const t = setup();
    const f = high();
    const a = draft(t, f, true);
    const b = draft(t, f);
    if (!a.ok || !b.ok) throw new Error("not drafted");
    expect(a.exception.draft.bodySha256).not.toBe(b.exception.draft.bodySha256);
  });
});

describe("Not a problem drafts a kernel suppress", () => {
  it("binds the finding's fingerprint and cited hash, ceiling 1, and the kernel takes it", () => {
    const t = setup();
    const f = high();
    const out = draftSuppress(
      run(t.L),
      { finding: f, ahash: AHASH, basis: basis([f]), days: 30, note: "Known batch job", actor: K1 },
      t.now(),
    );
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(out.exception.draft.kind).toBe("suppress");
    expect(out.exception.draft.cls).toBe("quiet.narrow");
    expect(out.exception.words).toContain("Makes Warden quieter.");
    expect(out.exception.words).toContain("Quiets 1 finding today; may quiet at most 1 in any run.");
    const body = JSON.parse(out.exception.draft.text) as { target: Record<string, string> };
    expect(body.target).toMatchObject({ fingerprint: f.fingerprint, ahash: AHASH, max_severity: "high" });
    expect(body.target.finding_id).toBe(f.finding_id.slice(2));
    const s = land(t, out);
    expect(s.exceptions.map((x) => [x.kind, x.ceiling, x.target?.fingerprint])).toEqual([
      ["suppress", 1, f.fingerprint],
    ]);
  });

  it("allows 30 days below CRITICAL and 90 at CRITICAL, and is quiet at CRITICAL", () => {
    const t = setup();
    const s = run(t.L);
    const draft = (f: Finding, days: number) =>
      draftSuppress(s, { finding: f, ahash: AHASH, basis: basis([f]), days, note: "n", actor: K1 }, t.now());
    expect(suppressMaxDays(high())).toBe(30);
    expect(draft(high(), 31)).toEqual({ ok: false, refusal: "bad_days" });
    const crit = draft(finding(), 90);
    expect(crit.ok && crit.exception.draft.cls).toBe("quiet");
    land(t, crit);
  });

  it("never quiets a meta finding, a never-quiet rule, or a finding that is not open", () => {
    const s = run(setup().L);
    const draft = (f: Finding) =>
      draftSuppress(s, { finding: f, ahash: AHASH, basis: basis([f]), days: 7, note: "n", actor: K1 }, new Date());
    expect(draft(high({ mode: "meta" }))).toEqual({ ok: false, refusal: "never_quiet" });
    expect(draft(high({ rule_id: "V-025" }))).toEqual({ ok: false, refusal: "never_quiet" });
    expect(draft(high({ state: "RESOLVED" }))).toEqual({ ok: false, refusal: "not_suppressible" });
    const f = high();
    expect(
      draftSuppress(s, { finding: f, ahash: AHASH, basis: null, days: 7, note: "n", actor: K1 }, new Date()),
    ).toEqual({ ok: false, refusal: "basis_unavailable" });
  });
});

describe("Accept all like this drafts a kernel accept_class", () => {
  it.each(protectedInputs)("binds a signed class to the admitted value and folds only that exact value", (raw) => {
    const t = setup();
    const f = databaseFinding(raw);
    const other = databaseFinding(`${raw}2`);
    const out = draftAcceptClass(
      run(t.L),
      { finding: f, basis: basis([f, other]), days: 7, note: "Reviewed", actor: K1 },
      t.now(),
    );
    if (!out.ok) throw new Error(out.refusal);
    expect(out.exception.draft.text).not.toContain(raw);
    expect(JSON.parse(out.exception.draft.text).effect.quiets_total).toBe(1);
    expect(land(t, out).exceptions[0]?.accept?.facts).toEqual(f.facts);
  });

  it("refuses a class whose binding would disclose an internal network hash", () => {
    const t = setup();
    const f = high({ facts: { net_h: "b".repeat(32) } });
    expect(
      draftAcceptClass(run(t.L), { finding: f, basis: basis([f]), days: 7, note: "Reviewed", actor: K1 }, t.now()),
    ).toEqual({ ok: false, refusal: "class_facts" });
  });

  it("sets the ceiling to exactly what the class quiets on the board, and the kernel takes it", () => {
    const t = setup();
    const f = high();
    const twin = high({ finding_id: "f/2QQQn5Xk13", fingerprint: "c".repeat(64) });
    const other = high({ finding_id: "f/3QQQn5Xk13", fingerprint: "d".repeat(64), facts: { users: 9 } });
    const out = draftAcceptClass(
      run(t.L),
      { finding: f, basis: basis([f, twin, other]), days: CLASS_MAX_DAYS, note: "Sandbox", actor: K1 },
      t.now(),
    );
    expect(out.ok && out.exception.words).toContain("Quiets 2 findings today; may quiet at most 2 in any run.");
    const s = land(t, out);
    expect(s.exceptions[0]?.accept?.facts).toEqual(f.facts);
    expect(s.exceptions[0]?.ceiling).toBe(2);
    expect(s.exceptions[0]?.quiets).toEqual([f.finding_id.slice(2), twin.finding_id.slice(2)].sort());
  });

  it("says how many findings a basis over the list limit names, and that the rest stay loud", () => {
    const t = setup();
    const board = Array.from({ length: MAX_QUIETS + 2 }, (_, n) =>
      high({ finding_id: `f/${String(n).padStart(10, "0")}`, fingerprint: n.toString(16).padStart(64, "0") }),
    );
    const f = board[0] as Finding;
    const out = draftAcceptClass(
      run(t.L),
      { finding: f, basis: basis(board), days: 30, note: "Sandbox", actor: K1 },
      t.now(),
    );
    if (!out.ok) throw new Error(out.refusal);
    // This test's subject changed: the review's count line is the signer's own blast line, so the two say the same,
    // and the named findings quiet while the other two stay loud.
    const line = `Quiets the ${MAX_QUIETS} findings it names; the other 2 it matches today stay loud until an approver lets each one through.`;
    expect(out.exception.words).toContain(line);
    expect(blastOf(out)).toBe(line);
    expect(out.exception.words).not.toContain("may quiet at most");
    const body = JSON.parse(out.exception.draft.text) as { effect: { quiets: string[]; quiets_total: number } };
    expect(body.effect.quiets).toHaveLength(MAX_QUIETS);
    expect(body.effect.quiets_total).toBe(MAX_QUIETS + 2);
  });

  it("refuses a check decided one at a time, and more than 90 days", () => {
    const s = run(setup().L);
    const v041 = high({ rule_id: "V-041", facts: { check: "user_access_key_idle" } });
    const draft = (f: Finding, days = 30) =>
      draftAcceptClass(s, { finding: f, basis: basis([f]), days, note: "n", actor: K1 }, new Date());
    expect(draft(v041)).toEqual({ ok: false, refusal: "class_refused" });
    expect(draft(high(), 91)).toEqual({ ok: false, refusal: "bad_days" });
  });
});

describe("Renew and End", () => {
  it("offers Renew 14 days ahead; a renewal is the same binding with a new end, and End revokes at once", async () => {
    const t = setup();
    const f = high();
    const b = basis([f]);
    let s = land(
      t,
      draftSuppress(run(t.L), { finding: f, ahash: AHASH, basis: b, days: 20, note: "n", actor: K1 }, t.now()),
    );
    const x = s.exceptions[0];
    if (x === undefined) throw new Error("no exception");
    expect(renewDue(x, new Date(t.L.t))).toBe(false);
    expect(renewDue(x, new Date(x.expires_ms - RENEW_AHEAD_MS))).toBe(true);
    const renewed = draftRenew(s, { seq: x.seq, basis: b, days: 30, note: "Still a batch job", actor: K1 }, t.now());
    s = land(t, renewed);
    expect(s.exceptions).toHaveLength(2);
    expect(s.exceptions[1]?.target).toEqual(x.target);
    expect(s.exceptions[1]?.expires_ms).toBeGreaterThan(x.expires_ms);
    expect(draftRenew(s, { seq: 999, basis: b, days: 30, note: "n", actor: K1 }, t.now())).toEqual({
      ok: false,
      refusal: "not_in_force",
    });

    const body = await bodiesOf(t.L)(x.body_sha256);
    const end = draftEnd(s, { seq: x.seq, body_c14n: body, note: "Fixed at last", actor: K1 }, t.now());
    expect(end.ok && end.exception.draft.cls).toBe("restraint");
    expect(end.ok && end.exception.draft.floating).toBe(true);
    expect(end.ok && end.exception.words).toContain("Warden is louder from the next run.");
    s = land(t, end, 0);
    expect(s.exceptions.some((e) => e.seq === x.seq)).toBe(false);
    expect(s.exceptions).toHaveLength(1);
  });

  it("renews a working class: the findings it holds on the board count, others' held findings do not", () => {
    const t = setup();
    const f = high();
    const twin = high({ finding_id: "f/2QQQn5Xk13", fingerprint: "c".repeat(64) });
    let s = land(
      t,
      draftAcceptClass(
        run(t.L),
        { finding: f, basis: basis([f, twin]), days: CLASS_MAX_DAYS, note: "Sandbox", actor: K1 },
        t.now(),
      ),
    );
    const x = s.exceptions[0];
    if (x === undefined) throw new Error("no exception");
    const held = (g: Finding, id: string): Finding => ({
      ...g,
      state: "SUPPRESSED",
      suppression: { id, expires: new Date(x.expires_ms).toISOString() },
    });
    const elsewhere = high({ finding_id: "f/4QQQn5Xk13", fingerprint: "e".repeat(64) });
    const board = basis([held(f, `K-${x.seq}`), held(twin, `K-${x.seq}`), held(elsewhere, "K-999")]);
    const renewed = draftRenew(s, { seq: x.seq, basis: board, days: 30, note: "Still a sandbox", actor: K1 }, t.now());
    expect(renewed.ok && renewed.exception.words).toContain("Quiets 2 findings today; may quiet at most 2 in any run.");
    s = land(t, renewed);
    expect(s.exceptions).toHaveLength(2);
    expect(s.exceptions[1]?.accept?.facts).toEqual(f.facts);
    expect(s.exceptions[1]?.ceiling).toBe(2);
  });

  it("ends nothing it cannot name exactly", () => {
    const s = run(setup().L);
    expect(draftEnd(s, { seq: 1, body_c14n: null, note: "n", actor: K1 }, new Date())).toEqual({
      ok: false,
      refusal: "not_in_force",
    });
  });
});

// a vulnerability is accepted for one of the kernel's closed reasons, V-047 is held to its floor row, and every draft
// here is folded by the real kernel.
describe("accepting a vulnerability finding (V-046, V-047)", () => {
  const v47 = (check: string, sev: "high" | "critical" = "high"): Finding => ({
    ...finding(),
    rule_id: "V-047",
    severity: { floor: sev, ceiling: sev, assigned: sev, reasons: [] },
    facts: { check },
  });
  const draft = (t: ReturnType<typeof setup>, f: Finding, days: number, reasonCode?: ExceptionReasonCode) =>
    draftSuppress(
      run(t.L),
      {
        finding: f,
        ahash: AHASH,
        basis: basis([f]),
        days,
        note: "Reviewed",
        actor: K1,
        ...(reasonCode === undefined ? {} : { reasonCode }),
      },
      t.now(),
    );

  it("signs the reason word and the check, and the kernel takes it", () => {
    const t = setup();
    const out = draft(t, v47("EXPLOITED_EXPOSED"), 30, "compensating_control");
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    const body = JSON.parse(out.exception.draft.text) as { reason_code: string; target: Record<string, string> };
    expect(body.reason_code).toBe("compensating_control");
    expect(body.target.check).toBe("EXPLOITED_EXPOSED");
    expect(body.target.component_sha256).toBeUndefined();
    const s = land(t, out);
    expect(s.exceptions[0]?.reason_code).toBe("compensating_control");
  });

  it("holds V-047 to 30 days even at CRITICAL, and a malicious package to one day", () => {
    const t = setup();
    expect(draft(t, v47("EXPLOITED_EXPOSED", "critical"), 31)).toEqual({ ok: false, refusal: "bad_days" });
    expect(draft(t, v47("MALICIOUS_PACKAGE", "critical"), 2, "false_positive")).toEqual({
      ok: false,
      refusal: "bad_days",
    });
    const state = land(t, draft(t, v47("MALICIOUS_PACKAGE", "critical"), 1, "false_positive"));
    const item = state.exceptions[0];
    if (!item) throw new Error("missing suppression");
    expect(renewalMaxDays(item)).toBe(1);
    const individual = exceptionsSection(state, null, { kind: "keeper", intent: "review" }, t.L.t);
    const bulk = renderBulkRenewSection(state.exceptions, "review", t.L.t);
    for (const page of [individual, bulk]) expect(page).toContain('min="1" max="1" step="1" value="1"');
    expect(bulk).toContain("Select up to 20 exceptions");
    expect(bulk).toContain('data-max-days="1"');
    expect(
      draftRenewBatch(state, { seqs: [item.seq], basis: basis([]), days: 2, note: "review", actor: K1 }, t.now()),
    ).toMatchObject({ ok: false, refusal: "bad_days" });
  });

  it("binds a private package to the hash of what the finding cites and lets it run 90 days at CRITICAL", () => {
    const t = setup();
    const out = draft(t, v47("MALICIOUS_PACKAGE", "critical"), 90, "private_package");
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(JSON.parse(out.exception.draft.text).target.component_sha256).toBe(AHASH);
    const s = land(t, out);
    expect(s.exceptions[0]?.target?.component_sha256).toBe(AHASH);
    expect(renderBulkRenewSection(s.exceptions, "review", t.L.t)).toContain('max="90" step="1" value="30"');
    expect(draft(t, v47("MALICIOUS_PACKAGE", "critical"), 91, "private_package")).toEqual({
      ok: false,
      refusal: "bad_days",
    });
  });

  it("refuses a class acceptance of V-047, and leaves another rule's caps as they were", () => {
    const t = setup();
    const f = v47("EXPLOITED_EXPOSED");
    expect(
      draftAcceptClass(run(t.L), { finding: f, basis: basis([f]), days: 10, note: "All", actor: K1 }, t.now()),
    ).toMatchObject({ ok: false });
    expect(suppressDaysFor({ ...f, rule_id: "V-014" }, AHASH, null)).toBe(30);
    expect(suppressDaysFor(v47("EXPLOITED_EXPOSED", "critical"), AHASH, null)).toBe(30);
    expect(suppressDaysFor(v47("MALICIOUS_PACKAGE", "critical"), AHASH, "private_package")).toBe(90);
    expect(reasonCodeOf("not_affected")).toBe("not_affected");
    expect(reasonCodeOf("because")).toBeNull();
  });
});

describe("renewing a vulnerability exception keeps its reason and its caps", () => {
  it("signs the same reason word and check again, within the kernel's cap, and the kernel takes it", () => {
    const t = setup();
    const f: Finding = {
      ...finding(),
      rule_id: "V-047",
      severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
      facts: { check: "EXPLOITED_EXPOSED" },
    };
    const first = draftSuppress(
      run(t.L),
      { finding: f, ahash: AHASH, basis: basis([f]), days: 20, note: "n", actor: K1, reasonCode: "not_affected" },
      t.now(),
    );
    const s = land(t, first);
    const seq = s.exceptions[0]?.seq ?? 0;
    expect(draftRenew(s, { seq, basis: basis([f]), days: 31, note: "n", actor: K1 }, t.now())).toEqual({
      ok: false,
      refusal: "bad_days",
    });
    const again = draftRenew(s, { seq, basis: basis([f]), days: 30, note: "n", actor: K1 }, t.now());
    expect(again.ok && JSON.parse(again.exception.draft.text)).toMatchObject({
      reason_code: "not_affected",
      target: { check: "EXPLOITED_EXPOSED" },
    });
    expect(land(t, again).exceptions.length).toBeGreaterThan(0);
  });
});

describe("Let this one through drafts a kernel pass.extend", () => {
  it("binds the pass and the one finding it left loud; the kernel raises the ceiling by one for it", async () => {
    const t = setup();
    const f = high();
    let s = land(
      t,
      draftAcceptClass(run(t.L), { finding: f, basis: basis([f]), days: 60, note: "Sandbox", actor: K1 }, t.now()),
    );
    const x = s.exceptions[0];
    if (x === undefined) throw new Error("no pass");
    const body_c14n = await bodiesOf(t.L)(x.body_sha256);
    // A new resource with the same facts: the class never counted it, so it is loud and offered.
    const fresh = high({ finding_id: "f/2QQQn5Xk13", fingerprint: "c".repeat(64) });
    const b = basis([f, fresh]);
    const d = (finding: Finding, seq = x.seq, bb: BoardBasis | null = b) =>
      draftPassExtend(
        s,
        { seq, body_c14n, finding, ahash: AHASH, basis: bb, note: "New sandbox role", actor: K1 },
        t.now(),
      );
    const out = d(fresh);
    if (!out.ok) throw new Error(out.refusal);
    const body = JSON.parse(out.exception.draft.text) as Record<string, Json>;
    expect(body.ref).toEqual({ seq: x.seq, body_sha256: x.body_sha256 });
    expect(body.ref_body_c14n).toBe(body_c14n);
    expect(body.finding).toEqual({ id: "2QQQn5Xk13", fingerprint: "c".repeat(64), ahash: AHASH, severity: "high" });
    expect(body.effect).toMatchObject({
      class: "quiet.narrow",
      basis: { run_id: b.run_id, report_hash: b.report_hash },
      quiets: ["2QQQn5Xk13"],
      quiets_total: 1,
      ceiling: 1,
    });
    expect(out.exception.draft.cls).toBe("quiet.narrow");
    // This test's subject changed: the warrant line is one sentence about this one finding and the pass it joins, the
    // signer's own blast line, never the count of a one-finding suppression.
    const line = `Lets this one finding through the pass at record ${x.seq}, while it is no louder than it is now.`;
    expect(out.exception.words).toContain(line);
    expect(blastOf(out)).toBe(line);
    expect(out.exception.words).not.toContain("Quiets 1 finding today");
    // Never for the finding the pass already counts, one it does not match, a pass not in force, or without a board.
    expect(d(f)).toEqual({ ok: false, refusal: "not_a_pass_match" });
    expect(d(high({ finding_id: "f/3QQQn5Xk13", fingerprint: "d".repeat(64), facts: { users: 9 } }))).toEqual({
      ok: false,
      refusal: "not_a_pass_match",
    });
    // This test's subject changed: a pass.extend has its own refusals, so it is never told to renew or end.
    expect(d(fresh, 999)).toEqual({ ok: false, refusal: "pass_not_in_force" });
    expect(
      draftPassExtend(
        s,
        { seq: x.seq, body_c14n: null, finding: fresh, ahash: AHASH, basis: b, note: "n", actor: K1 },
        t.now(),
      ),
    ).toEqual({ ok: false, refusal: "pass_unread" });
    expect(EXCEPTION_REFUSAL_WORDS.pass_not_in_force).not.toMatch(/\b(renew|end)\b/);
    expect(EXCEPTION_REFUSAL_WORDS.pass_unread).not.toMatch(/\b(renew|end)\b/);
    expect(d(fresh, x.seq, null)).toEqual({ ok: false, refusal: "basis_unavailable" });
    s = land(t, out);
    expect(s.exceptions[0]?.ceiling).toBe(2);
    expect(s.exceptions[0]?.quiets).toEqual([f.finding_id.slice(2), "2QQQn5Xk13"]);
    expect(s.pass_extensions.map((e) => [e.target_seq, e.finding.id])).toEqual([[x.seq, "2QQQn5Xk13"]]);
  });

  it("uses the effective key floor for the warrant wait when a second keeper sits below it", () => {
    const t = setup();
    const base = run(t.L);
    const k1 = base.roster.keepers[0];
    const c1 = k1?.credentials[0];
    if (k1 === undefined || c1 === undefined) throw new Error("no founder");
    const k2Key = newKey("keeper-two", true);
    const raised: FoldState = {
      ...base,
      policy: { ...base.policy, "assurance.key_floor.authority": "device_bound" },
      roster: {
        ...base.roster,
        keepers: [
          k1,
          {
            ...k1,
            keeper_id: "keeper-two",
            email_hmac: "c".repeat(64),
            display: "BC",
            credentials: [
              {
                ...c1,
                credential_id: k2Key.credential_id,
                spki: k2Key.spki,
                key_class: "synced",
                backup_eligible: true,
                backed_up: true,
              },
            ],
            confirmed_seq: 1,
          },
        ],
      },
    };
    const critical = high({ severity: { floor: "critical", ceiling: "critical", assigned: "critical", reasons: [] } });
    const out = draftSuppress(
      raised,
      { finding: critical, ahash: AHASH, basis: basis([critical]), days: 7, note: "Known break-glass", actor: K1 },
      t.now(),
    );
    if (!out.ok) throw new Error(out.refusal);
    expect(out.exception.words).toContain("Waits 1 hour");
    expect(out.exception.words).not.toContain("Needs 2 approvers");
    expect(out.exception.words).not.toContain("Waits 12 hours");
  });
});

describe("multi-select bulk exception renewal", () => {
  it("selects 3 expiring passes, drafts all 3 renewals in order with identical binding hashes & new expiry, and refuses non-renewable or never-quiet rules", async () => {
    const t = setup();
    const fp1 = "1".repeat(64);
    const fp2 = "2".repeat(64);
    const fp3 = "3".repeat(64);
    const fp4 = "4".repeat(64);
    const f1 = high({ finding_id: findingIdFor(fp1), fingerprint: fp1, rule_id: "V-013a", facts: { hop: 2 } });
    const f2 = high({ finding_id: findingIdFor(fp2), fingerprint: fp2, rule_id: "V-006", facts: { acl: "public" } });
    const f3 = high({ finding_id: findingIdFor(fp3), fingerprint: fp3, rule_id: "V-010", facts: { policy: "admin" } });
    const fFar = high({ finding_id: findingIdFor(fp4), fingerprint: fp4, rule_id: "V-011", facts: { port: 22 } });
    const b = basis([f1, f2, f3, fFar]);

    // Land 3 expiring exceptions (expiring in 10 days -> within RENEW_AHEAD_MS of 14 days) and 1 far exception (25 days).
    let s = land(
      t,
      draftSuppress(run(t.L), { finding: f1, ahash: AHASH, basis: b, days: 10, note: "Pass 1", actor: K1 }, t.now()),
    );
    s = land(
      t,
      draftSuppress(s, { finding: f2, ahash: AHASH, basis: b, days: 10, note: "Pass 2", actor: K1 }, t.now()),
    );
    s = land(t, draftAcceptClass(s, { finding: f3, basis: b, days: 10, note: "Pass 3 class", actor: K1 }, t.now()));
    s = land(
      t,
      draftSuppress(s, { finding: fFar, ahash: AHASH, basis: b, days: 25, note: "Not due yet", actor: K1 }, t.now()),
    );

    const [x1, x2, x3, xFar] = s.exceptions;
    if (!x1 || !x2 || !x3 || !xFar) throw new Error("expected 4 live exceptions");
    const now = t.now();
    expect(renewableExceptionsOn(s, now).map((x) => x.seq)).toEqual([x1.seq, x2.seq, x3.seq]);

    // Renew all 3 expiring passes in one workflow: previews all 3, drafts ONLY item 1 against the real head.
    const batch = draftRenewBatch(
      s,
      { seqs: [x1.seq, x2.seq, x3.seq], basis: b, days: 30, note: "Quarterly exception review", actor: K1 },
      now,
    );
    expect(batch.ok).toBe(true);
    if (!batch.ok) return;
    expect(batch.plan).toHaveLength(3);
    expect(batch.plan.map((item) => item.seq)).toEqual([x1.seq, x2.seq, x3.seq]);
    expect(batch.first.seq).toBe(x1.seq);
    expect(batch.remainingSeqs).toEqual([x2.seq, x3.seq]);

    // Land each drafted body VERBATIM (no re-linking helper): step 1 from draftRenewBatch, then steps 2 and 3
    // drafted one by one after the previous record has landed on the ledger.
    const storeVerbatim = (
      t.L as unknown as {
        store(
          body: Record<string, Json>,
          o: { key: unknown; lm: number },
        ): { body_sha256: string; seq: number; hash: string };
      }
    ).store.bind(t.L);
    const placedShas: string[] = [];
    const landVerbatim = (draftText: string) => {
      const bodyObj = JSON.parse(draftText) as Record<string, Json>;
      const placed = storeVerbatim(bodyObj, { key: t.a, lm: Date.parse(bodyObj.created as string) + 30_000 });
      placedShas.push(placed.body_sha256);
      t.L.wait(60_000);
      return { placed, state: run(t.L) };
    };

    const body1 = JSON.parse(batch.first.exception.draft.text) as Record<string, Json>;
    expect(body1.target).toEqual(x1.target);
    expect(Date.parse(body1.expires as string)).toBeGreaterThan(x1.expires_ms);
    expect(body1.link).toEqual({ prev: s.head });
    let stepState = landVerbatim(batch.first.exception.draft.text).state;

    let remaining: readonly number[] = batch.remainingSeqs;
    for (const expectedOrig of [x2, x3]) {
      const step = draftNextRenewStep(
        stepState,
        { remainingSeqs: remaining, basis: b, days: 30, note: "Quarterly exception review", actor: K1 },
        t.now(),
      );
      expect(step.ok).toBe(true);
      if (!step.ok || step.next === null) throw new Error("expected next renewal step");
      expect(step.next.seq).toBe(expectedOrig.seq);
      const bodyObj = JSON.parse(step.next.exception.draft.text) as Record<string, Json>;
      if (expectedOrig.target !== undefined) expect(bodyObj.target).toEqual(expectedOrig.target);
      if (expectedOrig.accept !== undefined) expect(bodyObj.class).toEqual(expectedOrig.accept);
      expect(Date.parse(bodyObj.expires as string)).toBeGreaterThan(expectedOrig.expires_ms);
      expect(bodyObj.link).toEqual({ prev: stepState.head });
      stepState = landVerbatim(step.next.exception.draft.text).state;
      remaining = step.remainingSeqs;
    }
    expect(remaining).toEqual([]);
    t.L.wait(13 * 3600_000);
    s = run(t.L);
    for (const sha of placedShas) {
      expect(s.refused.find((r) => r.body_sha256 === sha)?.reason).toBeUndefined();
      expect(s.decisions.find((d) => d.body_sha256 === sha)?.status).toBe("applied");
    }

    // Refuses empty selection, duplicate selection, non-renewable (>14 days left), missing, already renewed, and never-quiet rule.
    expect(draftRenewBatch(s, { seqs: [], basis: b, days: 30, note: "n", actor: K1 }, now)).toEqual({
      ok: false,
      refusal: "none_selected",
    });
    expect(draftRenewBatch(s, { seqs: [x1.seq, x1.seq], basis: b, days: 30, note: "n", actor: K1 }, now)).toEqual({
      ok: false,
      refusal: "duplicate_selected",
      failedSeq: x1.seq,
    });
    expect(draftRenewBatch(s, { seqs: [x1.seq], basis: b, days: 30, note: "n", actor: K1 }, now)).toEqual({
      ok: false,
      refusal: "already_renewed",
      failedSeq: x1.seq,
    });
    const unrenewedState: FoldState = { ...s, exceptions: [x1, x2, x3, xFar] };
    expect(
      draftRenewBatch(unrenewedState, { seqs: [x1.seq, xFar.seq], basis: b, days: 30, note: "n", actor: K1 }, now),
    ).toEqual({
      ok: false,
      refusal: "not_renew_due",
      failedSeq: xFar.seq,
    });
    expect(draftRenewBatch(unrenewedState, { seqs: [999], basis: b, days: 30, note: "n", actor: K1 }, now)).toEqual({
      ok: false,
      refusal: "not_in_force",
      failedSeq: 999,
    });

    // Synthetic never-quiet rule in fold state is refused closed.
    const neverQuietRule = NEVER_QUIET.rules[0] ?? "V-025";
    if (!x1.target) throw new Error("expected target on x1");
    const neverQuietState: FoldState = {
      ...unrenewedState,
      exceptions: [
        ...unrenewedState.exceptions,
        { ...x1, seq: 888, target: { ...x1.target, rule_id: neverQuietRule } },
      ],
    };
    expect(
      draftRenewBatch(neverQuietState, { seqs: [x1.seq, 888], basis: b, days: 30, note: "n", actor: K1 }, now),
    ).toEqual({
      ok: false,
      refusal: "never_quiet",
      failedSeq: 888,
    });

    // End-to-end HTTP form on GET /findings?state=suppressed -> POST /authority/exceptions/renew-selected.
    const h = await consoleHarness([f1, f2, f3, fFar]);
    h.clock.now = now;
    const preFold = run(t.L);
    // Reset fold state to the 3 expiring + 1 far passes before landing renewals.
    const foldForRoute: FoldState = { ...preFold, exceptions: [x1, x2, x3, xFar] };
    h.deps.authority = {
      fold: () => Promise.resolve(foldForRoute),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
      body: bodiesOf(t.L),
    };
    const board = sweepDashboardInput(DashboardInput.parse(dashboardInput()));
    const seed = board.findings[0];
    if (!seed) throw new Error("missing board finding");
    const suppressed = {
      ...seed,
      rule_id: f1.rule_id,
      state: "SUPPRESSED" as const,
      suppression: { id: `K-${x1.seq}`, expires: new Date(x1.expires_ms).toISOString(), owner: K1 },
    };
    const filtered = renderFindings(
      { ...board, findings: [suppressed] },
      new URLSearchParams(`state=suppressed&rule=${f1.rule_id}`),
      null,
      null,
      now.getTime(),
      undefined,
      false,
      undefined,
      undefined,
      undefined,
      { renewable: [x1, x2, x3], intent: "review", renewedCount: 5 },
    ).body;
    expect(filtered).toContain(`name="renew_seq" value="${x1.seq}"`);
    expect(filtered).not.toContain(`name="renew_seq" value="${x2.seq}"`);
    expect(filtered).not.toContain(`name="renew_seq" value="${x3.seq}"`);
    expect(filtered).not.toContain("data-renew-continue");
    const narrow = await h.get(ALICE, "/findings?state=suppressed&rule=V-001");
    expect(narrow.body).not.toContain("data-bulk-renew");
    const findingsPage = await h.get(ALICE, "/findings?state=suppressed");
    expect(findingsPage.status).toBe(200);
    expect(findingsPage.body).toContain("data-bulk-renew");
    expect(findingsPage.body).toContain('action="/authority/exceptions/renew-selected"');
    expect(findingsPage.body).toContain(`name="renew_seq" value="${x1.seq}"`);
    expect(findingsPage.body).toContain(`name="renew_seq" value="${x2.seq}"`);
    expect(findingsPage.body).toContain(`name="renew_seq" value="${x3.seq}"`);
    expect(findingsPage.body).not.toContain(`name="renew_seq" value="${xFar.seq}"`);

    const bulkSection = findingsPage.body.split("data-bulk-renew")[1]?.split("</section>")[0] ?? "";
    const intentVal = /name="intent" value="([^"]+)"/.exec(bulkSection)?.[1] ?? "";
    expect(intentVal).toBeTruthy();

    const res = await h.post(ALICE, "/authority/exceptions/renew-selected", {
      intent: intentVal,
      renew_seq: [String(x1.seq), String(x2.seq), String(x3.seq)],
      note: "Quarterly bulk renewal",
      days: "30",
    });
    expect(res.status).toBe(200);
    expect(res.body).toContain("data-renew-queue");
    expect(res.body).toContain(`data-renew-item="${x1.seq}"`);
    expect(res.body).toContain(`data-renew-item="${x2.seq}"`);
    expect(res.body).toContain(`data-renew-item="${x3.seq}"`);
    expect(res.body).toContain("3 passkey confirmations");
    expect(res.body).not.toMatch(/all[- ]or[- ]none/i);
    // ONLY item 1 is drafted up front and carries a signer link; items 2 and 3 are queued until the previous lands.
    const signerLinks = [...res.body.matchAll(/href="(https:\/\/[^"]+\/warrant#[^"]+)"/g)].map((m) => m[1] ?? "");
    expect(signerLinks).toHaveLength(1);
    const handed = JSON.parse(
      Buffer.from((signerLinks[0] ?? "").split("#")[1] ?? "", "base64url").toString("utf8"),
    ) as {
      body: string;
      return: string;
      door?: string;
    };
    expect(JSON.parse(handed.body).kind).toBe("suppress");
    expect(handed.return).toBe("/authority/suppress/decide");
    expect(handed.door).toMatch(/^[A-Za-z0-9_-]{40,800}$/);
  });
});

// The finding page's forms are judged by the newest finished scan too: a scan with limits will do, and without one the
// form comes back as it was filled in.
describe("an exception, judged by the newest finished scan", () => {
  const SHOWN: Finding = { ...HIGH, facts: { check: "imds_v1", weak_count: 5 } };
  const PAGE = `/f/${SHOWN.finding_id.slice(2)}`;

  async function withScan(state: DashboardInput["run"]["state"]) {
    const t = setup();
    const h = await consoleHarness(undefined, { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
    h.clock.now = t.now();
    const empty = emptyDashboardInput();
    const ends = (as: DashboardInput["run"]["state"]) =>
      seedBoard(
        h.state,
        [SHOWN],
        {
          run: { ...empty.run, run_id: RUN_ID, started: new Date(t.L.t - 20 * 60_000).toISOString(), state: as },
          coverage: {
            ...empty.coverage,
            receipts: ["OK", "OK", "FAILED"].map((status) => ({
              collector: "s3",
              account: DASH_ACCT_A,
              region: "us-east-1",
              status,
              ...(status === "OK" ? {} : { reason: "Throttled" }),
            })),
          },
        },
        h.bucket,
      );
    await ends(state);
    h.deps.authority = {
      fold: () => Promise.resolve(run(t.L)),
      invoke: () => Promise.reject(new Error("nothing is signed here")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    h.deps.kube = {
      cronJob: () => Promise.resolve({ schedule: "*/5 * * * *", suspend: false, lastScheduleTime: null }),
      activeJobs: () => Promise.resolve([]),
    };
    return { t, h, ends };
  }
  const typed = { note: "Shared by the 'docs' team <public>", days: "12" };

  it.each(["PARTIAL", "DEGRADED"] as const)(
    "reaches the review with a %s scan, which says what was not read",
    async (state) => {
      const { h } = await withScan(state);
      for (const kind of ["suppress", "accept_class"] as const) {
        const form = fillDraftForm((await h.get(ALICE, PAGE)).body, kind, typed);
        const res = await h.post(ALICE, `/authority/${kind}/draft`, form);
        expect(res.status, res.body).toBe(200);
        expect(res.body).toMatch(
          /Based on the scan of \d+ \w+(?: \d{4})?, \d\d:\d\d UTC\. It finished 2 of 3 reads\. Findings from the missing read are not counted here\./,
        );
      }
    },
  );

  it.each(["FAILED", "FAILED_POST"] as const)("asks for a scan after %s and keeps everything typed", async (state) => {
    const { t, h, ends } = await withScan(state);
    for (const [kind, heading] of [
      ["suppress", FINDING_EXCEPTION_WORDS.one],
      ["accept_class", FINDING_EXCEPTION_WORDS.all],
    ] as const) {
      const sent = fillDraftForm((await h.get(ALICE, PAGE)).body, kind, typed);
      const res = await h.post(ALICE, `/authority/${kind}/draft`, sent);
      expect(res.status, kind).toBe(422);
      expect(res.body).toContain(
        `Not saved.</strong> ${EXCEPTION_REFUSAL_WORDS.basis_unavailable} The next one starts`,
      );
      expect(res.body).toContain(`<h1>${heading}</h1>`);
      expect(res.body).toContain(`<a href="${PAGE}">Back to the finding</a>`);
      expect({ ...fillDraftForm(res.body, kind, {}), intent: "" }).toEqual({ ...sent, intent: "" });
      expect(fillPostForm(res.body, "/runs/request", {}, "Start a scan now").note).toContain(heading);

      // Forty minutes later a scan has finished. The form that came back is good as it stands: reviewed, signed, counted.
      const back = fillDraftForm(res.body, kind, {});
      await ends("PARTIAL");
      t.L.wait(40 * 60_000);
      const signed = await checkDraft({ L: t.L, a: t.a, h }, kind, back);
      expect(signed.note).toBe(typed.note);
      await ends(state);
      h.clock.now = t.now();
    }
  });

  it("keeps a renewal's words too, and needs no scan to end an exception", async () => {
    const { t, h } = await withScan("FAILED");
    const landed = land(
      t,
      draftSuppress(
        run(t.L),
        { finding: SHOWN, ahash: AHASH, basis: basis([SHOWN]), days: 7, note: "First", actor: K1 },
        t.now(),
      ),
    );
    const seq = String(landed.exceptions[0]?.seq);
    h.clock.now = t.now();
    const renewal = { renew: seq, ...typed };
    const res = await h.post(ALICE, "/authority/suppress/draft", renewal, AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain(`<h1>${EXCEPTIONS_SECTION.renew}</h1>`);
    expect(fillDraftForm(res.body, "suppress", {})).toMatchObject(renewal);
    const end = await h.post(ALICE, "/authority/revoke/draft", { end: seq, note: "Fixed." }, AUTHORITY_DRAFT_FORM);
    expect(end.body).not.toContain(EXCEPTION_REFUSAL_WORDS.basis_unavailable);
  });
});
