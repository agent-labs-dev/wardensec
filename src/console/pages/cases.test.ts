import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { fold } from "../../authority/kernel/fold.js";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { stateKeys } from "../../model/manifest.js";
import type { RunProfile } from "../../model/profile.js";
import { ulid } from "../../model/ulid.js";
import { escHtml } from "../../render/escape.js";
import { baselineFinding } from "../../rules/__fixtures__/finding-admission.js";
import { archiveEvidence, fullRows, projectedEvidence, restoreEvidence } from "../../run/case-review.js";
import { keptView, withCasesOf } from "../../run/live-snapshot.js";
import { CASE_DRAFT_CASES, TEACH_DRAFT_KIND } from "../../signer/__fixtures__/draft-form-cases.js";
import { checkDraft, fillDraftForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { assertion, keeperId, Ledger, newKey, RP_ID } from "../../testing/authority-ledger.js";
import { indexEntryOf, seedCaseIndex } from "../__fixtures__/case-index.js";
import { DemoScenario, type ScenarioName } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, tail, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { liveSourceOf } from "../live-source.js";
import { evidenceReview } from "../model/case-review.js";
import { type Case, type LiveSnapshot, readSnapshot, sentenceText } from "../model/cases.js";
import { leftForYou } from "../now.js";
import { CASE_DECIDE_REFUSAL_WORDS, CASE_DECIDE_WORDS } from "../words/case-decide.js";
import { attackViolations, dumpViolations } from "../words/plain.js";
import { evidenceAnchor } from "./case.js";
import { caseContained, containedOfWords } from "./case-words.js";
import { casesBody } from "./cases.js";

// the Cases list. Each row carries who in counts beside the status, severity, headline, reach and
// response; a contained case says how many things are left for you until it is closed.

async function snap(name: ScenarioName = "attack"): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario(name, { wall: () => wall });
  wall = sc.clock.start + 200_000;
  return structuredClone(await sc.snapshot());
}

const text = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

/** The attack signed at 60 s and contained by 100 s. */
async function containedSnap(): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + 60_000;
  const snap = await sc.snapshot();
  const plan = snap.plans[0];
  if (plan === undefined) throw new Error("no plan");
  const r = await sc.executePlan(plan.plan_id, {
    plan_id: plan.plan_id,
    plan_sha256: plan.plan_sha256,
    signed_at: snap.at,
    keeper: "Alice",
    assertion: {
      credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
      authenticator_data: "A".repeat(64),
      client_data_json: "A".repeat(64),
      signature: "A".repeat(64),
    },
  });
  if (!r.ok) throw new Error("the plan was not signed");
  wall = sc.clock.start + 100_000;
  return structuredClone(await sc.snapshot());
}

describe("the Cases list rows", () => {
  it("say who in counts, and what Contained's total counts in the words Now and the case page use", async () => {
    const s = await snap();
    const row = text(casesBody(s));
    expect(row).toMatch(/Who 1 starting point, \d+ it made, /);
    const c = s.cases.find((x) => x.status === "active_attack") as Case;
    const k = caseContained(c, []);
    expect(row).toContain(`Contained ${k.held} of ${k.total}: ${containedOfWords(k)}`);
  });

  it("say a contained case is contained with what is left for you, the count Now and the case give, until it is closed", async () => {
    const s = await containedSnap();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    expect(c.status).toBe("contained");
    const n = leftForYou(s, [c]);
    expect(n).toBeGreaterThan(0);
    const said = `${n} ${n === 1 ? "thing" : "things"} left for you`;
    const b = text(casesBody(s));
    expect(b).toContain(`Contained, ${said}`);
    // The same number the case's own headline gives.
    expect(sentenceText(c.headline)).toContain(said);
    expect(b).not.toContain("to rotate");
    // A contained case is never tagged as still spreading.
    expect(sentenceText(c.severity.because)).toMatch(/^Leaked key contained; it could reach /);
    expect(b).not.toContain("spreading");
    c.status = "closed";
    expect(/<span class="case-status">([^<]*)<\/span>/.exec(casesBody(s))?.[1]).toBe("Closed");
  });

  it("keeps a week-old case in the weekly count and older tasks under Earlier contained", async () => {
    const s = await containedSnap();
    const c = s.cases[0];
    if (!c) throw new Error("missing contained case");
    const week = Date.parse(c.updated_at) + 7 * 86_400_000;
    const at = (time: number) => casesBody({ ...s, at: new Date(time).toISOString(), cases: [c] });
    expect(at(week)).toContain("1 contained this week");
    expect(at(week)).not.toContain("Earlier contained");
    const older = at(week + 1);
    expect(older).toContain("0 contained this week");
    expect(older).not.toContain("No case opened yet");
    const group = older.split("Earlier contained")[1]?.split("</section>")[0] ?? "";
    expect(group).toContain(`href="/c/${c.case_id}"`);
    expect(group).toMatch(/Contained, [1-9]\d* things? left for you/);
  });

  it("reserves the first-case message for an empty record, including advisory cases", async () => {
    const s = await snap();
    const c = s.cases[0];
    if (!c) throw new Error("missing case");
    expect(casesBody({ ...s, cases: [], advisory_cases: [] })).toContain("No case opened yet");
    const body = casesBody({ ...s, cases: [], advisory_cases: [{ ...c, origin: "model-found" }] });
    expect(body).toContain("Model-found cases");
    expect(body).not.toContain("No case opened yet");
  });

  it("read with no raw dump and no nested disclosure, through the real route", async () => {
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const h = await consoleHarness();
    h.deps.live = sc;
    const res = await h.get(ALICE, "/cases");
    expect(res.status).toBe(200);
    expect(dumpViolations(res.body)).toEqual([]);
  });
});

// the case page's Close and Downgrade: a keeper decides a case by signature, bound to the exact case and the state the
// page showed. The body's case hash and its time are the last run's case index's, never the form's.
describe("the case page's Close and Downgrade", () => {
  const SHA = "c".repeat(64);
  const K1 = keeperId(1);

  async function setup(status: Case["status"] = "active_attack", profile: RunProfile = "full", bindPasskey = false) {
    let wall = Date.parse("2026-10-05T10:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const s = structuredClone(await sc.snapshot());
    s.version = `${RUN_ID}.code`;
    const c = s.cases[0] as Case;
    c.status = status;
    c.evidence_review = evidenceReview(c.evidence);
    const L = new Ledger();
    const key = newKey(K1);
    L.genesis([key]);
    const h = await consoleHarness(
      undefined,
      bindPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {},
    );
    h.clock.now = new Date(L.t);
    const invoke = vi.fn(async () => ({ status: 200, outcome: "landed", seq: 1, record_hash: SHA }));
    h.deps.live = liveSourceOf(h.state);
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke,
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    await seedCaseIndex(h.state.withProfile(profile), [indexEntryOf(c, SHA)], RUN_ID, s.at);
    await h.state.putLiveSnapshotBytes(Buffer.from(JSON.stringify(s)));
    return { L, h, c, s, key, invoke };
  }

  /** The POST form on the page whose action is `action`, as a browser would submit it with `fill` chosen. */
  function formOf(html: string, action: string, fill: Record<string, string>): Record<string, string> | null {
    for (const m of html.matchAll(/<form method="post" action="([^"]+)">([\s\S]*?)<\/form>/g)) {
      if (m[1] !== action) continue;
      const fields: Record<string, string> = {};
      for (const i of (m[2] ?? "").matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
        fields[i[1] ?? ""] = (i[2] ?? "").replace(/&amp;/g, "&");
      }
      return { ...fields, ...fill };
    }
    return null;
  }

  function linkOf(html: string): { body: string; intent: string; return: string; door?: string } {
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
    if (m === null) throw new Error("no signer link");
    return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
  }

  function linkBody(html: string): Record<string, unknown> {
    return JSON.parse(linkOf(html).body);
  }

  const CLOSE_DRAFT = "/authority/case.close/draft";
  const note = { reason: "resolved", note: "Rotated and gone." };
  const EVENT_ID = "f360e6ec-093b-469b-806a-c4f934dddf24";

  async function openClose(t: Awaited<ReturnType<typeof setup>>) {
    const res = await t.h.get(ALICE, `/c/${t.c.case_id}`);
    const form = formOf(res.body, CLOSE_DRAFT, note);
    if (form === null) throw new Error("no Close form");
    return form;
  }

  function postSigned(t: Awaited<ReturnType<typeof setup>>, link: ReturnType<typeof linkOf>) {
    const record = canon({ v: 2, body_c14n: link.body, sig: assertion(t.key, link.body) });
    return t.h.post(ALICE, link.return, {
      record,
      intent: link.intent,
      ...(link.door === undefined ? {} : { door: link.door }),
    });
  }

  type TestCase = Awaited<ReturnType<typeof setup>>;

  async function writeView(t: TestCase, view: LiveSnapshot) {
    const checked = readSnapshot(view);
    if (!checked.ok) throw new Error(`invalid fixture snapshot at ${checked.path}`);
    await t.h.state.putLiveSnapshotBytes(Buffer.from(JSON.stringify(view)));
  }

  async function publish(t: TestCase, next: Case, sha: string, profile: RunProfile = "log", advance = 60_000) {
    const at = new Date(Date.parse(t.s.at) + advance).toISOString();
    const run = ulid(Date.parse(at));
    await seedCaseIndex(t.h.state.withProfile(profile), [indexEntryOf(next, sha)], run, at);
    const view = { ...t.s, at, version: `${run}.code`, cases: [next] };
    await writeView(t, profile === "full" ? view : withCasesOf(t.s, view));
  }

  async function draftAndSignRefuse(
    t: TestCase,
    form: Record<string, string>,
    link: ReturnType<typeof linkOf>,
    words: string,
  ) {
    const draft = await t.h.post(ALICE, CLOSE_DRAFT, form);
    expect(draft.status).toBe(422);
    expect(/<h1>Not drafted<\/h1><p>(.*?)<\/p>/.exec(draft.body)?.[1]).toBe(escHtml(words));
    expect(draft.body).not.toContain("sign.wardensec.example.com");
    const signed = await postSigned(t, link);
    expect(signed.status).toBe(422);
    expect(/<h1>Not recorded<\/h1><p>(.*?)<\/p>/.exec(signed.body)?.[1]).toBe(escHtml(words));
    expect(t.invoke).not.toHaveBeenCalled();
    return draft;
  }

  function withNewEvidence(c: Case, at: string) {
    const record = c.evidence.find((e) => e.source === "cloudtrail");
    if (record === undefined) throw new Error("no evidence");
    return {
      ...c,
      ...projectedEvidence(
        [
          ...c.evidence,
          {
            ...record,
            id: `ev/t-${EVENT_ID}`,
            event_id: EVENT_ID,
            name: "DescribeAvailabilityZones",
            at,
            says: [`CloudTrail recorded DescribeAvailabilityZones in account ${record.account}, ${record.region}.`],
            fields: [],
          },
        ],
        true,
      ),
    };
  }

  it.each(CASE_DRAFT_CASES)("%s signs and folds the record posted from the current case", async (kind, reason) => {
    const t = await setup("active_attack", "full", true);
    const page = await t.h.get(ALICE, `/c/${t.c.case_id}`);
    expect(page.status).toBe(200);
    const body = await checkDraft(
      { ...t, a: t.key },
      kind,
      fillDraftForm(page.body, kind, { reason, note: "Review the case." }),
    );
    expect(body).toMatchObject({ kind, case_id: t.c.case_id, reason });
  });

  it("signs and folds Teach this value from the baseline finding", async () => {
    const f = baselineFinding("iam:read", undefined, "audit");
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const h = await consoleHarness([f], { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: async () => fold(L.input(), L.now()),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
    };
    const page = await h.get(ALICE, `/f/${tail(f)}`);
    expect(page.status).toBe(200);
    const kind = TEACH_DRAFT_KIND;
    const values = fillDraftForm(page.body, kind, { note: "This API family is expected." });
    expect(await checkDraft({ L, a, h }, kind, values)).toMatchObject({
      kind,
      dimension: "api_family",
      value: f.facts.value,
      cites: [f.finding_id],
    });
  });

  it("offers an approver Close and Downgrade on an attack in progress, each drafting its decision bound to what was seen", async () => {
    const { h, c } = await setup();
    const page = await h.get(ALICE, `/c/${c.case_id}`);
    expect(page.status).toBe(200);
    expect(page.body).toContain(escHtml(CASE_DECIDE_WORDS.close));
    expect(page.body).toContain(escHtml(CASE_DECIDE_WORDS.downgrade));
    const close = formOf(page.body, "/authority/case.close/draft", { reason: "resolved", note: "Rotated and gone." });
    expect(close).not.toBeNull();
    const review = await h.post(ALICE, "/authority/case.close/draft", close as Record<string, string>);
    expect(review.status, review.body.slice(-400)).toBe(200);
    expect(linkBody(review.body)).toMatchObject({
      kind: "case.close",
      case_id: c.case_id,
      case_sha256: SHA,
      through: new Date(Math.ceil(Date.parse(c.updated_at) / 1000) * 1000).toISOString().replace(".000Z", "Z"),
      reason: "resolved",
    });
    const down = formOf(page.body, "/authority/case.downgrade/draft", { reason: "authorised", note: "A drill." });
    const lowered = await h.post(ALICE, "/authority/case.downgrade/draft", down as Record<string, string>);
    expect(lowered.status).toBe(200);
    expect(linkBody(lowered.body)).toMatchObject({ kind: "case.downgrade", case_id: c.case_id, reason: "authorised" });
  });

  it("offers only Close on a suspected case, nothing on a closed one, and nothing to a viewer", async () => {
    const suspected = await setup("suspected");
    const page = await suspected.h.get(ALICE, `/c/${suspected.c.case_id}`);
    expect(formOf(page.body, "/authority/case.close/draft", {})).not.toBeNull();
    expect(formOf(page.body, "/authority/case.downgrade/draft", {})).toBeNull();
    // the decision words carry no attack word, so they read true on a case of any status.
    const decide = /<section class="card" id="decide">[\s\S]*?<\/section>/.exec(page.body)?.[0] ?? "";
    expect(decide).not.toBe("");
    expect(attackViolations(decide)).toEqual([]);
    const closed = await setup("closed");
    expect(
      formOf((await closed.h.get(ALICE, `/c/${closed.c.case_id}`)).body, "/authority/case.close/draft", {}),
    ).toBeNull();
    const viewer = await setup();
    expect(
      formOf((await viewer.h.get(VIEWER, `/c/${viewer.c.case_id}`)).body, "/authority/case.close/draft", {}),
    ).toBeNull();
  });

  it("refuses a stale case state, a case the run no longer has, a downgrade of a suspected case and a reason it does not offer", async () => {
    const t = await setup();
    const { h, c } = t;
    const base = await openClose(t);
    const post = (kind: string, over: Record<string, string>) =>
      h.post(ALICE, `/authority/${kind}/draft`, { ...base, case_seen: c.updated_at, ...over }, AUTHORITY_DRAFT_FORM);
    const refused = (res: { status: number; body: string }, words: string) => {
      expect(res.status).toBe(422);
      expect(res.body).toContain(escHtml(words));
      expect(res.body).not.toContain("sign.wardensec.example.com");
    };
    refused(await post("case.close", { case_seen: "2026-10-19T13:00:00.000Z" }), CASE_DECIDE_REFUSAL_WORDS.case_stale);
    refused(await post("case.close", { case_status: "suspected" }), CASE_DECIDE_REFUSAL_WORDS.case_stale);
    refused(await post("case.close", { case_id: "d".repeat(64) }), CASE_DECIDE_REFUSAL_WORDS.case_gone);
    refused(await post("case.close", { reason: "unconfirmed" }), CASE_DECIDE_REFUSAL_WORDS.bad_form);
    const later = await setup("suspected");
    const down = await later.h.post(
      ALICE,
      "/authority/case.downgrade/draft",
      {
        ...(await openClose(later)),
        reason: "authorised",
      },
      AUTHORITY_DRAFT_FORM,
    );
    refused(down, CASE_DECIDE_REFUSAL_WORDS.case_not_open);
  });
  it("refuses an intervening scan at draft and shows the added evidence before a fresh signature", async () => {
    const t = await setup();
    const form = await openClose(t);
    const updated_at = new Date(Date.parse(t.c.updated_at) + 1234).toISOString();
    await publish(t, { ...withNewEvidence(t.c, updated_at), updated_at }, "d".repeat(64));
    const refused = await t.h.post(ALICE, CLOSE_DRAFT, form);
    expect(refused.status).toBe(422);
    expect(refused.body).toContain("Evidence changes since you opened the case");
    expect(refused.body).toContain("CloudTrail recorded DescribeAvailabilityZones");
    expect(refused.body).toContain(`href="/c/${t.c.case_id}#ev-t-${EVENT_ID}"`);
    expect(refused.body).not.toContain("sign.wardensec.example.com");

    const review = await t.h.post(ALICE, CLOSE_DRAFT, await openClose(t));
    expect(review.status).toBe(200);
    const link = linkOf(review.body);
    expect(review.body).toContain(escHtml(CASE_DECIDE_WORDS.help));
    expect(link).toMatchObject({ context: CASE_DECIDE_WORDS.help });
    const through = new Date(Math.ceil(Date.parse(updated_at) / 1000) * 1000).toISOString().replace(".000Z", "Z");
    expect(review.body).toContain(escHtml(`${sentenceText(t.c.headline)} (${t.c.case_id})`));
    expect(review.body).toContain(`<th scope="row">Evidence cutoff</th><td>${through}</td>`);
    expect(review.body).toContain("CloudTrail recorded DescribeAvailabilityZones");
    expect(JSON.parse(link.body)).toMatchObject({ through, case_id: t.c.case_id, case_sha256: "d".repeat(64) });
    expect((await postSigned(t, link)).status).toBe(200);
    expect(t.invoke).toHaveBeenCalledExactlyOnceWith({ op: "submit", record: expect.any(String) });
  });

  it("refuses a case that closed after its form opened", async () => {
    const t = await setup();
    const form = await openClose(t);
    await publish(t, { ...t.c, status: "closed" }, "d".repeat(64));
    const refused = await t.h.post(ALICE, CLOSE_DRAFT, form);
    expect(refused.status).toBe(422);
    expect(refused.body).toContain("This case has already closed.");
    expect(refused.body).toContain(`href="/c/${t.c.case_id}"`);
    expect(refused.body).not.toContain("sign.wardensec.example.com");
  });

  it.each([
    { scan: "advances the signed cutoff", advance: 1234, sha: "d".repeat(64) },
    { scan: "keeps the signed cutoff and hash", advance: 0, sha: SHA },
  ])("refuses at sign when a scan adds evidence and $scan", async ({ advance, sha }) => {
    const t = await setup();
    const review = await t.h.post(ALICE, CLOSE_DRAFT, await openClose(t));
    const link = linkOf(review.body);
    const updated_at = new Date(Date.parse(t.c.updated_at) + advance).toISOString();
    await publish(t, { ...withNewEvidence(t.c, updated_at), updated_at }, sha);
    const refused = await postSigned(t, link);
    expect(refused.status).toBe(422);
    expect(refused.body).toContain("The case has changed. Review the current evidence and sign a new decision.");
    expect(refused.body).toContain(`href="/c/${t.c.case_id}#evidence"`);
    expect(t.invoke).not.toHaveBeenCalled();
  });

  it("refuses at sign when the case closed after review", async () => {
    const t = await setup();
    const review = await t.h.post(ALICE, CLOSE_DRAFT, await openClose(t));
    await publish(t, { ...t.c, status: "closed" }, "d".repeat(64));
    const refused = await postSigned(t, linkOf(review.body));
    expect(refused.status).toBe(422);
    expect(refused.body).toContain("This case has already closed.");
    expect(t.invoke).not.toHaveBeenCalled();
  });
  it("holds both routes while a committed case index is ahead of its evidence page", async () => {
    const t = await setup();
    const form = await openClose(t);
    const link = linkOf((await t.h.post(ALICE, CLOSE_DRAFT, form)).body);
    const at = new Date(Date.parse(t.s.at) + 60_000).toISOString();
    await seedCaseIndex(t.h.state.withProfile("log"), [indexEntryOf(t.c, "d".repeat(64))], ulid(Date.parse(at)), at);

    await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_refreshing);
  });

  it.each(["full", "log"] as const)(
    "refuses a missing %s index object but accepts a profile that has never published",
    async (missing) => {
      const t = await setup("active_attack", missing === "full" ? "log" : "full");
      const form = await openClose(t);
      const review = await t.h.post(ALICE, CLOSE_DRAFT, form);
      expect(review.status).toBe(200);
      const link = linkOf(review.body);
      expect((await postSigned(t, link)).status).toBe(200);
      t.invoke.mockClear();

      const at = new Date(Date.parse(t.s.at) + 60_000).toISOString();
      const run = ulid(Date.parse(at));
      const store = t.h.state.withProfile(missing);
      await seedCaseIndex(store, [indexEntryOf(t.c, SHA)], run, at);
      expect(t.h.bucket.objects.delete(stateKeys.runCases(store.scope, run))).toBe(true);
      await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.cases_unread);
    },
  );

  it.each([
    { order: "hourly newer", advance: 60_000 },
    { order: "equal times", advance: 0 },
  ])("takes the hourly case when $order, even over a closed full entry", async ({ advance }) => {
    const t = await setup("closed");
    await publish(t, { ...t.c, status: "active_attack" }, "d".repeat(64), "log", advance);
    const review = await t.h.post(ALICE, CLOSE_DRAFT, await openClose(t));
    expect(review.status).toBe(200);
    expect(linkBody(review.body)).toMatchObject({ case_sha256: "d".repeat(64) });
    expect((await postSigned(t, linkOf(review.body))).status).toBe(200);
  });

  it("holds an older hourly stamp over a newer full case, then accepts the full publisher", async () => {
    const t = await setup();
    const form = await openClose(t);
    const link = linkOf((await t.h.post(ALICE, CLOSE_DRAFT, form)).body);
    await publish(t, { ...t.c, status: "closed" }, "d".repeat(64), "log", -60_000);
    await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_refreshing);
    await publish(t, t.c, SHA, "full");
    const review = await t.h.post(ALICE, CLOSE_DRAFT, await openClose(t));
    expect(review.status).toBe(200);
    expect(linkBody(review.body)).toMatchObject({ case_sha256: SHA });
  });

  it("holds a retained row when the latest hourly publisher omitted the case", async () => {
    const t = await setup();
    const form = await openClose(t);
    const link = linkOf((await t.h.post(ALICE, CLOSE_DRAFT, form)).body);
    const fullAt = new Date(Date.parse(t.s.at) + 60_000).toISOString();
    const logAt = new Date(Date.parse(t.s.at) + 120_000).toISOString();
    const log = ulid(Date.parse(logAt));
    await seedCaseIndex(t.h.state, [indexEntryOf(t.c, SHA)], ulid(Date.parse(fullAt)), fullAt);
    await seedCaseIndex(t.h.state.withProfile("log"), [], log, logAt);
    await writeView(t, withCasesOf(t.s, { ...t.s, at: logAt, version: `${log}.code`, cases: [] }));
    expect((await t.h.get(ALICE, `/c/${t.c.case_id}`)).body).toContain(CASE_DECIDE_REFUSAL_WORDS.case_refreshing);
    await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_refreshing);

    await seedCaseIndex(t.h.state, [], ulid(Date.parse(logAt)), logAt);
    await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_refreshing);
  });

  it("shows old and new safe fields and a removed row when the update time and hash stay the same", async () => {
    const t = await setup();
    const form = await openClose(t);
    const link = linkOf((await t.h.post(ALICE, CLOSE_DRAFT, form)).body);
    const [changed, removed, ...rest] = t.c.evidence;
    if (changed === undefined || removed === undefined) throw new Error("expected two evidence rows");
    const address = { field: "source_address", value: { estate: "192.0.2.42" } };
    const corrected = { ...changed, fields: [address] };
    await writeView(t, {
      ...t.s,
      version: `${RUN_ID}.agents`,
      cases: [
        {
          ...t.c,
          ...projectedEvidence([corrected, ...rest], true),
          timeline: t.c.timeline.flatMap((row) => {
            const cites = row.cites.filter((id) => id !== removed.id);
            return cites.length === 0 ? [] : [{ ...row, cites }];
          }),
        },
      ],
    });

    const draft = await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_stale);
    expect(draft.body).toContain("Changed evidence");
    expect(draft.body).toContain("Removed evidence");
    expect(draft.body).toContain("<dt>source_address</dt>");
    expect(draft.body).toContain("192.0.2.42");
    expect(draft.body).toContain(`href="/c/${t.c.case_id}#${evidenceAnchor(corrected.id)}"`);
    expect(draft.body).toContain(`href="#${evidenceAnchor(removed.id)}"`);
    const fresh = await t.h.post(ALICE, CLOSE_DRAFT, await openClose(t));
    expect(fresh.status).toBe(200);
    expect(fresh.body).toContain("192.0.2.42");
  });

  it("refuses the old draft and signature when a narrow scan adds evidence beyond the table", async () => {
    const t = await setup();
    const row = t.c.evidence[0];
    if (!row) throw new Error("missing source row");
    const fill = Array.from({ length: 1000 - t.c.evidence.length }, (_, i) => ({ ...row, id: `ev/t-fill-${i}` }));
    const was = { ...t.c, ...projectedEvidence([...t.c.evidence, ...fill], true) };
    await writeView(t, { ...t.s, cases: [was] });
    const form = await openClose(t);
    const link = linkOf((await t.h.post(ALICE, CLOSE_DRAFT, form)).body);
    const hidden = { ...row, id: "ev/e-audit-group", source: "k8s_audit" as const, name: "logs:GetQueryResults" };
    const next = keptView(was, { ...t.c, ...projectedEvidence([hidden], true) });
    expect(next.evidence).toEqual(was.evidence);
    expect(next.evidence_review?.count).toBe(1001);
    const all = fullRows(next);
    if (!all || !next.evidence_review) throw new Error("missing full evidence");
    const digest = next.evidence_review.digest;
    await archiveEvidence(t.h.state, all, digest);
    await writeView(t, { ...t.s, cases: [next] });
    await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_stale);
    const page = await t.h.get(ALICE, `/c/${t.c.case_id}`);
    const fresh = await t.h.post(ALICE, CLOSE_DRAFT, await openClose(t));
    expect(fresh.status).toBe(200);
    for (const html of [page.body, fresh.body]) {
      expect(html).toContain("1 more evidence row is not shown here");
      expect(html).toContain(`evidence/cases/${digest}/`);
    }
    const restored = await restoreEvidence(structuredClone(next), t.h.state);
    expect(fullRows(restored)).toContainEqual(hidden);
    expect(keptView(restored, next).evidence_review).toEqual(next.evidence_review);
    const unread = await restoreEvidence(structuredClone(next), {
      prefix: t.h.state.prefix,
      getBytes: async () => null,
    });
    expect(keptView(unread, next).evidence_review).toBeUndefined();
    await writeView(t, { ...t.s, cases: [unread] });
    const casePage = await t.h.get(ALICE, `/c/${t.c.case_id}`);
    expect(formOf(casePage.body, CLOSE_DRAFT, {})).toBeNull();
    expect(casePage.body).toContain('href="/runs">Check the full scan and its unread sources</a>');
    expect((await t.h.get(ALICE, "/runs")).status).toBe(200);
    await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_evidence_unread);
  });

  it("refuses a field-only change within the same run", async () => {
    const t = await setup();
    const form = await openClose(t);
    const link = linkOf((await t.h.post(ALICE, CLOSE_DRAFT, form)).body);
    const row = t.c.evidence[0];
    if (row === undefined) throw new Error("expected evidence");
    const corrected = { ...row, fields: [{ field: "source_address", value: { estate: "192.0.2.42" } }] };
    const next = { ...t.c, ...projectedEvidence([corrected, ...t.c.evidence.slice(1)], true) };
    await writeView(t, { ...t.s, version: `${RUN_ID}.agents`, cases: [next] });
    const draft = await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_stale);
    expect(draft.body).toContain("<dt>source_address</dt>");
    expect(draft.body).toContain("192.0.2.42");
  });

  it("keeps the review valid when a later snapshot only reorders the same rows", async () => {
    const t = await setup();
    const form = await openClose(t);
    const review = await t.h.post(ALICE, CLOSE_DRAFT, form);
    const evidence = [...t.c.evidence].reverse();
    expect(evidence).not.toEqual(t.c.evidence);
    await writeView(t, { ...t.s, version: `${RUN_ID}.agents`, cases: [{ ...t.c, evidence }] });
    expect((await t.h.post(ALICE, CLOSE_DRAFT, form)).status).toBe(200);
    expect((await postSigned(t, linkOf(review.body))).status).toBe(200);
  });

  it("refuses the restored case after a close and reopen even if the final case values match", async () => {
    const t = await setup();
    const form = await openClose(t);
    const link = linkOf((await t.h.post(ALICE, CLOSE_DRAFT, form)).body);
    await publish(t, { ...t.c, status: "closed" }, "d".repeat(64), "log", 60_000);
    await publish(t, { ...t.c, updated_at: t.s.at }, "e".repeat(64), "log", 120_000);
    await publish(t, t.c, SHA, "log", 180_000);
    await draftAndSignRefuse(t, form, link, CASE_DECIDE_REFUSAL_WORDS.case_stale);
  });

  it("links a refused merged case directly to its survivor", async () => {
    const t = await setup();
    const form = await openClose(t);
    const link = linkOf((await t.h.post(ALICE, CLOSE_DRAFT, form)).body);
    const survivor = { ...t.c, case_id: "a".repeat(64), merged_from: [t.c.case_id] };
    const at = new Date(Date.parse(t.s.at) + 60_000).toISOString();
    const run = ulid(Date.parse(at));
    const entry = { ...indexEntryOf(survivor, SHA), merged_from: survivor.merged_from };
    await seedCaseIndex(t.h.state, [entry], run, at);
    await writeView(t, { ...t.s, at, version: `${run}.code`, cases: [survivor] });
    const draft = await draftAndSignRefuse(t, form, link, CASE_DECIDE_WORDS.merged);
    expect(draft.body).toContain(`href="/c/${survivor.case_id}"`);
  });
});
