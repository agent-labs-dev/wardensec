import { randomBytes } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { fold } from "../authority/kernel/fold.js";
import { DecisionBody } from "../model/decision.js";
import { sha256Hex } from "../model/primitives.js";
import { Clock, notaryDeps } from "../notary/__fixtures__/notary.js";
import { createNotary } from "../notary/handler.js";
import { canonical } from "../policy/canonical.js";
import {
  FINDING_DRAFT_KINDS,
  HARDEN_POLICY_DRAFT_KIND,
  SUPPRESSION_DRAFT_CASES,
} from "../signer/__fixtures__/draft-form-cases.js";
import { checkDraft, fillDraftForm } from "../signer/__fixtures__/draft-roundtrip.js";
import {
  assertion,
  DAY,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  RP_ID,
  WITNESS_ACCOUNT,
} from "../testing/authority-ledger.js";
import { licensedLedger } from "../testing/policy-change.js";
import { contested, fix, suppressionRow, tighten, withHarden } from "./__fixtures__/harden.js";
import { everySection } from "./__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, HIGH, NOW, signedFields, tail, VIEWER } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "./authority/draft.js";
import type { HardenView } from "./model/cases.js";
import { bodiesOf } from "./pages/__fixtures__/authority.js";
import type { AuthorityConsoleDeps } from "./types.js";
import { EXCEPTION_REFUSAL_WORDS } from "./words/exceptions.js";
import { LEDGER_WORDS } from "./words/ledger.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// The decision ledger is frozen. This file held what the console checked before it appended a D- record (POST
// /f/<id>/decide) and the approve and revoke path (POST /decisions/<D-id>/decide); that subject was deleted with the
// writer. These tests replace them: a reply carrying a body a passkey really signed is refused all the same, before it
// is read, and nothing reaches the ledger or the witness stream.

function suppressBody(): DecisionBody {
  const fid = `f/${tail(HIGH)}`;
  return DecisionBody.parse({
    v: 1,
    instance_id: "wardensec",
    created: NOW.toISOString(),
    actor: ALICE,
    nonce: randomBytes(16).toString("base64url"),
    note: "IMDSv1 stays until the agent upgrade lands",
    kind: "suppress",
    reason: "accepted_risk",
    expires: new Date(NOW.getTime() + 7 * 86_400_000).toISOString(),
    target: {
      rule_id: HIGH.rule_id,
      fingerprint: HIGH.fingerprint,
      ahash: "c".repeat(64),
      max_severity: "high",
      finding_id: fid,
    },
  });
}

// This suite's subject changed: the frozen decide addresses that answered 410 are deleted, so a signed reply to one
// meets no route at all, and still records nothing.
describe("a signed decision-ledger reply, after the freeze", () => {
  it("meets no route at either old decide address, and the ledger and the bucket stay as they were", async () => {
    const h = await consoleHarness();
    const body = suppressBody();
    expect(sha256Hex(canonical(body))).toMatch(/^[0-9a-f]{64}$/);
    const fields = signedFields("not-an-intent", body, h.alice);
    const before = [...h.bucket.objects.keys()].sort();
    for (const path of [`/f/${tail(HIGH)}/decide`, "/decisions/D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ/decide"]) {
      for (const who of [ALICE, VIEWER]) {
        const res = await h.post(who, path, fields);
        expect(res.status, `${who} ${path}`).toBe(404);
      }
    }
    expect(await h.state.getDecisionHead()).toBeNull();
    expect([...h.bucket.objects.keys()].sort()).toEqual(before);
  });
});

// (A3.2 item 5): signing a proposal goes through the existing decide flow, and a contested one needs the
// counter-evidence tick box, which is part of the signed body. The console re-reads the proposal from its live source,
// not from the form, so a form that leaves the tick out or names a proposal that is gone never drafts. The notary here
// is the real handler over an in-memory ledger; the signer is played by a test key.

const K1 = keeperId(1);
const FID = HIGH.finding_id;

async function setup(
  rows: readonly HardenView[],
  bindPasskey = false,
  findings?: readonly (typeof HIGH)[],
  installed?: ReturnType<typeof licensedLedger>,
) {
  const L = installed?.L ?? new Ledger();
  const a = installed?.k ?? newKey(K1);
  if (installed === undefined) L.genesis([a]);
  const clock = new Clock(L.t);
  const notary = createNotary(notaryDeps(L, clock).deps);
  const h = await consoleHarness(
    findings,
    bindPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {},
  );
  h.clock.now = new Date(L.t);
  const sent: unknown[] = [];
  const outcomes = new SignOutcomes();
  const authority: AuthorityConsoleDeps = {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    invoke: (p) => {
      sent.push(p);
      return notary(p);
    },
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes,
    body: bodiesOf(L),
  };
  h.deps.authority = authority;
  const snap = await withHarden(rows);
  h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.resolve(snap) };
  return { L, a, h, clock, sent, outcomes, snap };
}
type T = Awaited<ReturnType<typeof setup>>;

const text = (h: string) => h.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");

function linkOf(html: string): { body: string; intent: string; return: string } {
  const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
  if (m === null) throw new Error(`no signer link: ${text(html).slice(0, 300)}`);
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
}

const form = (row: HardenView, over: Record<string, string> = {}) => ({
  finding: FID,
  proposal: row.id,
  days: String(row.expires_days ?? 7),
  note: "Known batch job",
  ...over,
});

const draft = (t: T, fields: Record<string, string>) =>
  t.h.post(ALICE, "/authority/suppress/draft", fields, AUTHORITY_DRAFT_FORM);

async function sign(t: T, link: { body: string; intent: string; return: string }, key: Key) {
  const record = canon({ v: 2, body_c14n: link.body, sig: assertion(key, link.body) });
  t.clock.t = t.L.t + MIN;
  return await t.h.post(ALICE, link.return, { intent: link.intent, record });
}

describe("exception records accepted from their console forms", () => {
  it.each(["initial", "renewal"] as const)(
    "keeps the rendered vulnerability reason in the %s record",
    async (variant) => {
      const finding = { ...HIGH, rule_id: "V-047", facts: { check: "EXPLOITED_EXPOSED" } };
      const t = await setup([], true, [finding]);
      const page = await t.h.get(ALICE, `/f/${tail(finding)}`);
      const initial = await checkDraft(
        t,
        "suppress",
        fillDraftForm(page.body, "suppress", {
          note: "Reviewed this vulnerability.",
          days: "7",
          reason_code: "compensating_control",
        }),
      );
      expect(initial.reason_code).toBe("compensating_control");
      if (variant === "renewal") {
        t.L.wait(DAY);
        t.h.clock.now = new Date(t.L.t);
        const settings = await everySection(t.h, ALICE);
        const renewed = await checkDraft(
          t,
          "suppress",
          fillDraftForm(settings.body, "suppress", {
            days: "8",
            note: "Reviewed the exception again.",
          }),
        );
        expect(renewed.reason_code).toBe(initial.reason_code);
      }
    },
  );

  it.each(FINDING_DRAFT_KINDS)("signs the finding page's %s form", async (kind) => {
    const t = await setup([], true, [{ ...HIGH, facts: { ...HIGH.facts, ratio: 1 } }]);
    const page = await t.h.get(ALICE, `/f/${tail(HIGH)}`);
    expect(page.status).toBe(200);
    const values = fillDraftForm(page.body, kind, { note: "Reviewed this finding.", days: "7" });
    const drafted = await checkDraft(t, kind, values);
    expect(drafted.kind).toBe(kind);
  });

  it("signs the policy form shown for a tightening proposal", async () => {
    const t = await setup([tighten()], true, undefined, licensedLedger());
    const page = await t.h.get(ALICE, "/harden");
    expect(page.status).toBe(200);
    const values = fillDraftForm(page.body, HARDEN_POLICY_DRAFT_KIND, { note: "Reviewed this tightening." });
    expect((await checkDraft(t, HARDEN_POLICY_DRAFT_KIND, values)).change).toEqual({
      key: "rules.shadow_days",
      op: "set",
      value: 3,
    });
  });

  it("adds a scan's known-good candidate account from the Settings exception form", async () => {
    const outside = "000000000101";
    const t = await setup([], true, [HIGH], licensedLedger());
    const board = await t.h.deps.store.dashboard();
    if (board === null) throw new Error("the harness has no board");
    t.h.deps.store.dashboard = () =>
      Promise.resolve({ ...board, known_good_candidates: [{ account: outside, rule_id: "V-009", fid: FID }] });
    // An allowlist change can quiet findings: the newest run's measure of what it quiets is read before drafting.
    const authority = t.h.deps.authority;
    if (authority === undefined) throw new Error("the harness has no authority");
    t.h.deps.authority = {
      ...authority,
      quietBasis: () =>
        Promise.resolve({ run_id: "run-2026-10-05", report_hash: "e".repeat(64), quiets: [], quiets_total: 0 }),
    };
    const settings = await everySection(t.h, ALICE);
    expect(settings.status).toBe(200);
    const expires = new Date(t.L.t + 14 * DAY).toISOString().slice(0, 10);
    // Settings holds many policy forms; the browser submits this candidate's own form, as rendered.
    const candidate = [...settings.body.matchAll(/<details class="setting-change">[\s\S]*?<\/details>/g)]
      .map(([html]) => html)
      .filter((html) => html.includes('id="kg-cand-0-id"'));
    expect(candidate).toHaveLength(1);
    const values = fillDraftForm(candidate[0] ?? "", "policy.change", {
      "v.reason": "Vendor audit partner",
      "v.expires": expires,
      expires,
      note: "Record the approved vendor account.",
    });
    expect((await checkDraft(t, "policy.change", values)).change).toEqual({
      key: "allowlists.known_external_accounts",
      op: "add",
      value: { id: outside, reason: "Vendor audit partner", expires },
    });
  });

  it.each(["renew", "end"] as const)("%s a class from the Settings exception form", async (variant) => {
    const t = await setup([], true, [{ ...HIGH, facts: { ...HIGH.facts, ratio: 1 } }]);
    const page = await t.h.get(ALICE, `/f/${tail(HIGH)}`);
    const initial = await checkDraft(
      t,
      "accept_class",
      fillDraftForm(page.body, "accept_class", {
        note: "Reviewed the class.",
        days: "7",
      }),
    );
    t.L.wait(DAY);
    t.h.clock.now = new Date(t.L.t);
    const settings = await everySection(t.h, ALICE);
    const kind = variant === "renew" ? "accept_class" : "revoke";
    const after = await checkDraft(
      t,
      kind,
      fillDraftForm(settings.body, kind, {
        note: "Reviewed the class.",
        ...(variant === "renew" ? { days: "8" } : {}),
      }),
    );
    if (variant === "renew") expect(after.class).toEqual(initial.class);
    else expect(after.ref_body_c14n).toContain(JSON.stringify(initial.class));
  });

  it.each(SUPPRESSION_DRAFT_CASES)("signs and folds a %s suppression", async (variant) => {
    const row = variant === "contested" ? contested([FID]) : suppressionRow([FID]);
    const t = await setup([row], true);
    const page = await t.h.get(ALICE, "/harden");
    expect(page.status).toBe(200);
    const values = fillDraftForm(page.body, "suppress", {
      note: "Known batch job.",
      ...(variant === "contested" ? { read_counter_evidence: "1" } : {}),
    });
    const initial = await checkDraft(t, "suppress", values);
    expect(initial.read_counter_evidence).toBe(variant === "contested" ? true : undefined);
    if (variant === "plain" || variant === "contested") return;
    t.L.wait(DAY);
    t.h.clock.now = new Date(t.L.t);
    const settings = await everySection(t.h, ALICE);
    expect(settings.status).toBe(200);
    const kind = variant === "renew" ? "suppress" : "revoke";
    const renewed = await checkDraft(
      t,
      kind,
      fillDraftForm(settings.body, kind, {
        note: "Exception reviewed.",
        ...(variant === "renew" ? { days: "7" } : {}),
      }),
    );
    if (variant === "renew") expect(renewed.target).toEqual(initial.target);
    else expect(renewed.ref).toBeDefined();
  });
});

describe("a contested proposal needs the tick box, and the scheduled scan is in the signed body", () => {
  it("refuses to draft without the scheduled scan, says why, and never reaches the ledger writer", async () => {
    const row = contested([FID]);
    const t = await setup([row]);
    const res = await draft(t, form(row));
    expect(res.status).toBe(422);
    expect(text(res.body)).toContain(EXCEPTION_REFUSAL_WORDS.counter_unread);
    expect(res.body).not.toContain("sign.wardensec.example.com");
    expect(t.sent).toEqual([]);
    expect(t.outcomes.snapshot()).toEqual([]);
  });

  it("drafts with the scheduled scan, puts read_counter_evidence: true in the body, and the ledger writer records it", async () => {
    const row = contested([FID]);
    const t = await setup([row]);
    const res = await draft(t, form(row, { read_counter_evidence: "1" }));
    expect(res.status).toBe(200);
    const link = linkOf(res.body);
    expect(link.return).toBe("/authority/suppress/decide");
    expect(JSON.parse(link.body)).toMatchObject({ kind: "suppress", read_counter_evidence: true });
    const out = await sign(t, link, t.a);
    expect(out.status).toBe(200);
    expect(out.body).toContain("The ledger writer wrote this decision at position 1");
    expect(t.outcomes.snapshot()).toEqual([{ kind_class: "mixed", sign_outcome: "accepted", count: 1 }]);
    t.L.wait(13 * 3600_000);
    const state = fold(t.L.input(), t.L.now());
    expect(state.exceptions.map((x) => x.kind)).toEqual(["suppress"]);
  });

  it("binds the signature to the scheduled scan: the signed text of a ticked body is not the unticked one", async () => {
    const row = contested([FID]);
    const t = await setup([row]);
    const ticked = linkOf((await draft(t, form(row, { read_counter_evidence: "1" }))).body);
    const plain = suppressionRow([FID], { id: "e".repeat(64) as never });
    const t2 = await setup([plain]);
    const unticked = linkOf((await draft(t2, form(plain))).body);
    expect(JSON.parse(unticked.body)).not.toHaveProperty("read_counter_evidence");
    expect(ticked.body).not.toBe(unticked.body);
  });

  it("does not take a forged claim: a form for a proposal that is not contested still drafts as given, and a ticked contested one needs a live proposal", async () => {
    const row = contested([FID]);
    const t = await setup([row]);
    // The page said contested; a post that names a different, uncontested id the snapshot does not hold is refused.
    const res = await draft(t, form(row, { proposal: "f".repeat(64), read_counter_evidence: "1" }));
    expect(res.status).toBe(422);
    expect(text(res.body)).toContain(EXCEPTION_REFUSAL_WORDS.proposal_gone);
    expect(t.sent).toEqual([]);
  });
});

describe("an uncontested proposal signs through the same flow with no tick", () => {
  it("drafts, the body carries no read_counter_evidence, and the ledger writer records it", async () => {
    const row = suppressionRow([FID]);
    const t = await setup([row]);
    const res = await draft(t, form(row));
    expect(res.status).toBe(200);
    const link = linkOf(res.body);
    expect(JSON.parse(link.body)).not.toHaveProperty("read_counter_evidence");
    expect((await sign(t, link, t.a)).body).toContain("The ledger writer wrote this decision at position 1");
  });
});

describe("the proposal is read again from the live source, never from the form", () => {
  it("refuses a proposal that is gone, one that does not cover the finding, and more days than it proposed", async () => {
    const row = suppressionRow([FID]);
    const t = await setup([row, suppressionRow(["f/2222222222"], { id: "9".repeat(64) as never })]);
    const gone = await draft(t, form(row, { proposal: "0".repeat(64) }));
    expect([gone.status, text(gone.body)]).toEqual([
      422,
      expect.stringContaining(EXCEPTION_REFUSAL_WORDS.proposal_gone),
    ]);
    const other = await draft(t, form(row, { proposal: "9".repeat(64) }));
    expect(text(other.body)).toContain(EXCEPTION_REFUSAL_WORDS.proposal_mismatch);
    const long = await draft(t, form(row, { days: "8" }));
    expect(text(long.body)).toContain(EXCEPTION_REFUSAL_WORDS.proposal_mismatch);
    expect(t.sent).toEqual([]);
  });

  it("refuses a row that is not a suppression, and when the live source is gone or unreadable", async () => {
    const t = await setup([tighten(), fix([FID])]);
    for (const id of ["c", "d"]) {
      const res = await draft(t, { finding: FID, proposal: id.repeat(64), days: "7", note: "x" });
      expect(text(res.body), id).toContain(EXCEPTION_REFUSAL_WORDS.proposal_gone);
    }
    const row = suppressionRow([FID]);
    const t2 = await setup([row]);
    t2.h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.reject(new Error("down")) };
    expect(text((await draft(t2, form(row))).body)).toContain(EXCEPTION_REFUSAL_WORDS.proposal_gone);
    delete t2.h.deps.live;
    expect(text((await draft(t2, form(row))).body)).toContain(EXCEPTION_REFUSAL_WORDS.proposal_gone);
  });

  // the typed form names no proposal, so the live proposals are looked up by the finding: a finding a contested
  // proposal covers is quieted only with the tick, from whatever page, and a tick on any other records nothing.
  it("refuses the finding page's Not a problem on a contested finding without the scheduled scan, and records a scheduled scan only then", async () => {
    const t = await setup([contested([FID])]);
    const plain = await draft(t, { finding: FID, days: "7", note: "Mine" });
    expect(plain.status).toBe(422);
    expect(text(plain.body)).toContain(EXCEPTION_REFUSAL_WORDS.finding_contested);
    expect(plain.body).not.toContain("sign.wardensec.example.com");
    const ticked = await draft(t, { finding: FID, days: "7", note: "Mine", read_counter_evidence: "1" });
    expect(ticked.status).toBe(200);
    expect(JSON.parse(linkOf(ticked.body).body)).toMatchObject({ kind: "suppress", read_counter_evidence: true });
    expect(t.sent).toEqual([]);
  });

  it("records no tick where nothing is contested, whatever the form posted", async () => {
    const row = suppressionRow([FID]);
    const t = await setup([row]);
    for (const fields of [
      { finding: FID, days: "7", note: "Mine", read_counter_evidence: "1" },
      form(row, { read_counter_evidence: "1" }),
    ]) {
      const res = await draft(t, fields);
      expect(res.status).toBe(200);
      expect(JSON.parse(linkOf(res.body).body)).not.toHaveProperty("read_counter_evidence");
    }
    // a contested proposal for another finding contests nothing here.
    const t2 = await setup([contested(["f/2222222222"], { id: "9".repeat(64) as never })]);
    const other = await draft(t2, { finding: FID, days: "7", note: "Mine", read_counter_evidence: "1" });
    expect(other.status).toBe(200);
    expect(JSON.parse(linkOf(other.body).body)).not.toHaveProperty("read_counter_evidence");
  });

  it("drafts Not a problem with no live source, and refuses it while the proposals cannot be read", async () => {
    const t = await setup([contested([FID])]);
    delete t.h.deps.live;
    const none = await draft(t, { finding: FID, days: "7", note: "Mine" });
    expect(none.status).toBe(200);
    t.h.deps.live = { version: () => Promise.resolve("v"), snapshot: () => Promise.reject(new Error("down")) };
    const unread = await draft(t, { finding: FID, days: "7", note: "Mine" });
    expect(unread.status).toBe(422);
    expect(text(unread.body)).toContain(EXCEPTION_REFUSAL_WORDS.contest_unread);
  });
});

describe("a tightening signs through the policy draft", () => {
  it("drafts rules.shadow_days as a policy.change an approver can sign", async () => {
    const t = await setup([tighten()]);
    const res = await t.h.post(
      ALICE,
      "/authority/policy.change/draft",
      { key: "rules.shadow_days", op: "set", v: "3", note: "Tighten it" },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    const body = JSON.parse(linkOf(res.body).body);
    expect(body).toMatchObject({ kind: "policy.change", change: { key: "rules.shadow_days", op: "set", value: 3 } });
  });
});

// A veto drafted while the lock ran and signed after its end would be written and then ignored by the kernel: the
// decide route refuses it before anything reaches the ledger writer, in the same words as the draft route.
describe("a veto signed after the end of its target's lock", () => {
  it("is refused before it is written, and one signed a second before the end is written", async () => {
    const run = async (lateMs: number) => {
      const t = await setup([]);
      const viewer = t.L.put(
        "people.set",
        K1,
        { email_hmac: "c".repeat(64), display: "Cam", role: "viewer" },
        { key: t.a },
      );
      const d = fold(t.L.input(), t.L.now()).decisions.find((x) => x.body_sha256 === viewer.body_sha256);
      expect(d?.status).toBe("locked");
      const ends = d?.effective_at as number;
      const fields = {
        class: "standdown",
        fields: canon({ ref: { seq: viewer.seq, body_sha256: viewer.body_sha256 }, ref_body_c14n: viewer.body_c14n }),
        note: "Not this person.",
      };
      // Drafted a minute before the end, inside its signing window.
      t.L.wait(ends - MIN - t.L.t);
      t.h.clock.now = new Date(t.L.t);
      t.clock.t = t.L.t;
      const res = await t.h.post(ALICE, "/authority/veto/draft", fields, AUTHORITY_DRAFT_FORM);
      expect(res.status).toBe(200);
      const link = linkOf(res.body);
      t.L.wait(ends + lateMs - t.L.t);
      t.h.clock.now = new Date(t.L.t);
      const record = canon({ v: 2, body_c14n: link.body, sig: assertion(t.a, link.body) });
      t.clock.t = t.L.t;
      const out = await t.h.post(ALICE, link.return, { intent: link.intent, record });
      return { t, out };
    };
    const late = await run(0);
    expect(late.out.status).toBe(422);
    expect(text(late.out.body)).toContain(LEDGER_WORDS.veto_too_late);
    expect(late.t.sent).toEqual([]);
    const inTime = await run(-1000);
    expect(inTime.out.status).toBe(200);
    expect(inTime.t.sent).toHaveLength(1);
  });
});

// A sole approver's record under a bound Witness: its lock counts from the owner's notice, so until that notice is
// sent no end has come, and a veto still counts. Built from the real fold: the Witness bound, a viewer added, no
// notice; then the notice at +25 minutes, which moves the end.
describe("a sole approver's veto before the owner's notice is sent", () => {
  const CAM = "c".repeat(64);
  async function witnessed() {
    const t = await setup([]);
    const bind = { account_id: WITNESS_ACCOUNT, region: "eu-west-1", checkpoint_spki: t.L.witnessSpki() };
    t.L.put("witness.bind", K1, { ...bind, notice_policy_sha256: "d".repeat(64), ...t.L.witnessKeys() }, { key: t.a });
    t.L.wait(3 * DAY + 10 * MIN);
    t.L.signCheckpoint();
    const add = t.L.put("people.set", K1, { email_hmac: CAM, display: "Cam", role: "viewer" }, { key: t.a });
    // The approvals page offers its buttons only with each record's own body.
    (t.h.deps.authority as { body?: AuthorityConsoleDeps["body"] }).body = bodiesOf(t.L);
    const at = (ms: number) => {
      t.L.wait(ms - t.L.t);
      t.h.clock.now = new Date(t.L.t);
      t.clock.t = t.L.t;
    };
    const veto = async () => {
      const fields = {
        class: "standdown",
        fields: canon({ ref: { seq: add.seq, body_sha256: add.body_sha256 }, ref_body_c14n: add.body_c14n }),
        note: "Not this person.",
      };
      const res = await t.h.post(ALICE, "/authority/veto/draft", fields, AUTHORITY_DRAFT_FORM);
      if (res.status !== 200) return res;
      const link = linkOf(res.body);
      const record = canon({ v: 2, body_c14n: link.body, sig: assertion(t.a, link.body) });
      return await t.h.post(ALICE, link.return, { intent: link.intent, record });
    };
    return { t, add, at, veto };
  }

  it("is offered, drafted and recorded at +16 minutes, past the lock it would have had without the notice", async () => {
    const { t, add, at, veto } = await witnessed();
    at(add.lm + 16 * MIN);
    const page = (await t.h.get(ALICE, "/pending")).body;
    expect(text(page)).toContain("Its lock counts from the owner&#39;s notice");
    expect(text(page)).not.toContain("It can no longer be vetoed.");
    expect(text(page)).not.toMatch(/Locked: it applies at/);
    // The author sees Cancel. A veto already drafted before the notice is still valid.
    expect(page).toContain('action="/authority/withdraw/draft"');
    expect(page).not.toContain('action="/authority/veto/draft"');
    const out = await veto();
    expect(out.status).toBe(200);
    expect(t.sent).toHaveLength(1);
  });

  it("counts from the notice once it is sent: offered before the moved end, refused after it", async () => {
    const { t, add, at, veto } = await witnessed();
    at(add.lm + 26 * MIN);
    t.L.signCheckpoint({ notices: [{ record_hash: add.hash, sent_at: iso(add.lm + 25 * MIN) }] });
    expect((await t.h.get(ALICE, "/pending")).body).toContain('action="/authority/withdraw/draft"');
    at(add.lm + 41 * MIN);
    const late = await veto();
    expect(late.status).toBe(422);
    expect(text(late.body)).toContain(LEDGER_WORDS.veto_too_late);
    expect(t.sent).toEqual([]);
  });
});
