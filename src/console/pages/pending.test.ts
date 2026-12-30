import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { DecisionView } from "../../authority/kernel/fold.js";
import { escHtml } from "../../render/escape.js";
import { PENDING_DRAFT_KINDS } from "../../signer/__fixtures__/draft-form-cases.js";
import { checkWarrant, fillDraftForm, placeDraftSubmission } from "../../signer/__fixtures__/draft-roundtrip.js";
import { RP_ID, WITNESS_ACCOUNT } from "../../testing/authority-ledger.js";
import { ALICE, BOB, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import type { AuthorityConsoleDeps } from "../types.js";
import { LEDGER_WORDS } from "../words/ledger.js";
import { NOT_IN_RELEASE_WORDS } from "../words/not-in-release.js";
import { bodiesOf, invite, K1, K2, K3, Ledger, MIN, newKey, run, twoKeepers } from "./__fixtures__/authority.js";
import { whenInWords } from "./ledger.js";
import {
  decisionButtons,
  fuse,
  mayApprove,
  mayVeto,
  pendingBody,
  type Signing,
  vetoTooLate,
  waitingItem,
} from "./pending.js";

// Pending lists every decision waiting for its quorum (pending n of m) or its lock (locked until, with the fuse), and
// offers the signed-in keeper the approve and veto buttons the kernel's rules allow. A button names its target by
// position, hash and canonical body; it is offered only when that body hashes to the fold's hash. Posted exactly as
// rendered, each button reaches the review page of the authority draft.

const decisionOf = (s: ReturnType<typeof run>, sha: string) =>
  s.decisions.find((d) => d.body_sha256 === sha) as DecisionView;

async function harness(
  t: Pick<ReturnType<typeof twoKeepers>, "L">,
  deps: Partial<AuthorityConsoleDeps> = {},
  bindPasskey = false,
) {
  const h = await consoleHarness(
    undefined,
    bindPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {},
  );

  h.clock.now = new Date(t.L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(t.L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : identity.email === BOB ? K2 : null),
    outcomes: new SignOutcomes(),
    body: bodiesOf(t.L),
    ...deps,
  };
  return h;
}

/** The first POST form on the page whose action is `action`, as a browser would submit it with `note` typed. */
function formOf(html: string, action: string, note: string): Record<string, string> | null {
  for (const m of html.matchAll(/<form method="post" action="([^"]+)">([\s\S]*?)<\/form>/g)) {
    if (m[1] !== action) continue;
    const fields: Record<string, string> = {};
    for (const i of (m[2] ?? "").matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
      fields[i[1] ?? ""] = (i[2] ?? "")
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'")
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&amp;/g, "&");
    }
    fields.note = note;
    return fields;
  }
  return null;
}

it("labels initial scope changes without exposing setup initials and preserves named approvers", () => {
  const t = twoKeepers();
  const state = run(t.L);
  const key = "scope.regions";
  const signed = (display: string) =>
    pendingBody(
      {
        ...state,
        roster: { ...state.roster, keepers: state.roster.keepers.map((k) => ({ ...k, display })) },
        policy_changes: {
          [key]: [{ change: { key, op: "set", value: { mode: "only", regions: ["us-east-1"] } }, class: "loud" }],
        },
        policy_by: { [key]: [null] },
      },
      t.L.t,
      null,
      [],
    );
  expect(signed("FK")).toContain("Initial setup at");
  expect(signed("FK")).not.toContain("Signed by FK");
  expect(signed("A & B")).toContain("Signed by A &amp; B");
});

describe("the rules the buttons follow", () => {
  it("offers approve to an approver who has not counted yet, never to the author, and veto while it waits", () => {
    const t = twoKeepers();
    const inv = invite(t.L, t.a, K3);
    const d = decisionOf(run(t.L), inv.body_sha256);
    expect(d.status).toBe("pending");
    expect(mayApprove(d, K2)).toBe(true);
    expect(mayApprove(d, K1)).toBe(false);
    expect(mayVeto(d)).toBe(true);
  });

  it("burns the fuse from the lock's start to its end", () => {
    const t = twoKeepers();
    const inv = t.L.put("people.set", K1, { email_hmac: "c".repeat(64), display: "Cam", role: "viewer" }, { key: t.a });
    t.L.put("approve", K2, Ledger.ref(inv), { key: t.b });
    const s = run(t.L);
    const d = decisionOf(s, inv.body_sha256);
    expect(d.status).toBe("locked");
    const start = d.active_ms as number;
    const end = d.apply_at as number;
    expect(fuse(d, start)).toBe(0);
    expect(fuse(d, (start + end) / 2)).toBeCloseTo(0.5);
    expect(fuse(d, end + 1)).toBe(1);
    const body = pendingBody(s, (start + end) / 2, null);
    expect(body).toContain('<progress class="fuse" max="100" value="50"');
    expect(body).toContain("Locked: it applies at ");
    // A veto counts only before the lock ends, which comes before the record applies.
    const ends = Math.floor((d.effective_at as number) / MIN) * MIN;
    expect(ends).toBeLessThan(end);
    expect(body).toContain(`Any approver may veto it before ${whenInWords(ends)}.`);
    expect(body).not.toContain("Any approver may veto it until then.");
    expect(pendingBody(s, ends, null)).toContain("It can no longer be vetoed.");
  });

  it("offers no button when the body it was handed does not hash to the decision", () => {
    const t = twoKeepers();
    const inv = invite(t.L, t.a, K3);
    const d = decisionOf(run(t.L), inv.body_sha256);
    const signing: Signing = { keeper: K2, intent: "i", bodies: new Map() };
    const html = decisionButtons(d, signing);
    expect(html).not.toContain("<form");
    expect(html).toContain("could not read this decision's own body");
  });
});

describe("the Pending page", () => {
  it("lists what waits, pending n of m, to a viewer without a single button", async () => {
    const t = twoKeepers();
    invite(t.L, t.a, K3);
    const h = await harness(t);
    const res = await h.get(VIEWER, "/pending");
    expect(res.status).toBe(200);
    expect(res.body).toContain("Pending: 1 of 2 approvers.");
    expect(res.body).toContain("Invite an approver by AB");
    expect(res.body).not.toContain("keeper.invite");
    expect(res.body).not.toContain('<form method="post" action="/authority/');
  });

  it("says nothing waits when nothing does", async () => {
    const t = twoKeepers();
    const h = await harness(t);
    expect((await h.get(BOB, "/pending")).body).toContain("Nothing is waiting.");
  });

  it.each(PENDING_DRAFT_KINDS)("%s signs the exact target named by the Pending form", async (kind) => {
    const t = twoKeepers();
    const invited = invite(t.L, t.a, K3);
    const target =
      kind === "countermand"
        ? t.L.put("veto", K2, { ...Ledger.ref(invited), reason: "Review again." }, { key: t.b, link: "anchor" })
        : invited;
    const h = await harness(t, {}, true);
    const person = kind === "countermand" ? ALICE : BOB;
    const page = await h.get(person, kind === "countermand" ? "/needs" : "/pending");
    const path = `/authority/${kind}/draft`;
    const values = fillDraftForm(page.body, kind, { note: "Reviewed the invitation." });
    const response = await h.post(person, path, values);
    const draft = await checkWarrant(kind, response, t.L.t, person === BOB ? t.b : t.a, "console.wd.example.test");
    expect(draft.body.ref_body_c14n).toBe(target.body_c14n);
    const placed = placeDraftSubmission(t.L, draft, values);
    expect(run(t.L).head?.hash).toBe(placed.hash);
  });

  it("offers only the solo author a withdrawal until the pause becomes durable", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const stop = L.put("defend.pause", K1, { reason: "Hold." }, { key: a, link: "anchor" });
    L.wait(59 * MIN);
    const h = await harness({ L });
    const action = "/authority/withdraw/draft";
    const form = formOf((await h.get(ALICE, "/pending")).body, action, "Resume now.");
    if (!form) throw new Error("missing withdrawal");
    expect(JSON.parse(form.fields ?? "{}")).toEqual(Ledger.ref(stop));
    expect((await h.post(ALICE, action, form)).status).toBe(200);
    expect(formOf((await h.get(BOB, "/pending")).body, action, "Wait.")).toBeNull();
    L.wait(MIN);
    h.clock.now = new Date(L.t);
    expect(formOf((await h.get(ALICE, "/pending")).body, action, "Wait.")).toBeNull();
  });

  it("gives the second approver an approve button that drafts exactly that approval", async () => {
    const t = twoKeepers();
    const inv = invite(t.L, t.a, K3);
    const h = await harness(t);
    const page = await h.get(BOB, "/pending");
    const fields = formOf(page.body, "/authority/approve/draft", "Looks right.");
    expect(fields).not.toBeNull();
    const parsed = JSON.parse(fields?.fields ?? "{}");
    expect(parsed.ref).toEqual({ seq: inv.seq, body_sha256: inv.body_sha256 });
    expect(parsed.ref_body_c14n).toBe(inv.body_c14n);
    expect(fields?.class).toBe("root");
    const review = await h.post(BOB, "/authority/approve/draft", fields as Record<string, string>);
    expect(review.status).toBe(200);
    expect(review.body).toContain("Review before you sign");
    // The author is counted already: no approve for them, and their own record is not theirs to veto from Needs you.
    const own = (await h.get(ALICE, "/pending")).body;
    expect(formOf(own, "/authority/approve/draft", "x")).toBeNull();
    expect(formOf(own, "/authority/veto/draft", "x")).toBeNull();
    const cancel = formOf(own, "/authority/withdraw/draft", "No longer needed.");
    expect(cancel?.class).toBe("restraint");
    expect(JSON.parse(cancel?.fields ?? "{}").ref.body_sha256).toBe(inv.body_sha256);
    expect((await h.post(ALICE, "/authority/withdraw/draft", cancel as Record<string, string>)).status).toBe(200);
  });

  // nothing at launch acts on a binding of a separate checker, so a waiting one (signed outside the console) is never
  // approved from here; Veto, the way out, stays.
  it("offers no Approve for a waiting decision of a kind nothing in this release acts on, keeps Veto, and refuses an approve posted by hand", async () => {
    const t = twoKeepers();
    const bind = t.L.put(
      "witness.bind",
      K1,
      {
        account_id: WITNESS_ACCOUNT,
        region: "eu-west-1",
        checkpoint_spki: t.L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
        ...t.L.witnessKeys(),
      },
      { key: t.a },
    );
    const d = decisionOf(run(t.L), bind.body_sha256);
    expect(d.status).toBe("pending");
    expect(mayApprove(d, K2)).toBe(true);
    const h = await harness(t);
    const page = await h.get(BOB, "/pending");
    expect(formOf(page.body, "/authority/approve/draft", "x")).toBeNull();
    expect(formOf(page.body, "/authority/veto/draft", "x")).not.toBeNull();
    const fields = {
      class: "root",
      fields: canon({ ref: { seq: bind.seq, body_sha256: bind.body_sha256 }, ref_body_c14n: bind.body_c14n }),
      note: "By hand.",
    };
    const res = await h.post(BOB, "/authority/approve/draft", fields, AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(NOT_IN_RELEASE_WORDS["witness.bind"]));
    expect(res.body).not.toContain("sign.wardensec.example.com");
  });

  it("gives a veto button whose typed reason becomes the veto's reason", async () => {
    const t = twoKeepers();
    invite(t.L, t.a, K3);
    const h = await harness(t);
    const fields = formOf((await h.get(BOB, "/pending")).body, "/authority/veto/draft", "Not this person.");
    expect(fields?.class).toBe("standdown");
    const review = await h.post(BOB, "/authority/veto/draft", fields as Record<string, string>);
    expect(review.status).toBe(200);
    expect(review.body).toContain("&quot;reason&quot;:&quot;Not this person.&quot;");
  });

  it("offers no veto once the lock has ended, and the draft route refuses one, since the kernel would ignore it", async () => {
    const t = twoKeepers();
    const inv = t.L.put("people.set", K1, { email_hmac: "c".repeat(64), display: "Cam", role: "viewer" }, { key: t.a });
    t.L.put("approve", K2, Ledger.ref(inv), { key: t.b });
    const h = await harness(t);
    const before = decisionOf(run(t.L), inv.body_sha256);
    expect(before.status).toBe("locked");
    const ends = before.effective_at as number;
    // The page has one boundary for its words and its button, the printed minute; the routes keep the exact end.
    const off = { ...before, effective_at: Date.parse("2027-04-04T07:01:27Z") };
    expect(mayVeto(off, Date.parse("2027-04-04T07:00:59Z"))).toBe(true);
    expect(mayVeto(off, Date.parse("2027-04-04T07:01:00Z"))).toBe(false);
    expect(waitingItem(run(t.L), off, Date.parse("2027-04-04T07:01:00Z"), null)).toContain(
      "It can no longer be vetoed.",
    );
    expect(vetoTooLate(off, Date.parse("2027-04-04T07:01:26Z"))).toBe(false);
    expect(vetoTooLate(off, Date.parse("2027-04-04T07:01:27Z"))).toBe(true);
    const solo = { ...off, solo: true };
    expect(vetoTooLate(solo, Date.parse("2027-04-04T07:01:26Z"))).toBe(false);
    expect(vetoTooLate(solo, Date.parse("2027-04-04T07:01:27Z"))).toBe(true);
    const fields = formOf((await h.get(BOB, "/pending")).body, "/authority/veto/draft", "Too late.");
    expect(fields).not.toBeNull();
    const { intent: _old, ...posted } = fields as Record<string, string>;
    // A second before the end: the draft is made.
    t.L.wait(ends - t.L.t - 1000);
    h.clock.now = new Date(t.L.t);
    expect((await h.post(BOB, "/authority/veto/draft", posted, AUTHORITY_DRAFT_FORM)).status).toBe(200);
    // At the end of the lock and after, while it waits to apply: still locked, and no veto counts.
    t.L.wait(1000);
    h.clock.now = new Date(t.L.t);
    expect(t.L.t).toBe(ends);
    const late = decisionOf(run(t.L), inv.body_sha256);
    expect(late.status).toBe("locked");
    const page = (await h.get(BOB, "/pending")).body;
    expect(page).toContain("It can no longer be vetoed.");
    expect(formOf(page, "/authority/veto/draft", "x")).toBeNull();
    const res = await h.post(BOB, "/authority/veto/draft", posted, AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(LEDGER_WORDS.veto_too_late));
  });

  it.each([true, false])("keeps a notice-held record vetoable without printing a deadline (solo %s)", (solo) => {
    const t = twoKeepers();
    const inv = invite(t.L, t.a, K3);
    t.L.put("approve", K2, Ledger.ref(inv), { key: t.b });
    const d = { ...decisionOf(run(t.L), inv.body_sha256), status: "locked" as const, solo, notice_held: true };
    const ends = Math.floor((d.effective_at as number) / MIN) * MIN;
    expect(mayVeto(d, ends + MIN)).toBe(true);
    const body = waitingItem(run(t.L), d, ends + MIN, null);
    expect(body).toContain("A veto counts until the lock, counted from the owner&#39;s notice, ends.");
    expect(body).not.toContain("It can no longer be vetoed.");
  });

  it("names a locked record's apply time rounded up, with the word applies", () => {
    const t = twoKeepers();
    const inv = invite(t.L, t.a, K3);
    t.L.put("approve", K2, Ledger.ref(inv), { key: t.b });
    const d = {
      ...decisionOf(run(t.L), inv.body_sha256),
      status: "locked" as const,
      apply_at: Date.parse("2027-04-04T07:06:21Z"),
    };
    expect(waitingItem(run(t.L), d, t.L.t, null)).toContain(
      `Locked: it applies at ${whenInWords(Date.parse("2027-04-04T07:07:00Z"))}.`,
    );
  });

  it("offers no button to someone who is not an approver, or when the ledger is degraded", async () => {
    const t = twoKeepers();
    invite(t.L, t.a, K3);
    const h = await harness(t, { keeperOf: () => null });
    expect((await h.get(BOB, "/pending")).body).not.toContain("/authority/approve/draft");
    const d = await harness(t, { fold: () => Promise.resolve({ ...run(t.L), degraded: "unread" as never }) });
    const body = (await d.get(BOB, "/pending")).body;
    expect(body).not.toContain("/authority/approve/draft");
    expect(body).toContain("could not read the whole signed record");
  });

  it("says the ledger could not be read when the fold throws", async () => {
    const t = twoKeepers();
    const h = await harness(t, { fold: () => Promise.reject(new Error("down")) });
    const res = await h.get(BOB, "/pending");
    expect(res.status).toBe(503);
    expect(res.body).not.toContain("Nothing is waiting");
  });
});
