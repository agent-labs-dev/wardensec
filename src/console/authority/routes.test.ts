import type { DestinationStream } from "pino";
import { describe, expect, it, vi } from "vitest";
import { AUTHORITY_KINDS, KIND_CLASSES } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import { fold } from "../../authority/kernel/fold.js";
import { emailHmac } from "../../authority/people-hmac.js";
import { AwsError, ProxyRefusedError, TransportError } from "../../awslite/http.js";
import { emberPrincipalHash } from "../../embers/controls.js";
import { createObsLogger } from "../../log.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { NOTARY_OWN_REFUSALS, NOTARY_REFUSALS } from "../../notary/admit.js";
import { createNotary } from "../../notary/handler.js";
import { LABEL_DOMAINS } from "../../obs/labels.js";
import { escHtml } from "../../render/dashboard.js";
import {
  DEFEND_DRAFT_CASES,
  EMBER_DRAFT_KINDS,
  NIGHT_WATCH_DRAFT_VALUES,
} from "../../signer/__fixtures__/draft-form-cases.js";
import { checkDraft, fillDraftForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import {
  assertion,
  ceremonyFor,
  claimOf,
  DAY,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  RP_ID,
} from "../../testing/authority-ledger.js";
import { estate, foldNow } from "../../testing/defend-authority.js";
import { defendTestLicense, testLicense } from "../../testing/license-keys.js";
import { signPolicy } from "../../testing/policy-change.js";
import { ordersInForce } from "../../verifier/authority.js";
import { ALICE, BOB, consoleHarness } from "../__fixtures__/signing.js";
import { doorSealer } from "../door-seal.js";
import { defendSection } from "../pages/settings/defend.js";
import { renderRehearsalReport } from "../pages/settings/defend-rehearsal.js";
import { renderTemplatePage } from "../pages/settings/defend-templates.js";
import type { AuthorityConsoleDeps } from "../types.js";
import { NOT_IN_RELEASE_KINDS } from "../words/not-in-release.js";
import { attackViolations, claimViolations, plainViolations, witnessViolations } from "../words/plain.js";
import { DEFEND_FORM_WORDS, EFFECT_REFUSAL_WORDS } from "../words/settings.js";
import { KIND_CLASS_LABELS, type NotaryInvoke, SIGN_OUTCOMES, SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";
import { emberControlsHtml } from "./ember-forms.js";
import { bundledTemplate } from "./managed-order-form.js";
import {
  DRAFT_ROUTE_KINDS,
  type DraftRouteClass,
  draftRouteClass,
  NOT_IN_RELEASE_WORDS,
  recordedBack,
} from "./routes.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// draft on the console, sign on the signer, decide through the notary. The notary here is the real handler over an
// in-memory ledger; the signer is played by a test key over the link the review page gave. The console counts one sign
// outcome per decide from the notary's typed answer, and logs the route template only.

const K1 = keeperId(1);
const PEOPLE_KEY = new Uint8Array(32).fill(9);
const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });

async function setup(
  opts: {
    invoke?: NotaryInvoke;
    defendLicence?: boolean;
    features?: string[];
    estate?: ReturnType<typeof estate>;
    realPasskey?: boolean;
  } = {},
) {
  const { L, a } = opts.estate ?? { L: new Ledger(), a: newKey(K1) };
  // a Defend licence only where a test turns Defend on; a licence with `features` where a test names them.
  const license =
    opts.features !== undefined
      ? testLicense({ hub: L.account, issued: L.t - DAY, expires: L.t + 365 * DAY, features: opts.features })
      : opts.defendLicence === true
        ? defendTestLicense(L.account, L.t - DAY)
        : null;
  if (opts.estate === undefined) L.genesis([a], undefined, license === null ? {} : { license });
  const clock = new Clock(L.t);
  const notary = createNotary(notaryDeps(L, clock).deps);
  const lines: string[] = [];
  const destination: DestinationStream = { write: (m: string) => void lines.push(m) };
  const h = await consoleHarness(undefined, {
    log: createObsLogger({ level: "debug", destination }),
    ...(opts.realPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {}),
  });
  h.clock.now = new Date(L.t);
  const outcomes = new SignOutcomes();
  const sealer = doorSealer(PEOPLE_KEY);
  const authority: AuthorityConsoleDeps = {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    invoke: opts.invoke ?? ((p) => notary(p)),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes,
    // the invite form names a person by the keyed hash of the typed address, and seals the address to the body.
    emailHmac: (e) => emailHmac(PEOPLE_KEY, e),
    sealDoor: (address, sha) => sealer.seal(address, sha),
    openDoor: (token, sha) => sealer.open(token, sha),
  };
  h.deps.authority = authority;
  return { L, a, h, clock, outcomes, lines };
}

const inviteFields = (L: Ledger, n = 2) => JSON.stringify({ person: person(keeperId(n)), expires: iso(L.t + 6 * DAY) });

// What the signer does with the link: show the body, sign it with the keeper's key, post the record and the intent.
function signed(body: string, key: Key): { link: { body: string; intent: string; return: string }; record: string } {
  return {
    link: { body, intent: "", return: "" },
    record: canon({ v: 2, body_c14n: body, sig: assertion(key, body) }),
  };
}

function linkOf(html: string): { body: string; intent: string; return: string; door?: string } {
  const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
}

// Settings › People's invite form: the typed address and a display name, never fields posted by hand.
async function draft(t: Awaited<ReturnType<typeof setup>>, n = 2, email = ALICE) {
  const res = await t.h.post(
    email,
    "/authority/keeper.invite/draft",
    { class: "root", email: `person${n}@example.com`, display: "CD", note: "Invite an approver." },
    AUTHORITY_DRAFT_FORM,
  );
  return res;
}

async function decide(
  t: Awaited<ReturnType<typeof setup>>,
  link: { body: string; intent: string; return: string; door?: string },
) {
  const { record } = signed(link.body, t.a);
  t.clock.t = t.L.t + MIN;
  return await t.h.post(ALICE, link.return, {
    intent: link.intent,
    record,
    ...(link.door === undefined ? {} : { door: link.door }),
  });
}

describe("the console's authority routes", () => {
  it("drafts, hands the signer a link bound to the body, and records through the ledger writer", async () => {
    const t = await setup();
    const res = await draft(t);
    expect(res.status).toBe(200);
    const link = linkOf(res.body);
    expect(link.return).toBe("/authority/keeper.invite/decide");
    const out = await decide(t, link);
    expect(out.status).toBe(200);
    expect(out.body).toContain("The ledger writer wrote this decision at position 1");
    expect(t.outcomes.snapshot()).toEqual([{ kind_class: "root", sign_outcome: "accepted", count: 1 }]);
  });

  // the spare's enrol path. credential.add comes back with a claim the console never saw, so its draft goes to the
  // signer's enrolment page with every passkey the install has seen excluded, and its token is bound to the enrolment
  // challenge; the keeper's existing passkey signs the finished body there.
  it("drafts a spare as credential.add for the enrolment page, bound to its challenge, and the ledger writer records it", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      "/authority/credential.add/draft",
      { class: "root", fields: "{}", note: "A spare on my phone." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/enrol#([A-Za-z0-9_-]+)"/.exec(res.body);
    if (m === null) throw new Error("no enrol link");
    const link = JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8"));
    expect(link.return).toBe("/authority/credential.add/decide");
    expect(link.credentials.map((c: { id: string }) => c.id)).toEqual([t.a.credential_id]);
    expect(link.exclude).toEqual([t.a.credential_id]);
    const spare = newKey(K1, true);
    const pre = JSON.parse(link.body);
    const full = canon({ ...pre, credential: claimOf(spare) });
    const record = canon({
      v: 2,
      body_c14n: full,
      sig: assertion(t.a, full),
      ceremonies: [ceremonyFor(spare, enrolChallenge(pre) ?? "")],
    });
    t.clock.t = t.L.t + MIN;
    // The token is the enrolment's: a reply for another challenge is refused before the notary.
    const other = canon({ ...pre, nonce: "AAAAAAAAAAAAAAAAAAAAAA" });
    const forged = canon({
      v: 2,
      body_c14n: canon({ ...JSON.parse(other), credential: claimOf(spare) }),
      sig: assertion(t.a, other),
    });
    expect((await t.h.post(ALICE, link.return, { intent: link.intent, record: forged })).status).toBe(400);
    const out = await t.h.post(ALICE, link.return, { intent: link.intent, record });
    expect(out.status, out.body).toBe(200);
    expect(t.outcomes.snapshot()).toEqual([{ kind_class: "root", sign_outcome: "accepted", count: 1 }]);
  });

  it("refuses a reply carrying any body but the one it drafted, before the ledger writer sees it", async () => {
    let calls = 0;
    const t = await setup({
      invoke: () => {
        calls += 1;
        return Promise.resolve({ status: 200, outcome: "landed", seq: 9, record_hash: "a".repeat(64) });
      },
    });
    const link = linkOf((await draft(t)).body);
    const other = linkOf((await draft(t, 3)).body);
    // The second draft's body under the first draft's intent: a signer that swapped the body.
    const out = await decide(t, { ...link, body: other.body });
    expect(out.status).toBe(400);
    expect(calls).toBe(0);
    expect(t.outcomes.snapshot()).toEqual([]);
  });

  it("answers 409 re-sign when another exact-link record took the head first, and counts it", async () => {
    const t = await setup();
    const first = linkOf((await draft(t, 2)).body);
    const second = linkOf((await draft(t, 3)).body);
    expect((await decide(t, first)).status).toBe(200);
    const lost = await decide(t, second);
    expect(lost.status).toBe(409);
    expect(lost.body).toContain("Someone signed first. Look again and sign again");
    expect(t.outcomes.snapshot()).toEqual([
      { kind_class: "root", sign_outcome: "accepted", count: 1 },
      { kind_class: "root", sign_outcome: "re_sign", count: 1 },
    ]);
  });

  it("counts every ledger writer answer once, by closed labels, and an unreadable answer as unavailable", async () => {
    for (const [answer, outcome, status] of [
      [{ status: 422, outcome: "refused", reason: "unlicensed" }, "fold_refused", 422],
      [{ status: 409, outcome: "refused", reason: "contended" }, "contended", 422],
      [{ status: 503, outcome: "refused", reason: "unavailable" }, "unavailable", 503],
      [{ outcome: "refused", reason: "a word the ledger writer never says" }, "unavailable", 503],
      ["junk", "unavailable", 503],
    ] as const) {
      const t = await setup({ invoke: () => Promise.resolve(answer) });
      const out = await decide(t, linkOf((await draft(t)).body));
      expect(out.status, JSON.stringify(answer)).toBe(status);
      expect(t.outcomes.snapshot()).toEqual([{ kind_class: "root", sign_outcome: outcome, count: 1 }]);
    }
    const thrown = await setup({ invoke: () => Promise.reject(new Error("network")) });
    expect((await decide(thrown, linkOf((await draft(thrown)).body))).status).toBe(503);
    expect(thrown.outcomes.snapshot()).toEqual([{ kind_class: "root", sign_outcome: "unavailable", count: 1 }]);
    for (const o of SIGN_OUTCOMES) expect(LABEL_DOMAINS.sign_outcome as readonly string[]).toContain(o);
    for (const c of KIND_CLASS_LABELS) expect(LABEL_DOMAINS.kind_class as readonly string[]).toContain(c);
    expect(SIGN_OUTCOMES).toEqual(["accepted", ...NOTARY_OWN_REFUSALS, "fold_refused"]);
    // Every kernel word is counted as fold_refused, never as a member of its own.
    const kernelWords = NOTARY_REFUSALS.filter((r) => !(NOTARY_OWN_REFUSALS as readonly string[]).includes(r));
    expect(kernelWords.length).toBeGreaterThan(0);
    for (const w of kernelWords) expect(SIGN_OUTCOMES as readonly string[]).not.toContain(w);
  });

  it("says the code S3 refused the record's write with, and nothing a code's shape does not allow", async () => {
    const refused = { outcome: "refused", reason: "unavailable", store_put: "AccessDenied" };
    const t = await setup({ invoke: () => Promise.resolve(refused) });
    const out = await decide(t, linkOf((await draft(t)).body));
    expect(out.status).toBe(503);
    expect(out.body).toContain("The ledger&#39;s storage refused the write (AccessDenied). Nothing of it was written.");
    for (const odd of [
      { ...refused, store_put: "<b>Access Denied</b>" },
      { ...refused, reason: "degraded" },
    ]) {
      const u = await setup({ invoke: () => Promise.resolve(odd) });
      const page = await decide(u, linkOf((await draft(u)).body));
      expect(page.body, JSON.stringify(odd)).not.toContain("storage refused");
      expect(page.body).not.toContain("Access Denied");
    }
  });

  it("drafts only for a confirmed approver, and says why in a closed sentence", async () => {
    const t = await setup();
    const res = await draft(t, 2, BOB);
    expect(res.status).toBe(422);
    expect(res.body).toContain("You are not a confirmed approver of this install");
  });

  it("logs authority.decide.unreached with the host, class, failure and ms when the writer is not reached", async () => {
    const secret = "SECRETTOKENVALUE0123";
    for (const [error, want] of [
      [
        new ProxyRefusedError("lambda.us-east-1.amazonaws.com", 403, "EGRESS_HOST_REFUSED", undefined),
        {
          host: "lambda.us-east-1.amazonaws.com",
          error_class: "ProxyRefusedError",
          failure: "network",
          proxy_status: 403,
        },
      ],
      [
        new TransportError(
          "deadline",
          `no whole response from lambda.us-east-1.amazonaws.com ${secret}`,
          "lambda.us-east-1.amazonaws.com",
        ),
        {
          host: "lambda.us-east-1.amazonaws.com",
          error_class: "TransportError",
          failure: "deadline",
          proxy_status: null,
        },
      ],
      [new Error(secret), { host: null, error_class: "other", failure: null, proxy_status: null, error_name: "Error" }],
      [
        new AwsError("lambda", "Invoke", "denied", 403, "AccessDeniedException", "abc-123"),
        {
          host: null,
          error_class: "other",
          error_name: "AwsError",
          aws_kind: "denied",
          aws_status: 403,
          aws_code: "AccessDeniedException",
          aws_request_id: "abc-123",
        },
      ],
      [
        new AwsError("lambda", "Invoke", "conflict", 409, "ResourceConflictException", null),
        { error_name: "AwsError", aws_kind: "conflict", aws_status: 409, aws_code: "ResourceConflictException" },
      ],
    ] as const) {
      const t = await setup({ invoke: () => Promise.reject(error) });
      const out = await decide(t, linkOf((await draft(t)).body));
      expect(out.status).toBe(503);
      if (error instanceof ProxyRefusedError || error instanceof AwsError) {
        expect(out.body).toContain("The ledger writer was not reached");
        expect(out.body).toContain("Nothing of it was written");
      } else {
        expect(out.body).toContain("The ledger writer did not answer");
        expect(out.body).toContain("Open Ledger again to check");
        expect(out.body).not.toContain("sign again");
        expect(out.body).not.toContain("Nothing of it was written");
      }
      const logged = t.lines
        .map((l) => JSON.parse(l) as Record<string, unknown>)
        .filter((l) => l.msg === "authority.decide.unreached");
      expect(logged).toHaveLength(1);
      expect(logged[0]).toMatchObject({ level: "warn", ...want });
      expect(typeof logged[0]?.ms).toBe("number");
      if (error instanceof AwsError) {
        expect(logged[0]?.error_message).toMatch(/^[0-9a-f]{32}$/);
      } else if (!(error instanceof TransportError)) {
        // a plain Error's text is not fixed by the product: no digest of it
        expect(logged[0]?.error_message ?? null).toBeNull();
      }
      expect(t.lines.join("\n")).not.toContain(secret);
    }
    // a writer that answers, however it answers, logs no such line
    const ok = await setup();
    await decide(ok, linkOf((await draft(ok)).body));
    expect(ok.lines.some((l) => l.includes("authority.decide.unreached"))).toBe(false);
  });

  it("logs console.request with the route template, never the path, the kind or the body", async () => {
    const t = await setup();
    const link = linkOf((await draft(t)).body);
    await decide(t, link);
    const requests = t.lines
      .map((l) => JSON.parse(l) as Record<string, unknown>)
      .filter((l) => l.msg === "console.request");
    expect(requests.map((r) => r.path)).toEqual(["/authority/:kind/draft", "/authority/:kind/decide"]);
    for (const line of t.lines) {
      expect(line).not.toContain("keeper.invite");
      expect(line).not.toContain(link.intent);
    }
  });
});

// A Settings row's generated form posts here. The class and the effect are the console's to compute, never the form's;
// the warrant line is recomputed from the drafted body; the draft is this session's alone.
describe("a generated policy form through the draft route", () => {
  const packs = { key: "rules.packs", op: "add", v: '"cognito"', note: "More rules.", class: "restraint" };

  it("drafts the class the kernel computes, whatever class the form posted, and shows the warrant words", async () => {
    const t = await setup();
    const res = await t.h.post(ALICE, "/authority/policy.change/draft", packs, AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(200);
    expect(res.body).toContain("Makes Warden louder. Takes effect once signed.");
    const body = JSON.parse(linkOf(res.body).body);
    expect(body.effect.class).toBe("loud");
    expect(body.change).toEqual({ key: "rules.packs", op: "add", value: "cognito" });
  });

  it("refuses a form it cannot read and a change the row refuses, in one plain sentence each", async () => {
    const t = await setup();
    const bad = await t.h.post(ALICE, "/authority/policy.change/draft", { ...packs, v: "[" }, AUTHORITY_DRAFT_FORM);
    expect(bad.status).toBe(422);
    expect(bad.body).toContain("The form did not hold a value this setting can take.");
    const same = await t.h.post(
      ALICE,
      "/authority/policy.change/draft",
      { ...packs, op: "add", v: '"core"' },
      AUTHORITY_DRAFT_FORM,
    );
    expect(same.status).toBe(422);
    expect(same.body).toContain("That is already the value, so there is nothing to sign.");
  });

  it("keeps an unsigned draft to the session that made it: another person cannot return it", async () => {
    const t = await setup();
    const res = await t.h.post(ALICE, "/authority/policy.change/draft", packs, AUTHORITY_DRAFT_FORM);
    const link = linkOf(res.body);
    const { record } = signed(link.body, t.a);
    t.clock.t = t.L.t + MIN;
    const stolen = await t.h.post(BOB, link.return, { intent: link.intent, record });
    expect(stolen.status).toBeGreaterThanOrEqual(400);
    expect(t.outcomes.snapshot()).toEqual([]);
  });
});

// the quiet form names the first-week window while the fold says it is open, and only for a quiet.
describe("the first-week window on the quiet form", () => {
  const quiet = { key: "rules.shadow_days", op: "set", v: "8", note: "Settle in.", class: "quiet" };
  const packs = { key: "rules.packs", op: "add", v: '"cognito"', note: "More rules.", class: "loud" };
  const LINE = /First week, until \d+ \w+ \d{4}, \d\d:\d\d UTC: a quiet signed by one approver .* waits 1 hour/;

  it("names it on a quiet while the run facts open it, and not on a louder change or once it is closed", async () => {
    const t = await setup();
    const open = { first_complete_ms: t.L.t - DAY, runs: [] };
    // The quiet's basis is the newest board (wires it from the state bucket); here it names nothing quieted.
    const quietBasis = async () => ({
      run_id: "01JA0000000000000000000000",
      report_hash: "e".repeat(64),
      quiets: [],
      quiets_total: 0,
    });
    t.h.deps.authority = {
      ...(t.h.deps.authority as AuthorityConsoleDeps),
      quietBasis,
      fold: () => Promise.resolve(fold(t.L.input({ run_facts: open }), t.L.now())),
    };
    const res = await t.h.post(ALICE, "/authority/policy.change/draft", quiet, AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(200);
    expect(JSON.parse(linkOf(res.body).body).effect.class).toBe("quiet");
    expect(res.body).toMatch(LINE);
    const loud = await t.h.post(ALICE, "/authority/policy.change/draft", packs, AUTHORITY_DRAFT_FORM);
    expect(loud.status).toBe(200);
    expect(loud.body).not.toMatch(LINE);
    t.h.deps.authority = {
      ...(t.h.deps.authority as AuthorityConsoleDeps),
      fold: () =>
        Promise.resolve(fold(t.L.input({ run_facts: { ...open, first_complete_ms: t.L.t - 8 * DAY } }), t.L.now())),
    };
    const closed = await t.h.post(ALICE, "/authority/policy.change/draft", quiet, AUTHORITY_DRAFT_FORM);
    expect(closed.status).toBe(200);
    expect(closed.body).not.toMatch(LINE);
  });

  it("names it on the assurance panel from the same fold", async () => {
    const t = await setup();
    const at = (first: number) =>
      (t.h.deps.authority = {
        ...(t.h.deps.authority as AuthorityConsoleDeps),
        fold: () => Promise.resolve(fold(t.L.input({ run_facts: { first_complete_ms: first, runs: [] } }), t.L.now())),
      });
    at(t.L.t - DAY);
    const open = await t.h.get(ALICE, "/assurance");
    expect(open.status).toBe(200);
    expect(open.body).toMatch(LINE);
    at(t.L.t - 8 * DAY);
    expect((await t.h.get(ALICE, "/assurance")).body).not.toMatch(LINE);
  });
});

// an allowlist change names what it quiets in the newest run, as that run measured it. Until a run has, the console asks
// the next run to measure it and says so; it never drafts against a guess.
describe("an allowlist change drafted against what a run measured", () => {
  const form = { key: "allowlists.intentionally_public_buckets", op: "add", v: "public-site", note: "Our site." };
  const change = { key: form.key, op: "add", value: "public-site" };

  it("asks the next run to measure it, then drafts with the measured basis and the ceiling chosen on the form", async () => {
    const t = await setup();
    const asked: unknown[] = [];
    let measured: { quiets: string[]; quiets_total: number } | null = null;
    t.h.deps.authority = {
      ...(t.h.deps.authority as AuthorityConsoleDeps),
      quietBasis: () =>
        Promise.resolve(
          measured === null ? null : { run_id: "01JA0000000000000000000000", report_hash: "e".repeat(64), ...measured },
        ),
      measureLater: (c, actor) => {
        asked.push({ c, actor });
        return Promise.resolve(true);
      },
    };
    const first = await t.h.post(ALICE, "/authority/policy.change/draft", form, AUTHORITY_DRAFT_FORM);
    expect(first.status).toBe(422);
    expect(first.body).toContain(escHtml(EFFECT_REFUSAL_WORDS.measure_queued));
    expect(asked).toEqual([{ c: change, actor: expect.any(String) }]);
    // The next run measured it: it quiets one finding today, and the form chose a ceiling of 3.
    measured = { quiets: ["aaaaaaaaaa"], quiets_total: 1 };
    const res = await t.h.post(
      ALICE,
      "/authority/policy.change/draft",
      { ...form, ceiling: "3" },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status, res.body).toBe(200);
    expect(JSON.parse(linkOf(res.body).body).effect).toMatchObject({
      class: "quiet",
      basis: { run_id: "01JA0000000000000000000000", report_hash: "e".repeat(64) },
      quiets: ["aaaaaaaaaa"],
      quiets_total: 1,
      ceiling: 3,
    });
    // A ceiling outside what the kernel allows for that count is refused.
    const wide = await t.h.post(
      ALICE,
      "/authority/policy.change/draft",
      { ...form, ceiling: "5" },
      AUTHORITY_DRAFT_FORM,
    );
    expect(wide.status).toBe(422);
  });

  it("says so when the ask could not be written, and drafts nothing", async () => {
    const t = await setup();
    t.h.deps.authority = {
      ...(t.h.deps.authority as AuthorityConsoleDeps),
      quietBasis: () => Promise.resolve(null),
      measureLater: () => Promise.resolve(false),
    };
    const res = await t.h.post(ALICE, "/authority/policy.change/draft", form, AUTHORITY_DRAFT_FORM);
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(EFFECT_REFUSAL_WORDS.measure_unavailable));
    expect(res.body).not.toContain(escHtml(EFFECT_REFUSAL_WORDS.measure_queued));
  });
});

describe("Settings decoy controls", () => {
  for (const kind of EMBER_DRAFT_KINDS) {
    it(`renders, signs and folds ${kind}`, async () => {
      const t = await setup({ features: ["watch"], realPasskey: true });
      const hash = "ab".repeat(32);
      const registry = {
        salt: "37".repeat(32),
        count: 1,
        embers: [{ kind: "secret", h: hash, type_label: "Secrets Manager secret" }],
      };
      signPolicy(t.L, t.a, { key: "assets.embers", op: "set", value: registry });
      t.L.wait(13 * 60 * MIN);

      const drill = kind === "ember.drill";
      const start = Math.ceil((t.L.t + 13 * 60 * MIN) / MIN) * MIN;
      const startField = iso(start).slice(0, 16);
      const endField = iso(start + (drill ? 15 * MIN : DAY)).slice(0, 16);
      const principal = `arn:aws:iam::${t.L.account}:role/fixture-reader`;
      t.h.clock.now = new Date(t.L.t);
      const state = foldNow(t.L);
      expect(state.policy["assets.embers"]).toEqual(registry);
      const html = emberControlsHtml(state, t.h.intent(ALICE, AUTHORITY_DRAFT_FORM), t.L.t);
      const fields = fillDraftForm(html, kind, {
        principal,
        ember_h: hash,
        ...(drill ? { ember_start: startField } : {}),
        ember_end: endField,
        note: "Review access to the test decoy.",
      });
      const body = await checkDraft(t, kind, fields);
      const expected = {
        principal_arn_sha256: emberPrincipalHash(principal),
        h: [hash],
        ...(drill ? { not_before: `${startField}:00Z`, not_after: `${endField}:00Z` } : { expires: `${endField}:00Z` }),
      };
      expect(body).toMatchObject(expected);
      t.L.wait(start + MIN - t.L.t);
      const records = foldNow(t.L).witness_records;
      expect(drill ? records.drills : records.exceptions).toEqual([expect.objectContaining(expected)]);
    });
  }
});

// a Settings › Defend form posts here like any setting. The body is built from the person's choice and the ledger; the
// class is the kernel's; a form the console will not draft is refused in one plain sentence.
describe("a Settings › Defend form through the draft route", () => {
  it.each(DEFEND_DRAFT_CASES)("$kind/$variant drafts, renders, signs and folds", async (row) => {
    const t = await (row.kind === "defend.enable"
      ? setup({ defendLicence: true, realPasskey: true })
      : setup({ estate: estate(true), realPasskey: true }));
    const authority = t.h.deps.authority;
    if (!authority) throw new Error("missing authority fixture");
    if ("member" in row) authority.reviewMemberDeployment = async () => row.member;
    if ("local" in row) authority.reviewDefendStandDown = async () => row.local;
    const note = "Review this Defend change.";
    if (row.kind === "defend.resume") {
      t.L.put("defend.pause", K1, { reason: note }, { key: t.a, link: "anchor" });
    }
    function controls() {
      t.h.clock.now = new Date(t.L.t);
      return { access: { kind: "keeper" as const, intent: t.h.intent(ALICE, AUTHORITY_DRAFT_FORM) }, holds: [] };
    }
    let html: string;
    if (row.kind === "defend.order_end" || row.kind === "defend.order_review") {
      await checkDraft(
        t,
        "defend.order",
        fillDraftForm(defendSection(foldNow(t.L), t.L.t, controls()), "defend.order", {
          ...NIGHT_WATCH_DRAFT_VALUES,
          note,
        }),
      );
      const issued = t.L.head;
      if (issued === null) throw new Error("missing issued order");
      t.L.signCheckpoint({
        account_id: t.L.account,
        notices: [{ record_hash: issued.hash, sent_at: iso(t.L.t + MIN) }],
      });
      t.L.wait(10 * DAY);
      const state = foldNow(t.L);
      const order = ordersInForce(state, t.L.now()).find((candidate) => candidate.body_sha256 === issued.body_sha256);
      if (order === undefined) throw new Error("missing effective order");
      html =
        row.kind === "defend.order_end"
          ? defendSection(state, t.L.t, controls())
          : renderRehearsalReport({ order, rows: [], complete: true, now_ms: t.L.t, intent: controls().access.intent });
    } else if (row.variant === "managed") {
      const template = bundledTemplate(row.values.order_template);
      if (template === null) throw new Error("missing template");
      html = renderTemplatePage({
        template: template.template,
        review: null,
        intent: controls().access.intent,
        regions: "us-east-1",
      });
    } else {
      html = defendSection(foldNow(t.L), t.L.t, controls());
    }
    // Each page contributes its real hidden controls, including the chosen order or template and the report digest.
    const values = Object.fromEntries(Object.entries(row.values).filter(([name]) => name !== "order_template"));
    const body = await checkDraft(t, row.kind, fillDraftForm(html, row.kind, { ...values, note }));
    if ("field" in row) expect(body).toHaveProperty(row.field);
    expect(body.member_deployment).toEqual("member" in row ? row.member : undefined);
    expect(body.local_deployment).toEqual("local" in row ? row.local : undefined);
    if (row.kind === "defend.order") expect(body.subtype).toBe(row.variant === "managed" ? "managed" : "night_watch");
  });

  it("drafts Turn on from the kind ticked, with the kernel's class, and shows the signer link", async () => {
    const t = await setup({ defendLicence: true });
    const res = await t.h.post(
      ALICE,
      "/authority/defend.enable/draft",
      { defend_form: "1", defend_class: "identity", note: "Let it act.", class: "quiet" },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status, res.body).toBe(200);
    const body = JSON.parse(linkOf(res.body).body);
    expect(body).toMatchObject({ kind: "defend.enable", classes: ["identity"], scope: { clusters: [] } });
  });

  it("binds the staged same-release member review into the passkey warrant and refuses an unread review", async () => {
    const t = await setup({ defendLicence: true });
    const ref = { release_sha256: "a".repeat(64), apply: "c".repeat(64), expiry: null };
    const review = vi.fn<NonNullable<AuthorityConsoleDeps["reviewMemberDeployment"]>>().mockResolvedValue(ref);
    t.h.deps.authority = { ...(t.h.deps.authority as AuthorityConsoleDeps), reviewMemberDeployment: review };
    const draft = () =>
      t.h.post(
        ALICE,
        "/authority/defend.enable/draft",
        { defend_form: "1", defend_class: "identity", note: "Let it act." },
        AUTHORITY_DRAFT_FORM,
      );
    const response = await draft();
    expect(response.status, response.body).toBe(200);
    expect(JSON.parse(linkOf(response.body).body)).toMatchObject({ kind: "defend.enable", member_deployment: ref });
    expect(review).toHaveBeenCalledOnce();
    expect(review.mock.calls[0]?.[1]).toMatchObject({ kind: "defend.enable", fields: { classes: ["identity"] } });
    review.mockRejectedValueOnce(new Error("unread"));
    expect((await draft()).status).toBe(409);
  });

  // the console form path. Without a Defend licence Turn on is refused in a plain sentence.
  it("refuses Turn on without a Defend licence, in a plain sentence", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      "/authority/defend.enable/draft",
      { defend_form: "1", defend_class: "identity", note: "Let it act.", class: "quiet" },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(DEFEND_FORM_WORDS.no_licence as string));
  });

  it("refuses Turn off while Defend is off, in a plain sentence", async () => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      "/authority/defend.disable/draft",
      { defend_form: "1", note: "Off." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain("Defend is off, so there is nothing of it to pause, turn off or limit.");
  });
});

// the kernel still reads these kinds, but nothing at launch acts on one, so the draft route, Pending's Approve,
// sign-offline and submit refuse them with one closed sentence that says what this release does instead.
describe("kinds nothing in this release acts on, through the draft route", () => {
  const refused = [
    "cluster.enrol",
    "cluster.rekey",
    "cluster.unenrol",
    "witness.bind",
    "witness.change",
    "witness.ack",
    "chain.acknowledge",
    "proof.end",
  ] as const;
  // The stolen-key test's four signed records left the list in alpha.4 (the drill Proof): its order, its signed
  // statement, the statement's publication and taking a publication back are drafted through their own form
  // (proof-forms.ts). The early end stays: a run stops at its window's end and by its own stop command.
  const left = ["proof.order", "proof.seal", "proof.publish", "proof.withdraw", "ember.except", "ember.drill"] as const;

  it("names the withheld kinds, each a kind the kernel reads, and keeps the alert channels", () => {
    expect(Object.keys(NOT_IN_RELEASE_WORDS).sort()).toEqual([...refused].sort());
    expect([...NOT_IN_RELEASE_KINDS].sort()).toEqual([...refused].sort());
    for (const kind of refused) expect(AUTHORITY_KINDS).toContain(kind);
    expect(Object.keys(NOT_IN_RELEASE_WORDS)).not.toContain("witness.channels");
  });

  it("requires typed forms for proof and decoy decisions", () => {
    for (const kind of left) {
      expect(NOT_IN_RELEASE_KINDS as readonly string[], kind).not.toContain(kind);
      expect(draftRouteClass(kind), kind).toBe("form");
    }
  });

  it("says each in one true, plain sentence a page may show", () => {
    for (const [kind, words] of Object.entries(NOT_IN_RELEASE_WORDS)) {
      expect(words, kind).toMatch(/this release/i);
      expect(words, kind).not.toMatch(/after launch|later|soon/);
      expect(witnessViolations(words), kind).toEqual([]);
      expect(plainViolations(words, { keepers: 1 }), kind).toEqual([]);
      expect(attackViolations(words), kind).toEqual([]);
      expect(claimViolations(words), kind).toEqual([]);
    }
  });

  it.each(refused)("refuses %s with words that say this release does not act on it", async (kind) => {
    const t = await setup();
    const res = await t.h.post(
      ALICE,
      `/authority/${kind}/draft`,
      { class: KIND_CLASSES[kind][0] as string, fields: "{}", note: "By hand." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(422);
    const words = NOT_IN_RELEASE_WORDS[kind];
    expect(res.body).toContain(escHtml(words));
    expect(res.body).not.toContain("sign.wardensec.example.com");
  });
});

// the console builds a body from a form's fields and the finding's alone. The route reads one closed table over every
// kind; a kind with its own form is drafted only through it, and a page's own fields are held to what the kernel does
// not already refuse.
describe("the draft route drafts only from a kind's own form", () => {
  const ofClass = (c: DraftRouteClass) => AUTHORITY_KINDS.filter((k) => draftRouteClass(k) === c);
  const raw = (t: Awaited<ReturnType<typeof setup>>, kind: string, fields: string, cls?: string) =>
    t.h.post(
      ALICE,
      `/authority/${kind}/draft`,
      { class: cls ?? (KIND_CLASSES[kind as keyof typeof KIND_CLASSES][0] as string), fields, note: "By hand." },
      AUTHORITY_DRAFT_FORM,
    );
  const refusedWith = (res: { status: number; body: string }, words: string) => {
    expect(res.status).toBe(422);
    expect(res.body).toContain(escHtml(words));
    expect(res.body).not.toContain("sign.wardensec.example.com");
  };
  const FORM_REQUIRED = "This decision is drafted from its own page, not from fields posted by hand.";
  const NO_FORM = "The console has no form for this decision, so it does not draft one.";
  const ENROLMENT = "This kind is made at a passkey enrolment";

  it("covers every kind the kernel reads, once", () => {
    expect(Object.keys(DRAFT_ROUTE_KINDS).sort()).toEqual([...AUTHORITY_KINDS].sort());
    expect(ofClass("ceremony").sort()).toEqual(["genesis", "regenesis"]);
    expect(ofClass("not_in_release").sort()).toEqual([...NOT_IN_RELEASE_KINDS].sort());
    // a kind whose console form is owed; this list may only shrink: a case closes and a baseline is taught through
    // their own forms. None is owed now.
    expect(ofClass("owed_form")).toEqual([]);
    for (const kind of ["baseline.accept", "case.close", "case.downgrade"] as const) {
      expect(draftRouteClass(kind), kind).toBe("form");
    }
    expect(ofClass("page_fields").sort()).toEqual(
      [
        "approve",
        "countermand",
        "credential.add",
        "credential.freeze",
        "credential.revoke",
        "install.decommission",
        "keeper.accept",
        "keeper.confirm",
        "keeper.remove",
        "release.adopt",
        "veto",
        "withdraw",
      ].sort(),
    );
    // people.set is a form kind (a reader, by the email form) that a page may also post as a removal (role none).
    const people = DRAFT_ROUTE_KINDS["people.set"];
    expect(people.route === "form" && people.marker === "email" && people.orPageFields === true).toBe(true);
  });

  it.each(AUTHORITY_KINDS.filter((k) => draftRouteClass(k) === "form"))(
    "refuses %s posted as raw fields without its form",
    async (kind) => {
      const t = await setup({ defendLicence: true });
      refusedWith(await raw(t, kind, "{}"), FORM_REQUIRED);
    },
  );

  it("refuses a raw keeper.invite, a raw install.params naming a fixed parameter, a raw rule and a raw tick", async () => {
    const t = await setup();
    refusedWith(await raw(t, "keeper.invite", inviteFields(t.L)), FORM_REQUIRED);
    const params = canon({ changes: [{ param: "GenesisHash", before_sha256: "a".repeat(64), value: "x" }] });
    refusedWith(await raw(t, "install.params", params), FORM_REQUIRED);
    const rule = canon({ change: { key: "rules.custom", op: "add", value: { id: "r" } } });
    refusedWith(await raw(t, "policy.change", rule, "loud"), FORM_REQUIRED);
    refusedWith(await raw(t, "suppress", canon({ read_counter_evidence: true })), FORM_REQUIRED);
  });

  it("refuses the ceremony kinds as enrolments", async () => {
    const t = await setup();
    for (const kind of ["genesis", "regenesis"]) refusedWith(await raw(t, kind, "{}"), ENROLMENT);
    // An acceptance is drafted only for the person an open invitation names; anyone else's post drafts nothing.
    refusedWith(await raw(t, "keeper.accept", "{}"), "This invitation is not open for you");
  });

  it("holds a page's fields to what the kernel does not refuse on its own", async () => {
    const t = await setup();
    const bad = "The form's fields are not a decision the console can draft.";
    // a reason the console fills in itself, posted ready-made.
    const ref = { ref: { seq: 0, body_sha256: "a".repeat(64) }, ref_body_c14n: "{}" };
    refusedWith(await raw(t, "veto", canon({ ...ref, reason: "mine" }), "standdown"), bad);
    refusedWith(await raw(t, "credential.freeze", canon({ credential_id: "c", reason: "lost" })), bad);
    refusedWith(await raw(t, "keeper.remove", canon({ keeper_id: keeperId(2), reason: "left" })), bad);
    refusedWith(
      await raw(t, "credential.revoke", canon({ credential_id: "c", spki_sha256: "b".repeat(64), reason: "x" })),
      bad,
    );
    // a reader is added through the email form only; a page posts people.set only as a removal.
    const reader = canon({ email_hmac: "b".repeat(64), display: "CD", role: "viewer" });
    refusedWith(await raw(t, "people.set", reader), FORM_REQUIRED);
    const removal = await raw(t, "people.set", canon({ email_hmac: "b".repeat(64), display: "CD", role: "none" }));
    expect(removal.body).not.toContain(escHtml(FORM_REQUIRED));
    // release.adopt is only a form Install › Version offers; a console that knows no release offers none, so it
    // refuses even a well-formed authority form (stocked-releases.test.ts drafts the offered one).
    const adopt = { version: "1.0.0", release_sha256: "c".repeat(64), kernel_sha256: "d".repeat(64), trust: {} };
    refusedWith(await raw(t, "release.adopt", canon({ ...adopt, from: { seq: 1 } })), FORM_REQUIRED);
    refusedWith(await raw(t, "release.adopt", canon({ version: "1.0.0" })), FORM_REQUIRED);
    refusedWith(await raw(t, "release.adopt", canon(adopt)), FORM_REQUIRED);
    // the uninstall page's own reason is its body's, and stays.
    const decommission = await raw(
      t,
      "install.decommission",
      canon({ reason: "retire", release_sha256: "c".repeat(64), not_before: iso(t.L.t), expires: iso(t.L.t + DAY) }),
    );
    expect(decommission.body).not.toContain(escHtml(bad));
    // a spare is still drafted from the empty fields its page posts.
    expect((await raw(t, "credential.add", "{}", "root")).status).toBe(200);
  });

  it("refuses an approve of a decision of a kind nothing at launch acts on, in that kind's words", async () => {
    const t = await setup();
    const target = canon({ kind: "witness.bind" });
    const fields = canon({ ref: { seq: 1, body_sha256: "a".repeat(64) }, ref_body_c14n: target });
    refusedWith(await raw(t, "approve", fields, "root"), NOT_IN_RELEASE_WORDS["witness.bind"]);
  });

  it("lands every kind in exactly its table's outcome", async () => {
    const t = await setup();
    for (const kind of AUTHORITY_KINDS) {
      const res = await raw(t, kind, "{}");
      const route = DRAFT_ROUTE_KINDS[kind];
      const after = (NOT_IN_RELEASE_WORDS as Record<string, string>)[kind];
      if (route.route === "not_in_release") refusedWith(res, after ?? "");
      else if (route.route === "owed_form") refusedWith(res, NO_FORM);
      else if (route.route === "form") refusedWith(res, FORM_REQUIRED);
      else if (route.route === "ceremony") refusedWith(res, ENROLMENT);
      else if (kind !== "release.adopt") {
        // a page's fields reach the draft (empty release.adopt fields are not its authority form).
        expect(res.body, kind).not.toContain(escHtml(FORM_REQUIRED));
        expect(res.body, kind).not.toContain(escHtml(NO_FORM));
      }
    }
    const ok = await draft(t);
    expect(ok.status).toBe(200);
    expect(linkOf(ok.body).return).toBe("/authority/keeper.invite/decide");
  });
});

// a recorded install.params decision leads back to the list it was drafted from.
describe("the Recorded page's way back", () => {
  it("leads an install.params decision to Install › Parameters, and the others where they were", () => {
    expect(recordedBack("install.params")).toEqual({
      href: "/install#parameters",
      label: "Back to Install › Parameters",
    });
    expect(recordedBack("suppress").href).toBe("/settings#exceptions");
    expect(recordedBack("release.adopt").href).toBe("/release");
    expect(recordedBack("install.decommission").href).toBe("/uninstall");
    for (const kind of ["trust.restrict", "recovery.set"]) expect(recordedBack(kind).href).toBe("/settings#people");
    for (const kind of ["witness.channels", "secret.stage"]) expect(recordedBack(kind).href).toBe("/settings#alerts");
    expect(recordedBack("defend.order_end").href).toBe("/settings#defend");
    const caseId = "a".repeat(64);
    expect(recordedBack("case.close", { caseId }).href).toBe(`/c/${caseId}`);
    expect(recordedBack("case.downgrade", { caseId: "bad/id" }).href).toBe("/cases");
  });
});

describe("pre-draft checks on Settings › People authority routes", () => {
  it("refuses credential.revoke, keeper.remove, quorum.set and floor raises before drafting on lockout or unmet requirements, and drafts a freeze of the last passkey", async () => {
    const t = await setup();
    const state = await t.h.deps.authority?.fold();
    const cred = state?.roster.keepers[0]?.credentials[0];
    if (cred === undefined) throw new Error("missing sole credential");

    const revoke = await t.h.post(
      ALICE,
      "/authority/credential.revoke/draft",
      {
        class: "restraint",
        fields: canon({ credential_id: cred.credential_id, spki_sha256: cred.spki_sha256 }),
        note: "Retire key.",
      },
      AUTHORITY_DRAFT_FORM,
    );
    expect(revoke.status).toBe(422);
    expect(revoke.body).not.toContain("/warrant#");
    expect(revoke.body).toContain("Add a spare passkey or confirm a second approver first.");

    const freeze = await t.h.post(
      ALICE,
      "/authority/credential.freeze/draft",
      {
        class: "restraint",
        fields: canon({ credential_id: cred.credential_id }),
        freeze_reason: "lost",
        note: "Lost phone.",
      },
      AUTHORITY_DRAFT_FORM,
    );
    // A freeze lapses by itself after 72 hours, so the emergency freeze drafts (the page warns before signing).
    expect(freeze.status).toBe(200);
    expect(freeze.body).toContain("/warrant#");

    const remove = await t.h.post(
      ALICE,
      "/authority/keeper.remove/draft",
      {
        class: "root",
        fields: canon({ keeper_id: K1 }),
        remove_reason: "left",
        note: "Leaving.",
      },
      AUTHORITY_DRAFT_FORM,
    );
    expect(remove.status).toBe(422);
    expect(remove.body).not.toContain("/warrant#");
    expect(remove.body).toContain("Add a spare passkey or confirm a second approver first.");

    const quorum = await t.h.post(
      ALICE,
      "/authority/quorum.set/draft",
      {
        class: "root",
        quiet: "1",
        access: "1",
        root: "2",
        defend: "1",
        note: "Raise approvals needed.",
      },
      AUTHORITY_DRAFT_FORM,
    );
    expect(quorum.status).toBe(422);
    expect(quorum.body).not.toContain("/warrant#");
    expect(quorum.body).toContain("Confirm at least 2 approvers before setting approvals needed to 2.");

    const floor = await t.h.post(
      ALICE,
      "/authority/policy.change/draft",
      {
        key: "assurance.key_floor.authority",
        op: "set",
        v: JSON.stringify("attested_hardware"),
        note: "Require hardware key.",
      },
      AUTHORITY_DRAFT_FORM,
    );
    expect(floor.status).toBe(422);
    expect(floor.body).not.toContain("/warrant#");
    expect(floor.body).toContain("At least 1 approver must hold a hardware key before raising this minimum key type.");
  });
});
