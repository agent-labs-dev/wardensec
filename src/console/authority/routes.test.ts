import type { DestinationStream } from "pino";
import { describe, expect, it, vi } from "vitest";
import { AUTHORITY_KINDS, KIND_CLASSES } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { pauseStands } from "../../authority/kernel/defend-on.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import { fold } from "../../authority/kernel/fold.js";
import { readParamsManifest } from "../../authority/kernel/kinds/install-params.js";
import { manifestJson } from "../../authority/kernel/kinds/release-adopt.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { emailHmac } from "../../authority/people-hmac.js";
import { AwsError, ProxyRefusedError, TransportError } from "../../awslite/http.js";
import { emberPrincipalHash } from "../../embers/controls.js";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import { PROTECTED_LIST_REMEDY } from "../../gate/defend-deployment.js";
import { omittedProtectionWords } from "../../install/defend-plan-request.js";
import { createObsLogger } from "../../log.js";
import { statePrefix } from "../../model/manifest.js";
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
  hex,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  RP_ID,
} from "../../testing/authority-ledger.js";
import { estate, foldNow, offAfterSettings, PROTECTED, SIGNED_LATER } from "../../testing/defend-authority.js";
import { defendTestLicense, testLicense } from "../../testing/license-keys.js";
import { signPolicy } from "../../testing/policy-change.js";
import { ordersInForce } from "../../verifier/authority.js";
import { HEAD_KEY, ledgerKey } from "../../verifier/store.js";
import { ALICE, BOB, consoleHarness } from "../__fixtures__/signing.js";
import { doorSealer } from "../door-seal.js";
import { defendSection } from "../pages/settings/defend.js";
import { renderRehearsalReport } from "../pages/settings/defend-rehearsal.js";
import { renderTemplatePage } from "../pages/settings/defend-templates.js";
import { returnOffer, type StockedRead, type StockedRelease, stockedOffer } from "../stocked-releases.js";
import type { AuthorityConsoleDeps, RequestContext } from "../types.js";
import { DEFEND_OFF_WORDS } from "../words/defend-off.js";
import { NOT_IN_RELEASE_KINDS } from "../words/not-in-release.js";
import { attackViolations, claimViolations, plainViolations, witnessViolations } from "../words/plain.js";
import { DEFEND_FORM_WORDS, EFFECT_REFUSAL_WORDS } from "../words/settings.js";
import { VERSION_WORDS } from "../words/version.js";
import { KIND_CLASS_LABELS, type NotaryInvoke, SIGN_OUTCOMES, SignOutcomes } from "./decide.js";
import { AUTHORITY_DRAFT_FORM } from "./draft.js";
import { emberControlsHtml } from "./ember-forms.js";
import { bundledTemplate } from "./managed-order-form.js";
import { PARAMS_FORM_FIELD } from "./params-form.js";
import { returnGuard } from "./return-guard.js";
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
    expect(out.body).toContain("was not recorded: ledger storage refused the write (AccessDenied).");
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
    const again = row.variant === "turn on again" ? offAfterSettings() : null;
    const t = await (again !== null
      ? setup({ estate: again, realPasskey: true })
      : row.kind === "defend.enable"
        ? setup({ defendLicence: true, realPasskey: true })
        : setup({ estate: estate(row.variant !== "pause again"), realPasskey: true }));
    const authority = t.h.deps.authority;
    if (!authority) throw new Error("missing authority fixture");
    if (again !== null) authority.body = again.body;
    if ("member" in row) authority.reviewMemberDeployment = async () => row.member;
    if ("local" in row) authority.reviewDefendStandDown = async () => row.local;
    const note = "Review this Defend change.";
    if (row.kind === "defend.resume") {
      t.L.put("defend.pause", K1, { reason: note }, { key: t.a, link: "anchor" });
    }
    // Turn off is offered only while Defend is paused and holds nothing.
    if (row.kind === "defend.disable") {
      t.L.put("defend.pause", K1, { reason: note }, { key: t.a, link: "anchor" });
      t.L.wait(5 * MIN);
    }
    // One of two approvers' pauses ends after an hour. Late in it, Settings offers Pause again in place of Turn off.
    if (row.variant === "pause again") {
      t.L.put("defend.pause", K1, { reason: note }, { key: t.a, link: "anchor", lm: t.L.t });
      t.L.wait(46 * MIN);
      expect(defendSection(foldNow(t.L), t.L.t, controls())).toContain(DEFEND_OFF_WORDS.pause_again);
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
    } else if (again !== null) {
      html = (await t.h.get(ALICE, "/settings?tab=defend")).body;
    } else {
      html = defendSection(foldNow(t.L), t.L.t, controls());
    }
    // Each page contributes its real hidden controls, including the chosen order or template and the report digest.
    const values = Object.fromEntries(Object.entries(row.values).filter(([name]) => name !== "order_template"));
    const body = await checkDraft(t, row.kind, fillDraftForm(html, row.kind, { ...values, note }));
    if ("field" in row) expect(body).toHaveProperty(row.field);
    // Everything signed since the first signature is carried, but for the identity ticked to stop protecting.
    if (again !== null) expect(body.settings).toEqual(SIGNED_LATER);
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

  it("drafts Turn on after Turn off with the settings signed since the first signature, or not at all", async () => {
    const e = offAfterSettings();
    const t = await setup({ estate: e });
    const post = (body: AuthorityConsoleDeps["body"]) => {
      t.h.deps.authority = { ...(t.h.deps.authority as AuthorityConsoleDeps), body };
      return t.h.post(
        ALICE,
        "/authority/defend.enable/draft",
        { defend_form: "1", defend_class: "identity", note: "Back on." },
        AUTHORITY_DRAFT_FORM,
      );
    };
    const res = await post(e.body);
    expect(res.status, res.body).toBe(200);
    expect(JSON.parse(linkOf(res.body).body)).toMatchObject({
      kind: "defend.enable",
      settings: { ...SIGNED_LATER, protected_add: [...PROTECTED, ...SIGNED_LATER.protected_add] },
    });
    const unread = await post(async () => null);
    expect(unread.status).toBe(422);
    expect(unread.body).toContain(escHtml(DEFEND_FORM_WORDS.prior_unread as string));
  });

  it("keeps the deploy roles signed last when Defend is turned on again inside an earlier preparation's week", async () => {
    const e = offAfterSettings();
    const t = await setup({ estate: e });
    const auth = t.h.deps.authority as AuthorityConsoleDeps;
    const state = await auth.fold();
    const release = state.trust.adopted?.release_sha256 as string;
    const enabled = state.decisions.findIndex((d) => d.kind === "defend.settings");
    const row = state.decisions[enabled];
    if (row === undefined) throw new Error("no signed settings");
    const expires = t.L.t + DAY;
    // The preparation of the deployment that was activated and then turned off: its window is still open.
    const over = {
      ...row,
      kind: "defend.enable" as const,
      body_sha256: "7".repeat(64),
      defend_preparation_expires_ms: expires,
    };
    const decisions = [...state.decisions.slice(0, enabled), over, ...state.decisions.slice(enabled)];
    let draft: string | null = null;
    t.h.deps.config.installedScanner = true;
    t.h.deps.authority = {
      ...auth,
      fold: async () => ({ ...state, decisions }) as typeof state,
      body: e.body,
      retainedDefendDraft: async () => draft,
    };
    const signedRole = SIGNED_LATER.deploy_assumers[0];
    const shown = `${signedRole?.arn} ${signedRole?.unique_id}`;
    // Turn on is offered once the install service publishes the next review, and starts from what is signed.
    expect((await t.h.get(ALICE, "/settings?tab=defend")).body).not.toContain(
      'action="/authority/defend.enable/draft"',
    );
    const published = (extra: Record<string, Json>) =>
      canon({
        classes: ["contain"],
        scope: { accounts: ["111122223333"], clusters: [] },
        hold: [{ account_id: "111122223333", mode: "account" }],
        release_keyset_sha256: "f".repeat(64),
        settings: SIGNED_LATER,
        defend_deployment: {
          v: 1,
          stage: "prepare",
          plan_id: "1".repeat(64),
          release_sha256: release,
          deployment_intents_sha256: "2".repeat(64),
          expires: iso(t.L.t + 6 * DAY),
          retained_stack_id: "arn:aws:cloudformation:eu-west-1:123456789012:stack/wardensec-defend/abc",
        },
        ...extra,
      });
    // An install service from before it published its reading of the account: say what is missing and when it comes.
    draft = published({});
    const early = await t.h.get(ALICE, "/settings?tab=defend");
    const values = fillDraftForm(early.body, "defend.enable", { note: "Back on." });
    const refused = await t.h.post(ALICE, "/authority/defend.enable/draft", values);
    expect(refused.status).toBe(409);
    expect(refused.body).toContain(escHtml(DEFEND_FORM_WORDS.review_unpublished as string));
    const named = [...SIGNED_LATER.breakglass, ...SIGNED_LATER.deploy_assumers];
    const held = Object.fromEntries(named.map((x) => [x.unique_id, x.arn]));
    draft = published({ principals: held });
    const page = await t.h.get(ALICE, "/settings?tab=defend");
    expect(page.body).toContain(shown);
    // Nobody in that reading holds these identities, so the page and the review name what the cutoff leaves out.
    const left = [...PROTECTED, ...SIGNED_LATER.protected_add];
    expect(page.body).toContain(escHtml(omittedProtectionWords(SIGNED_LATER.protected_add)));
    const res = await t.h.post(ALICE, "/authority/defend.enable/draft", values);
    expect(res.status, res.body).toBe(200);
    expect(JSON.parse(linkOf(res.body).body)).toMatchObject({
      kind: "defend.enable",
      settings: { ...SIGNED_LATER, protected_add: [...PROTECTED, ...SIGNED_LATER.protected_add] },
      defend_deployment: { stage: "prepare" },
    });
    expect(res.body).toContain(escHtml(omittedProtectionWords(left)));

    // What the install service would refuse to activate is refused before anyone signs it, and says why, with or
    // without member accounts to review.
    const role = (name: string) => `arn:aws:iam::${t.L.account}:role/${name}`;
    const review = vi.fn<NonNullable<AuthorityConsoleDeps["reviewMemberDeployment"]>>().mockResolvedValue(null);
    for (const reviewMemberDeployment of [undefined, review]) {
      const { reviewMemberDeployment: _, ...rest } = t.h.deps.authority as AuthorityConsoleDeps;
      t.h.deps.authority = { ...rest, ...(reviewMemberDeployment ? { reviewMemberDeployment } : {}) };
      const refusedWith = async (principals: Record<string, string>, words: string[]) => {
        draft = published({ principals });
        const r = await t.h.post(ALICE, "/authority/defend.enable/draft", values);
        expect(r.status, r.body).toBe(422);
        for (const w of words) expect(r.body).toContain(escHtml(w));
      };
      // Every signed role is gone from the account: naming it in the form does not make it exist.
      await refusedWith({}, [...left, ...named.map((x) => x.arn)]);
      await refusedWith({ ...held, [left[0] as string]: role("not a role") }, [
        `protected identity ${left[0]} is in this account, but the session cutoff writer cannot take its ARN`,
      ]);
      const long = role("p".repeat(4_000));
      await refusedWith({ ...held, [left[1] as string]: long }, [`These do not fit: ${left[1]}.`]);
    }
    expect(review).not.toHaveBeenCalled();
  });

  it.each(["confirmed", "unread"] as const)(
    "lets an approver shorten a protected list too long to deploy, from Settings, while its stacks read %s",
    async (stacks) => {
      const e = estate(true);
      const ids = Array.from({ length: 70 }, (_, n) => `AROAEXAMPLEMANY${String(n).padStart(5, "0")}`);
      const notices: { record_hash: string; sent_at: string }[] = [];
      const sign = (fields: Record<string, unknown>) => {
        const p = e.L.put("defend.settings", K1, fields as never, { key: e.a });
        notices.push({ record_hash: p.hash, sent_at: iso(p.lm + MIN) });
        e.L.signCheckpoint({ account_id: e.L.account, notices });
        e.L.wait(4 * DAY);
      };
      sign({ protected_add: ids });
      const t = await setup({ estate: e });
      const read = async () => {
        t.h.clock.now = new Date(e.L.t);
        const state = foldNow(e.L);
        const long = (state.defend.on?.protected.length ?? 0) > 64;
        t.h.deps.defendDeployment = async () => ({
          at_ms: e.L.t,
          record: state.install?.genesis_hash ?? null,
          stacks: long ? stacks : "confirmed",
          since_ms: e.L.t,
          ...(long
            ? {
                issue: {
                  code: "GATE_TEMPLATE_SHAPE" as const,
                  detail: `The list is too long. ${PROTECTED_LIST_REMEDY}`,
                },
              }
            : {}),
        });
        return (await t.h.get(ALICE, "/settings?tab=defend")).body;
      };
      const page = await read();
      expect(page).toContain("Settings, Defend, Limits");
      expect(page).toContain('id="defend-limits"');
      // Nothing else that needs a running Defend is offered.
      expect(page).not.toContain('action="/authority/defend.order/draft"');
      const values = fillDraftForm(page, "defend.settings", { protect_remove: ids.slice(10), note: "Shorten it." });
      const res = await t.h.post(ALICE, "/authority/defend.settings/draft", values);
      expect(res.status, res.body).toBe(200);
      const body = JSON.parse(linkOf(res.body).body);
      expect(body).toMatchObject({ kind: "defend.settings", protected_remove: ids.slice(10) });
      sign({ protected_remove: body.protected_remove });
      expect(foldNow(e.L).defend.on?.protected).toEqual([...PROTECTED, ...ids.slice(0, 10)]);
      expect(await read()).not.toContain("The list is too long.");
    },
  );

  it("names the identities a protected list has no room for", async () => {
    const t = await setup({ estate: estate(true) });
    const ids = Array.from({ length: 65 }, (_, n) => `AROAEXAMPLEMANY${String(n).padStart(5, "0")}`);
    const res = await t.h.post(
      ALICE,
      "/authority/defend.settings/draft",
      { defend_form: "1", protect_add: ids.join("\n"), note: "Protect them." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(422);
    expect(res.body).toContain(`${ids[63]}, ${ids[64]}.`);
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

// Defend's response role undoes what Defend holds. Turned off with a hold standing, nothing could release it.
describe("Turn off waits until Defend is paused and holds nothing", () => {
  const K2 = keeperId(2);
  type Fixture = Awaited<ReturnType<typeof setup>>;

  async function holds(t: Fixture, n: number | "unreadable" | "behind"): Promise<void> {
    const key = (rel: string) => `${statePrefix(t.h.state.scope)}/${rel}`;
    const write = (rel: string, text: string) =>
      t.h.state.putBytes(key(rel), Buffer.from(text, "utf8"), "application/json");
    const active = Array.from({ length: typeof n === "number" ? n : 0 }, (_, i) => ({
      act12: `${i}`.repeat(12),
      item: 0,
      action: "aws.iam.role.quarantine",
      target_sha256: "1".repeat(64),
      class: "critical",
      expires_at: iso(t.L.t + DAY),
    }));
    const head = { v: 1, seq: 3, hash: "1".repeat(64), active, paused: null, decided_index_sha256: "2".repeat(64) };
    await write(HEAD_KEY, n === "unreadable" ? "{" : canon(head));
    if (n === "behind") await write(ledgerKey(4), "{}");
  }

  async function on(solo = true, invoke?: NotaryInvoke) {
    const e = estate(solo);
    const t = await setup({ estate: e, ...(invoke === undefined ? {} : { invoke }) });
    return { ...t, b: e.b };
  }

  function wait(t: Fixture, ms: number) {
    t.L.wait(ms);
    t.h.clock.now = new Date(t.L.t);
  }

  function pause(t: Fixture, waited = 5 * MIN, cosig?: Key) {
    const reason = "Before turning it off.";
    const by = { key: t.a, link: "anchor", lm: t.L.t, ...(cosig === undefined ? {} : { cosig }) } as const;
    const signedPause = t.L.put("defend.pause", K1, { reason }, by);
    wait(t, waited);
    return signedPause;
  }

  const post = (t: Fixture, kind: string, fields: Record<string, string>) =>
    t.h.post(ALICE, `/authority/${kind}/draft`, { note: "Off.", ...fields }, AUTHORITY_DRAFT_FORM);
  const off = (t: Fixture) => post(t, "defend.disable", { defend_form: "1" });

  it("refuses the draft while anything is held, naming Undo all, and allows it once nothing is", async () => {
    const t = await on();
    pause(t);
    await holds(t, 3);
    const refused = await off(t);
    expect(refused.status).toBe(409);
    expect(refused.body).toContain(
      "Defend still holds 3 items. Undo them before turning Defend off, because Warden needs its response role to release them.",
    );
    expect(refused.body).toContain("Undo all");
    expect(refused.body).toContain('href="/settings#s-defend"');
    await holds(t, 0);
    expect((await off(t)).status).toBe(200);
  });

  it("refuses when what Defend holds could not be read, or its ledger runs past its head", async () => {
    const t = await on();
    pause(t);
    for (const state of ["unreadable", "behind"] as const) {
      await holds(t, state);
      const res = await off(t);
      expect(res.status, state).toBe(503);
      expect(res.body, state).toContain(DEFEND_OFF_WORDS.unread);
    }
  });

  it("refuses without a pause, and until a check begun before the pause must have ended", async () => {
    const t = await on();
    await holds(t, 0);
    expect((await off(t)).body).toContain(DEFEND_OFF_WORDS.not_paused);
    pause(t, MIN);
    const early = await off(t);
    expect(early.status).toBe(409);
    expect(early.body).toContain(DEFEND_OFF_WORDS.settling);
    t.L.wait(2 * MIN);
    t.h.clock.now = new Date(t.L.t);
    expect((await off(t)).status).toBe(200);
  });

  it("refuses the signature when a hold appeared after the draft, and writes nothing", async () => {
    const invoke = vi.fn<NotaryInvoke>();
    const t = await on(true, invoke);
    pause(t);
    await holds(t, 0);
    const link = linkOf((await off(t)).body);
    await holds(t, 1);
    const res = await decide(t, link);
    expect(res.status).toBe(409);
    expect(res.body).toContain("Not recorded");
    expect(res.body).toContain("Defend still holds 1 item. Undo it before");
    expect(invoke).not.toHaveBeenCalled();
  });

  it("records the signature once nothing is held", async () => {
    const t = await on();
    pause(t);
    await holds(t, 0);
    const res = await decide(t, linkOf((await off(t)).body));
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain("The ledger writer wrote this decision");
  });

  it("holds a second approver's approval of it to the same test, at the draft and at the signature", async () => {
    const invoke = vi.fn<NotaryInvoke>();
    const t = await on(false, invoke);
    pause(t);
    const waiting = t.L.put("defend.disable", K1, {}, { key: t.a, lm: t.L.t });
    t.L.wait(MIN);
    t.h.clock.now = new Date(t.L.t);
    expect(foldNow(t.L).decisions.at(-1)).toMatchObject({ kind: "defend.disable", status: "pending" });
    t.h.deps.authority = { ...(t.h.deps.authority as AuthorityConsoleDeps), keeperOf: () => K2 };
    const approve = () => post(t, "approve", { class: "defend", fields: JSON.stringify(Ledger.ref(waiting)) });
    await holds(t, 2);
    const refused = await approve();
    expect(refused.status).toBe(409);
    expect(refused.body).toContain("Defend still holds 2 items.");

    await holds(t, 0);
    const drafted = await approve();
    expect(drafted.status, drafted.body).toBe(200);
    const link = linkOf(drafted.body);
    await holds(t, 1);
    const { record } = signed(link.body, t.b as Key);
    const res = await t.h.post(ALICE, link.return, { intent: link.intent, record });
    expect(res.status).toBe(409);
    expect(res.body).toContain("Defend still holds 1 item.");
    expect(invoke).not.toHaveBeenCalled();
  });

  it("lets nothing end the pause while a signed Turn off waits out its lock", async () => {
    const t = await on();
    const resume = () => post(t, "defend.resume", { defend_form: "1" });
    const stood = pause(t);
    await holds(t, 0);
    expect((await resume()).status).toBe(200);
    t.L.put("defend.disable", K1, {}, { key: t.a, lm: t.L.t });
    t.L.wait(MIN);
    t.h.clock.now = new Date(t.L.t);
    expect(foldNow(t.L).decisions.at(-1)).toMatchObject({ kind: "defend.disable", status: "locked" });
    const res = await resume();
    expect(res.status).toBe(409);
    expect(res.body).toContain(DEFEND_OFF_WORDS.turning_off);
    const withdraw = await post(t, "withdraw", { class: "restraint", fields: JSON.stringify(Ledger.ref(stood)) });
    expect(withdraw.status).toBe(409);
    expect(withdraw.body).toContain(DEFEND_OFF_WORDS.turning_off);
  });

  it("refuses a resume or a withdrawal of the pause drafted before Turn off was signed and returned after it", async () => {
    const invoke = vi.fn<NotaryInvoke>();
    const t = await on(true, invoke);
    const stood = pause(t);
    await holds(t, 0);
    const drafts = {
      resume: await post(t, "defend.resume", { defend_form: "1" }),
      withdraw: await post(t, "withdraw", { class: "restraint", fields: JSON.stringify(Ledger.ref(stood)) }),
    };
    t.L.put("defend.disable", K1, {}, { key: t.a, lm: t.L.t });
    wait(t, MIN);
    expect(foldNow(t.L).decisions.at(-1)).toMatchObject({ kind: "defend.disable", status: "locked" });
    for (const [name, drafted] of Object.entries(drafts)) {
      expect(drafted.status, name).toBe(200);
      const res = await decide(t, linkOf(drafted.body));
      expect(res.status, name).toBe(409);
      expect(res.body, name).toContain("Not recorded");
      expect(res.body, name).toContain(DEFEND_OFF_WORDS.turning_off);
    }
    expect(invoke).not.toHaveBeenCalled();
  });

  it("refuses a pause one of two approvers signed once it could end before Turn off takes effect", async () => {
    const invoke = vi.fn<NotaryInvoke>();
    const t = await on(false, invoke);
    pause(t, 40 * MIN);
    await holds(t, 0);
    const inTime = await off(t);
    expect(inTime.status, inTime.body).toBe(200);
    wait(t, 6 * MIN);
    // The pause still stands, for less than the wait and its margin: the draft and the signature are both refused.
    expect(pauseStands(foldNow(t.L), t.L.now())).toBe(true);
    const late = await off(t);
    expect(late.status).toBe(409);
    expect(late.body).toContain(DEFEND_OFF_WORDS.lapsing);
    const returned = await decide(t, linkOf(inTime.body));
    expect(returned.status).toBe(409);
    expect(returned.body).toContain("Not recorded");
    expect(returned.body).toContain(DEFEND_OFF_WORDS.lapsing);
    expect(invoke).not.toHaveBeenCalled();
    // Pausing again carries the pause on without a gap, so Turn off is offered at once.
    const again = await post(t, "defend.pause", { defend_form: "1" });
    expect(again.status, again.body).toBe(200);
    pause(t, 0);
    expect((await off(t)).status).toBe(200);
  });

  it("refuses the approval that would put Turn off into effect as the pause runs out", async () => {
    const invoke = vi.fn<NotaryInvoke>();
    const t = await on(false, invoke);
    pause(t, 30 * MIN);
    await holds(t, 0);
    const waiting = t.L.put("defend.disable", K1, {}, { key: t.a, lm: t.L.t });
    wait(t, 10 * MIN);
    t.h.deps.authority = { ...(t.h.deps.authority as AuthorityConsoleDeps), keeperOf: () => K2 };
    const approve = () => post(t, "approve", { class: "defend", fields: JSON.stringify(Ledger.ref(waiting)) });
    const drafted = await approve();
    expect(drafted.status, drafted.body).toBe(200);
    wait(t, 15 * MIN);
    const late = await approve();
    expect(late.status).toBe(409);
    expect(late.body).toContain(DEFEND_OFF_WORDS.lapsing);
    const link = linkOf(drafted.body);
    const { record } = signed(link.body, t.b as Key);
    const res = await t.h.post(ALICE, link.return, { intent: link.intent, record });
    expect(res.status).toBe(409);
    expect(res.body).toContain(DEFEND_OFF_WORDS.lapsing);
    expect(invoke).not.toHaveBeenCalled();
  });

  it("allows Turn off late in the hour, and past it, on a pause two approvers signed or a sole approver's", async () => {
    for (const solo of [false, true]) {
      const t = await on(solo);
      pause(t, 55 * MIN, solo ? undefined : (t.b as Key));
      await holds(t, 0);
      expect((await off(t)).status, `solo ${solo}`).toBe(200);
      wait(t, 30 * MIN);
      expect((await off(t)).status, `solo ${solo}`).toBe(200);
    }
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
    const adopt = { version: "1.0.1", release_sha256: "c".repeat(64), kernel_sha256: "d".repeat(64), trust: {} };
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
    expect(recordedBack("suppress", { findingId: "f/7Hx2abcdEF" })).toEqual({
      href: "/f/7Hx2abcdEF",
      label: "Back to finding",
    });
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

describe("a return to an older release and the settings it could not read", () => {
  const SETTINGS = new TextEncoder().encode(
    JSON.stringify({
      v: 1,
      widening: [],
      time_boxed: [],
      never_replace: {},
      templates: {
        "wardensec-hub.yaml": {
          PagerEndpoint: { class: "keeper", effect: "narrows", because: "a reason", public: true },
        },
      },
    }),
  );
  const stores = (n: number) => ({ authority: n, config: n, ledger: n, state: n });
  const loaded = (seq: number, mark: string): StockedRelease => ({
    version: `1.0.${seq}`,
    release_sha256: mark.repeat(64),
    kernel_sha256: "b".repeat(64),
    seq,
    channel: "stable",
    files: new Map(),
    schema: stores(4),
    reads_min: stores(3),
    rollback_floor: 1,
  });
  // Genesis adopts the first, at sequence 1.
  const OLDER = loaded(1, "a");
  const ADOPTED = loaded(2, "d");
  const NEWEST = loaded(3, "e");
  const READ: StockedRead = {
    running: ADOPTED,
    releases: [NEWEST, ADOPTED, OLDER],
    refused: [],
    index_minimum: 1,
    index_expires: "2100-01-01T00:00:00Z",
  };

  /** A second approver joins, and a release then takes both of their signatures. */
  function secondApprover(L: Ledger, a: Key): Key {
    const id = keeperId(2);
    const expires = new Date(L.t + 6 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
    const person = { keeper_id: id, email_hmac: "b".repeat(64), display: "CD" };
    const invited = L.put("keeper.invite", K1, { person, expires }, { key: a });
    L.wait(DAY + 10 * MIN);
    const b = newKey(id);
    const accepted = L.enrolling("keeper.accept", id, Ledger.ref(invited), [b]);
    const spki_sha256 = [hex(Buffer.from(b.spki, "base64url"))];
    L.put("keeper.confirm", K1, { ...Ledger.ref(accepted), spki_sha256 }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    L.put("quorum.set", K1, { quorum: { quiet: 1, access: 1, root: 2, defend: 2 } }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
    return b;
  }

  async function upgraded() {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a], undefined, {}, [
      { stack: "hub", name: "PagerEndpoint", value_sha256: hex("ops@example.com"), shown: "ops@example.com" },
    ]);
    const t = await setup({ estate: { L, a } as never });
    const authority = t.h.deps.authority as AuthorityConsoleDeps;
    const { version, release_sha256, kernel_sha256 } = ADOPTED;
    const state = () =>
      fold(
        L.input({
          trust: {
            models: [],
            release: { release_sha256, kernel_sha256, params_sha256: hex(Buffer.from(SETTINGS)) },
            manifests: new Map([[hex(Buffer.from(SETTINGS)), SETTINGS]]),
          },
        }),
        L.now(),
      );
    const trust = { ...state().trust.own } as Record<string, Json>;
    const adopt = (r: StockedRelease) =>
      L.put(
        "release.adopt",
        K1,
        { version: r.version, release_sha256: r.release_sha256, kernel_sha256: r.kernel_sha256, trust },
        { key: a },
      );
    L.put("release.adopt", K1, { version, release_sha256, kernel_sha256, trust }, { key: a });
    L.wait(4 * DAY);
    t.h.deps.footprint = async () => inventory({ members: false });
    const bodies = { read: true };
    Object.assign(authority, {
      fold: () => Promise.resolve(state()),
      stocked: () => Promise.resolve(READ),
      paramsManifest: () => Promise.resolve(readParamsManifest(manifestJson(SETTINGS))),
      body: (sha: string) =>
        Promise.resolve(
          bodies.read
            ? (L.hub
                .map((o) => JSON.parse(Buffer.from(o.bytes as Uint8Array).toString("utf8")).body_c14n as string)
                .find((text) => hex(text) === sha) ?? null)
            : null,
        ),
    } satisfies Partial<AuthorityConsoleDeps>);
    const at = () => {
      t.h.clock.now = new Date(L.t);
    };
    const setting = () => {
      at();
      return t.h.post(
        ALICE,
        "/authority/install.params/draft",
        {
          [PARAMS_FORM_FIELD]: "1",
          stack: "hub",
          name: "PagerEndpoint",
          value: "pager@example.com",
          before: hex("ops@example.com"),
          note: "Pages go to the pager team.",
        },
        AUTHORITY_DRAFT_FORM,
      );
    };
    const goBack = (fields: string) => {
      at();
      return t.h.post(
        ALICE,
        "/authority/release.adopt/draft",
        { class: "root", fields, note: "Go back." },
        AUTHORITY_DRAFT_FORM,
      );
    };
    return { ...t, authority, adopt, bodies, goBack, setting, state };
  }

  it("drafts a return only under its published plan, and only with the offered fields", async () => {
    const t = await upgraded();
    const fields = returnOffer(t.state(), READ, "usable")?.fields;
    if (typeof fields !== "string") throw new Error("no return offered");
    let review: { commitment: string; intents: [] } | null = null;
    t.authority.reviewReleaseDeployment = (sha) => Promise.resolve(sha === OLDER.release_sha256 ? review : null);
    const unplanned = await t.goBack(fields);
    expect(unplanned.status).toBe(409);
    expect(unplanned.body).toContain("No deployment plan matches this release and request.");
    review = { commitment: "3".repeat(64), intents: [] };
    const planned = await t.goBack(fields);
    expect(planned.status).toBe(200);
    expect(JSON.parse(linkOf(planned.body).body)).toMatchObject({
      release_sha256: OLDER.release_sha256,
      deployment_intents_sha256: review.commitment,
    });
    for (const over of [{ kernel_sha256: "f".repeat(64) }, { version: "1.0.9" }])
      expect((await t.goBack(canon({ ...JSON.parse(fields), ...over }))).status).toBe(422);
  });

  it("refuses the same fields, posted by hand, once a setting is signed on the newer release", async () => {
    const t = await upgraded();
    const fields = returnOffer(t.state(), READ, "usable")?.fields;
    if (typeof fields !== "string") throw new Error("no return offered");
    expect((await t.goBack(fields)).status).toBe(200);
    const drafted = await t.setting();
    expect(drafted.status).toBe(200);
    const { release_sha256, changes, expires } = JSON.parse(linkOf(drafted.body).body);
    t.L.put("install.params", K1, { release_sha256, changes, expires }, { key: t.a });
    expect(returnOffer(t.state(), READ, "usable")?.blocked).toBe("settings");
    const refused = await t.goBack(fields);
    expect(refused.status).toBe(409);
    expect(refused.body).toContain(VERSION_WORDS.return_blocked.settings);
    expect(refused.body).not.toContain("/warrant#");
  });

  const stackReports = (t: Awaited<ReturnType<typeof upgraded>>, runtime: string | null, age_ms = 0) => {
    t.h.deps.config = { ...t.h.deps.config, hosting: "ecs" };
    t.h.deps.installStackObservation = async () =>
      runtime === null ? null : { at_ms: t.h.clock.now.getTime() - age_ms, states: { runtime } };
  };
  const returnFields = (t: Awaited<ReturnType<typeof upgraded>>) => {
    const fields = returnOffer(t.state(), READ, "usable")?.fields;
    if (typeof fields !== "string") throw new Error("no return offered");
    return fields;
  };

  it("refuses the same fields, posted by hand, once the console stack rolled back", async () => {
    const t = await upgraded();
    const fields = returnFields(t);
    for (const [status, why] of [
      ["UPDATE_ROLLBACK_COMPLETE", "console_rolled_back"],
      ["UPDATE_ROLLBACK_IN_PROGRESS", "console_rolled_back"],
      ["UPDATE_ROLLBACK_FAILED", "console_failed"],
      ["UPDATE_IN_PROGRESS", "console_updating"],
      ["UPDATE_COMPLETE_CLEANUP_IN_PROGRESS", "console_updating"],
    ] as const) {
      stackReports(t, status);
      const refused = await t.goBack(fields);
      expect(refused.status, status).toBe(409);
      expect(refused.body, status).toContain(VERSION_WORDS.return_blocked[why]);
      expect(refused.body, status).not.toContain("/warrant#");
    }
    stackReports(t, null);
    const unread = await t.goBack(fields);
    expect(unread.status).toBe(503);
    expect(unread.body).toContain(escHtml(VERSION_WORDS.return_blocked.console_unread));
    for (const status of ["CREATE_COMPLETE", "UPDATE_COMPLETE"]) {
      stackReports(t, status);
      expect((await t.goBack(fields)).status, status).toBe(200);
    }
  });

  it("still drafts the way forward while the console stack is rolled back", async () => {
    const t = await upgraded();
    stackReports(t, "UPDATE_ROLLBACK_COMPLETE");
    const next = stockedOffer(t.state(), READ).offer?.fields;
    if (next === undefined) throw new Error("no newer release offered");
    expect((await t.goBack(next)).status).toBe(200);
  });

  it("records no return that was drafted before the console stack rolled back and signed after it", async () => {
    const t = await upgraded();
    stackReports(t, "UPDATE_COMPLETE");
    const drafted = await t.goBack(returnFields(t));
    expect(drafted.status).toBe(200);
    const link = linkOf(drafted.body);
    const before = t.L.hub.length;
    stackReports(t, "UPDATE_ROLLBACK_COMPLETE");
    const answer = await decide(t, link);
    expect(answer.status).toBe(409);
    expect(answer.body).toContain(VERSION_WORDS.return_blocked.console_rolled_back);
    expect(t.L.hub).toHaveLength(before);
    stackReports(t, "UPDATE_COMPLETE");
    expect((await decide(t, link)).body).not.toContain(VERSION_WORDS.return_blocked.console_rolled_back);
  });

  it("records no return while the console stack is still updating, or is no longer reported", async () => {
    const t = await upgraded();
    stackReports(t, "UPDATE_COMPLETE");
    const link = linkOf((await t.goBack(returnFields(t))).body);
    const before = t.L.hub.length;
    stackReports(t, "UPDATE_IN_PROGRESS");
    const updating = await decide(t, link);
    expect(updating.status).toBe(409);
    expect(updating.body).toContain(VERSION_WORDS.return_blocked.console_updating);
    // One missed run of the install service: the stack may have rolled back since this report.
    stackReports(t, "UPDATE_COMPLETE", 21 * MIN);
    const old = await decide(t, link);
    expect(old.status).toBe(503);
    expect(old.body).toContain(escHtml(VERSION_WORDS.return_blocked.console_unread));
    expect(t.L.hub).toHaveLength(before);
    stackReports(t, "UPDATE_COMPLETE", 19 * MIN);
    expect((await decide(t, link)).body).not.toContain("console stack");
  });

  it("judges the releases again when the signature of a return comes back", async () => {
    const t = await upgraded();
    const link = linkOf((await t.goBack(returnFields(t))).body);
    const before = t.L.hub.length;
    const stocked = (read: StockedRead | null) => {
      t.authority.stocked = () => Promise.resolve(read);
    };
    stocked({ ...READ, index_minimum: 2 });
    const raised = await decide(t, link);
    expect(raised.status).toBe(409);
    expect(raised.body).toContain(VERSION_WORDS.return_blocked.floor);
    stocked({ ...READ, releases: [NEWEST, ADOPTED] });
    const gone = await decide(t, link);
    expect(gone.status).toBe(503);
    stocked(null);
    const unread = await decide(t, link);
    expect(unread.status).toBe(503);
    expect(unread.body).toContain(escHtml(VERSION_WORDS.return_blocked.unread));
    expect(t.L.hub).toHaveLength(before);
  });

  it("records no return once the signed index ended after the draft, and asks for a new read of the releases", async () => {
    const t = await upgraded();
    const asked: ("fresh" | undefined)[] = [];
    const index = { expires: READ.index_expires };
    t.authority.stocked = (_adopted, use) => {
      asked.push(use);
      return Promise.resolve({ ...READ, index_expires: index.expires as string });
    };
    const link = linkOf((await t.goBack(returnFields(t))).body);
    expect(asked).toEqual(["fresh"]);
    const before = t.L.hub.length;
    index.expires = new Date(t.h.clock.now.getTime()).toISOString();
    const ended = await decide(t, link);
    expect(ended.status).toBe(409);
    expect(ended.body).toContain("so no release can be adopted now");
    expect(t.L.hub).toHaveLength(before);
    // What a waiting adoption means for a setting is judged from a new read too.
    t.adopt(OLDER);
    expect((await t.setting()).body).toContain(VERSION_WORDS.return_waiting);
    expect(asked).toEqual(["fresh", "fresh", "fresh"]);
  });

  it("holds a second approver's approval of a return, posted signed, to the same judgment", async () => {
    const t = await upgraded();
    const b = secondApprover(t.L, t.a);
    const back = t.adopt(OLDER);
    t.L.wait(MIN);
    expect(t.state().decisions.at(-1)).toMatchObject({ kind: "release.adopt", status: "pending" });
    t.h.clock.now = new Date(t.L.t);
    Object.assign(t.authority, { keeperOf: () => keeperId(2) });
    const approve = () =>
      t.h.post(
        ALICE,
        "/authority/approve/draft",
        { class: "root", fields: JSON.stringify(Ledger.ref(back)), note: "Go back." },
        AUTHORITY_DRAFT_FORM,
      );
    stackReports(t, "UPDATE_COMPLETE");
    const drafted = await approve();
    expect(drafted.status, drafted.body).toBe(200);
    const link = linkOf(drafted.body);
    const post = () => {
      const { record } = signed(link.body, b);
      return t.h.post(ALICE, link.return, { intent: link.intent, record });
    };
    const before = t.L.hub.length;
    for (const [status, why] of [
      ["UPDATE_ROLLBACK_COMPLETE", "console_rolled_back"],
      ["UPDATE_IN_PROGRESS", "console_updating"],
    ] as const) {
      stackReports(t, status);
      expect((await approve()).status, status).toBe(409);
      const answer = await post();
      expect(answer.status, status).toBe(409);
      expect(answer.body, status).toContain(VERSION_WORDS.return_blocked[why]);
    }
    expect(t.L.hub).toHaveLength(before);
  });

  it("judges only the approval of a return, and never its withdrawal", async () => {
    const t = await upgraded();
    stackReports(t, "UPDATE_ROLLBACK_COMPLETE");
    const ctx = { deps: t.h.deps, now: t.h.clock.now } as unknown as RequestContext;
    const guard = (kind: "approve" | "withdraw", target: Record<string, unknown>) =>
      returnGuard(ctx, t.authority, async () => t.state(), kind, { ref_body_c14n: canon(target as never) });
    const back = { kind: "release.adopt", release_sha256: OLDER.release_sha256 };
    expect(await guard("approve", back)).toMatchObject({ status: 409 });
    expect(await guard("approve", { ...back, release_sha256: NEWEST.release_sha256 })).toBeNull();
    expect(await guard("approve", { kind: "suppress" })).toBeNull();
    expect(await guard("withdraw", back)).toBeNull();
    stackReports(t, "UPDATE_COMPLETE");
    expect(await guard("approve", back)).toBeNull();
    // Off a revoked release the return is offered, so its approval is too.
    const { releases } = READ;
    const revoked = { release: ADOPTED, code: "GATE_RELEASE_REVOKED" as const };
    t.authority.stocked = async () => ({
      ...READ,
      releases: releases.filter((r) => r !== ADOPTED),
      adoptedRefused: revoked,
    });
    expect(await guard("approve", back)).toBeNull();
  });

  it("approves no older release this install never adopted, whether the releases are read or not", async () => {
    const t = await upgraded();
    stackReports(t, "UPDATE_COMPLETE");
    const ctx = { deps: t.h.deps, now: t.h.clock.now } as unknown as RequestContext;
    const guard = (version: string) =>
      returnGuard(ctx, t.authority, async () => t.state(), "approve", {
        ref_body_c14n: canon({ kind: "release.adopt", version, release_sha256: "9".repeat(64) }),
      });
    const unread = { status: 503, words: VERSION_WORDS.return_blocked.unread };
    for (const read of [null, READ]) {
      t.authority.stocked = () => Promise.resolve(read);
      expect(await guard("0.9.0")).toEqual(unread);
      expect(await guard("1.0.9")).toBeNull();
    }
    const never = { ...OLDER, release_sha256: "9".repeat(64), version: "0.9.0", seq: 0 };
    t.authority.stocked = async () => ({ ...READ, releases: [...READ.releases, never] });
    expect(await guard("0.9.0")).toEqual({ status: 409, words: VERSION_WORDS.return_not_offered });
  });

  it("says that the releases are unread, and not that a return waits, when it cannot tell", async () => {
    const t = await upgraded();
    // Back to the first release, and now a new adoption of the second: forward, but adopted before.
    t.adopt(OLDER);
    t.L.wait(4 * DAY);
    t.adopt(ADOPTED);
    t.authority.stocked = () => Promise.resolve(null);
    const held = await t.setting();
    expect(held.status).toBe(503);
    expect(held.body).toContain(escHtml(VERSION_WORDS.return_waiting_unread));
    expect(held.body).not.toContain(VERSION_WORDS.return_waiting);
  });

  it("drafts no setting while a return waits, and drafts one while an upgrade does", async () => {
    const t = await upgraded();
    t.adopt(OLDER);
    const held = await t.setting();
    expect(held.status).toBe(409);
    expect(held.body).toContain(VERSION_WORDS.return_waiting);
    expect(held.body).not.toContain("/warrant#");

    const up = await upgraded();
    up.adopt(NEWEST);
    expect((await up.setting()).status).toBe(200);
    // An adoption nobody can read may be a return.
    up.bodies.read = false;
    expect((await up.setting()).status).toBe(409);
  });

  it("records no setting that was drafted before a return and signed after it", async () => {
    const t = await upgraded();
    const drafted = await t.setting();
    expect(drafted.status).toBe(200);
    const link = linkOf(drafted.body);
    // Narrowing settings keep their place when another record lands first, so the writer would take this one.
    expect(JSON.parse(link.body).link).toHaveProperty("anchor");
    t.adopt(OLDER);
    const before = t.L.hub.length;
    const answer = await decide(t, link);
    expect(answer.status).toBe(409);
    expect(answer.body).toContain(VERSION_WORDS.return_waiting);
    expect(t.L.hub).toHaveLength(before);
    t.authority.fold = () => Promise.reject(new Error("unreadable"));
    expect((await decide(t, link)).status).toBe(503);
  });
});
