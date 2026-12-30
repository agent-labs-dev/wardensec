import { describe, expect, it, vi } from "vitest";
import { HEADER_FIELDS } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { statePrefix } from "../../model/manifest.js";
import type { Ledger } from "../../testing/authority-ledger.js";
import { estate, foldNow, K1 } from "../../testing/defend-authority.js";
import { ALICE, consoleHarness, type Harness, SIGN_HOST, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { bundledTemplates } from "../authority/managed-order-form.js";
import { renderOrdersList } from "../pages/defend-orders.js";
import { statusWords, whenInWords } from "../pages/ledger.js";
import type { RequestContext } from "../types.js";
import { ORDER_ACTIVITY_WORDS, ORDER_REVIEW_WORDS, ORDERS_TEMPLATES_WORDS, templateSentence } from "../words/orders.js";
import { screenText } from "../words/plain.js";
import { DEFEND_FORM_WORDS } from "../words/settings.js";
import { ACTIVITY_READS_MAX, orderActivity } from "./defend.js";
import { ROUTES } from "./index.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Settings › Defend › Standing orders gains the release's managed templates. A template's page offers its choices to an
// approver and its review to anyone; the form posts to the authority draft route, which refuses a limit past the
// template's ceiling and, for an order the console will draft, shows the review of the very record the signer link
// carries.

const RELEASE = { version: "0.3.0-alpha.3", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) };
const H = (c: string) => c.repeat(64);

interface World {
  readonly h: Harness;
  readonly L: Ledger;
}

async function world(release: boolean = true): Promise<World> {
  const { L } = estate(true);
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(foldNow(L)),
    invoke: () => Promise.reject(new Error("no notary here")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    ...(release ? { release: RELEASE } : {}),
  };
  h.deps.defend = { facts: () => Promise.resolve(null) } as typeof h.deps.defend;
  return { h, L };
}

const key = (h: Harness, rel: string) => `${statePrefix(h.state.scope)}/${rel}`;

async function put(w: World, rel: string, value: Json): Promise<void> {
  await w.h.state.putBytesConditional(key(w.h, rel), Buffer.from(canon(value), "utf8"), "application/json", {
    ifNoneMatch: true,
  });
}

const fieldsPosted = (id: string, more: Record<string, string> = {}): Record<string, string> => ({
  defend_form: "1",
  order_template: id,
  note: "Rehearse first, then act.",
  ...more,
});

function linkOf(html: string): { body: string } {
  const m = /href="https:\/\/[^/"]+\/warrant#([A-Za-z0-9_-]+)"/.exec(html);
  if (m === null) throw new Error("no signer link");
  return JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8")) as { body: string };
}

const unescaped = (s: string): string =>
  s
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");

function shownFields(html: string): Record<string, Json> {
  const out: Record<string, Json> = {};
  for (const m of html.matchAll(/<tr data-field="([^"]+)">.*?data-value="([^"]*)".*?<\/tr>/gs)) {
    out[m[1] as string] = JSON.parse(unescaped(m[2] as string)) as Json;
  }
  return out;
}

it("shares refused deployment and holds its controls", async () => {
  const { h, L } = await world();
  const state = foldNow(L);
  h.deps.defendDeployment = async () => ({
    stacks: "absent",
    record: state.defend.on?.by ?? state.install?.genesis_hash ?? null,
    at_ms: h.clock.now.getTime(),
    since_ms: null,
    issue: { code: "GATE_PARAM_NOT_READ", detail: "more than 4 control-plane subnets (found 6)" },
  });
  for (const path of [
    "/",
    "/install",
    "/needs",
    "/defend",
    "/settings?tab=defend",
    "/ledger",
    "/defend/orders",
    "/defend/orders/template/T1-fresh-key",
  ]) {
    const result = await h.get(ALICE, path);
    expect(result.status, path).toBe(200);
    expect(screenText(result.body), path).toContain("GATE_PARAM_NOT_READ");
    expect(screenText(result.body), path).toContain("Defend is not deployed");
    expect(result.body, path).toContain("data-rail-defend-attention");
    expect(
      result.body.match(
        /Defend is on\.|action="\/authority\/defend\.(?:order|pause|disable)\/draft"|Turned off: nothing/,
      ),
      path,
    ).toBeNull();
  }
  // The index of Settings has one line for Defend, and that line does not say "On" alone.
  const index = screenText((await h.get(ALICE, "/settings")).body);
  expect(index).toMatch(/Defend On, (?:but not ready in AWS|state in AWS not known)/);
  const recovery = await h.get(ALICE, "/defend");
  expect(recovery.body).toContain('href="/install#health"');
  expect(recovery.body).toContain('href="/defend/test-run"');
  expect(recovery.body).toContain("The test run changes no protected resources.");
  const result = await h.post(
    ALICE,
    "/authority/defend.order/draft",
    fieldsPosted("T1-fresh-key"),
    AUTHORITY_DRAFT_FORM,
  );
  expect(result.status).toBe(409);
  expect(result.body).toContain("DEFEND_DEPLOYMENT_UNVERIFIED");
  expect(result.body).not.toContain(`${SIGN_HOST}/warrant`);
});

describe("GET /defend/orders/template/:id", () => {
  it("prefills both order forms and the managed review with the install region", async () => {
    const w = await world();
    w.h.deps.homeRegion = "ap-southeast-1";
    const page = await w.h.get(ALICE, "/defend/orders/template/T1-fresh-key");
    expect(page.body).toMatch(/name="order_regions"[^>]*>ap-southeast-1<\/textarea>/);
    expect(shownFields(page.body).scope).toMatchObject({ regions: ["ap-southeast-1"] });
    const settings = await w.h.get(ALICE, "/settings?tab=defend");
    expect(settings.body).toMatch(/name="order_regions"[^>]*>ap-southeast-1<\/textarea>/);
  });

  it("gives an approver the choices and the review, and a reader only the review", async () => {
    const w = await world();
    const k = await w.h.get(ALICE, "/defend/orders/template/T1-fresh-key");
    expect(k.status, k.body).toBe(200);
    const text = screenText(k.body);
    expect(text).toContain("Fresh access key, version 1");
    expect(text).toContain("AWS event history. No time is confirmed yet. Still loading.");
    expect(text).toContain("The first read takes minutes for a quiet account and longer for a busy one.");
    const settings = await w.h.get(ALICE, "/settings?tab=defend");
    expect(settings.status).toBe(200);
    expect(screenText(settings.body)).toContain("AWS event history. No time is confirmed yet. Still loading.");
    expect(k.body).toContain('action="/authority/defend.order/draft"');
    expect(k.body).toContain('name="order_template" value="T1-fresh-key"');
    expect(k.body).toContain('name="order_rehearse" value="first" checked');
    expect(k.body).toContain('name="order_rehearse" value="now"');
    expect(text).toContain(ORDER_REVIEW_WORDS.rehearsal_on("").slice(0, 20));
    expect(Object.keys(shownFields(k.body)).length).toBe(13);
    const v = await w.h.get(VIEWER, "/defend/orders/template/T1-fresh-key");
    expect(v.status, v.body).toBe(200);
    expect(v.body).not.toContain("/authority/defend.order/draft");
    expect(Object.keys(shownFields(v.body)).length).toBe(13);
  });

  it("offers each caller template, drafts it and never offers caller containment on T2", async () => {
    const w = await world();
    const lists = await Promise.all(["/settings?tab=defend", "/defend/orders"].map((path) => w.h.get(ALICE, path)));
    const before = w.h.bucket.objects.size;
    for (const id of ["T3-escalation", "T4-console-door", "T6-trail-tamper"]) {
      const path = `/defend/orders/template/${id}`;
      for (const res of lists) expect(res.body).toContain(path);
      expect((await w.h.get(ALICE, path)).status).toBe(200);
      const res = await w.h.post(ALICE, "/authority/defend.order/draft", fieldsPosted(id), AUTHORITY_DRAFT_FORM);
      expect(res.status, id).toBe(200);
      expect(res.body).toContain(SIGN_HOST);
      expect(JSON.parse(linkOf(res.body).body)).toMatchObject({ class: "critical", template: { id } });
    }
    expect(w.h.bucket.objects.size).toBeGreaterThanOrEqual(before);
    const offspring = await w.h.get(ALICE, "/defend/orders/template/T2-fresh-identity");
    expect(offspring.body).not.toContain('name="order_may_contain"');
  });

  it("answers 404 for a template this release does not carry, and writes nothing", async () => {
    const w = await world();
    const before = w.h.bucket.objects.size;
    for (const id of ["T5-secret-sweep", "T9-nothing"]) {
      expect((await w.h.get(ALICE, `/defend/orders/template/${id}`)).status, id).toBe(404);
    }
    expect((await w.h.get(ALICE, "/defend/orders/template/..%2FT1-fresh-key")).status).not.toBe(200);
    expect(w.h.bucket.objects.size).toBe(before);
    expect(ROUTES.filter((r) => r.template === "/defend/orders/template/:id").map((r) => r.method)).toEqual(["GET"]);
  });

  it("names the release the ledger adopted when the console is not told its own", async () => {
    const w = await world(false);
    const res = await w.h.get(ALICE, "/defend/orders/template/T1-fresh-key");
    expect(res.status, res.body).toBe(200);
    expect(res.body).toContain('data-field="template"');
  });
});

describe("POST /authority/defend.order/draft for a managed template", () => {
  it("shows the review of the record the signer link carries, field for field", async () => {
    const w = await world();
    for (const { template: t } of bundledTemplates()) {
      const res = await w.h.post(
        ALICE,
        "/authority/defend.order/draft",
        fieldsPosted(t.id, { order_per_hour: "2", order_regions: "us-east-1\neu-west-1" }),
        AUTHORITY_DRAFT_FORM,
      );
      expect(res.status, `${t.id} ${res.body}`).toBe(200);
      expect(res.body).toContain(SIGN_HOST);
      const signed = JSON.parse(linkOf(res.body).body) as Record<string, Json>;
      const own = Object.fromEntries(
        Object.entries(signed).filter(([k]) => !(HEADER_FIELDS as readonly string[]).includes(k)),
      );
      expect(shownFields(res.body), t.id).toEqual(own);
      expect(signed.kind).toBe("defend.order");
      expect(signed.subtype).toBe("managed");
      expect((signed.caps as { per_hour: number }).per_hour).toBe(2);
      // the exact record is also on the page, as the signer receives it.
      expect(unescaped(res.body)).toContain(linkOf(res.body).body);
      expect(screenText(res.body)).toContain(templateSentence(t.sentence));
    }
  });

  it("refuses a body whose limits pass the template's ceilings, in a sentence, with no signer link", async () => {
    const w = await world();
    const before = w.h.bucket.objects.size;
    const over: [string, Record<string, string>][] = [
      ["T1-fresh-key", { order_per_hour: "31" }],
      ["T1-fresh-key", { order_per_activation: "11" }],
      ["T2-fresh-identity", { order_live: "31" }],
      ["T2-fresh-identity", { order_box_hours: "13" }],
    ];
    for (const [id, more] of over) {
      const res = await w.h.post(ALICE, "/authority/defend.order/draft", fieldsPosted(id, more), AUTHORITY_DRAFT_FORM);
      expect(res.status, `${id} ${JSON.stringify(more)}`).toBe(422);
      expect(res.body).toContain("Not drafted");
      expect(res.body).toContain(DEFEND_FORM_WORDS.over_ceiling as string);
      expect(res.body).not.toContain(SIGN_HOST);
    }
    expect(w.h.bucket.objects.size).toBe(before);
  });

  it("refuses a managed body posted by hand, even one inside the ceilings, so only the form drafts one", async () => {
    const w = await world();
    const form = await w.h.get(ALICE, "/defend/orders/template/T1-fresh-key");
    const text = /data-field="template" ?[^>]*>/.exec(form.body);
    expect(text).not.toBeNull();
    const body = {
      subtype: "managed",
      template: { id: "T1-fresh-key", version: 1, sha256: "e".repeat(64), release: "0.3.0-alpha.3" },
      scope: { accounts: ["111122223333"], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: { mode: "never" },
      caps: { per_hour: 60, per_activation: 25, live: 100 },
      class: "standard",
      box_s: 86400,
      undo: "box_end",
      not_before: "2026-10-05T12:00:00Z",
      rehearse_until: "2026-10-05T12:00:00Z",
      expires: "2026-11-04T12:00:00Z",
    };
    const before = w.h.bucket.objects.size;
    const res = await w.h.post(
      ALICE,
      "/authority/defend.order/draft",
      { class: "defend", fields: canon(body), note: "Act at once." },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(422);
    expect(res.body).not.toContain(SIGN_HOST);
    expect(w.h.bucket.objects.size).toBe(before);
  });

  it("refuses a template the release does not carry, and a viewer's draft", async () => {
    const w = await world();
    const unknown = await w.h.post(
      ALICE,
      "/authority/defend.order/draft",
      fieldsPosted("T5-secret-sweep"),
      AUTHORITY_DRAFT_FORM,
    );
    expect(unknown.status).toBe(422);
    expect(unknown.body).toContain(DEFEND_FORM_WORDS.bad_template as string);
    const viewer = await w.h.post(
      VIEWER,
      "/authority/defend.order/draft",
      fieldsPosted("T1-fresh-key"),
      AUTHORITY_DRAFT_FORM,
    );
    expect(viewer.status).not.toBe(200);
    expect(viewer.body).not.toContain(SIGN_HOST);
  });

  it("still drafts night watch as before, with no review of a template", async () => {
    const w = await world();
    const res = await w.h.post(
      ALICE,
      "/authority/defend.order/draft",
      {
        defend_form: "1",
        order_name: "night-watch",
        order_window: "always",
        order_regions: "us-east-1",
        order_per_night: "2",
        order_targets: "5",
        order_days: "30",
        note: "Watch while we sleep.",
      },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status, res.body).toBe(200);
    expect(JSON.parse(linkOf(res.body).body)).toMatchObject({ subtype: "night_watch" });
    expect(res.body).not.toContain("data-field=");
  });
});

describe("the orders page and Settings list the release's templates", () => {
  it("lists every template with a link on the orders page, in plain words", async () => {
    const w = await world();
    const res = await w.h.get(ALICE, "/defend/orders");
    expect(res.status, res.body).toBe(200);
    for (const { template: t } of bundledTemplates()) {
      expect(res.body).toContain(`href="/defend/orders/template/${t.id}"`);
    }
    expect(screenText(res.body)).toContain(ORDERS_TEMPLATES_WORDS.title);
    expect(screenText(res.body)).not.toMatch(/kind of attack/i);
  });

  it("is the same list a viewer reads, with no offer to sign", () => {
    const html = renderOrdersList({ orders: [], held: [], held_complete: true, can_issue: false });
    for (const { template: t } of bundledTemplates()) expect(html).toContain(t.id);
  });

  it("names the signed order and uses the Ledger's lock time", async () => {
    const { h, L } = await world();
    const res = await h.post(
      ALICE,
      "/authority/defend.order/draft",
      fieldsPosted("T1-fresh-key"),
      AUTHORITY_DRAFT_FORM,
    );
    expect(screenText(res.body)).toContain("Earliest start");
    const state = foldNow(L);
    const order = {
      source: "hub",
      seq: 1,
      kind: "defend.order",
      status: "locked",
      body_sha256: H("b"),
      author: K1,
      cls: "defend",
      subject: null,
      counted: [K1],
      need: 1,
      solo: true,
      lm: L.t,
      active_ms: L.t,
      lock_s: 3_600,
      effective_at: L.t + 3_600_000,
      apply_at: L.t + 3_900_000,
      notice_sent: true,
    } as const;
    const authority = h.deps.authority;
    if (authority === undefined) throw new Error("missing authority fixture");
    h.deps.authority = { ...authority, fold: async () => ({ ...state, decisions: [order] }) };
    const list = await h.get(ALICE, "/defend/orders");
    expect(screenText(list.body)).toContain(order.body_sha256.slice(0, 12));
    expect(screenText(list.body)).toContain(statusWords(order, L.t));
    expect(screenText(list.body)).toContain(`Locked until ${whenInWords(order.effective_at)}`);
    expect(screenText(list.body)).not.toContain(`Locked until ${whenInWords(order.apply_at)}`);
    expect(statusWords(order, order.effective_at)).toContain("Waiting to apply");
  });

  it("says the first change check is not due during the first hour only", async () => {
    const { h, L } = await world();
    const authority = h.deps.authority;
    if (authority === undefined) throw new Error("missing authority fixture");
    authority.genesis = {
      founderEmail: ALICE,
      hubAccountId: "123456789012",
      authorityBucket: "wardensec-authority",
      generation: 1,
      release: { ...RELEASE, seq: 1, fold_rules: [] },
      params: [{ stack: "hub", name: "SilenceCountsFrom", value_sha256: H("e"), shown: String(L.t / 1000) }],
      acceptedGaps: [],
    };
    const early = await h.get(ALICE, "/install");
    expect(early.body).toContain("The first change check is not due yet.");
    h.clock.now = new Date(L.t + 3_600_000);
    expect((await h.get(ALICE, "/install")).body).not.toContain("The first change check is not due yet.");
  });

  it("shows a failed Defend create in Settings and Install", async () => {
    const { h } = await world();
    h.deps.defendCreateFailure = async () => ({ stack: "wardensec-defend", reason: "AWS refused the resource." });
    for (const path of ["/settings?tab=defend", "/install"]) {
      const html = (await h.get(ALICE, path)).body;
      expect(screenText(html)).toContain(
        "wardensec-defend failed to deploy: AWS refused the resource. Watch keeps running.",
      );
      expect(screenText(html)).toContain("To get Defend, run `warden uninstall` and install Warden again.");
    }
  });

  it("lists them in Settings › Defend", async () => {
    const w = await world();
    const res = await w.h.get(ALICE, "/settings?tab=defend");
    expect(res.status, res.body).toBe(200);
    for (const { template: t } of bundledTemplates()) {
      expect(res.body).toContain(`href="/defend/orders/template/${t.id}"`);
    }
  });
});

describe("what the ledger says each order did", () => {
  const entry = (seq: number, kind: string, order: string, at: string): Json => ({
    v: 1,
    seq,
    prev_hash: H("0"),
    at,
    verifier_build: H("b"),
    drill: false,
    kind,
    authority_anchor: { head: H("c"), hash: H("d"), count: 1, seq: 1 },
    hash: H("e"),
    order,
    delivery: "eventbridge",
    event: {
      account: "111122223333",
      region: "us-east-1",
      event_id: "00000000-0000-4000-8000-000000000001",
      event_time: at,
      sha256: H("a"),
    },
  });

  it("counts, per order, each time it acted, waited for a person or recorded in rehearsal", async () => {
    const w = await world();
    const a = H("1");
    const b = H("2");
    const at = "2026-11-19T10:00:00Z";
    await put(w, "defend/head.json", {
      v: 1,
      seq: 5,
      hash: H("1"),
      active: [],
      paused: null,
      decided_index_sha256: H("2"),
    });
    await put(w, "defend/ledger/000000000000.json", entry(0, "held_firing", a, "2026-11-18T00:00:00Z"));
    const rows: [number, string, string][] = [
      [1, "held_firing", a],
      [2, "rehearsal_match", a],
      [3, "rehearsal_match", a],
      [4, "held_firing", b],
      [5, "rehearsal_match", H("9")],
    ];
    for (const [seq, kind, order] of rows) {
      await put(w, `defend/ledger/${String(seq).padStart(12, "0")}.json`, entry(seq, kind, order, at));
    }
    const ctx = { deps: w.h.deps } as unknown as RequestContext;
    const since = Date.parse("2026-11-19T00:00:00Z");
    const seen = await orderActivity(ctx, [
      { body_sha256: a, effective_at: since },
      { body_sha256: b, effective_at: since },
    ]);
    expect(seen?.get(a)).toMatchObject({ acted: 0, held: 1, would: 2 });
    expect(seen?.get(b)).toMatchObject({ acted: 0, held: 1, would: 0 });
    expect(seen?.get(a)?.complete).toBe(true);
    // an entry recorded before the order took effect is not its own, and ends the walk.
    const late = await orderActivity(ctx, [{ body_sha256: a, effective_at: Date.parse("2026-11-19T10:00:01Z") }]);
    expect(late?.get(a)).toMatchObject({ acted: 0, held: 0, would: 0, complete: true });
    expect(ORDER_ACTIVITY_WORDS.held(1)).toContain("waited");
  });

  it("says it may be short when the ledger runs longer than the walk reads", async () => {
    const w = await world();
    const a = H("1");
    const at = "2026-11-19T10:00:00Z";
    const top = 430;
    await put(w, "defend/head.json", {
      v: 1,
      seq: top,
      hash: H("1"),
      active: [],
      paused: null,
      decided_index_sha256: H("2"),
    });
    for (let seq = top; seq > top - 410; seq -= 1) {
      await put(w, `defend/ledger/${String(seq).padStart(12, "0")}.json`, entry(seq, "rehearsal_match", a, at));
    }
    const ctx = { deps: w.h.deps } as unknown as RequestContext;
    const seen = await orderActivity(ctx, [{ body_sha256: a, effective_at: Date.parse("2026-11-19T00:00:00Z") }]);
    expect(seen?.get(a)).toMatchObject({ would: ACTIVITY_READS_MAX, complete: false });
  });

  it("is null when the ledger's head cannot be read, and empty when no order is in force", async () => {
    const w = await world();
    const ctx = { deps: w.h.deps } as unknown as RequestContext;
    expect((await orderActivity(ctx, []))?.size).toBe(0);
    const broken = {
      deps: {
        ...w.h.deps,
        store: { state: { ...w.h.deps.store.state, getBytes: () => Promise.reject(new Error("no")) } },
      },
    } as unknown as RequestContext;
    expect(await orderActivity(broken, [{ body_sha256: H("1"), effective_at: 0 }])).toBeNull();
  });

  it("uses the organization management-account read on template pages instead of claiming Warden cannot tell", async () => {
    const { h } = await world();
    const baseDash = await h.deps.store.dashboard();
    if (baseDash !== null) {
      h.deps.store.dashboard = async () => ({
        ...baseDash,
        coverage: { ...baseDash.coverage, organization: { role: "management", directory: "complete" } },
      });
    }
    for (const { template } of bundledTemplates()) {
      const res = await h.get(ALICE, `/defend/orders/template/${template.id}`);
      expect(res.status, template.id).toBe(200);
      expect(screenText(res.body), template.id).not.toContain(
        "Warden cannot tell which account is your organization's management account",
      );
      expect(screenText(res.body), template.id).toContain("This is your organization's management account");
    }
  });
});
