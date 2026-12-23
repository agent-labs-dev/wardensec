import { describe, expect, it } from "vitest";
import type { ConsoleProvider } from "../model/config.js";
import {
  ALICE,
  BOB,
  CRITICAL,
  consoleHarness,
  flash,
  type Harness,
  type HarnessOptions,
  PAIR,
  tail,
} from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { bodiesOf, K1, Ledger, newKey, run } from "./pages/__fixtures__/authority.js";
import { ROUTES } from "./routes/index.js";

// The seams between the console's streams. Screens render the forms, the signer stream owns the routes they post to,
// and the two streams link into each other. A page and a route that disagree on a field name or an intent form id do not
// fail in either stream's own tests; they fail in production as "This form has expired". So every form here is posted
// exactly as the page rendered it: its own intent, its own field names, the values a person would pick. Each provider
// behind the identity seam runs the same forms.

interface RenderedForm {
  action: string;
  fields: Record<string, string>;
  submits: Record<string, string>[];
}

const EXPIRED = "This form has expired";
// Cloudflare Access is deleted.
const PROVIDERS: readonly ConsoleProvider[] = ["alb-cognito"];

function decodeEntities(s: string): string {
  return s
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function attr(tag: string, name: string): string | undefined {
  const m = new RegExp(`\\s${name}="([^"]*)"`).exec(tag);
  return m?.[1] === undefined ? undefined : decodeEntities(m[1]);
}

// What a browser submits: hidden and prefilled inputs, the first option of each select, the checked radio of each
// group, and each submit button as its own variant.
function formsOf(html: string): RenderedForm[] {
  const out: RenderedForm[] = [];
  for (const m of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/g)) {
    const open = m[1] ?? "";
    const inner = m[2] ?? "";
    if ((attr(open, "method") ?? "get").toLowerCase() !== "post") continue;
    const fields: Record<string, string> = {};
    const submits: Record<string, string>[] = [];
    for (const t of inner.matchAll(/<(input|textarea|select|button)\b([^>]*)>/g)) {
      const kind = t[1];
      const tag = t[2] ?? "";
      const name = attr(tag, "name");
      const type = (attr(tag, "type") ?? (kind === "button" ? "submit" : "text")).toLowerCase();
      if (kind === "button" || type === "submit") {
        submits.push(name === undefined ? {} : { [name]: attr(tag, "value") ?? "" });
        continue;
      }
      if (name === undefined) continue;
      if (type === "radio") {
        if (/\schecked\b/.test(tag)) fields[name] = attr(tag, "value") ?? "";
        continue;
      }
      if (kind === "select") {
        const option = /<option\b[^>]*value="([^"]*)"/.exec(inner.slice(t.index ?? 0));
        fields[name] = decodeEntities(option?.[1] ?? "");
        continue;
      }
      fields[name] = attr(tag, "value") ?? "";
    }
    out.push({
      action: decodeEntities(attr(open, "action") ?? ""),
      fields,
      submits: submits.length > 0 ? submits : [{}],
    });
  }
  return out;
}

function only(forms: RenderedForm[], action: string): RenderedForm {
  const matching = forms.filter((f) => f.action === action);
  expect(
    matching.map((f) => f.action),
    `forms posting to ${action}`,
  ).toEqual([action]);
  return matching[0] as RenderedForm;
}

// Posts a rendered form as rendered: no intent is minted here, the page's own travels.
async function submit(h: Harness, email: string, form: RenderedForm, typed: Record<string, string>, variant = 0) {
  return await h.post(email, form.action, { ...form.fields, ...(form.submits[variant] ?? {}), ...typed });
}

describe.each(PROVIDERS)("the console's streams agree on every form they share (%s)", (provider) => {
  const harness = (over: HarnessOptions = {}) => consoleHarness(undefined, { provider, ...over });

  // The finding page's Not a problem and Accept all like this post to the authority draft route, which reads the
  // finding from the board and drafts a kernel suppress and accept_class for the signer.
  it("the finding page's two exception forms draft the kernel records the signer signs", async () => {
    const h = await harness();
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => K1,
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
    };
    // The CRITICAL finding's facts are whole numbers and booleans, which a class can name (a fractional fact cannot).
    const page = await h.get(ALICE, `/f/${tail(CRITICAL)}`);
    expect(page.status).toBe(200);
    for (const [kind, words] of [
      ["suppress", "Quiets 1 finding today; may quiet at most 1 in any run."],
      ["accept_class", "may quiet at most"],
    ] as const) {
      const form = only(formsOf(page.body), `/authority/${kind}/draft`);
      expect(form.fields.finding).toBe(`f/${tail(CRITICAL)}`);
      const res = await submit(h, ALICE, form, { note: "IMDSv1 stays until the agent upgrade lands" });
      expect(flash(res), kind).not.toContain(EXPIRED);
      expect(res.status, kind).toBe(200);
      expect(res.body, kind).toContain("Review before you sign");
      expect(res.body, kind).toContain(words);
      const link = /href="(https:\/\/[^"]+\/warrant#[^"]+)"/.exec(res.body)?.[1] ?? "";
      const handed = JSON.parse(Buffer.from(link.split("#")[1] ?? "", "base64url").toString("utf8")) as {
        body: string;
        return: string;
      };
      expect(JSON.parse(handed.body).kind, kind).toBe(kind);
      expect(handed.return).toBe(`/authority/${kind}/decide`);
    }
  });

  // The decisions page and its approve and revoke forms are gone with the frozen ledger. This replaces the
  // quorum-of-two form test, whose subject was deleted: no page offers the form, and the route a stale page would post
  // to meets no route (deleted the 410 routes).
  it("offers no decision-ledger form anywhere, and its old draft address meets no route", async () => {
    const h = await harness({ approvals: PAIR });
    const decisions = await h.get(BOB, "/decisions");
    expect([decisions.status, decisions.headers.location]).toEqual([301, "/ledger"]);
    const finding = await h.get(BOB, `/f/${tail(CRITICAL)}`);
    expect(
      formsOf(finding.body).some(
        (f) => f.action.startsWith("/decisions/") || (f.action.endsWith("/draft") && f.action.startsWith("/f/")),
      ),
    ).toBe(false);
    for (const who of [ALICE, BOB]) {
      const res = await h.post(who, "/decisions/D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ/draft", { action: "approve", note: "x" });
      expect(res.status).toBe(404);
    }
  });

  it("the shell's passkeys and setup links reach their pages for an operator", async () => {
    const h = await harness();
    // Passkeys is reached from Settings › People. Settings' Install tab is /install, and /setup redirects to it.
    const page = await h.get(ALICE, "/settings");
    expect(page.body).toContain('href="/install"');
    expect((await h.get(ALICE, "/settings")).body).toContain('href="/passkeys"');
    expect((await h.get(ALICE, "/passkeys")).status).toBe(200);
    expect((await h.get(ALICE, "/setup")).status).toBe(301);
    expect((await h.get(ALICE, "/install")).status).toBe(200);
  });
});

describe("the console's route table", () => {
  it("routes sign-out, the setup page, and a GET on every draft and decide path, and marks the signer's routes", () => {
    const D = "D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ";
    const gets = ROUTES.filter((r) => r.method === "GET");
    for (const path of [
      "/signout",
      "/setup",
      "/install",
      "/runs/request",
      "/runs/decide",
      "/passkeys/register",
      "/passkeys/revoke",
      "/authority/exceptions/renew-selected",
      "/authority/suppress/draft",
      "/authority/keeper.invite/decide",
      "/findings/2QQQn5XkAB/recheck",
      "/f/2QQQn5XkAB/defend/plan",
      "/defend/p/01J9ZK4A1B2C3D4E5F6G7H8J9K/sign",
      "/defend/decide",
      // the terminal paste, the confirmation warrant and its return.
      "/defend/r/0123456789ab/paste",
      "/defend/a/0123456789ab/confirm",
      "/defend/confirm/decide",
      // the case plan ask, a plan's signature and a signed cancel.
      "/defend/plan-request",
      "/defend/plans/01J9Q7ZZZZZZZZZZZZZZZZZZZZ/sign",
      "/defend/cancel/decide",
    ]) {
      expect(
        gets.filter((r) => r.pattern.test(path)),
        path,
      ).toHaveLength(1);
    }
    // retired controls and the frozen decision ledger's draft and decide addresses have no route, at a GET or a POST.
    for (const path of [
      "/plans/01J9Q7ZZZZZZZZZZZZZZZZZZZZ/control",
      "/plans/01J9Q7ZZZZZZZZZZZZZZZZZZZZ/control/decide",
      "/f/2QQQn5XkAB/draft",
      "/f/2QQQn5XkAB/decide",
      "/config/draft",
      "/config/decide",
      "/config/admin/draft",
      "/config/admin/decide",
      "/config/admin/secret",
      `/decisions/${D}/draft`,
      `/decisions/${D}/decide`,
    ]) {
      expect(
        ROUTES.filter((r) => r.pattern.test(path)),
        path,
      ).toEqual([]);
    }
    // The signer's replies: four signed decisions, one signed run request, and the two passkey records. A run request
    // is signed on the signer and a passkey is registered and removed there for the same reason a decision is signed
    // there — the console must not be able to put a challenge in front of an authenticator — so every one of these
    // writes comes back through the same origin gate.
    expect(ROUTES.filter((r) => r.origin === "signer").map((r) => `${r.method} ${r.template}`)).toEqual([
      // the invited approver's enrolment comes back the same way, under the intent issued for its challenge.
      "POST /authority/keeper.accept/decide",
      // every authority record comes back the same way, under the intent issued for its drafted body.
      "POST /authority/:kind/decide",
      // the decision ledger's four decide routes are gone (no route at all). "Run a scan now": the same hand-off,
      // signed on the same page, returning to its own route.
      "POST /runs/decide",
      // a response plan's signature, under the intent issued for its plan id and hash; a signed Defend cancel.
      "POST /defend/plans/:id/sign",
      "POST /defend/cancel/decide",
      // a signed confirmation, under the intent issued for its confirmation hash.
      "POST /defend/confirm/decide",
      // a signed Defend act comes back the same way, under the intent issued for its act hash.
      "POST /defend/decide",
      "POST /defend/test-run/decide",
      "POST /passkeys/register",
      "POST /passkeys/revoke",
    ]);
  });
});
