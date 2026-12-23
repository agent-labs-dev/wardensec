import { describe, expect, it } from "vitest";
import { IDENTITY_ROWS } from "../../footprint/identities.js";
import { whereItLives } from "../../footprint/where.js";
import { escHtml } from "../../render/escape.js";
import { fetchTelling } from "../model/advisory-fetch.js";
import type { AdvisoryStatus } from "../model/vulns.js";
import { ADVISORY_FETCH_WORDS } from "../words/advisory-fetch.js";
import { configWords } from "../words/proactive.js";
import { RUN_NOW_WORDS } from "../words/run-now.js";
import { whereHtml } from "./install.js";
import { renderRuns } from "./runs.js";
import { uninstallSections } from "./uninstall.js";

// What the first alpha.3 install showed a customer, held: the reason box on Runs is a field of its own, "Where it lives"
// counts what is installed and names what is not, the advisory refusal says whose keys signed what, and the uninstall
// section never points at a button that is not there.

describe("Runs › Run a scan now", () => {
  it("draws the reason as a labelled one-line field the form posts, never a bare label", () => {
    const body = renderRuns({
      history: null,
      historyReadable: false,
      listing: null,
      posts: new Map(),
      page: 1,
      runNow: { intent: "tok" },
    }).body;
    expect(body).toContain(`<label for="run-why">${escHtml(RUN_NOW_WORDS.why_label)}</label>`);
    expect(body).toMatch(/<input type="text" id="run-why" name="note" maxlength="200" required autocomplete="off"/);
    expect(body).toContain(escHtml(RUN_NOW_WORDS.why_note));
    // The field is inside the form that carries the button, so pressing the button posts it.
    const form = body.slice(body.indexOf('<form method="post" action="/runs/request">'), body.indexOf("</form>"));
    expect(form).toContain('name="note"');
    expect(form).toContain("Run a scan now</button>");
  });
});

describe("Install › Where it lives, by what is installed", () => {
  const all = whereItLives();
  const installedHub = new Set(["base", "gate", "hub", "release", "edge", "cluster"]);

  it("counts only installed pieces and names the rest apart, never as installed", () => {
    const html = whereHtml(null, true, installedHub, "us-east-1");
    for (const stack of ["wardensec-hub", "wardensec-gate"]) expect(html).toContain(`data-stack="${stack}"`);
    // Defend's stacks, the org stack and the member stacks are in the "Not installed" fold, not in a place's count.
    const absent = html.slice(html.indexOf("data-not-installed"));
    for (const stack of ["wardensec-defend", "wardensec-defend-cluster", "wardensec-org", "wardensec-member"]) {
      expect(absent, stack).toContain(`data-stack="${stack}"`);
      expect(html.slice(0, html.indexOf("data-not-installed")), stack).not.toContain(`data-stack="${stack}"`);
    }
    expect(html).toContain("pieces installed");
    // One hub group when the home Region is the global one.
    expect(html).toContain("Warden&#39;s account, us-east-1");
    expect(html).not.toContain("Warden&#39;s account, home region");
    expect((html.match(/Warden&#39;s account, us-east-1/g) ?? []).length).toBe(1);
    // "Every other watched account" has nothing installed in it, so it is not a group of its own.
    expect(html.slice(0, html.indexOf("data-not-installed"))).not.toContain("Every other watched account");
  });

  it("omits other-account pieces on a Fargate install", () => {
    const html = whereHtml(null, true, new Set(["hub", "ecs"]), "us-east-1", false, "ecs");
    expect(html).toContain("2 pieces installed");
    expect(html).not.toContain('data-stack="wardensec-member"');
    expect(html).not.toContain("Every other watched account");
  });

  it("says who else can change Warden once, and keeps every identity word in the page", () => {
    const html = whereHtml(null, true, installedHub, null);
    expect((html.match(/Who else can change Warden/g) ?? []).length).toBe(1);
    expect(html).not.toContain("<h3>Who can change Warden</h3>");
    // A long cell shows its first words, and its whole text is in the page behind "Show all".
    const whole = IDENTITY_ROWS.map((i) => i.never).filter((t) => t.length > 150);
    expect(whole.length).toBeGreaterThan(0);
    for (const text of whole) expect(html).toContain(escHtml(text));
  });

  it("lists every piece, with a note that it does not know what is installed, when the inventory was not read", () => {
    const html = whereHtml(null, true, null, null);
    for (const s of all.stacks) expect(html).toContain(`data-stack="${s.stack}"`);
    expect(html).toContain("Which pieces are installed has not been read yet");
  });
});

describe("Footprint, Defend chosen but not deployed", () => {
  it("says its running cost is not in the total yet, instead of 'Defend off'", () => {
    const words = configWords({ zones: 3, defend: "chosen", accounts: 1, regions: 1, member_stacks: 0 });
    expect(words).toContain("Defend chosen. No Defend costs.");
    expect(words).not.toContain("Defend off");
    expect(configWords({ zones: 3, defend: false, accounts: 1, regions: 1, member_stacks: 0 })).toContain(
      "Excludes Defend.",
    );
  });
});

describe("the advisory list refused for signatures this install does not trust", () => {
  const since = Date.parse("2026-11-19T13:09:25Z");
  const now = Date.parse("2026-11-19T14:05:00Z");
  const status: AdvisoryStatus = {
    last_fetch_ms: null,
    source: null,
    delegation_until_ms: null,
    failing_since_ms: since,
    last_error: "rejected",
    last_attempt_ms: now - 60_000,
    mode: "live",
    rejected: { kind: "delegation", check: "delegation_signatures", since_ms: since },
  };

  it("says exactly that, and since when, and that the rest works without it", () => {
    const t = fetchTelling(status, now, null);
    expect(t?.failing).toBe(true);
    expect(t?.sentence).toContain("every 15 minutes since 13:09 UTC today");
    expect(t?.sentence).toContain("the list's signing authority is not signed by keys this install trusts");
    // It does not call the vendor's authority "failed a check, as it was not signed as the release requires".
    expect(t?.sentence).not.toContain("failed a check");
    expect(t?.sentence).not.toContain("as the release requires");
    expect(t?.means).toContain("Everything else is unaffected");
    expect(t?.means).toContain("rules, findings, cases and alerts");
  });

  it("keeps the other refusals in the words they had", () => {
    const other = fetchTelling(
      { ...status, rejected: { kind: "manifest", check: "digest", since_ms: since } },
      now,
      null,
    );
    expect(other?.sentence).toContain("the list's index failed a check");
    expect(ADVISORY_FETCH_WORDS.meansNone).toContain("not matched against the vendor's list of known flaws");
  });
});

describe("Install › Uninstall", () => {
  const view = (over: Partial<Parameters<typeof uninstallSections>[0]>) =>
    uninstallSections({
      genesis: { kind: "read", value: "founded" },
      bootstrapClose: "pending",
      defendNeverEnabled: false,
      installId: "abcd2345",
      inventory: { kind: "read", value: null },
      defend: { kind: "read", value: { live_items: 0 } as never },
      decommissions: { kind: "read", value: [] },
      release_sha256: null,
      progress: { kind: "read", value: null },
      draft_intent: null,
      now_ms: Date.UTC(2026, 10, 19, 14, 0),
      ...over,
    });

  it("says what the section does in plain words, and why there is no button, never 'sign it from this page' with none", () => {
    const viewer = view({ release_sha256: "a".repeat(64) });
    expect(viewer).toContain("Review what the scan found, what removal would delete and what would stay.");
    expect(viewer).toContain("This sign-in has no button: ask an approver.");
    expect(viewer).not.toContain("An approver signs it from this page.");
    const unknown = view({ release_sha256: null, draft_intent: "tok" });
    expect(unknown).toContain("could not read which release this install adopted");
    // With no plan there is nothing to sign: no button, and the reason.
    const noPlan = view({ release_sha256: "a".repeat(64), draft_intent: "tok" });
    expect(noPlan).not.toContain("Continue to sign with your passkey");
    expect(noPlan).toContain("First, verify the stacks removal would delete");
    expect(noPlan).toContain('<code class="mono">warden uninstall --wait</code>');
  });
});

it("shows the ECS stack without listing chart workloads as installed", () => {
  const html = whereHtml(null, true, new Set(["ecs"]), "us-east-1", true, "ecs");
  expect(html).toContain('data-stack="wardensec-ecs"');
  expect(html).not.toContain("Your EKS cluster");
  expect(html).not.toContain("data-workload");
});

it("lists only observed workloads in an installed pieces view", () => {
  const observed = whereHtml(
    null,
    true,
    new Set(["hub"]),
    "us-east-1",
    true,
    undefined,
    null,
    new Set(["Deployment/wardensec-console"]),
  );
  expect(observed).toContain('data-workload="wardensec-console"');
  expect(observed).not.toContain('data-workload="wardensec-preview"');
  const unread = whereHtml(null, true, null, "us-east-1", true);
  expect(unread).toContain("Which pieces are installed has not been read yet");
  expect(unread).not.toMatch(/data-stack=|data-workload=/);
});
