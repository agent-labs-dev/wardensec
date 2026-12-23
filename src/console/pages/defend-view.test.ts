import { describe, expect, it, vi } from "vitest";
import type { Json } from "../../authority/kernel/strictjson.js";
import { type ContainFacts, containOptions } from "../../defend/contain.js";
import { escHtml } from "../../render/dashboard.js";
import { CONSOLE_STYLESHEET } from "../html.js";
import { DEFEND_PAGE_WORDS } from "../words/defend-page.js";
import { SOLO_DEFEND_APPROVAL } from "./__fixtures__/console.js";
import { type DefendStatus, type LiveRow, type PendingRow, renderDefendStatus } from "./defend.js";
import { renderContainPanel, renderReview, targetKey } from "./defend-review.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// What Defend's pages draw for one signed action and for a finding's Contain options, rendered for fixture states:
// the option cards are blocks in the page's flow, and one action reads as what it is at each point of its life.

type Obj = { readonly [key: string]: Json };

const ROLE: Obj = {
  cloud: "aws",
  account: "444455556666",
  region: "global",
  type: "iam.role",
  arn: "arn:aws:iam::444455556666:role/ci-deployer",
  unique_id: "AROAEXAMPLEROLEID0001",
};
const INSTANCE: Obj = {
  cloud: "aws",
  account: "444455556666",
  region: "eu-central-1",
  type: "ec2.instance",
  arn: "arn:aws:ec2:eu-central-1:444455556666:instance/i-0123456789abcdef0",
  instance_id: "i-0123456789abcdef0",
};
const FACTS: ContainFacts = {
  run_id: "01J9ZK3Q8V5W2X7Y4N6M0P1R2S",
  chain_hash: "1".repeat(64),
  checkpoint: "rules",
  finding_id: "f/AbCdEfGh12",
  rule_id: "V-017a",
  title: "Instance-role credentials used away from their instance",
  fingerprint: "2".repeat(64),
  citations: [{ ref: "e/3Fq9xYz2AbCd", ahash: "3".repeat(64) }],
  trail_events: [],
  targets: [ROLE, INSTANCE],
};

/** The rule bodies the stylesheet gives `selector`, at any width. */
function rulesFor(css: string, selector: string): string[] {
  const out: string[] = [];
  const re = /([^{}]+)\{([^{}]*)\}/g;
  const bare = css.replace(/\/\*[\s\S]*?\*\//g, "");
  for (let m = re.exec(bare); m !== null; m = re.exec(bare)) {
    const sels = (m[1] ?? "").split(",").map((x) => x.trim());
    if (sels.includes(selector)) out.push(m[2] ?? "");
  }
  return out;
}

describe("the Contain options on a finding page", () => {
  const options = containOptions(FACTS, "eks");

  it("draws each option as its own block, never as the Findings detail overlay", () => {
    expect(options.length).toBeGreaterThanOrEqual(2);
    const html = renderContainPanel({ path: "/f/AbCdEfGh12", options, intent: "i", why: null, wait: null });
    // The detail overlay's class is fixed over the page below 1440 px wide; an option card must never carry it.
    expect(html).not.toMatch(/class="panel"/);
    expect(html.match(/class="contain-opt"/g)?.length).toBe(options.length);
  });

  it("offers no plan for a target a single action already contains, and says until when", () => {
    const first = options[0] as (typeof options)[number];
    const held = first.items.map((it) => ({
      target_key: targetKey(it.target as Obj),
      ends_ms: Date.parse("2026-11-13T05:58:00Z"),
    }));
    const html = renderContainPanel({ path: "/f/AbCdEfGh12", options, intent: "i", why: null, wait: null, held });
    const cards = html.split('class="contain-opt"').slice(1);
    expect(cards[0]).toContain("Contained by a single action until 13 Nov 2026, 05:58 UTC.");
    expect(cards[0]).not.toContain('name="option"');
    expect(cards.slice(1).every((c) => c.includes('name="option"'))).toBe(true);
  });

  it("draws each step of the review the same way", () => {
    const item: Obj = {
      action: "aws.iam.role.quarantine",
      target: ROLE,
      time_box_s: 3600,
      effective: "full",
      binding: { forward: [], inverse_rule: "restore" },
      info: { caveats: [], blast: {}, inverse_preview: [] },
    };
    const html = renderReview({
      planId: "01M2AGYYWRYNK4HB1551MR1JR4",
      plan: { items: [item, item], class: "standard", at: "2026-11-12T18:31:00Z" },
      evidence: { kind: "finding", finding_id: FACTS.finding_id, rule_id: "V-017a", run_id: FACTS.run_id },
      note: "n",
      who: "w",
      intent: null,
      why: null,
      solo: true,
    });
    expect(html).not.toMatch(/class="panel"/);
    expect(html.match(/class="contain-opt"/g)?.length).toBe(2);
  });

  it("styles the block in the page's flow at every width, and print keeps it", () => {
    const rules = rulesFor(CONSOLE_STYLESHEET, ".contain-opt");
    expect(rules.length).toBeGreaterThan(0);
    for (const r of rules) expect(r).not.toMatch(/position\s*:\s*(fixed|sticky|absolute)|display\s*:\s*none/);
  });
});

describe("one signed action on Defend's page, through its life", () => {
  const NOW = Date.parse("2026-11-12T18:37:00Z");
  const ON: DefendStatus = {
    on: true,
    approval: SOLO_DEFEND_APPROVAL,
    paused: null,
    tick_ms: null,
    probed: true,
    live: [],
    pending: [],
    pending_complete: true,
    budget: { cap: 24, used: 0 },
    plans: [],
    plans_today: { cap: 200, used: 0 },
  };
  const ORIGIN = {
    target: "role/ci-deployer",
    target_key: "aws iam.role arn:aws:iam::444455556666:role/ci-deployer",
    account: "444455556666",
    finding: { id: "f/AbCdEfGh12", title: "Instance-role credentials used away from their instance" },
    case: { case_id: "c".repeat(64), headline_html: "A leaked CI key is being used to break in." },
    signers: ["You"],
    signed_ms: Date.parse("2026-11-12T18:32:09Z"),
  };
  const ACT = "0ce7b6ee57e6";
  const pending = (over: Partial<PendingRow>): PendingRow => ({
    act12: ACT,
    action: "aws.iam.role.quarantine",
    not_after_ms: Date.parse("2026-11-12T19:31:00Z"),
    state: "confirm",
    path: "mail",
    origin: ORIGIN,
    ...over,
  });
  const name = () => "Contain role";

  it("waiting for its confirmation: says so, names the target, and the time it is valid to", () => {
    const html = renderDefendStatus({ ...ON, pending: [pending({})], acts_today: { n: 1, complete: true } }, NOW, name);
    expect(html).toContain(DEFEND_PAGE_WORDS.waiting_confirm_mail("19:31 UTC"));
    expect(html).toContain("<code>role/ci-deployer</code>");
    expect(html).not.toContain("Confirmed");
    expect(html).not.toContain("second reading");
  });

  it("confirmed and in its hold: reads as confirmed, with when it takes effect, never as waiting for a confirmation", () => {
    const held = pending({ state: "held", held_until_ms: Date.parse("2026-11-12T18:48:18Z"), hold_s: 900 });
    const html = renderDefendStatus({ ...ON, pending: [held], acts_today: { n: 1, complete: true } }, NOW, name);
    expect(html).toContain(DEFEND_PAGE_WORDS.waiting_held("18:48 UTC", "15 minutes"));
    expect(html).not.toContain(DEFEND_PAGE_WORDS.waiting_confirm_mail("19:31 UTC"));
    expect(html).not.toContain("second reading");
    expect(html).toContain(DEFEND_PAGE_WORDS.acts_today(1, true));
    // Past its hold's end and not yet run: it takes effect at the verifier's next check.
    const later = renderDefendStatus(
      { ...ON, pending: [held], acts_today: { n: 1, complete: true } },
      Date.parse("2026-11-12T18:49:00Z"),
      name,
    );
    expect(later).toContain(escHtml(DEFEND_PAGE_WORDS.waiting_held_over("18:48 UTC")));
  });

  it("names a practice run, an undo and a renewal for what they are", () => {
    const W = DEFEND_PAGE_WORDS;
    const html = (over: Partial<PendingRow>) => renderDefendStatus({ ...ON, pending: [pending(over)] }, NOW, name);
    expect(html({ drill: true })).toContain(`<b>${W.practice_name}: Contain role</b>`);
    expect(html({ intent: "revert" })).toContain(`<b>${W.intent_revert}: Contain role</b>`);
    expect(html({ intent: "renew" })).toContain(`<b>${W.intent_renew}: Contain role</b>`);
    expect(html({})).toContain("<b>Contain role</b>");
  });

  it("signed and not yet judged: neither waiting for a confirmation nor confirmed", () => {
    const html = renderDefendStatus({ ...ON, pending: [pending({ state: "signed" })] }, NOW, name);
    expect(html).toContain(escHtml(DEFEND_PAGE_WORDS.waiting_signed));
    expect(html).not.toContain(DEFEND_PAGE_WORDS.waiting_confirm_mail("19:31 UTC"));
    expect(html).not.toContain("Confirmed");
  });

  it("in force: names its target in words, the finding and the case it came from, and who signed", () => {
    const row: LiveRow = {
      act12: ACT,
      action: "aws.iam.role.quarantine",
      cls: "critical",
      expires_ms: Date.parse("2026-11-12T19:49:25Z"),
      state: "in_force",
      origin: ORIGIN,
    };
    const html = renderDefendStatus(
      { ...ON, live: [row], acts_today: { n: 1, complete: true } },
      Date.parse("2026-11-12T18:52:00Z"),
      name,
    );
    expect(html).toContain(`<a href="/defend/a/${ACT}"><b>Contain role</b></a> <code>role/ci-deployer</code>`);
    // The case's headline ends its own sentence: the line closes with one period, never two. The line is a sentence of
    // its own, so a phone keeps its links inline instead of setting each on a line of its own.
    expect(html).toContain(
      `<span class="act-from">From finding <a href="/f/AbCdEfGh12">Instance-role credentials used away from their instance</a>, in case <a href="/c/${"c".repeat(64)}">A leaked CI key is being used to break in</a>. `,
    );
    expect(html).not.toContain(".</a>.");
    expect(html).toContain("Signed by You at 18:32 UTC.");
    expect(html).not.toContain("critical, action");
    expect(html).toContain(DEFEND_PAGE_WORDS.acts_today(1, true));
    // Nothing waits once it is in force.
    expect(html).not.toContain(DEFEND_PAGE_WORDS.waiting_confirm_mail("19:31 UTC"));
  });

  it("ended: nothing waits and nothing is in force, and the day and the last 30 days still count it", () => {
    const html = renderDefendStatus(
      { ...ON, acts_today: { n: 1, complete: true }, singles: { n: 1, median_s: 1036, complete: true } },
      Date.parse("2026-11-12T20:00:00Z"),
      name,
    );
    expect(html).toContain(DEFEND_PAGE_WORDS.in_force_none);
    expect(html).toContain(DEFEND_PAGE_WORDS.acts_today(1, true));
    expect(html).toContain(DEFEND_PAGE_WORDS.singles(1, "18 minutes", true));
  });

  it("counts none plainly, and says when the day's listing was cut short", () => {
    expect(renderDefendStatus({ ...ON, acts_today: { n: 0, complete: true } }, NOW, name)).toContain(
      DEFEND_PAGE_WORDS.acts_today(0, true),
    );
    expect(DEFEND_PAGE_WORDS.acts_today(3, false)).toContain("at least 3");
  });
});

describe("the practice hint", () => {
  const NOW = Date.parse("2026-11-12T18:37:00Z");
  const ON: DefendStatus = {
    on: true,
    approval: SOLO_DEFEND_APPROVAL,
    paused: null,
    tick_ms: null,
    probed: true,
    live: [],
    pending: [],
    pending_complete: true,
    budget: { cap: 24, used: 0 },
    plans: [],
  };
  const drills = (passed: boolean) => ({
    path: "mail" as const,
    rows: [
      {
        keeper_id: "k_01HZX3J8K9M2N4P6Q8R0S1T2V1",
        drilled: passed ? { act12: "5a3c8c0a3287", at_ms: NOW - 3_600_000 } : null,
      },
    ],
    you: "k_01HZX3J8K9M2N4P6Q8R0S1T2V1",
    complete: true,
  });

  it("says how to start one only while no approver has passed one", () => {
    const none = renderDefendStatus({ ...ON, drills: drills(false) }, NOW, (a) => a);
    expect(none).toContain(escHtml(DEFEND_PAGE_WORDS.practice_start_none));
    const done = renderDefendStatus({ ...ON, drills: drills(true) }, NOW, (a) => a);
    expect(done).not.toContain(escHtml(DEFEND_PAGE_WORDS.practice_start_none));
    expect(done).toContain(escHtml(DEFEND_PAGE_WORDS.practice_again));
    expect(done).toContain("You: done");
  });
});

describe("the Ledger page and Defend's own record", () => {
  it("says where Defend's signed actions are recorded, with a link, while Defend is on", async () => {
    const { ledgerBody } = await import("./ledger.js");
    const { estate, foldNow } = await import("../../testing/defend-authority.js");
    const { DEFEND_OFF } = await import("../../authority/kernel/kinds/defend.js");
    const state = foldNow(estate().L);
    const now = Date.now();
    const html = ledgerBody(state, now, null, false, undefined, undefined, {
      kind: "active",
      at: now,
      words: "Defend deployment verified.",
    });
    expect(html).toContain('<section class="card" id="defend-record"><h2>Defend\'s actions</h2>');
    expect(html).toContain('<a href="/defend">');
    const off = ledgerBody({ ...state, genesis_defend: null, defend: DEFEND_OFF }, Date.now());
    expect(off).not.toContain("Defend's actions");
  });
});

describe("the case a single action in force came from", () => {
  it("says a block is in place, and when it lifts, instead of 'No blocks in place'", async () => {
    const { DemoScenario } = await import("../__fixtures__/scenarios.js");
    const { caseBody } = await import("./case.js");
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    wall = sc.clock.start + 30_000;
    const s = structuredClone(await sc.snapshot());
    const first = s.cases[0];
    if (first === undefined) throw new Error("no case");
    const c = { ...first, holds_expire_at: null };
    const bar = (html: string) => /<span class="case-bar-holds">([^<]*)<\/span>/.exec(html)?.[1] ?? "";
    expect(bar(caseBody(s, c))).toBe("No blocks in place");
    const lifts = Date.parse(s.at) + 3_600_000;
    const single = {
      act12: "a".repeat(12),
      action: "aws.iam.role.quarantine",
      origin: {
        target: "role/ci-deployer",
        target_key: "aws iam.role arn:aws:iam::444455556666:role/ci-deployer",
        apply: true as const,
        account: "444455556666",
        finding: null,
        case: null,
        signers: ["You"],
        signed_ms: lifts - 4_000_000,
      },
      applied_ms: lifts - 3_600_000,
      ends_ms: lifts,
      undo: null,
    };
    const held = bar(caseBody(s, c, undefined, "", { kind: "none" }, [single]));
    expect(held).toBe(`Blocks lift by themselves at ${new Date(lifts).toISOString().slice(11, 16)} UTC`);
  });
});
