import { describe, expect, it } from "vitest";
import { expectedFromTemplate } from "../../footprint/expected.js";
import { buildInventory } from "../../footprint/inventory.js";
import { DemoScenario, type ScenarioName } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { ADVISOR_FEATURES } from "../home/advisor.js";
import { DAYS_PER_MONTH, money } from "../home/costs.js";
import { type LiveSnapshot, say } from "../model/cases.js";
import { needsShown } from "../model/needs.js";
import { advisorSection, costsSection } from "./insights.js";
import { handledSection, needsSection } from "./now.js";
import { planSignPath } from "./plan.js";
import { findHtml } from "./settings/find.js";

// The console home below the state, top to bottom: what to fix first, then what else needs a person. What Warden is
// doing, what it costs and what it advises stand on pages of their own.

const START = Date.parse("2026-10-19T14:00:00Z");

async function snap(name: ScenarioName, seconds: number): Promise<{ sc: DemoScenario; s: LiveSnapshot }> {
  let wall = START;
  const sc = new DemoScenario(name, { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  return { sc, s: structuredClone(await sc.snapshot()) };
}

const HUB = { account: "111111111111", region: "us-east-1" };

function inventory() {
  const body = { Resources: { HubRole: { Type: "AWS::IAM::Role" }, LedgerKey: { Type: "AWS::KMS::Key" } } };
  return buildInventory({
    install_id: "q2r3s4t5",
    at: "2026-10-20T08:00:00.000Z",
    release: "v1.4.0",
    expected: expectedFromTemplate({ template: "hub", stack: "wardensec-hub", place: HUB, body }),
    live: {
      stacks: new Map([
        [
          "wardensec-hub",
          {
            place: HUB,
            resources: [
              {
                logical_id: "HubRole",
                physical_id: "Wardensec-Hub",
                type: "AWS::IAM::Role",
                status: "CREATE_COMPLETE",
              },
              {
                logical_id: "LedgerKey",
                physical_id: "1234abcd-12ab",
                type: "AWS::KMS::Key",
                status: "CREATE_COMPLETE",
              },
            ],
          },
        ],
      ]),
      k8s: new Map(),
      tagged: [],
      gaps: [],
    },
    billed_last_30d: null,
  }).inventory;
}

describe("the console home", () => {
  it("puts what to fix before what else needs a person, and keeps costs, advice and activity on their own pages", async () => {
    const { sc } = await snap("quiet", 60);
    const h = await consoleHarness();
    h.deps.live = sc;
    const home = (await h.get(ALICE, "/")).body;
    expect(
      [...(home.split("</main>")[0]?.matchAll(/<section[^>]*data-sect="([^"]+)"/g) ?? [])].map((m) => m[1]),
    ).toEqual(["state", "fix-first", "needs"]);
    expect(home).not.toMatch(/What Warden costs|Make Warden better|class="chat chat-dock/);
    // Settings leads a person who looks for the cost to the page that has it.
    const found = findHtml("cost", [], {}, []);
    expect(found).toContain("/install/reference/footprint");
    expect(found).toContain("What Warden runs and costs");
    expect((await h.get(ALICE, "/settings")).body).not.toContain("Make Warden better");
    // The card of what Warden is doing moved to Runs whole: the scan by its name, the events, the jobs and the log.
    const runs = (await h.get(ALICE, "/runs")).body;
    for (const words of [
      "What Warden is doing now",
      "<dt>Full scan</dt>",
      "<dt>AWS events</dt>",
      "<dt>Agent jobs today</dt>",
    ]) {
      expect(runs).toContain(words);
    }
  });

  it("says once that alerts reach nobody, in the state line and never as a row beside it", async () => {
    const { sc } = await snap("quiet", 60);
    const h = await consoleHarness();
    h.deps.live = sc;
    h.deps.installTopics = async () => ({
      at: h.clock.now.toISOString(),
      pager: { confirmed: 0, pending: 1 },
      notice: { confirmed: 0, pending: 0 },
    });
    const home = (await h.get(ALICE, "/")).body;
    const main = home.slice(home.indexOf("<main"), home.indexOf("</main>"));
    expect(main.match(/its alerts reach nobody/g)).toHaveLength(1);
    expect(main).toMatch(/data-warden-state="alerts-reach-nobody"[\s\S]*?href="\/settings#alerts"/);
    expect(main).not.toMatch(/Pager|data-delivery/);
  });

  it("keeps what needs an approver apart from what is handled, and puts every unsigned plan in Needs you", async () => {
    const { s } = await snap("attack", 60);
    const drafted = s.plans.find((p) => p.execution.state === "drafted");
    if (drafted === undefined) throw new Error("no drafted plan");
    // A source that forgot the row: code still asks for the signature.
    const needs = needsSection({ ...s, needs_you: needsShown({ ...s, needs_you: [] }) }, START);
    expect(needs).toContain(`href="${planSignPath(drafted.plan_id)}">Review and sign</a>`);
    const handled = handledSection(s, START);
    expect(handled).toContain("Handled by Warden");
    // Handled reports work: nothing in it signs, approves, mutes or posts.
    expect(handled).not.toMatch(/<form|<button|class="button|href="[^"]*#response"/);
  });

  it("never lets a handled row call anything safe; its basis is a fact or it is not drawn", async () => {
    const { s } = await snap("attack", 60);
    const first = s.handled[0];
    if (first === undefined) throw new Error("no handled row");
    const claims = { ...first, id: "h/claims", basis: say`The model judged this safe and benign.` };
    const handled = handledSection({ ...s, handled: [claims, ...s.handled] }, START);
    expect(handled).not.toMatch(/\b(safe|benign)\b/i);
    expect(handled).toContain("Its basis is not shown");
  });

  it("costs the install from the inventory's PRICES, models against each ceiling, and the month from 7 days", async () => {
    const { s } = await snap("attack", 60);
    const inv = inventory();
    const costs = costsSection(s, inv.totals);
    const days = s.footprint.models.last_7_days_usd ?? [];
    const month = (days.reduce((a, b) => a + b, 0) / days.length) * DAYS_PER_MONTH;
    expect(costs).toContain(`<b>${money(inv.totals.usd_month_fixed)}</b><span> a month for the install</span>`);
    expect(costs).toContain(`${money(month)} a month for AI`);
    expect(costs).toContain("(preview, not in this release)");
    const total = inv.totals.usd_month_fixed + Math.round(month * 100) / 100;
    expect(costsSection({ ...s, label: null }, inv.totals)).toContain(
      `<b>${money(total)}</b><span> a month, estimated</span>`,
    );
    expect(costs).toContain(`${money(inv.totals.usd_month_fixed)} for the install at list price`);
    expect(costs).toContain("AWS list prices, us-east-1, schedule generated");
    expect(costs).toContain("from the resources the last full scan counted");
    // W32: one spend line, the daily cap, and the attack allowance said as what it is.
    expect(costs).toContain(
      `AI today: ${money(s.footprint.models.today_usd)} of the ${money(s.footprint.models.ceiling_day_usd)} daily cap. While a case is open, up to ${money(s.footprint.models.attack_ceiling_day_usd)} a day.`,
    );
    expect(costs).toContain('data-tour="cost"');
    expect(costs).toContain(`the last ${days.length} days`);
    // The source's own month estimate is not the one shown.
    expect(costs).not.toContain(s.footprint.models.estimate_basis);
  });

  it("lists the advisor's features, off and partly on first, each with its price, and changes nothing", async () => {
    const { s } = await snap("attack", 60);
    const adv = advisorSection(s);
    expect(adv).toContain("Make Warden better");
    expect(adv).toContain("Warden only reads these settings.");
    for (const f of ADVISOR_FEATURES.filter((x) => x.id !== "bedrock-access")) {
      // Every feature that is not fully on is listed with its price.
      if (adv.includes(`data-key="${f.id}"`)) expect(adv).toContain(f.price.replace(/&/g, "&amp;").slice(0, 20));
    }
    expect(adv).toContain('data-key="org-trail"');
    expect(adv.indexOf('data-key="org-trail"')).toBeLessThan(adv.indexOf('data-key="eks-audit"'));
    expect(adv).not.toMatch(/<form|<button|method="post"/i);
  });

  it("serves the home to a viewer", async () => {
    const { sc } = await snap("quiet", 30);
    const h = await consoleHarness();
    h.deps.live = sc;
    h.deps.footprint = () => Promise.resolve(inventory());
    const res = await h.get(VIEWER, "/");
    expect(res.status).toBe(200);
    expect(res.body).toMatch(/<h1>\d+ critical problems? (?:is|are) open\.<\/h1>/);
    expect(res.body).not.toContain("for the install at list price");
  });

  it("prices the install from the release's templates until a full scan counts it, in Footprint's words", async () => {
    const { s } = await snap("attack", 60);
    expect(costsSection(s, null)).toContain(
      "for the install at list price, estimated from the release&#39;s templates until the first full scan counts every resource.",
    );
  });
});
