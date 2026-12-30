import { describe, expect, it } from "vitest";
import { inventory } from "../../../footprint/__fixtures__/uninstall.js";
import { NO_MODEL_GRANTED_WORDS } from "../../../model/agents-result.js";
import { agentLineOf } from "../../../run/live-snapshot.js";
import { baseSnapshot } from "../../__fixtures__/harden.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness } from "../../__fixtures__/signing.js";
import { readSnapshot } from "../../model/cases.js";
import { bodiesOf, K1, Ledger, newKey, run } from "../__fixtures__/authority.js";
import { driftBannerHtml } from "./drift.js";

// The first screens of a fresh install, rendered whole: a ledger holding only the first signature, Defend never turned
// on, a hub that grants the agents no model, an install service that set its own sensor value, a full scan that read
// no cluster and could not read some places, and a Defend ledger the console may not read while Defend is off. Every
// page says what is true on that day and nothing it did not read.

async function dayOne() {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new (await import("../../authority/decide.js")).SignOutcomes(),
    body: bodiesOf(L),
  };
  const s = structuredClone(await baseSnapshot());
  s.agent = agentLineOf({
    agents: { on: true, models: [{ role: "lead", model: "anthropic.claude-opus-4-1-v1:0" }], day_usd: 15 } as never,
    work: { result: { self_codes: ["AGENT_NO_MODEL_GRANTED"], spend: { usd: 0 } } } as never,
  });
  expect(readSnapshot(JSON.parse(JSON.stringify(s))).ok).toBe(true);
  h.deps.live = { version: () => Promise.resolve(s.version), snapshot: () => Promise.resolve(s) };
  h.deps.gateDrift = () =>
    Promise.resolve({ at_ms: Date.UTC(2026, 10, 12, 15, 58, 3), params: ["hub.FlowLogsSensor"], held: [] });
  const inv = inventory();
  const unread = [
    { source: "stack" as const, place: { account: "111111111111", region: "us-east-1" } },
    ...["eu-west-1", "eu-west-2", "us-west-2", "ap-south-1"].map((region) => ({
      source: "tag" as const,
      place: { account: "111111111111", region },
    })),
  ];
  const day = {
    ...inv,
    release: "v0.1.0",
    rows: inv.rows.filter((r) => "account" in r.place),
    drift: { unexpected: [], missing: [] },
    unread,
    totals: { ...inv.totals, pods: 0 },
  };
  h.deps.footprint = () => Promise.resolve(day);
  h.deps.uninstall = {
    defendLive: () => Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" })),
    progress: () => Promise.resolve(null),
  };
  return h;
}

describe("the first day of an install", () => {
  it("Settings: the setting the install service set back in words, and agents off for want of a model", async () => {
    const h = await dayOne();
    const res = await everySection(h, ALICE);
    expect(res.status).toBe(200);
    expect(res.body).toContain(
      "A setting of this install was changed outside Warden, and the install service set it back to what approvers signed: the network sensor. Set back on 12 Nov 2026, 15:58 UTC. CloudTrail records who made the change.",
    );
    expect(res.body).not.toContain("FlowLogsSensor");
    expect(res.body).not.toContain("2026-11-12T15:58:03");
    const agents = res.body.slice(res.body.indexOf('id="s-agents"'));
    expect(agents).toContain(NO_MODEL_GRANTED_WORDS.head);
    expect(agents).toContain(NO_MODEL_GRANTED_WORDS.how);
    expect(res.body).not.toContain("Agents are on");
  });

  it("Install: the uninstall plans, its unread places are one line, and the footprint claims only what it read", async () => {
    const h = await dayOne();
    const res = await h.get(ALICE, "/install");
    expect(res.status).toBe(200);
    // After the first signature Install opens on health; Uninstall and Footprint are each one link away.
    const body = [
      (await h.get(ALICE, "/install/reference/uninstall")).body,
      (await h.get(ALICE, "/install/reference/footprint")).body,
    ].join("");
    expect(body).toContain("could not read what Defend is holding");
    expect(body).not.toContain("Defend holds nothing.");
    expect(body).toContain(
      "Not read in 5 places, so the plan cannot name what is there: stacks in account 111111111111, us-east-1; tagged resources in account 111111111111, 4 regions (eu-west-1, eu-west-2, us-west-2, ap-south-1).",
    );
    expect(body.match(/Not read in /g)?.length).toBe(1);
    expect(body).not.toContain("Nothing has drifted");
    expect(body).toContain("Drift not checked in 5 places where Warden could not list its own resources.");
    expect(body).not.toContain("0 pods running");
    expect(body).toContain("pods not read by this scan");
    expect(body).not.toContain("v0.1.0");
  });
});

// The banner says a setting was set back only when the run that found the change executed a plan on its stack.
describe("the banner for a setting changed outside Warden", () => {
  const AT = Date.UTC(2026, 10, 12, 15, 58, 3);
  const text = (drift: Parameters<typeof driftBannerHtml>[0]) =>
    driftBannerHtml(drift)
      .replace(/<[^>]+>/g, "")
      .replaceAll("&#39;", "'");

  it("says set back for a change whose stack's plan executed", () => {
    expect(text({ at_ms: AT, params: ["hub.FlowLogsSensor"], held: [] })).toBe(
      "A setting of this install was changed outside Warden, and the install service set it back to what approvers signed: the network sensor. Set back on 12 Nov 2026, 15:58 UTC. CloudTrail records who made the change.",
    );
  });

  it("says a change still stands when no plan of its stack executed, and what sets it back", () => {
    expect(text({ at_ms: AT, params: ["hub.FlowLogsSensor"], held: ["hub.FlowLogsSensor"] })).toBe(
      "A setting of this install was changed outside Warden, and the install service has not set it back yet: the network sensor. A change that moves nothing on its stack stands until the next update of that stack sets it back; any other is tried again on the next run. Found on 12 Nov 2026, 15:58 UTC. CloudTrail records who made the change.",
    );
    // A reader that does not say which were set back claims none.
    expect(text({ at_ms: AT, params: ["hub.FlowLogsSensor"] })).not.toContain("set it back to");
  });

  it("names a setting outside the word list by its stack and parameter, and counts settings, not words", () => {
    expect(text({ at_ms: AT, params: ["hub.Other", "hub.Pager"], held: [] })).toContain(
      "Settings of this install were changed outside Warden, and the install service set them back to what approvers signed: the install setting hub.Other and the install setting hub.Pager.",
    );
  });
});
