import { describe, expect, it } from "vitest";
import { type EstateOptions, estate, shapeIssues } from "../__fixtures__/estate.js";
import { R10 } from "../copy.js";
import { r10Slack } from "./r10-slack.js";

async function r10(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r10Slack(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

const said = (r: Awaited<ReturnType<typeof r10>>["result"]): string =>
  [r.summary, ...r.evidence.flatMap((ev) => [ev.label, ev.value]), r.fix?.text ?? "", r.fix?.copy ?? ""].join(" ");

// Slack is a witness channel a keeper adds in the console by a signed change, from an incoming-webhook address.
// This page's read scope holds neither the signed channel set nor the delivery book, so the row measures nothing about
// Slack and says so; it settles as not_needed because console-only is a finished end state.
describe("R10 Slack and AI checks", () => {
  it("settles as not_needed, reads nothing from AWS, and says how to add a channel in the console", async () => {
    const { e, result } = await r10();
    expect(result.status).toBe("not_needed");
    expect(result.summary).toBe(R10.summary);
    expect(e.aws.calls).toEqual([]);
    expect(result.evidence).toEqual([
      { label: R10.channelLabel, value: R10.channelNotRead },
      { label: R10.modelLabel, value: R10.modelNote },
    ]);
    expect(result.fix?.text).toBe(R10.addFix);
    expect(result.fix?.link).toBe(`https://${e.deps.settings.consoleHostname}/settings`);
    expect(result.fix?.copy).toBeUndefined();
  });

  // This test's subject changed: the hub's PushEnabled switch went with the post alarm it governed, so the hub case is
  // the hub as launched.
  it("gives the same answer before the hub exists and once it does", async () => {
    for (const opts of [{ hub: null }, { hub: {} }] as EstateOptions[]) {
      const { e, result } = await r10(opts);
      expect(result.status).toBe("not_needed");
      expect(result.summary).toBe(R10.summary);
      expect(e.aws.calls).toEqual([]);
    }
  });

  it("asks for no Slack app, bot token, manifest or sink secret", async () => {
    const { result } = await r10();
    expect(said(result)).not.toMatch(/bot token|sink secret|slack_bot_token|manifest|api\.slack\.com|Secrets Manager/i);
  });

  // Principle 7: nothing here is measured, so nothing is claimed about a channel or a delivery.
  it("claims no channel, no absence of one and no delivery", async () => {
    const { result } = await r10();
    expect(said(result)).not.toMatch(/\bposted\b|\bdelivered\b|No Slack channel|is declared|is added\b/i);
    expect(result.summary).toMatch(/cannot read/);
  });
});
