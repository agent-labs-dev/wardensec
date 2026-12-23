import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { INSTALL_ROWS } from "./contract.js";
import {
  abbreviate,
  durationWords,
  ESTATE,
  FIX_LABELS,
  firstLabel,
  INSTALL_SECTIONS,
  installStep,
  linkLabel,
  PAGE,
  ROWS,
  STATUS_LABELS,
  utcDate,
  utcDay,
  utcDayTime,
  utcTime,
} from "./copy.js";
import { INSTALL_STEPS_PAGE } from "./links.js";

const COPY_SOURCE = readFileSync(new URL("./copy.ts", import.meta.url), "utf8");
const PICTOGRAPH = /\p{Extended_Pictographic}|\p{Regional_Indicator}|\p{Variation_Selector}|\p{Me}/u;

describe("copy", () => {
  it("titles every checklist row, in the plan's words", () => {
    expect(Object.keys(ROWS)).toEqual(INSTALL_ROWS.map((row) => row.id));
    expect(Object.values(ROWS).map((row) => row.title)).toEqual([
      "Your address is live",
      "What Warden may read, write, dial and receive",
      "Operator roles",
      "Private network endpoints",
      "The hub",
      "Accounts to read",
      "Organization policies",
      "Cluster readiness",
      "Slack and AI checks",
      "Connect and deploy",
      "People and passkeys",
      "First scan and digest",
    ]);
    expect(Object.keys(STATUS_LABELS).sort()).toEqual(Object.keys(FIX_LABELS).sort());
  });

  it("uses no emoji anywhere", () => {
    expect(PICTOGRAPH.test(COPY_SOURCE)).toBe(false);
  });

  it("never says a second operator is required: approvals are solo", () => {
    expect(COPY_SOURCE).not.toMatch(/second operator/i);
    expect(COPY_SOURCE).not.toMatch(/two operators/i);
    expect(COPY_SOURCE).not.toMatch(/EstimatedNumberOfUsers/);
  });

  // The website's install steps page carries these headings (data/site/install-steps.json is that page's heading
  // list), so a step a red row links is an anchor that exists rather than the top of the page.
  it("names INSTALL sections by headings the install steps page carries", () => {
    const steps = JSON.parse(readFileSync(new URL("../../data/site/install-steps.json", import.meta.url), "utf8")) as {
      page: string;
      headings: string[];
    };
    expect(steps.page).toBe(INSTALL_STEPS_PAGE);
    for (const heading of Object.values(INSTALL_SECTIONS)) expect(steps.headings, heading).toContain(heading);
    expect(installStep(INSTALL_SECTIONS.roles)).toBe("INSTALL Step 6");
  });

  it("formats times, identifiers and durations as the plan's sentences do", () => {
    const at = new Date("2026-09-08T06:03:00Z");
    expect(utcTime(at)).toBe("06:03 UTC");
    expect(utcDay(at)).toBe("8 Sep");
    expect(utcDayTime(at)).toBe("8 Sep 06:03 UTC");
    expect(utcDate(at)).toBe("8 Sep 2026");
    expect(abbreviate("7abcdefexample")).toBe("7abc...");
    expect(firstLabel("ns-3.awsdns-03.com")).toBe("ns-3...");
    expect(durationWords((7 * 60 + 12) * 60_000)).toBe("7 h 12 min");
    expect(durationWords(45 * 60_000)).toBe("45 min");
    expect(PAGE.header("console.wardensec.example.com", "111111111111", 9, 14)).toBe(
      "Warden setup · console.wardensec.example.com · account 111111111111 · 9 of 14 done",
    );
    expect(PAGE.refreshing(15)).toBe("Rows marked Waiting are checked again every 15 seconds.");
    expect(PAGE.refreshing(300)).toBe(
      "Rows marked Waiting are checked again every 5 min. A row that is close to an answer asks for a shorter interval.",
    );
  });

  it("labels links by where they go", () => {
    expect(linkLabel("https://signin.aws.amazon.com/switchrole", "console.wardensec.example.com")).toBe(
      "Switch role in AWS",
    );
    expect(linkLabel("https://eu-central-1.console.aws.amazon.com/", "console.wardensec.example.com")).toBe(
      "Open in AWS",
    );
    expect(linkLabel("https://console.wardensec.example.com/passkeys", "console.wardensec.example.com")).toBe(
      "Open in Warden",
    );
    expect(linkLabel("https://github.com/x/y", "console.wardensec.example.com")).toBe("Open on GitHub");
  });

  // The subject changed: Slack is an incoming-webhook channel the console adds, so the copy carries no
  // Slack app manifest and asks for no bot scope.
  it("carries no Slack app manifest and asks for no bot scope", () => {
    expect(COPY_SOURCE).not.toMatch(/chat:write|manifest_yaml|bot_user|Bot User OAuth/);
  });
});

// the launch scope has no in-cluster reader: the setup page names the checks that do not run and says the reader comes
// after launch, never that a person can add one now.
describe("the in-cluster reader on the environment page", () => {
  it("states which checks do not run, promises no later reader and offers no steps to add one", () => {
    const text = ESTATE.clustersInsideChecks(2, ["one check", "another check"]);
    expect(text).toContain("these checks do not run: one check; another check.");
    expect(text).not.toContain("after launch");
    expect(text).not.toMatch(/\blater\b|four steps|you can give/i);
  });
});
