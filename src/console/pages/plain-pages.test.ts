import { describe, expect, it } from "vitest";
import { invite, K3, run, twoKeepers } from "./__fixtures__/authority.js";
import { pendingPlanHtml } from "./chat.js";
import { refWords } from "./findings.js";
import { classLabel, kindLabel, ledgerBody } from "./ledger.js";
import { degradedWords } from "./overview.js";
import { accountsChange, accountsPicker } from "./settings/watching.js";
import { shortSubject } from "./vulns.js";

// The uplift's plain words for the pages outside the case and the sign path (WS4): what each page says instead of a
// code, an internal prefix, a raw kind or a JSON box.

describe("Settings › Watching › AWS accounts: a picker, never JSON", () => {
  const HUB = "111122223333";
  const OTHER = "123456789012";
  const picker = accountsPicker({
    intent: "t",
    id: "s-scope-accounts",
    scope: { accounts: [], mode: "all" },
    hubAccount: HUB,
    accounts: [{ id: HUB }, { id: OTHER, alias: "prod-acct" }],
  });

  it("offers all accounts or a checklist of the accounts found, the install's own fixed, and no textarea", () => {
    expect(picker).not.toContain("<textarea");
    expect(picker).toContain('value="all" checked');
    expect(picker).toContain(`name="account" value="${OTHER}"`);
    expect(picker).not.toContain(`name="account" value="${HUB}"`);
    expect(picker).toContain("checked disabled");
    expect(picker).toContain("prod-acct");
  });

  const post = (fields: [string, string][]) => accountsChange(new URLSearchParams(fields));

  it("drafts all accounts as the release's default value", () => {
    const f = post([
      ["intent", "t"],
      ["mode", "all"],
      ["account", OTHER],
      ["note", "why"],
    ]);
    expect(f?.get("key")).toBe("scope.accounts");
    expect(f?.get("op")).toBe("set");
    expect(JSON.parse(f?.get("v") ?? "null")).toEqual({ accounts: [], mode: "all" });
    expect(f?.get("note")).toBe("why");
  });

  it("puts the install's own account into only, keeps it out of except, and refuses an empty list", () => {
    const only = post([
      ["mode", "only"],
      ["hub", HUB],
      ["account", OTHER],
    ]);
    expect(JSON.parse(only?.get("v") ?? "null")).toEqual({ accounts: [HUB, OTHER].sort(), mode: "only" });
    const except = post([
      ["mode", "except"],
      ["hub", HUB],
      ["account", HUB],
      ["account", OTHER],
      ["expires", "2026-12-01"],
    ]);
    expect(JSON.parse(except?.get("v") ?? "null")).toEqual({ accounts: [OTHER], mode: "except" });
    expect(except?.get("expires")).toBe("2026-12-01");
    expect(post([["mode", "except"]])).toBeNull();
    expect(post([["mode", "some"]])).toBeNull();
    expect(
      post([
        ["mode", "only"],
        ["account", "not-an-id"],
      ]),
    ).toBeNull();
  });
});

describe("Findings: ids without internal prefixes", () => {
  it("names an event, a record, a finding and a case in words", () => {
    expect(refWords("t/4b1c9e0a-1234-4abc-8def-0123456789ab")).toBe("event 4b1c9e0a");
    expect(refWords("e/AbCdEfGh")).toBe("record AbCdEfGh");
    expect(refWords("f/5VA7vrDB4E")).toBe("finding 5VA7vrDB4E");
    expect(refWords(`k/${"c".repeat(64)}`)).toBe("case cccccccc");
    expect(refWords("arn:aws:iam::123456789012:role/x")).toBe("arn:aws:iam::123456789012:role/x");
  });
});

describe("Ledger: what each entry is, in words (W37)", () => {
  it("labels kinds and classes, never the kernel's dotted id or a sentence in a column", () => {
    expect(kindLabel("keeper.invite")).toBe("Approver invited");
    expect(kindLabel("keeper.confirm")).toBe("Approver confirmed");
    expect(classLabel("root")).toBe("Changes who can approve");
  });

  it("says Entry 0, names unknown files, and says which entries it does not show", () => {
    const t = twoKeepers();
    invite(t.L, t.a, K3, "Cy");
    const body = ledgerBody(run(t.L), t.L.t);
    expect(body).toMatch(
      /<tr><td data-label="Entry"><a href="\/ledger\/0">0<\/a><\/td><td data-label="What">Your first signature<\/td>/,
    );
    expect(body).toContain("Invite an approver");
    expect(body).not.toContain(">keeper.invite<");
    expect(body).not.toContain('title="keeper.invite"');
    expect(body).toContain("<h2>Unknown files</h2>");
    expect(body).not.toMatch(/Position|Strays/);
    // An acceptance is a step of its invitation: its entry has its own row, so the numbers run without a hole.
    const entries = [
      ...body.matchAll(/<tr[^>]*><td data-label="Entry">(?:<a href="\/ledger\/\d+">)?(\d+)(?:<\/a>)?<\/td>/g),
    ].map((m) => Number(m[1]));
    expect(entries.length).toBeGreaterThan(1);
    expect(entries).toEqual(entries.map((_, i) => i));
    expect(body).toContain("A step of another record, such as an acceptance");
    expect(body).not.toContain("you cannot view here");
  });
});

describe("Overview: a degraded run in words, never its code (M7)", () => {
  it("says the agents could not reach Bedrock, and never prints an unknown code", () => {
    expect(degradedWords("LLM_UNAVAILABLE")).toBe("the agents could not reach Bedrock; rules ran");
    expect(degradedWords("SOMETHING_NEW_9")).toBe("a step of the scan did not finish");
    expect(degradedWords("LLM_CANARY_HIT")).not.toMatch(/[A-Z]{3,}_[A-Z]/);
  });
});

describe("Vulnerabilities: the image's short name, the ARN behind Details (W39)", () => {
  it("names images, functions and machines by their short names", () => {
    expect(shortSubject("arn:aws:ecr:eu-west-1:123456789012:repository/orders-api")).toEqual({
      name: "orders-api",
      what: "image",
    });
    expect(shortSubject("123456789012.dkr.ecr.eu-west-1.amazonaws.com/orders-api:1.2.3")).toEqual({
      name: "orders-api",
      what: "image",
    });
    expect(shortSubject("arn:aws:lambda:eu-west-1:123456789012:function:billing-sync")).toEqual({
      name: "billing-sync",
      what: "function",
    });
    expect(shortSubject("arn:aws:ec2:eu-west-1:123456789012:instance/i-0abc")).toEqual({
      name: "i-0abc",
      what: "machine",
    });
    expect(shortSubject("openssl")).toEqual({ name: "openssl", what: "" });
  });
});

describe("Chat: Block them before the plan exists", () => {
  const CASE = "d".repeat(64);
  const snap = (planId: string | null, at: string, state = "preparing") =>
    ({
      at,
      cases: [
        {
          case_id: CASE,
          status: "active_attack",
          opened_at: "2026-09-12T10:00:00.000Z",
          response: { state, contain_plan_id: planId },
        },
      ],
    }) as never;

  it("counts down to the plan and links to where it will be, and says nothing once the plan exists", () => {
    const html = pendingPlanHtml(snap(null, "2026-09-12T10:00:30.000Z"), CASE);
    expect(html).toContain("The plan to stop the attack is not ready yet.");
    expect(html).toContain('data-plan-eta="60"');
    expect(html).toContain("It should be ready in about 60 s.");
    expect(html).toContain(`href="/c/${CASE}#response"`);
    expect(pendingPlanHtml(snap(null, "2026-09-12T10:05:00.000Z"), CASE)).toContain("It should be ready any moment.");
    expect(pendingPlanHtml(snap("p1", "2026-09-12T10:00:30.000Z"), CASE)).toBe("");
    expect(pendingPlanHtml(null, CASE)).toBe("");
    // A case with nothing to suggest never gets a plan, so it gets no countdown either.
    expect(pendingPlanHtml(snap(null, "2026-09-12T10:00:30.000Z", "nothing_to_suggest"), CASE)).toBe("");
  });
});
