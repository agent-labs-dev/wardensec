import { describe, expect, it } from "vitest";
import { fold } from "../../authority/kernel/fold.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ACCOUNT, BUCKET, keeperId, newKey, WITNESS_ACCOUNT } from "../../testing/authority-ledger.js";
import { ALICE, BOB, consoleHarness, type Harness, HIGH, NOW, seedBoard, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import type { BoardFinding } from "../findings-query.js";
import { ROUTES } from "../routes/index.js";
import { attackViolations, plainViolations, remnantViolations } from "../words/plain.js";
import { Ledger } from "./__fixtures__/authority.js";
import { type BeforeSignature, beforeSignatureBody } from "./before-signature.js";

// The page every address shows before the first signature: one title, one bold reason, one button, and what the scan
// has already found, in numbers and without a name. Every name is invented.

const TITLE = "One step is left: make yourself the approver";
const BOLD =
  "Warden does not judge what happens in your account until you do this step. Until then it opens no case, even for an attack.";
const START = '<a class="button primary" href="/genesis">Start (about 2 minutes)</a>';
const ENDED = Date.parse("2026-09-12T09:14:00Z");

const base = dashboardInput().findings[0] as BoardFinding;
let n = 0;
function row(over: Partial<BoardFinding>): BoardFinding {
  n += 1;
  return {
    ...base,
    fid: `f/2QQQn5Xk${"123456789ABCDEFGHJKLMNPQRSTUVWXYZ"[Math.floor(n / 9)]}${"123456789"[n % 9]}`,
    state: "NEW",
    severity: "critical",
    account: { id: ACCOUNT },
    ...over,
  };
}
const bucket = (name: string, over: Partial<BoardFinding> = {}) =>
  row({
    rule_id: "V-015",
    title: "Bucket readable by anyone",
    resources: [{ type: "AWS::S3::Bucket", handle: `bucket-${name}`, name }],
    ...over,
  });
const FOUND = [
  bucket("press-kit"),
  row({
    rule_id: "V-012",
    title: "EKS access entry grants cluster-admin",
    resources: [{ type: "AWS::IAM::Role", handle: "role-1", name: "ci-deploy" }],
  }),
  row({
    rule_id: "V-008",
    title: "RDS database publicly accessible",
    resources: [{ type: "AWS::RDS::DBInstance", handle: "db-1", name: "orders-db" }],
  }),
  row({
    rule_id: "V-001",
    title: "Active IAM access key inline in workload configuration",
    resources: [{ type: "deployment", handle: "wl-1", name: "billing-worker" }],
  }),
];
const ALERT = row({
  rule_id: "V-019",
  title: "GuardDuty finding of high or critical severity to triage · CryptoCurrency:EC2/BitcoinTool.B (a1b2c3d4)",
  resources: [{ type: "AWS::EC2::Instance", handle: "i-1", name: "web-1" }],
});

const NONE = { critical: 0, high: 0, medium: 0, low: 0 };
const check = (says: string | null, times = 1, grade: "critical" | "high" | "medium" | "low" = "critical") => ({
  grade,
  says,
  times,
});
const CHECKS = [
  check("anyone on the internet can read this bucket", 2),
  check("a database accepts connections from outside the private network"),
  check("GuardDuty says a server may be mining cryptocurrency"),
  check("threat detection is switched off in a region", 12, "high"),
];
const scanned = (over: Partial<Extract<BeforeSignature, { kind: "scanned" }>> = {}): BeforeSignature => ({
  kind: "scanned",
  ended: ENDED,
  first: true,
  atLeast: false,
  gaps: false,
  problems: { critical: 3, high: 12, medium: 1204, low: 1 },
  alerts: { ...NONE, critical: 1, high: 2 },
  checks: CHECKS,
  ...over,
});
const draw = (facts: BeforeSignature, over: { openCases?: number; paired?: boolean } = {}) =>
  beforeSignatureBody(facts, { nowMs: NOW.getTime(), nonce: "n0", openCases: 0, paired: false, ...over });
/** What a person reads: no scripts, no tags, and without the marks around a name. */
const said = (html: string) =>
  html
    .replace(/<script\b[\s\S]*?<\/script>/g, "")
    .replace(/<\/?(?:a|p|li|h1|h2|ol|ul|section|header)\b[^>]*>/g, "\n")
    .replace(/<[^>]*>/g, "")
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/[‹›]/g, "")
    .split("\n")
    .map((line) => line.replace(/\s+/g, " ").trim())
    .filter((line) => line !== "");
const titles = (html: string) => [...html.matchAll(/<h1>([\s\S]*?)<\/h1>/g)].map((m) => m[1]);
const buttons = (html: string) => html.match(/class="(?:button )?primary"/g) ?? [];
const rows = (html: string) => [...html.matchAll(/<li class="need">([\s\S]*?)<\/li>/g)].map((m) => m[1] ?? "");
// The words are never shown at install: setup writes them to a private file, and the page names that file instead.
const plain = (html: string) =>
  plainViolations(said(html).join("\n"), { keepers: 1 }).filter((v) => v.word !== "setup words");

describe("the page before the first signature", () => {
  it("says the one step, why it matters and what the first scan found: numbers, and the checks behind them", () => {
    const html = draw(scanned());
    expect(titles(html)).toEqual([TITLE]);
    expect(said(html)).toContain(
      "The first scan ended at 09:14 UTC and found 3 critical problems. GuardDuty reports 1 more. Warden has not confirmed it.",
    );
    expect(html).toContain(`<b>${BOLD}</b>`);
    expect(buttons(html)).toHaveLength(1);
    expect(html).toContain(START);
    expect(said(html)).toContain("Have these two things ready");
    expect(said(html)).toContain(
      "The setup words, from the file setup-words-... on the computer that ran setup. The last lines of setup show where.",
    );
    expect(said(html)).toContain(
      "A place for your passkey: Touch ID, Windows Hello, your phone, a password manager or a security key.",
    );
    expect(said(html)).toContain("What the first scan found");
    expect(rows(html).map((r) => said(r))).toEqual([
      ["2 critical: anyone on the internet can read this bucket."],
      ["1 critical: a database accepts connections from outside the private network."],
      ["1 critical: GuardDuty says a server may be mining cryptocurrency."],
    ]);
    expect(said(html)).toContain("Also 12 high, 1,204 medium and 1 low. From GuardDuty: 2 high.");
    // The one link goes to the step. A problem opens after it.
    expect(html.match(/ href="[^"]*"/g)).toEqual([' href="/genesis"']);
  });

  it("gives the titles of the worst severity that was found, and only the number of every other one", () => {
    const html = draw(
      scanned({
        problems: { ...NONE, high: 13 },
        alerts: { ...NONE, high: 1 },
        checks: [check("threat detection is switched off in a region", 13, "high"), check(null, 1, "high")],
      }),
    );
    expect(said(html).join(" ")).toContain("found no critical problems.");
    expect(rows(html).map((r) => said(r)[0])).toEqual([
      "13 high: threat detection is switched off in a region.",
      "1 high: a problem that Warden names after this step.",
    ]);
    expect(said(html).join(" ")).not.toMatch(/Also|From GuardDuty/);
  });

  it("shows five of a longer list and says so, never plus so many more", () => {
    const many = Array.from({ length: 7 }, (_, i) => check(`fault number ${i}`));
    const html = draw(scanned({ checks: many }));
    expect(rows(html)).toHaveLength(5);
    expect(said(html).join(" ")).toContain("These are 5 of 7 checks. You see the others after this step. Also 12 high");
    expect(html).not.toMatch(/\+\d+ more/);
    expect(said(draw(scanned())).join(" ")).not.toContain("These are");
  });

  it("counts a GuardDuty alert apart", () => {
    const alerts = { ...NONE, critical: 2 };
    expect(said(draw(scanned({ problems: NONE, alerts }))).join(" ")).toContain(
      "found no critical problems. GuardDuty reports 2 critical problems. Warden has not confirmed them.",
    );
  });

  it("says that nothing critical was found, and draws no empty card", () => {
    const nothing = { problems: NONE, alerts: NONE, checks: [] };
    const html = draw(scanned(nothing));
    expect(titles(html)).toEqual([TITLE]);
    expect(said(html)).toContain("The first scan ended at 09:14 UTC and found no critical problems.");
    expect(html).toContain(`<b>${BOLD}</b>`);
    expect(buttons(html)).toHaveLength(1);
    expect(said(html)).not.toContain("What the first scan found");
    expect(rows(html)).toEqual([]);
    // A cut list or a check that was not made is never read as "none".
    const words = (over: Parameters<typeof scanned>[0]) => said(draw(scanned({ ...nothing, ...over }))).join(" ");
    expect(words({ atLeast: true })).not.toContain("no critical problems");
    expect(words({ gaps: true })).toContain("found no critical problems. It could not check everything.");
  });

  it("gives the day of a scan that did not end today, and calls a later scan the last one", () => {
    const html = draw(scanned({ ended: ENDED - 86_400_000, first: false }));
    expect(said(html).join(" ")).toMatch(/The last scan ended at \S.*09:14 UTC and found 3 critical problems\./);
    expect(said(html)).toContain("What the last scan found");
  });

  it("lets the owner start while the scan runs, and shows no findings yet", () => {
    const html = draw({ kind: "scanning" });
    expect(titles(html)).toEqual([TITLE]);
    expect(said(html)).toContain("Warden is checking your settings now. You can do this step while it runs.");
    expect(html).toContain(`<b>${BOLD}</b>`);
    expect(buttons(html)).toHaveLength(1);
    expect(html).toContain(START);
    expect(said(html).join(" ")).not.toMatch(/The first scan ended|What the first scan found/);
  });

  it("does not say that a check runs before one has started", () => {
    const html = draw({ kind: "not_scanned" });
    expect(said(html).join(" ")).not.toContain("is checking");
    expect(said(html)).toContain("The first scan has not started yet. You can do this step now.");
    expect(buttons(html)).toHaveLength(1);
  });

  it("waits while setup is still open: no button, and the page looks again by itself", () => {
    const html = draw({ kind: "setup_running" });
    expect(titles(html)).toEqual(["Setup is still running"]);
    expect(said(html)).toContain(
      "Wait until the computer that runs setup says that it is finished. This page changes by itself.",
    );
    expect(said(html)).toContain("You can close this page and open it again later.");
    expect(said(html).join(" ")).toContain("The next step here is the first signature");
    expect(buttons(html)).toEqual([]);
    expect(html).not.toContain('href="/genesis"');
    expect(html).toMatch(/<script nonce="n0">[^<]*setTimeout[^<]*<\/script>/);
  });

  it("names the owner to anyone else, with no button to a step they cannot do", () => {
    const html = draw({ kind: "not_owner", owner: "owner@example.com" });
    expect(titles(html)).toEqual(["Waiting for owner@example.com"]);
    expect(said(html)).toContain("Only owner@example.com can do the last step of the setup. Ask them to sign in.");
    expect(buttons(html)).toEqual([]);
    expect(draw({ kind: "not_owner", owner: "<b>x</b>" })).not.toContain("<b>x</b>");
  });

  it("keeps the button and the reason when the facts cannot be read, and claims no scan", () => {
    const html = draw({ kind: "unread" });
    expect(titles(html)).toHaveLength(1);
    expect(html).toContain(`<b>${BOLD}</b>`);
    expect(buttons(html)).toHaveLength(1);
    expect(html).toMatch(/<a class="button primary" href="\/genesis">/);
    expect(said(html).join(" ")).not.toContain("scan");
  });

  it("does not say that Warden opens no case while one is open, and makes no link that would come back here", () => {
    const html = draw(scanned(), { openCases: 1 });
    expect(html).toContain("Warden does not judge what happens in your account until you do this step.");
    expect(said(html).join(" ")).not.toContain("opens no case");
    expect(html).toContain("<p>Warden holds 1 open case. You see it after this step.</p>");
    expect(draw(scanned(), { openCases: 3 })).toContain("Warden holds 3 open cases. You see them after this step.");
    expect(html).not.toContain('href="/cases"');
    expect(buttons(html)).toHaveLength(1);
  });

  it("asks for the open terminal, not for the words, while setup's own terminal can finish this step", () => {
    const html = draw(scanned(), { paired: true });
    expect(said(html)).toContain("The terminal that ran setup. Leave it open: it asks you to confirm your passkey.");
    expect(said(html).join(" ")).not.toContain("setup-words-");
  });

  it("never makes a link of its title, and says all of it in plain words", () => {
    const states: BeforeSignature[] = [
      scanned(),
      scanned({ problems: NONE, checks: [check(null)] }),
      { kind: "scanning" },
      { kind: "not_scanned" },
      { kind: "setup_running" },
      { kind: "not_owner", owner: "owner@example.com" },
      { kind: "unread" },
    ];
    for (const facts of states) {
      const html = draw(facts);
      expect(titles(html)[0], facts.kind).not.toContain("<a");
      expect(plain(html), facts.kind).toEqual([]);
      expect(remnantViolations(said(html).join("\n")), facts.kind).toEqual([]);
      expect(attackViolations(html), facts.kind).toEqual([]);
    }
  });
});

describe("the page before the first signature, as the console serves it", () => {
  async function install(over: Partial<DashboardInput> | null, owner: string | null = ALICE): Promise<Harness> {
    const h = await consoleHarness([HIGH], { empty: true });
    if (over !== null) {
      const empty = dashboardInput();
      await seedBoard(h.state, [HIGH], {
        run: { ...empty.run, run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN", instance_id: h.state.instance_id },
        ...over,
      });
    }
    const L = new Ledger();
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
      ...(owner === null
        ? {}
        : {
            genesis: {
              founderEmail: owner,
              hubAccountId: ACCOUNT,
              authorityBucket: BUCKET,
              generation: 1,
              release: {
                version: "1.0.0",
                release_sha256: "a".repeat(64),
                kernel_sha256: "b".repeat(64),
                seq: 1,
                fold_rules: [],
              },
              params: [],
              acceptedGaps: [],
            },
          }),
    };
    return h;
  }
  const mainOf = (html: string) => /<main[\s\S]*<\/main>/.exec(html)?.[0] ?? "";
  const open = (h: Harness, value: "yes" | "no") => {
    h.deps.hubParameterStack = () =>
      Promise.resolve({
        retryAt: 0,
        checks: {
          gate: { verified: true, params: { GateBootstrap: value }, createdMs: h.clock.now.getTime() - 60_000 },
        },
      } as never);
  };

  it("shows what the finished scan found on every address, inside the console's frame", async () => {
    const h = await install({ findings: [...FOUND, ALERT] });
    for (const path of ["/", "/findings", "/settings"]) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      const main = mainOf(res.body);
      expect(titles(main), path).toEqual([TITLE]);
      expect(said(main).join(" "), path).toMatch(
        /The (?:first|last) scan ended at .+ and found 4 critical problems\. GuardDuty reports 1 more\./,
      );
      expect(rows(main), path).toHaveLength(5);
      expect(main, path).toContain(START);
      expect(buttons(main), path).toHaveLength(1);
      expect(res.body, path).toContain('id="main-nav"');
      expect(res.body, path).toContain("Set up Warden");
    }
  });

  it("counts as Home counts: every open row, without the handled ones and Warden's own notes", async () => {
    const off = (region: string) =>
      row({ rule_id: "V-002", title: "GuardDuty detector disabled", region, resources: [], severity: "high" });
    const h = await install({
      findings: [
        bucket("one"),
        bucket("two"),
        bucket("kept", { parked: { why: "by_design" } }),
        bucket("gone", { state: "RESOLVED" }),
        off("eu-west-1"),
        off("eu-west-2"),
        off("eu-west-3"),
        row({ severity: "info" }),
      ],
    });
    const main = mainOf((await h.get(ALICE, "/")).body);
    expect(said(main).join(" ")).toContain("found 2 critical problems.");
    expect(rows(main).map((r) => said(r)[0])).toEqual(["2 critical: anyone on the internet can read this bucket."]);
    expect(said(main)).toContain("Also 3 high.");
  });

  // Until the signature nobody has proved to be the owner: a thief of the owner's mailbox can sign in too.
  it("says no name from the account on any address before the signature, and each of them on Home after it", async () => {
    const member = WITNESS_ACCOUNT;
    const about = (type: string, name: string, over: Partial<BoardFinding>) =>
      row({ ...over, resources: [{ type, handle: `h-${name}`, name }] });
    const planted: Readonly<Record<string, BoardFinding>> = {
      "payroll-archive": bucket("payroll-archive"),
      "ci-deploy": about("AWS::IAM::Role", "ci-deploy", {
        rule_id: "V-012",
        title: "EKS access entry grants cluster-admin",
      }),
      "maria-keller": about("AWS::IAM::User", "maria-keller", {
        rule_id: "V-010",
        title: "IAM administrative access key and MFA policy assessment",
      }),
      // The name stands in the title of the alert too.
      "i-0a1b2c3d4e5f60718": about("AWS::EC2::Instance", "i-0a1b2c3d4e5f60718", {
        rule_id: "V-019",
        title:
          "GuardDuty finding of high or critical severity to triage · i-0a1b2c3d4e5f60718 · Backdoor:EC2/Spambot (a1b2c3d4)",
      }),
      "ap-southeast-4": row({
        rule_id: "V-002",
        title: "GuardDuty detector disabled",
        region: "ap-southeast-4",
        resources: [],
      }),
      "blue-prod": row({
        rule_id: "V-012",
        title: "EKS access entry grants cluster-admin",
        cluster: "blue-prod",
        resources: [],
      }),
      "Account ending 6666": row({ rule_id: "V-900", title: "Door open", account: { id: member }, resources: [] }),
      // A rule of the customer has a title that the customer wrote.
      "vault-seven": row({ rule_id: "V-900", title: "Door open on vault-seven", resources: [] }),
    };
    const held = (body: string, rowsOf: readonly BoardFinding[]) =>
      [...Object.keys(planted), member, ...rowsOf.map((f) => f.fid)].filter((name) => body.includes(name));
    // Each one alone, so that its row is on the page and not cut off with the end of a long list.
    for (const [name, f] of Object.entries(planted)) {
      const { body } = await (await install({ findings: [f] })).get(ALICE, "/");
      expect(rows(mainOf(body)), name).toHaveLength(1);
      expect(held(body, [f]), name).toEqual([]);
    }
    const all = Object.values(planted);
    const h = await install({ findings: all });
    const addresses = ROUTES.filter((r) => r.method === "GET" && !r.template.includes(":")).map((r) => r.template);
    expect(addresses).toEqual(expect.arrayContaining(["/", "/findings", "/needs", "/install", "/live.json"]));
    for (const path of addresses) expect(held((await h.get(ALICE, path)).body, all), path).toEqual([]);

    const signed = new Ledger();
    signed.genesis([newKey(keeperId(1))]);
    if (h.deps.authority === undefined) throw new Error("no signed record");
    h.deps.authority = { ...h.deps.authority, fold: () => Promise.resolve(fold(signed.input(), signed.now())) };
    const home = (await h.get(ALICE, "/")).body;
    for (const name of Object.keys(planted)) expect(home, name).toContain(name);
  });

  it("asks an install that no scan has touched to sign, without inventing one", async () => {
    const h = await install(null);
    const main = mainOf((await h.get(ALICE, "/")).body);
    expect(titles(main)).toEqual([TITLE]);
    expect(said(main)).toContain("The first scan has not started yet. You can do this step now.");
  });

  it("waits while the setup window is open, on the first page and on the form, and shows the button once it closed", async () => {
    const h = await install({ findings: FOUND });
    open(h, "yes");
    for (const path of ["/", "/genesis"]) {
      const res = await h.get(ALICE, path);
      expect(titles(mainOf(res.body)), path).toEqual(["Setup is still running"]);
      expect(buttons(mainOf(res.body)), path).toEqual([]);
      expect(mainOf(res.body), path).not.toContain("<form");
      // With scripts off the page still looks again.
      expect(res.body, path).toMatch(/<noscript><meta http-equiv="refresh" content="\d+"><\/noscript>/);
    }
    open(h, "no");
    expect(titles(mainOf((await h.get(ALICE, "/")).body))).toEqual([TITLE]);
    // A window that cannot be read never holds the owner back.
    h.deps.hubParameterStack = () => Promise.reject(new Error("no reply"));
    expect(mainOf((await h.get(ALICE, "/")).body)).toContain(START);
  });

  it("tells anyone but the owner whom they wait for", async () => {
    const h = await install({ findings: FOUND }, BOB);
    for (const who of [ALICE, VIEWER]) {
      for (const path of ["/", "/genesis"]) {
        const main = mainOf((await h.get(who, path)).body);
        expect(titles(main), `${who} ${path}`).toEqual([`Waiting for ${BOB}`]);
        expect(buttons(main), `${who} ${path}`).toEqual([]);
      }
    }
    expect(titles(mainOf((await h.get(BOB, "/")).body))).toEqual([TITLE]);
  });

  it("keeps the button when the scan's board cannot be read", async () => {
    const h = await install({ findings: FOUND });
    h.deps.store.dashboard = () => Promise.reject(new Error("no reply"));
    const main = mainOf((await h.get(ALICE, "/")).body);
    expect(buttons(main)).toHaveLength(1);
    expect(main).toContain(`<b>${BOLD}</b>`);
    expect(said(main).join(" ")).not.toContain("critical problem");
  });
});
