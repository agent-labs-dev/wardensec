import { describe, expect, it } from "vitest";
import { fold } from "../../authority/kernel/fold.js";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { NO_OPERATORS } from "../../model/config.js";
import { emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import { escHtml } from "../../render/dashboard.js";
import { keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import {
  ALICE,
  CRITICAL,
  consoleHarness,
  HIGH,
  META,
  NOKEY,
  seedBoard,
  tail,
  VIEWER,
} from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import type { SetupRow } from "../setup.js";
import { screenText } from "../words/plain.js";
import { consoleSetupHtml } from "./setup.js";

const FINDINGS = [HIGH, CRITICAL, META];
const rowIds = (body: string) => [...body.matchAll(/<tr data-row="(S[1-7])">/g)].map((m) => m[1]);

// These tests' subject changed: Setup is Install › Placement and console (GET /install; /setup redirects there).
describe("GET /install: the console's own rows", () => {
  // Cloudflare Access is deleted.
  it.each(["alb-cognito"] as const)(
    "renders S1-S7 for an approver under %s, and no keeper-only row for a viewer",
    async (provider) => {
      const h = await consoleHarness(undefined, { provider });
      const op = await h.get(ALICE, "/install");
      expect(op.status).toBe(200);
      expect(rowIds(op.body)).toEqual(["S1", "S2", "S3", "S4", "S5", "S6", "S7"]);
      // the rail calls this page Install.
      expect(op.body).toContain('aria-current="page">Install</a>');
      expect(op.body).toContain(escHtml("You can sign decisions with 1 passkey."));
      // keepers, not operators. This harness wires no authority ledger, so the count is the older decision ledger's
      // signers, in the same word.
      expect(op.body).toContain(escHtml("2 approvers can sign decisions."));
      expect(op.body.includes(escHtml("Warden's AWS sign-in"))).toBe(provider === "alb-cognito");
      // The schedule row exists even where the console has no Kubernetes reader, which is the whole point of it:
      // a console that cannot read its own CronJob does not report every row in place.
      expect(op.body).toContain(escHtml("This console has no Kubernetes reader"));
      expect(op.body).toContain("5 of 7 in place");
      const viewer = await h.get(VIEWER, "/install");
      expect(viewer.status).toBe(200);
      expect(rowIds(viewer.body)).toEqual(["S1", "S2", "S3", "S4", "S6", "S7"]);
      expect(viewer.body).toContain(escHtml("You can read but not approve: an approver let you read this console."));
    },
  );

  it("escapes every estate string and links only to its own paths", async () => {
    const h = await consoleHarness();
    const hostile = '<img src=x onerror="alert(1)">';
    const empty = emptyDashboardInput();
    await seedBoard(h.state, FINDINGS, { run: { ...empty.run, run_id: RUN_ID, finished: hostile } });
    for (const who of [ALICE, NOKEY, VIEWER]) {
      const res = await h.get(who, "/install");
      expect(res.status, who).toBe(200);
      expect(res.body, who).not.toContain(hostile);
      expect(res.body, who).toContain(escHtml(hostile));
      // The console's rows on Install: from their lede to the end of their table.
      const at = res.body.indexOf('<p class="lede" data-console-setup>');
      const main = res.body.slice(at, res.body.indexOf("</table>", at));
      const hrefs = [...main.matchAll(/href="([^"]*)"/g)].map((m) => m[1] ?? "");
      expect(
        // Settings › Watching › Clusters: the lede says this console checks the cluster it RUNS IN, and points at the screen that
        // names every other cluster in the estate. A console that only ever talks about its own cluster is the
        // mismatch that multi-cluster coverage tracking prevents.
        hrefs.filter((href) => href !== "/signout" && href !== "/passkeys" && href !== "/settings#w-clusters"),
        who,
      ).toEqual([]);
    }
    expect((await h.get(NOKEY, "/install")).body).toContain('<a href="/passkeys">Passkeys</a>');
  });

  it("escapes a row's words", () => {
    const rows: SetupRow[] = [
      { id: "S3", title: "Warden's <record>", ok: false, text: 'a "row" <b>here</b>' },
      { id: "S5", title: "Your passkeys", ok: true, text: "fine", link: { href: "/passkeys", label: "Passkeys" } },
    ];
    const body = consoleSetupHtml(rows);
    expect(body).toContain(escHtml('a "row" <b>here</b>'));
    expect(body).not.toContain("<b>here</b>");
    expect(body).toContain(escHtml("Warden's <record>"));
    expect(body).toContain("1 of 2 in place");
    // This console checks the cluster it RUNS IN. The estate has more clusters than that, and the lede says so
    // rather than letting "from inside the cluster" stand for all of them.
    expect(body).toContain("from inside the cluster it runs in");
    expect(body).toContain('<a href="/settings#w-clusters">Settings › Watching › Clusters</a>');
  });
});

// The Setup page says keepers, not operators, everywhere, and where the console reads the authority ledger, "Who can
// sign" counts that ledger's keepers rather than the older file's.
describe("Setup says approvers", () => {
  const states: { name: string; shape: (h: Awaited<ReturnType<typeof consoleHarness>>) => void }[] = [
    { name: "as installed", shape: () => undefined },
    {
      name: "with nobody able to sign",
      shape: (h) => {
        h.deps.store.operators = () => Promise.resolve(NO_OPERATORS);
      },
    },
  ];
  // The one place the word stays: the secrets role's own name, which the identity table lists as it is in IAM.
  const withoutRoleName = (text: string): string => text.replaceAll("wardensec-operator", "");
  it.each(states)("never says operator: $name", async ({ shape }) => {
    const h = await consoleHarness();
    shape(h);
    for (const who of [ALICE, NOKEY, VIEWER]) {
      const res = await h.get(who, "/install");
      expect(res.status, who).toBe(200);
      const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
      expect(withoutRoleName(screenText(main)), who).not.toMatch(/\boperators?\b/i);
    }
  });

  it("counts the authority ledger's approvers when the console reads one", async () => {
    const L = new Ledger();
    L.genesis([newKey(keeperId(1))]);
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => keeperId(1),
      outcomes: new SignOutcomes(),
    };
    const res = await h.get(ALICE, "/install/reference/placement");
    expect(res.body).toContain(escHtml("1 approver can sign decisions."));
    // A ledger the console cannot read is said as such, never counted as nobody.
    h.deps.authority.fold = () => Promise.reject(new Error("down"));
    const down = await h.get(ALICE, "/install/reference/placement");
    expect(down.status).toBe(200);
    expect(down.body).not.toContain("1 approver can sign");
    expect(withoutRoleName(screenText(down.body))).not.toMatch(/\boperators?\b/i);
  });
});

describe("the setup banner", () => {
  it("shows on every console page while the board says setup is open, and only then", async () => {
    const h = await consoleHarness();
    const pages: [string, string][] = [
      [ALICE, "/"],
      [VIEWER, "/"],
      [ALICE, "/findings"],
      [ALICE, `/f/${tail(HIGH)}`],
      [ALICE, "/runs"],
      [ALICE, "/passkeys"],
      // Install draws no banner (it would say "Continue at /install" on /install); Settings stands in here.
      [ALICE, "/settings"],
      [ALICE, "/nowhere"],
      [ALICE, `/f/${tail(HIGH)}/draft`],
    ];
    const review = () =>
      h.post(
        ALICE,
        `/f/${tail(HIGH)}/draft`,
        {
          reason: "accepted_risk",
          note: "IMDSv1 stays until the agent upgrade lands",
          expires_days: "30",
          scope: "finding",
        },
        `draft:f:${tail(HIGH)}`,
      );
    const bodies = async () => [
      ...(await Promise.all(pages.map(async ([who, path]) => [path, (await h.get(who, path)).body] as const))),
      ["review", (await review()).body] as const,
    ];

    for (const [path, body] of await bodies()) expect(body, path).not.toContain('class="setup-banner"');

    await seedBoard(h.state, FINDINGS, { setup_open_since: "2026-09-10T08:00:00Z" });
    const banner =
      '<p class="setup-banner" data-notice="warn" role="status"><a href="/needs">Setup is not finished: 1 thing</a></p>';
    for (const [path, body] of await bodies()) {
      if (path === "/") {
        // Home counts setup among what needs the person, and its line stays in sight under Needs you.
        const needs = /<section[^>]*id="needs"[^>]*>.*?<\/section>/s.exec(body)?.[0] ?? "";
        expect(needs, path).toMatch(
          /<li class="item need"><div class="what"><p>Setup is not finished\.<\/p><\/div><a class="act button" href="\/install">Continue setup<\/a><\/li>/,
        );
        expect(needs.match(/Setup is not finished/g), path).toHaveLength(1);
        expect(body, path).not.toContain(banner);
      } else {
        expect(body, path).toContain(banner);
        expect(body.split('class="setup-banner"').length - 1, path).toBe(1);
      }
    }
    // A person the operators file does not list sees no page of the console, and no banner.
    expect((await h.get("stranger@example.com", "/")).body).not.toContain('class="setup-banner"');

    await seedBoard(h.state, FINDINGS, { setup_open_since: null });
    for (const [path, body] of await bodies()) expect(body, path).not.toContain('class="setup-banner"');
  });
});
