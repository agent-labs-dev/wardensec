import { describe, expect, it } from "vitest";
import { ALICE } from "../src/console/__fixtures__/signing.js";
import { ALERTS_CHECK_ACTION, ALERTS_CHECK_FORM } from "../src/console/pages/settings/alerts.js";
import { screenText } from "../src/console/words/plain.js";
import { ALERT_DELIVERY_WORDS } from "../src/notify/alert-delivery.js";
import { type LocalConsole, localConsole } from "./console-local.js";

// One stored state, every page: Settings › Alerts, Install (its strip under the tiles), Now and Cases each print the one delivery decision (src/notify/alert-delivery.ts), so they say the same
// thing. The install of the live hand-check: one full scan ended, Defend chosen at setup and A17 not run, and the pager
// topic read with nobody on it, then with one subscription waiting for its click, then confirmed.

const as = (who: string) => ({ cookie: `wardensec_local_as=${who}` });

async function get(c: LocalConsole, path: string): Promise<string> {
  const out = await c.serve({ method: "GET", url: path, headers: as("alice"), body: "" });
  return String(out.body);
}

const kinds = (html: string) => [...html.matchAll(/data-delivery="([a-z_]+)"/g)].map((m) => m[1]);
const tile = (html: string, name: string) =>
  screenText(
    new RegExp(`<a class="tile[^"]*"[^>]*><span class="tile-name">${name}</span>[\\s\\S]*?</a>`).exec(html)?.[0] ?? "",
  );
const alertsOf = (html: string) => html.slice(html.indexOf('id="alerts"'), html.indexOf('id="exceptions"'));
const checksRow = (html: string) => screenText(/<tr data-check="email_confirmed">[\s\S]*?<\/tr>/.exec(html)?.[0] ?? "");

async function pages(env: Record<string, string>) {
  const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "first-ended", ...env });
  return {
    settings: await get(c, "/settings"),
    install: await get(c, "/install"),
    // After the first signature Install's AWS checks are its own page, one link away.
    checks: await get(c, "/install/reference/checks"),
    now: await get(c, "/"),
    cases: await get(c, "/cases"),
    refresh: await get(c, "/now/live?page=now"),
  };
}

const UNTRUE = [/\bIn effect\b/, /Delivery\s+OK/, /Case mail still names every case/];

describe("one delivery state on every page", { timeout: 240_000 }, () => {
  for (const [pager, readback, kind] of [
    ["none", "0", "awaiting_defend"],
    ["pending", "0", "pending"],
    ["none", "1", "none"],
  ] as const) {
    it(`pager ${pager}, A17 ${readback === "0" ? "not run" : "run"}: every page says ${kind}, in warning colour`, async () => {
      const p = await pages({ WARDEN_LOCAL_PAGER: pager, WARDEN_LOCAL_DEFEND_READBACK: readback });
      const status = ALERT_DELIVERY_WORDS.status[kind];
      const alerts = alertsOf(p.settings);
      for (const [name, html] of [
        ["alerts", alerts],
        ["install", p.install],
        ["now", p.now],
        ["cases", p.cases],
        ["refresh", p.refresh],
      ] as const) {
        const found = kinds(html);
        expect(found.length, name).toBeGreaterThan(0);
        expect(new Set(found), name).toEqual(new Set([kind]));
        for (const f of UNTRUE) expect(screenText(html), `${name} ${f}`).not.toMatch(f);
      }
      // Alerts and Install give the same sentence and the same thing to do.
      for (const html of [alerts, p.install]) {
        expect(screenText(html)).toContain(ALERT_DELIVERY_WORDS.sentence[kind]);
        expect(screenText(html)).toContain(ALERT_DELIVERY_WORDS.todo[kind]);
      }
      // Now and Cases give the same line.
      for (const html of [p.now, p.cases]) {
        if (kind === "none") {
          expect(screenText(html)).toContain(ALERT_DELIVERY_WORDS.todo.none);
          const row = /<(li|p)\b[^>]*data-delivery="none"[^>]*>[\s\S]*?<\/\1>/.exec(html)?.[0] ?? "";
          expect(screenText(row)).toContain(status);
          expect(row.match(/href="\/settings#alerts"/g)).toHaveLength(1);
          expect(row).toContain("<time datetime=");
        } else expect(screenText(html)).toContain(ALERT_DELIVERY_WORDS.sentence[kind]);
      }
      // Once Defend is ready, a Pager without a subscriber is a failing delivery check.
      const grade = kind === "none" ? "Failing" : "Look";
      const row = /<li class="need need-\w+" data-check="alarms.pager"[^>]*><span class="need-status">([^<]+)/.exec(
        p.install,
      );
      expect(row?.[1]).toBe(grade);
      expect(tile(p.install, "Delivery")).toContain(grade);
      expect(tile(p.install, "Delivery")).not.toContain(status);
      expect(kinds(p.install)).toEqual([kind]);
      expect(checksRow(p.checks)).toContain("Check recipients in Settings");
      expect(checksRow(p.checks)).not.toContain(status);
      expect(screenText(p.now).split(status)).toHaveLength(2);
      // Nothing on Alerts says In effect for an e-mail (the owner row's words are held in alerts.test.ts).
      expect(alerts).not.toMatch(
        /<span class="setting-provenance">In effect<\/span><\/div><p class="setting-value">The address/,
      );
    });
  }

  it("keeps a fresh Pager check local and carries the scan warning through navigation and live refresh", async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "first-ended", WARDEN_LOCAL_DEFEND_READBACK: "1" });
    const scanAt = (await c.harness.deps.store.dashboard())?.run.finished;
    expect(scanAt).toBeDefined();
    const checkedAt = c.harness.clock.now.toISOString();
    c.harness.deps.checks = (check) =>
      Promise.resolve({
        check,
        at: checkedAt,
        source: "aws",
        status: "needed",
        items: [
          { subject: "wardensec-pager", status: "needed", reason: "no_email_subscription" },
          { subject: "wardensec-notice", status: "done", reason: "sub_confirmed", detail: "1" },
        ],
        email_recipients: {
          "wardensec-pager": [{ hint: "p***@e***", state: "gone" }],
          "wardensec-notice": [{ hint: "n***@e***", state: "confirmed" }],
        },
      });
    const checked = await c.harness.post(ALICE, ALERTS_CHECK_ACTION, {}, ALERTS_CHECK_FORM);
    expect(checked.status).toBe(200);
    const alerts = alertsOf(checked.body);
    expect(kinds(alerts)).toEqual([]);
    expect(screenText(alerts)).toContain("No confirmed email recipients on Pager.");
    expect(screenText(alerts)).toContain("p***@e*** · Gone");
    expect(screenText(alerts)).toContain("n***@e*** · Confirmed");
    expect(alerts).toContain(`datetime="${checkedAt}"`);
    expect(alerts).not.toContain("Notice topic: 1 confirmed email subscription");
    for (const path of ["/cases", "/install#health", "/settings", "/", "/now/live?page=now"]) {
      const html = await get(c, path);
      expect(kinds(html), path).toContain("test_needed");
      if (path === "/" || path.startsWith("/now/live")) {
        const warning = /<li[^>]*data-delivery="test_needed"[^>]*>.*?<\/li>/su.exec(html)?.[0];
        expect(warning, path).toContain('href="/settings#s-email-tests"');
        expect(warning, path).toContain(`Pager reading from the last full scan: <time datetime="${scanAt}">`);
        expect(warning, path).not.toContain(`datetime="${checkedAt}"`);
      } else {
        expect(html, path).toContain(`datetime="${scanAt}"`);
      }
      expect(screenText(html), path).not.toContain("This check's reading");
      expect(html, path).not.toContain("p***@e***");
    }
  });

  it("carries the empty Pager warning in the live section on refresh", async () => {
    const p = await pages({ WARDEN_LOCAL_PAGER: "none", WARDEN_LOCAL_DEFEND_READBACK: "1" });
    const keyed = 'data-delivery="none"';
    expect(p.now).toContain(keyed);
    const needs = p.refresh.match(/<section[^>]+id="needs">.*?<\/section>/)?.[0] ?? "";
    expect(needs).toContain(keyed);
    expect(screenText(needs)).toContain(ALERT_DELIVERY_WORDS.todo.none);
    expect(screenText(needs)).toContain(ALERT_DELIVERY_WORDS.status.none);
    expect(needs).toContain('href="/settings#alerts"');
  });

  it("reads a scan's incomplete listing as unread even if it filed a no-subscription finding", async () => {
    const c = await localConsole({
      WARDEN_LOCAL_SCENARIO: "first-ended",
      WARDEN_LOCAL_PAGER: "none",
      WARDEN_LOCAL_DEFEND_READBACK: "1",
    });
    const store = c.harness.deps.store;
    const board = await store.dashboard();
    if (board === null) throw new Error("Missing full scan");
    const partial: typeof board = {
      ...board,
      run: { ...board.run, state: "PARTIAL" },
      coverage: {
        ...board.coverage,
        receipts: [
          ...board.coverage.receipts,
          {
            collector: "selfcheck",
            account: board.accounts[0]?.id ?? "",
            status: "PARTIAL",
            reason: "PaginationIncomplete",
          },
        ],
      },
    };
    store.dashboard = () => Promise.resolve(partial);
    const alerts = alertsOf(await get(c, "/settings"));
    expect(kinds(alerts)).toEqual(["unread"]);
    expect(screenText(alerts)).toContain("Warden could not verify the Pager route.");
  });

  it("keeps delivery at Look on every page when a scan reports no pager subscription problem", async () => {
    const p = await pages({ WARDEN_LOCAL_DEFEND_READBACK: "1" });
    expect(tile(p.install, "Delivery")).toContain("Look");
    expect(new Set(kinds(alertsOf(p.settings)))).toEqual(new Set(["test_needed"]));
    expect(checksRow(p.checks)).toContain("Check recipients in Settings");
    expect(kinds(p.install)).toEqual(["test_needed"]);
    for (const html of [p.now, p.cases]) {
      expect(kinds(html)).toContain("test_needed");
      expect(screenText(html)).toContain(ALERT_DELIVERY_WORDS.sentence.test_needed);
    }
  });
});
