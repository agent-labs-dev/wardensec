import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { type El, parsePage, textOf } from "../../../../tools/page-contract.js";
import { alertDelivery } from "../../../notify/alert-delivery.js";
import { DAY, HOUR, iso } from "../../../testing/authority-ledger.js";
import { licensedLedger, signPolicy } from "../../../testing/policy-change.js";
import { ALICE, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { bodiesOf, invite, K1, K2, Ledger, newKey, restraint, run } from "../__fixtures__/authority.js";
import {
  calledSo,
  indexHtml,
  JOBS_ELSEWHERE,
  placeScript,
  SETTING_LINES,
  sectionHref,
  sectionOfPlace,
  sectionTitle,
} from "./lines.js";
import { SECTIONS } from "./state.js";

vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Settings opens as a short index with the value of each setting, and its search knows everyday words.

async function console_(change?: (L: Ledger, by: ReturnType<typeof newKey>) => void) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  restraint(L, a, "llm.enabled", true, false);
  change?.(L, a);
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    body: bodiesOf(L),
  };
  return h;
}

const all = (el: El, is: (el: El) => boolean): El[] =>
  el.children.flatMap((kid) => (typeof kid === "string" ? [] : [...(is(kid) ? [kid] : []), ...all(kid, is)]));
const main = (html: string): El => all(parsePage(html), (el) => el.tag === "main")[0] as El;
const wordCount = (text: string): number => text.split(/\s+/).filter((w) => /\w/.test(w)).length;

describe("the index of Settings", () => {
  it("is under 300 words and two screens, with a name, a value and one link on each line", async () => {
    const h = await console_();
    const page = main((await h.get(ALICE, "/settings")).body);
    expect(wordCount(textOf(page))).toBeLessThan(300);
    const lines = all(page, (el) => el.tag === "li");
    expect(lines).toHaveLength(SETTING_LINES.length);
    for (const line of lines)
      expect(
        all(line, (el) => el.tag === "a"),
        textOf(line),
      ).toHaveLength(1);
    // A line is 36 px high, a group's title 60 px, and the head of the page 200 px. On one column it is the longest.
    expect(lines.length * 36 + SECTIONS.length * 60 + 200).toBeLessThanOrEqual(2 * 900 + 40);
    // The groups are the tabs, in their order, and nothing explains anything here.
    expect(all(page, (el) => el.tag === "h2").map((el) => textOf(el))).toEqual(SECTIONS.map(sectionTitle));
    expect(all(page, (el) => el.tag === "p" || el.tag === "details")).toEqual([]);
    expect(textOf(page)).not.toContain("All sections");
  });

  it("shows the value each setting has now", async () => {
    const h = await console_();
    const text = textOf(main((await h.get(ALICE, "/settings")).body));
    for (const line of [
      "Full scan Every day at",
      "AI agents Off",
      "Approvers 1 approver",
      "Slack Off",
      "Exceptions None",
    ])
      expect(text).toContain(line);
  });

  it("puts a setting that waits first in its group, and says what it waits for", async () => {
    const h = await console_((L, by) => void invite(L, by, K2));
    const people = all(main((await h.get(ALICE, "/settings")).body), (el) => el.attrs.get("id") === "people")[0] as El;
    const [first, second] = all(people, (el) => el.tag === "li");
    expect(first?.attrs.get("data-waits")).toBeDefined();
    expect(textOf(first as El)).toMatch(/^Approvers 1 approver, (changes|waits)/);
    expect(second?.attrs.get("data-waits")).toBeUndefined();
  });

  it("says that scans are paused only until the pause ends, though its record runs longer", async () => {
    const { L, k: a } = licensedLedger();
    const until = `${iso(L.t + DAY).slice(0, 19)}Z`;
    signPolicy(L, a, { key: "scan.paused", op: "set", value: { until } }, { expires_ms: L.t + 3 * DAY });
    L.wait(13 * HOUR);
    const h = await console_();
    if (h.deps.authority) h.deps.authority.fold = () => Promise.resolve(run(L));
    const said = async () => {
      h.clock.now = new Date(L.t);
      const index = textOf(main((await h.get(ALICE, "/settings")).body));
      const found = textOf(main((await h.get(ALICE, "/settings?find=pause")).body));
      const watching = textOf(main((await h.get(ALICE, sectionHref("watching"))).body));
      return [
        index.includes("Full scan Paused"),
        found.includes("Full scan: Paused"),
        /Watching is paused|Paused by/.test(watching),
      ];
    };
    expect(await said()).toEqual([true, true, true]);
    L.wait(DAY);
    expect(run(L).policy["scan.paused"]).toEqual({ until });
    expect(await said()).toEqual([false, false, false]);
  });

  it("keeps a confirmed address confirmed when the silence alarm has no route, and says both", () => {
    const at = "2026-10-19T13:00:00Z";
    const facts = { change: null, check: null, defendWaiting: false };
    const said = (delivery: ReturnType<typeof alertDelivery>) => {
      const state = run(new Ledger());
      const html = indexHtml({
        state,
        policy: {},
        rows: new Map(),
        board: null,
        licence: null,
        delivery,
        deployment: null,
        now_ms: Date.parse(at),
      });
      return textOf(all(parsePage(html), (el) => el.attrs.get("id") === "s-alert-email")[0] as El);
    };
    const failed = { at, pages: false, from: "alarms" } as const;
    const scan = { at, pager: "confirmed" } as const;
    expect(alertDelivery({ ...facts, scan, route: failed })).toMatchObject({
      kind: "cannot_page",
      subscribed: "test_needed",
    });
    expect(said(alertDelivery({ ...facts, scan }))).toBe("E-mail Confirmed");
    expect(said(alertDelivery({ ...facts, scan, route: failed }))).toBe(
      "E-mail Confirmed. The silence alarm has no route",
    );
    expect(said(alertDelivery({ ...facts, scan: { at, pager: "pending" }, route: failed }))).toBe(
      "E-mail No confirmed address. The silence alarm has no route, waits for the confirm link",
    );
    expect(said(alertDelivery({ ...facts, scan: null, route: failed }))).toBe(
      "E-mail Not known. The silence alarm has no route",
    );
  });

  it("on an installed scanner names no model setting that has no effect, in the index and in the search", async () => {
    const h = await console_();
    const { L } = licensedLedger();
    if (h.deps.authority) h.deps.authority.fold = () => Promise.resolve(run(L));
    const agents = async (path: string) => {
      const page = main((await h.get(ALICE, path)).body);
      return { text: textOf(page), hrefs: all(page, (el) => el.tag === "a").map((el) => el.attrs.get("href") ?? "") };
    };
    expect((await agents("/settings")).text).toContain("AI agents On");
    h.deps.config.installedScanner = true;
    const index = await agents("/settings");
    expect(index.text).toContain("AI agents Off, fixed rules only");
    expect(index.text).not.toMatch(/AI models|AI spending limit/);
    const tab = (await h.get(ALICE, sectionHref("agents"))).body;
    for (const href of index.hrefs.filter((to) => to.startsWith("/settings?tab=agents#")))
      expect(tab, href).toContain(`id="${href.split("#")[1]}"`);
    for (const typed of ["AI", "model", "llm.enabled", "agents.models", "budget"]) {
      const found = await agents(`/settings?find=${typed}`);
      expect(
        found.hrefs.filter((to) => /\/settings\/change\/(?:llm|agents)\./.test(to)),
        typed,
      ).toEqual([]);
    }
    expect((await agents("/settings?find=model")).text).toContain("Agents › AI agents: Off, fixed rules only");
    h.deps.authority = undefined;
    expect((await agents("/settings")).hrefs).not.toContain("/settings?tab=agents#s-agents-models");
  });

  it("shows a reader the values, and no value while the signed record cannot be read", async () => {
    const h = await console_();
    expect(textOf(main((await h.get(VIEWER, "/settings")).body))).toContain("Approvers 1 approver");
    h.deps.authority = undefined;
    const page = main((await h.get(ALICE, "/settings")).body);
    expect(textOf(page)).toContain("Approvers");
    expect(textOf(page)).not.toContain("1 approver");
  });
});

describe("the search in Settings", () => {
  it("knows at least two everyday words for every setting beside its name", () => {
    for (const line of [...SETTING_LINES, ...JOBS_ELSEWHERE])
      expect(line.words.filter((w) => w.toLowerCase() !== line.name.toLowerCase()).length, line.name).toBeGreaterThan(
        1,
      );
  });

  it("finds a setting by what people call it", async () => {
    const want: Readonly<Record<string, string>> = {
      invite: "Approvers",
      "add user": "Approvers",
      colleague: "Approvers",
      colleagues: "Approvers",
      approver: "Approvers",
      passkey: "Passkeys",
      "e-mail": "E-mail",
      email: "E-mail",
      alert: "E-mail",
      Slack: "Slack",
      webhook: "Webhooks",
      region: "Regions",
      account: "AWS accounts",
      cluster: "Kubernetes clusters",
      pause: "Full scan",
      "turn off": "Remove Warden",
      uninstall: "Remove Warden",
      remove: "Remove Warden",
      delete: "Remove Warden",
      upgrade: "Upgrade Warden",
      update: "Upgrade Warden",
      version: "Upgrade Warden",
      AI: "AI agents",
      model: "AI models",
      licence: "License",
      license: "License",
      exception: "Exceptions",
      accept: "Exceptions",
      suppress: "Exceptions",
      ignore: "Exceptions",
      password: "Passkeys",
      cost: "AI spending limit",
    };
    for (const [typed, name] of Object.entries(want))
      expect(
        [...SETTING_LINES, ...JOBS_ELSEWHERE].filter((line) => calledSo(line, typed)).map((line) => line.name),
        typed,
      ).toContain(name);
    const h = await console_();
    const found = main((await h.get(ALICE, "/settings?find=invite")).body);
    expect(textOf(found)).toContain("People › Approvers: 1 approver");
    expect(all(found, (el) => el.attrs.get("href") === sectionHref("people")).length).toBeGreaterThan(0);
  });
});

describe("a section page of Settings", () => {
  it.each(SECTIONS)("%s starts with what can be changed, and closes what explains it", async (section) => {
    const h = await console_();
    const page = main((await h.get(ALICE, sectionHref(section))).body);
    const at = all(page, (el) => el.attrs.get("id") === section)[0] as El;
    // The words before the first thing a person can press or follow, outside closed parts.
    const text = textOf(at);
    const act = all(at, (el) => ["button", "summary", "a", "table"].includes(el.tag) && textOf(el) !== "")[0] as El;
    const before = text.slice(0, text.indexOf(textOf(act)));
    expect(wordCount(before), before).toBeLessThanOrEqual(30);
    const about = all(at, (el) => el.tag === "summary" && textOf(el) === "More about this");
    expect(about.length).toBeGreaterThan(0);
    // It stands open only while it holds a warning.
    for (const fold of about.map((el) => el.parent as El).filter((el) => el.attrs.has("open")))
      expect(all(fold, (el) => (el.attrs.get("class") ?? "").split(" ").includes("warn")).length).toBeGreaterThan(0);
    expect(all(page, (el) => el.attrs.get("aria-current") === "page").map((el) => textOf(el))).toContain(
      sectionTitle(section),
    );
  });
});

describe("an older link into Settings", () => {
  const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
      e.isDirectory() ? files(join(dir, e.name)) : /(?<!\.test)\.ts$|\.md$/.test(e.name) ? [join(dir, e.name)] : [],
    );
  const linked = [
    ...new Set(
      ["src", "runbooks"]
        .flatMap(files)
        .flatMap((f) =>
          [...readFileSync(f, "utf8").matchAll(/\/settings#([a-z][\w-]*[a-z0-9])/g)].map((m) => m[1] ?? ""),
        ),
    ),
  ];

  /** What the index's own script does with an address that names a place. */
  const goesTo = (id: string): string | null => {
    const script = />([\s\S]*)<\/script>/.exec(placeScript("n"))?.[1] ?? "";
    let to: string | null = null;
    new Function("location", script)({ hash: `#${id}`, replace: (href: string) => (to = href) });
    return to;
  };

  it("goes on to the section page that holds the place", () => {
    expect(linked.length).toBeGreaterThan(20);
    for (const id of linked) {
      const section = sectionOfPlace(id);
      expect(section, id).not.toBeNull();
      if (section !== null) expect(goesTo(id), id).toBe(`${sectionHref(section)}#${id}`);
    }
    expect(goesTo("nothing-here")).toBeNull();
    expect(goesTo("s-scope-accounts-change")).toBe("/settings?tab=watching#s-scope-accounts-change");
  });

  it("names a place that is on that page, for every line of the index", async () => {
    const h = await console_();
    for (const section of SECTIONS) {
      const { body } = await h.get(ALICE, sectionHref(section));
      for (const line of SETTING_LINES.filter((l) => l.section === section))
        expect(body, `${line.name} #${line.at}`).toContain(`id="${line.at}"`);
    }
  });
});
