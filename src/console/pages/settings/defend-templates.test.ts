import { describe, expect, it, vi } from "vitest";
import { HEADER_FIELDS } from "../../../authority/kernel/body.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { type Json, parseStrict } from "../../../authority/kernel/strictjson.js";
import { displayWords } from "../../../defend/display-words.js";
import { CAVEAT_WORDS } from "../../../defend/words.js";
import { ACCOUNT, DAY } from "../../../testing/authority-ledger.js";
import { estate, foldNow, K1 } from "../../../testing/defend-authority.js";
import { actionOf } from "../../../verifier/actions/table.js";
import { TEMPLATE_REGISTRY } from "../../../verifier/standing/templates.js";
import { draftAuthority } from "../../authority/draft.js";
import {
  bundledTemplate,
  bundledTemplates,
  managedOrderFields,
  ORDER_TEMPLATE_FIELD,
} from "../../authority/managed-order-form.js";
import {
  BINDER_WORDS,
  MANAGED_FORM_WORDS,
  ORDER_FORM_WORDS,
  ORDER_REVIEW_WORDS,
  SIGNED_FIELD_WORDS,
  TEMPLATE_CAVEATS,
  templateSentence,
} from "../../words/orders.js";
import {
  attackViolations,
  claimViolations,
  plainViolations,
  remnantViolations,
  screenText,
} from "../../words/plain.js";
import { durationWords } from "../../words/settings.js";
import {
  activityLine,
  FRESH_MINUTES,
  managedDetailOf,
  managedReview,
  renderTemplatePage,
  templatePath,
  templatesList,
} from "./defend-templates.js";
import { timeWords } from "./row.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

// The review a person reads before signing a managed order is rendered from the canonical body the passkey signs: its
// last table shows every field of that body, and each shown value is the signed value. What is shown is what the order
// does, in plain words, and never a claim about what it might stop.

const RELEASE = "0.3.0-alpha.3";
const IDS = bundledTemplates().map((b) => b.template.id);
const form = (id: string, entries: readonly [string, string][] = []) =>
  new URLSearchParams([[ORDER_TEMPLATE_FIELD, id], ...entries]);

interface Drafted {
  readonly text: string;
  readonly html: string;
  readonly body: Record<string, Json>;
}

function draft(state: FoldState, now: Date, id: string, entries: readonly [string, string][] = []): Drafted {
  const b = managedOrderFields(state, form(id, entries), now.getTime(), RELEASE);
  if (!b.ok) throw new Error(b.refusal);
  const out = draftAuthority(
    state,
    { kind: "defend.order", cls: "defend", fields: b.fields, note: "Rehearse, then act.", actor: K1 },
    now,
  );
  if (!out.ok) throw new Error(out.refusal);
  const html = managedDetailOf(out.draft.text);
  if (html === null) throw new Error("no review");
  return { text: out.draft.text, html, body: JSON.parse(out.draft.text) as Record<string, Json> };
}

// Read an already-issued caller order independently of form defaults.
function priorOrder(now: Date, id: string, listed = false) {
  const entry = TEMPLATE_REGISTRY.find((e) => e.ok && e.template.id === id);
  if (!entry?.ok) throw new Error("missing caller template");
  const at = (days: number) => new Date(now.getTime() + days * DAY).toISOString().slice(0, 19) + "Z";
  const user = { arn: `arn:aws:iam::${ACCOUNT}:user/ops`, unique_id: "AIDAEXAMPLEOPS0000000" };
  const html = managedDetailOf(
    JSON.stringify({
      created: at(0),
      subtype: "managed",
      template: { id, version: entry.template.version, sha256: entry.sha256, release: RELEASE },
      scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: listed ? { mode: "listed", roles: [], users: [user] } : { mode: "never" },
      caps: { per_hour: 6, per_activation: 3, live: 6 },
      class: "critical",
      box_s: 3600,
      undo: "box_end",
      not_before: at(0),
      rehearse_until: at(1),
      expires: at(30),
    }),
  );
  if (html === null) throw new Error("unreadable prior order");
  return { template: entry.template, html };
}

/** The signed fields as the page shows them: each `data-field` with its `data-value`. */
function shownFields(html: string): Record<string, Json> {
  const out: Record<string, Json> = {};
  const rows = html.matchAll(/<tr data-field="([^"]+)">(.*?)<\/tr>/gs);
  for (const m of rows) {
    const value = /data-value="([^"]*)"/.exec(m[2] ?? "");
    if (value === null) throw new Error(`no value in ${m[1]}`);
    const json = (value[1] as string).replaceAll("&quot;", '"').replaceAll("&#39;", "'").replaceAll("&amp;", "&");
    out[m[1] as string] = JSON.parse(json) as Json;
  }
  return out;
}

const signedOf = (body: Record<string, Json>): Record<string, Json> =>
  Object.fromEntries(Object.entries(body).filter(([k]) => !(HEADER_FIELDS as readonly string[]).includes(k)));

function world() {
  const { L } = estate(true);
  return { state: foldNow(L), now: new Date(L.t), L };
}

describe("the review is generated from the body the passkey signs", () => {
  for (const id of IDS) {
    it(`${id}: every field shown is a field signed, and every field signed is shown`, () => {
      const { state, now } = world();
      const d = draft(state, now, id);
      const shown = shownFields(d.html);
      const signed = signedOf(d.body);
      expect(Object.keys(shown).sort()).toEqual(Object.keys(signed).sort());
      expect(shown).toEqual(signed);
      // the canonical text the signer link carries is the text the table was read from.
      const reparsed = parseStrict(d.text);
      expect(reparsed.ok).toBe(true);
      expect(signedOf(reparsed.ok ? (reparsed.value as Record<string, Json>) : {})).toEqual(shown);
    });
  }

  it("shows each value in words a person reads, from the same field it signs", () => {
    const { state, now } = world();
    const acct = ACCOUNT;
    const d = draft(state, now, "T1-fresh-key", [
      ["order_per_hour", "7"],
      ["order_per_activation", "2"],
      ["order_live", "5"],
      ["order_box_hours", "6"],
      ["order_days", "10"],
      ["order_regions", "us-east-1\neu-west-1"],
      ["order_exclude", `arn:aws:iam::${acct}:role/deploy`],
      ["order_exclude_paths", "/deploy/"],
      ["order_protect", "AROAEXAMPLEKEEP00001"],
    ]);
    const text = screenText(d.html);
    const b = d.body as {
      expires: string;
      not_before: string;
      scope: { regions: string[]; accounts: string[] };
      template: { sha256: string };
    };
    expect(text).toContain(R_caps(7, 2, 5));
    expect(text).toContain(`Each action ends by itself after ${durationWords(6 * 3600)}.`);
    expect(text).toContain(timeWords(Date.parse(b.expires)));
    expect(text).toContain(timeWords(Date.parse(b.not_before)));
    for (const region of b.scope.regions) expect(d.html).toContain(region);
    expect(d.html).toContain(b.scope.accounts[0]);
    expect(d.html).toContain(`arn:aws:iam::${acct}:role/deploy`);
    expect(d.html).toContain("/deploy/");
    expect(d.html).toContain("AROAEXAMPLEKEEP00001");
    expect(d.html).toContain(b.template.sha256);
    expect(text).toContain(`From release ${RELEASE}`);
    // the closed values are said in words, in the table beside the raw value each field signs.
    expect(text).toContain("Managed template");
    expect(text).toContain("When its time is up, or by a signed undo");
    expect(text).toContain("Standard");
    // the row of each field carries its label from one table.
    for (const f of Object.keys(shownFields(d.html))) expect(SIGNED_FIELD_WORDS[f], f).toBeTypeOf("string");
  });

  it("changes when the body changes: a different caps row, a different order", () => {
    const { state, now } = world();
    const a = draft(state, now, "T1-fresh-key");
    const b = draft(state, now, "T1-fresh-key", [["order_per_hour", "2"]]);
    expect(shownFields(a.html).caps).not.toEqual(shownFields(b.html).caps);
    expect(shownFields(b.html).caps).toMatchObject({ per_hour: 2 });
  });

  it("is not made for any record that is not a managed order, or whose template is not the bundled one", () => {
    const { state, now } = world();
    const d = draft(state, now, "T1-fresh-key");
    expect(managedDetailOf("{}")).toBeNull();
    expect(managedDetailOf("not json")).toBeNull();
    expect(managedDetailOf(d.text.replace(/"subtype":"managed"/, '"subtype":"night_watch"'))).toBeNull();
    const changed = d.text.replace(/"sha256":"[0-9a-f]{64}"/, `"sha256":"${"e".repeat(64)}"`);
    expect(managedDetailOf(changed)).toBeNull();
    expect(managedDetailOf(d.text)).not.toBeNull();
    // a registry that lacks the template shows nothing, however well the body reads.
    expect(managedDetailOf(d.text, [])).toBeNull();
  });
});

const R_caps = (a: number, b: number, c: number): string => ORDER_REVIEW_WORDS.caps_line(a, b, c);

describe("what the review says", () => {
  it("shows every limit of each action, under what it does not stop, before the signature", () => {
    const { state, now } = world();
    const limits = ["sessions_outlive_box", "existing_connections_persist", "boundary_resource_policies"] as const;
    let checked = 0;
    const reviews = [
      ...bundledTemplates().map(({ template }) => ({ template, html: draft(state, now, template.id).html })),
      ...["T3-escalation", "T4-console-door", "T6-trail-tamper"].map((id) => priorOrder(now, id)),
    ];
    for (const { template: t, html } of reviews) {
      const id = t.id;
      const text = screenText(html);
      for (const x of t.bind.targets)
        for (const c of actionOf(x.action)?.caveats ?? []) {
          // The three limits are said in full, never as a conditional; every other unconditional limit as well.
          const limit = (limits as readonly string[]).includes(c);
          if (!limit && TEMPLATE_CAVEATS[c] !== undefined) continue;
          expect(text, `${id} ${x.action} ${c}`).toContain(displayWords(CAVEAT_WORDS[c]));
          expect(text, id).toContain("What it does not stop");
          if (limit) checked += 1;
        }
    }
    // The role and user contain and cut-off actions carry all three; at least one bundled template reaches each.
    for (const c of limits)
      expect(
        reviews.some(({ template }) => template.bind.targets.some((x) => actionOf(x.action)?.caveats.includes(c))),
        c,
      ).toBe(true);
    expect(checked).toBeGreaterThan(0);
  });

  it("names the trigger in the template's own sentence, and each action with its undo", () => {
    const { state, now } = world();
    for (const id of IDS) {
      const t = bundledTemplate(id)?.template;
      if (t === undefined) throw new Error("no template");
      const text = screenText(draft(state, now, id).html);
      expect(text, id).toContain(templateSentence(t.sentence));
      if (id === "T1-fresh-key" || id === "T2-fresh-identity") {
        expect(t.sentence).toContain("a caller Warden has not seen do it before the past 24 hours");
        expect(text).toContain("The IAM creation record reaches back 30 days.");
      }
      for (const x of t.bind.targets) expect(text, `${id} ${x.binder}`).toContain(BINDER_WORDS[x.binder]);
      expect(text, id).toContain("Undo:");
    }
    const t1 = screenText(draft(state, now, "T1-fresh-key").html);
    expect(t1).toContain("Turn off access key");
    expect(t1).toContain("hold tag on its user until undo removes it.");
    expect(t1).toContain("Turns the key back on only if it is still inactive");
    const t3 = screenText(priorOrder(now, "T3-escalation").html);
    expect(t3).toContain("Cut off role sessions");
    expect(t3).toContain("This review has no target-specific impact evidence.");
    expect(t3).toContain("If workloads use the target, their calls can fail while the action lasts.");
  });

  it("says what is never touched, and for a caller template that only a listed caller is ever stopped", () => {
    const { state, now } = world();
    const N = ORDER_REVIEW_WORDS.never_lines;
    const t1 = screenText(draft(state, now, "T1-fresh-key").html);
    for (const line of [N.crown, N.protected, N.reserved, N.only_listed, N.own_calls, N.fresh(FRESH_MINUTES)]) {
      expect(t1).toContain(line);
    }
    expect(t1).toContain("management account");
    expect(N.crown).toContain("inventory or organization status is unconfirmed");
    const t3 = screenText(priorOrder(now, "T3-escalation").html);
    for (const line of [N.crown, N.protected, N.only_listed, N.own_calls, N.unlisted]) expect(t3).toContain(line);
    expect(t3).toContain(ORDER_REVIEW_WORDS.origin_never);
    expect(t3).not.toContain(N.fresh(FRESH_MINUTES));
    const listed = priorOrder(now, "T3-escalation", true);
    expect(screenText(listed.html)).toContain(ORDER_REVIEW_WORDS.origin_listed);
    expect(listed.html).toContain("AIDAEXAMPLEOPS0000000");
  });

  it("states a freshness window of the same length the templates use", () => {
    for (const { template: t } of bundledTemplates()) {
      if (t.bind.fresh_s !== null) expect(t.bind.fresh_s / 60, t.id).toBe(FRESH_MINUTES);
    }
    expect(FRESH_MINUTES).toBe(15);
  });

  it("T1 and T2 rehearse first by default, or act at once with no rehearsal, each in one plain sentence", () => {
    const { state, now } = world();
    for (const id of ["T1-fresh-key", "T2-fresh-identity"]) {
      const first = screenText(draft(state, now, id).html);
      const until = timeWords(now.getTime() + DAY);
      expect(first, id).toContain(ORDER_REVIEW_WORDS.rehearsal_on(until));
      expect(first, id).toContain("By default, all standing orders share 60 activations an hour.");
      expect(first, id).toContain("Matches past the shared limit are held for a person.");
      expect(first, id).not.toContain(ORDER_REVIEW_WORDS.rehearsal_none);
      const once = screenText(draft(state, now, id, [["order_rehearse", "now"]]).html);
      expect(once, id).toContain(ORDER_REVIEW_WORDS.rehearsal_none);
      expect(once, id).toContain(ORDER_REVIEW_WORDS.back_no_rehearsal);
      expect(once, id).not.toContain(ORDER_REVIEW_WORDS.back_none);
      expect(first, id).toContain(ORDER_REVIEW_WORDS.back_none);
      expect(first, id).not.toContain(ORDER_REVIEW_WORDS.back_no_rehearsal);
      expect(once, id).not.toContain("It records what it would have done, and does nothing, until");
    }
    const view = (id: string) => {
      const t = bundledTemplate(id)?.template;
      if (t === undefined) throw new Error("no template");
      return screenText(
        renderTemplatePage({ template: t, review: null, intent: "i".repeat(43), regions: "us-east-1" }),
      );
    };
    for (const id of ["T1-fresh-key", "T2-fresh-identity"]) {
      const page = view(id);
      expect(page).toContain("By default, all standing orders share 60 activations an hour.");
      expect(page).toContain(ORDER_FORM_WORDS.rehearse_first_label);
      expect(page).toContain(ORDER_FORM_WORDS.rehearse_first);
      expect(page).toContain(ORDER_FORM_WORDS.rehearse_now_label);
      expect(page).toContain(ORDER_FORM_WORDS.rehearse_now);
    }
  });

  it("describe effects conditionally in the template", () => {
    const { now } = world();
    const rendered = screenText(priorOrder(now, "T3-escalation").html);
    expect(rendered).not.toContain("This principal was used in the last hour.");
    expect(rendered).not.toContain("Sessions already obtained from this principal are not ended.");
    expect(rendered).toContain("If sessions already exist for the principal");
  });

  it("keeps caller orders readable and offers new orders with mandatory rehearsal", () => {
    const { now } = world();
    for (const id of ["T3-escalation", "T4-console-door", "T6-trail-tamper"]) {
      const { template, html } = priorOrder(now, id);
      expect(screenText(html), id).toContain(ORDER_REVIEW_WORDS.rehearsal_on(timeWords(now.getTime() + DAY)));
      expect(screenText(html), id).toContain(
        "After an approver signs the report, Defend can act within the signed limits.",
      );
      const page = renderTemplatePage({ template, review: null, intent: "i".repeat(43), regions: "us-east-1" });
      expect(page, id).toContain("<form");
      expect(page, id).toContain('name="order_may_contain"');
      expect(templatesList(), id).toContain(templatePath(id));
    }
  });

  it("says a live rehearsal will show the back-rehearsal when its data is not at hand, and lists it when it is", () => {
    const { state, now } = world();
    const d = draft(state, now, "T1-fresh-key");
    expect(screenText(d.html)).toContain(ORDER_REVIEW_WORDS.back_none);
    const b = managedOrderFields(state, form("T1-fresh-key"), now.getTime(), RELEASE);
    if (!b.ok) throw new Error(b.refusal);
    const rows = [
      { when_ms: now.getTime() - 3600_000, target: "AKIAEXAMPLEKEY0001", acts: true },
      { when_ms: now.getTime() - 7200_000, target: "AKIAEXAMPLEKEY0002", acts: false },
    ];
    const withRows = screenText(managedReview(b.order, b.template, { days: 12, rows }));
    expect(withRows).toContain(ORDER_REVIEW_WORDS.back_days(12));
    expect(withRows).toContain("AKIAEXAMPLEKEY0001");
    expect(withRows).toContain(ORDER_REVIEW_WORDS.back_would_act);
    expect(withRows).toContain(ORDER_REVIEW_WORDS.back_would_wait);
    expect(withRows).not.toContain(ORDER_REVIEW_WORDS.back_none);
    const nothing = screenText(managedReview(b.order, b.template, { days: 3, rows: [] }));
    expect(nothing).toContain(ORDER_REVIEW_WORDS.back_nothing);
  });

  it("says how a cancel works, in the words of what the ledger does", () => {
    const { now } = world();
    const text = screenText(priorOrder(now, "T3-escalation").html);
    for (const line of ORDER_REVIEW_WORDS.cancel_lines) expect(text).toContain(line);
    expect(text).toContain("60 minutes");
    expect(text).toContain("24 hours");
    expect(text).toContain("until each action's time is up");
  });

  it("says it ends, and that nothing renews it on its own", () => {
    const { state, now } = world();
    const text = screenText(draft(state, now, "T2-fresh-identity", [["order_days", "9"]]).html);
    expect(text).toContain(ORDER_REVIEW_WORDS.ends_line(timeWords(now.getTime() + 9 * DAY)));
    expect(text).toContain("never renewed on its own");
  });
});

describe("the words are plain and make no claim about what the order might stop", () => {
  const FORBIDDEN: readonly RegExp[] = [
    /\bstops?\b[^.]*\b(?:automated|agents?|swarms?|bots?)\b/i,
    /\b(?:automated|agent-driven|agent|swarm|bot)s?\b[^.]*\b(?:stopped|blocked|prevented|defeated)\b/i,
    /\bautomatic defen[cs]e\b/i,
    /\bblocks? (?:every|all|any)\b/i,
    /\bwill stop\b/i,
    /\bprotects? (?:you|your) (?:from|against)\b/i,
    /\bzero false\b/i,
    /\bin seconds\b/i,
    /\bfaster than\b/i,
  ];
  const pages = (): { readonly name: string; readonly html: string }[] => {
    const { state, now } = world();
    const out: { name: string; html: string }[] = [{ name: "list", html: templatesList() }];
    for (const id of IDS) {
      const t = bundledTemplate(id)?.template;
      if (t === undefined) throw new Error("no template");
      const review = draft(state, now, id).html;
      out.push({ name: `${id} review`, html: review });
      out.push({
        name: `${id} page`,
        html: renderTemplatePage({ template: t, review, intent: "i".repeat(43), regions: "us-east-1" }),
      });
      out.push({
        name: `${id} page for a reader`,
        html: renderTemplatePage({ template: t, review, intent: null, regions: "us-east-1" }),
      });
    }
    return out;
  };

  it("hold no design word, remnant, attack word or unprovable claim", () => {
    for (const { name, html } of pages()) {
      const text = screenText(html);
      expect(plainViolations(text, { keepers: 1 }), name).toEqual([]);
      expect(plainViolations(text, { keepers: 2 }), name).toEqual([]);
      expect(remnantViolations(text), name).toEqual([]);
      expect(claimViolations(text), name).toEqual([]);
      expect(attackViolations(html), name).toEqual([]);
      for (const re of FORBIDDEN) expect(re.test(text), `${name}: ${re}`).toBe(false);
    }
  });

  it("is checked by patterns that do catch the claims they name", () => {
    const claims = [
      "Warden stops automated attackers.",
      "It will stop agent-driven attacks.",
      "Automatic defense for your accounts.",
      "Swarms are blocked before damage.",
    ];
    for (const c of claims)
      expect(
        FORBIDDEN.some((re) => re.test(c)),
        c,
      ).toBe(true);
  });
});

describe("a template's sentence on a screen", () => {
  it("is the template's own, with the one coined word said plainly, and plain for every bundled template", () => {
    for (const { template: t } of bundledTemplates()) {
      const shown = templateSentence(t.sentence);
      expect(plainViolations(shown, { keepers: 1 }), t.id).toEqual([]);
      expect(attackViolations(shown), t.id).toEqual([]);
      expect(shown.replaceAll("cut off", "fence"), t.id).toBe(t.sentence.replace(/\bfence\b/g, "fence"));
    }
    expect(templateSentence("or fence its role's older sessions")).toBe("or cut off its role's older sessions");
    expect(templateSentence("A fenced role and a defence stay as they are.")).toBe(
      "A fenced role and a defence stay as they are.",
    );
  });
});

it("explains the access-key hold before a viewer can draft an order", () => {
  const template = bundledTemplate("T1-fresh-key")?.template;
  if (template === undefined) throw new Error("missing key template");
  const text = screenText(renderTemplatePage({ template, intent: null, review: null, regions: "" }));
  expect(text).toContain("The user's other keys and sign-in keep working.");
  expect(text).toContain("Where the organization hold policy applies");
});

describe("the list of the release's templates", () => {
  it("shows each template once with its sentence, what it needs and a link to its page", () => {
    const html = templatesList();
    expect(html).toMatch(/^<h3>Managed standing orders<\/h3>/);
    expect(templatesList(undefined, "h2")).toMatch(/^<h2>Managed standing orders<\/h2>/);
    const text = screenText(html);
    for (const { template: t } of bundledTemplates()) {
      expect(text).toContain(t.title);
      expect(text).toContain(templateSentence(t.sentence));
      expect(html.split(`href="${templatePath(t.id)}"`).length - 1, t.id).toBe(1);
    }
    expect(text).toContain("Can act at once, without a rehearsal.");
    expect(text).toContain("Rehearses for 24 hours.");
    expect(text).toContain("Needs the larger approval of a critical action.");
  });

  it("says when a template cannot be read, and signs nothing for it", () => {
    const broken = TEMPLATE_REGISTRY.map((e, i) =>
      i === 0 ? ({ ok: false, file: e.file, why: "unreadable", code: "TPL_SCHEMA", at: "$" } as const) : e,
    );
    const html = templatesList(broken);
    expect(html).not.toContain(templatePath("T1-fresh-key"));
    expect(html).toContain(templatePath("T2-fresh-identity"));
    expect(screenText(html)).toContain("could not be read");
  });

  it("is empty in words when the release carries none", () => {
    expect(screenText(templatesList([]))).toContain("No templates are available for new orders in this release.");
  });
});

describe("an order's activity", () => {
  it("says what it did, what waited and what rehearsal recorded, and says so when it was not read in full", () => {
    expect(activityLine(undefined)).toBe("");
    expect(activityLine(null)).toBe(
      "Its activity could not be read. The action history is incomplete. Check Defend and Ledger.",
    );
    expect(activityLine({ acted: 0, held: 0, would: 0, complete: true })).toBe("Nothing yet.");
    expect(activityLine({ acted: 1, held: 2, would: 3, complete: true })).toBe(
      "Acted once. 2 matches waited for a person. 3 matches recorded in rehearsal.",
    );
    expect(activityLine({ acted: 4, held: 1, would: 0, complete: false })).toBe(
      "Acted 4 times. 1 match waited for a person. Older entries were not counted.",
    );
  });
});

it("explains unsupported template fields without suggesting a failed request", () => {
  const text = MANAGED_FORM_WORDS.bad_template;
  expect(text).toContain("does not match a template and its limits");
  expect(text).toContain("Choose a listed template in Defend.");
  expect(text).not.toMatch(/lookup failed|Review Ledger|first inventory is incomplete|alarm lookup/);
  expect(text.match(/\b(?:check |review |retry\b|try again|open |reload\b|turn on |choose )/gi)).toHaveLength(1);
});
