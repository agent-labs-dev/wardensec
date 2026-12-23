import { describe, expect, it } from "vitest";
import { fold } from "../../authority/kernel/fold.js";
import { BUILT_IN, Bucket, indexText, release, stock } from "../../gate/__fixtures__/stocked.js";
import { RULEPACK_CTX, type RulePack, rulePackBytes, rulePackLine, rulePackSha256 } from "../../release/rulepack.js";
import { rule as wdcRule } from "../../rules/custom/__fixtures__/estate.js";
import { FIELDS_SHA256 } from "../../rules/custom/fields.js";
import { checkDraft, fillDraftForm } from "../../signer/__fixtures__/draft-roundtrip.js";
import { keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../../testing/authority-ledger.js";
import { ALICE, consoleHarness, NOW, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { readPolicyForm } from "../authority/policy-form.js";
import { packReaders, vendorPacksReader } from "../vendor-packs.js";
import { dumpViolations, plainViolations, screenText } from "../words/plain.js";
import { UPDATE_WORDS } from "../words/rules.js";
import { type PackOffer, type PackUpdatesRead, renderUpdates } from "./rules-updates.js";

// Rules › Updates. Each newer pack's changelog in plain words, what it adds, changes and retires, a back-test of its
// new rules and Adopt, which only drafts the change for a keeper to sign.

const rule = (id: string, severity: string, title: string, over: object = {}) =>
  ({
    ...wdcRule(
      { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
      { id: id as never, title },
    ),
    severity,
    ...over,
  }) as never;

const change = (id: string, kind: "added" | "changed" | "retired", words: string) => ({
  id,
  change: kind,
  words,
  why: "A deleted object cannot come back.",
  techniques: ["T1485"] as never,
});

function pack(serial: number, rules: unknown[], changes: unknown[], min = "1.0.0"): RulePack {
  return {
    v: 1,
    ctx: RULEPACK_CTX,
    serial,
    issued: `2026-10-${10 + serial}T06:00:00Z`,
    min_release: min,
    fields_sha256: FIELDS_SHA256,
    rules: rules as never,
    changes: changes as never,
  };
}

const P1 = pack(
  1,
  [rule("P-001", "medium", "Buckets without versioning")],
  [change("P-001", "added", "Finds buckets that keep no old versions.")],
);
const P2 = pack(
  2,
  [rule("P-001", "medium", "Buckets without versioning"), rule("P-002", "high", "Active keys")],
  [change("P-002", "added", "Finds access keys that are still active.")],
);
const P3 = pack(3, [rule("P-002", "high", "Active keys")], [change("P-001", "retired", "Dropped the bucket check.")]);

const lineOf = (p: RulePack) => ({ serial: p.serial, sha256: rulePackSha256(rulePackBytes(p)), issued: p.issued });
const offer = (p: RulePack, over: Partial<PackOffer> = {}): PackOffer => ({
  line: lineOf(p),
  standing: "listed",
  bytes: rulePackBytes(p),
  adoptable_at_ms: null,
  backtest: null,
  ...over,
});
const read = (
  offers: PackOffer[],
  adopted: RulePack | null = P1,
  over: Partial<PackUpdatesRead> = {},
): PackUpdatesRead => ({
  release: "1.0.0",
  adopted: adopted === null ? null : { serial: adopted.serial, sha256: lineOf(adopted).sha256 },
  adopted_bytes: adopted === null ? null : rulePackBytes(adopted),
  offers,
  ...over,
});
const keeper = { keeper: true, intent: "intent-token", now_ms: NOW.getTime() };
const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replaceAll("&#39;", "'")
    .replace(/\s+/g, " ")
    .replace(/ ([:.,])/g, "$1");

describe("the Updates tab", () => {
  it("renders a newer pack's changelog in plain words, with what it adds, changes and retires", () => {
    const { body } = renderUpdates(read([offer(P2)]), keeper);
    const t = text(body);
    expect(t).toContain("Rule set 2, issued 12 Oct 2026");
    expect(t).toContain("You are running vendor rule set 1.");
    expect(t).toContain(
      "Added P-002: Finds access keys that are still active. Why: A deleted object cannot come back. T1485",
    );
    expect(t).toContain(UPDATE_WORDS.summary(1, 0, 0));
    expect(t).toContain(UPDATE_WORDS.loud);
    expect(t).toContain(UPDATE_WORDS.shadow);
  });

  it("calls a pack that retires a rule a quiet change, and one that only adds loud", () => {
    const quiet = text(renderUpdates(read([offer(P3)]), keeper).body);
    expect(quiet).toContain(UPDATE_WORDS.summary(1, 0, 1));
    expect(quiet).toContain(UPDATE_WORDS.quiet);
    expect(quiet).toContain("Ended P-001: Dropped the bucket check.");
    const raised = pack(
      2,
      [rule("P-001", "high", "Buckets without versioning")],
      [change("P-001", "changed", "Raised it.")],
    );
    const r = text(renderUpdates(read([offer(raised)]), keeper).body);
    expect(r).toContain(UPDATE_WORDS.raised(1));
    expect(r).toContain(UPDATE_WORDS.summary(0, 0, 0));
    expect(r).toContain(UPDATE_WORDS.loud);
  });

  it("lists only packs newer than the adopted one, newest first", () => {
    const { body } = renderUpdates(read([offer(P1), offer(P2), offer(P3)], P1), keeper);
    expect(body).not.toContain("Rule set 1, issued");
    expect(body.indexOf("Rule set 3, issued")).toBeLessThan(body.indexOf("Rule set 2, issued"));
    expect(text(renderUpdates(read([offer(P1)], P1), keeper).body)).toContain(UPDATE_WORDS.none_newer);
  });

  it("shows the back-test of the new rules, and says when none has run", () => {
    const run = text(renderUpdates(read([offer(P2, { backtest: [{ id: "P-002", matches: 3 }] })]), keeper).body);
    expect(run).toContain(UPDATE_WORDS.backtest_rule("P-002", 3));
    const none = text(renderUpdates(read([offer(P2)]), keeper).body);
    expect(none).toContain(UPDATE_WORDS.backtest_none);
    const unrun = text(renderUpdates(read([offer(P2, { backtest: [{ id: "P-002", matches: null }] })]), keeper).body);
    expect(unrun).toContain(UPDATE_WORDS.backtest_none);
  });

  it("offers Adopt to an approver as a draft of rules.vendor_pack that reads back as exactly that pack", () => {
    const { body } = renderUpdates(read([offer(P2)]), keeper);
    const form = body.slice(body.indexOf("<form"), body.indexOf("</form>"));
    expect(form).toContain('action="/authority/policy.change/draft"');
    const fields = new URLSearchParams();
    for (const m of form.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"/g))
      fields.set(m[1] as string, m[2] as string);
    fields.set("note", "Newer checks.");
    expect(readPolicyForm(fields)).toEqual({
      change: { key: "rules.vendor_pack", op: "set", value: { serial: 2, sha256: lineOf(P2).sha256 } },
      expires: null,
      ceiling: null,
    });
    expect(text(body)).toContain("Adopt rule set 2");
  });

  it("signs and folds the verified pack offered by the Updates form", async () => {
    const L = new Ledger();
    const a = newKey(keeperId(1));
    L.genesis([a]);
    const h = await consoleHarness(undefined, { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
    h.clock.now = new Date(L.t);
    const bytes = rulePackBytes(P2);
    const hash = rulePackSha256(bytes);
    h.deps.authority = {
      fold: () =>
        Promise.resolve(fold(L.input({ trust: { models: [], manifests: new Map([[hash, bytes]]) } }), L.now())),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? a.keeper : null),
      outcomes: new SignOutcomes(),
      packBodies: (digest) => (digest === hash ? bytes : null),
    };
    const page = renderUpdates(read([offer(P2)], null), { ...keeper, intent: h.intent(ALICE, "authority-draft") });
    const values = fillDraftForm(page.body, "policy.change", { note: "Review the offered rule pack." });
    const body = await checkDraft({ L, a, h }, "policy.change", values);
    expect(body.change).toEqual({ key: "rules.vendor_pack", op: "set", value: { serial: 2, sha256: hash } });
  });

  it("offers a viewer the changelog and no button", () => {
    const { body } = renderUpdates(read([offer(P2)]), { keeper: false, intent: null, now_ms: NOW.getTime() });
    expect(body).not.toContain("<form");
    expect(text(body)).toContain(UPDATE_WORDS.viewer);
    expect(text(body)).toContain("Added P-002");
  });

  it("offers no Adopt for a pack the vendor took back, one not delivered, one that does not verify, or one still in its delay", () => {
    const withdrawn = renderUpdates(read([offer(P2, { standing: "withdrawn" })]), keeper).body;
    expect(withdrawn).not.toContain("<form");
    expect(text(withdrawn)).toContain(UPDATE_WORDS.withdrawn);
    expect(text(renderUpdates(read([offer(P2, { standing: "revoked" })]), keeper).body)).toContain(
      UPDATE_WORDS.revoked,
    );
    expect(text(renderUpdates(read([offer(P2, { bytes: null })]), keeper).body)).toContain(UPDATE_WORDS.not_stocked);
    const tampered = new Uint8Array(rulePackBytes(P2));
    tampered[12] = (tampered[12] ?? 0) ^ 1;
    const bad = renderUpdates(read([offer(P2, { bytes: tampered })]), keeper).body;
    expect(bad).not.toContain("<form");
    expect(text(bad)).toContain(UPDATE_WORDS.unreadable.RULEPACK_HASH);
    const tooNew = pack(2, [rule("P-001", "low", "Old")], [change("P-001", "added", "x")], "9.0.0");
    expect(text(renderUpdates(read([offer(tooNew)]), keeper).body)).toContain(UPDATE_WORDS.unreadable.RULEPACK_TOO_NEW);
    const waiting = renderUpdates(read([offer(P2, { adoptable_at_ms: NOW.getTime() + 3_600_000 })]), keeper).body;
    expect(waiting).not.toContain("<form");
    expect(text(waiting)).toContain("Adoptable from 12 Sep 2026");
  });

  it("cannot show the difference, or offer Adopt, without the pack that is running", () => {
    const { body } = renderUpdates(read([offer(P2)], P1, { adopted_bytes: null }), keeper);
    expect(body).not.toContain("<form");
    expect(text(body)).toContain(UPDATE_WORDS.need_current);
    expect(text(body)).toContain("Added P-002");
  });

  it("says when there is no source and when it could not be read, never that nothing is waiting", () => {
    expect(text(renderUpdates("none", keeper).body)).toContain(UPDATE_WORDS.none_wired);
    const unread = text(renderUpdates("unread", keeper).body);
    expect(unread).toContain(UPDATE_WORDS.unread);
    expect(unread).not.toContain(UPDATE_WORDS.none_newer);
  });

  it("names optional checks and guides the approver through the reason field", () => {
    const body = renderUpdates("none", {
      ...keeper,
      optionalSets: [{ key: "security", name: "Security", reads: "", undoWait: "", rules: ["V-020", "V-020a"] }],
    }).body;
    expect(body).toMatch(/<code>V-020<\/code> [A-Za-z]/);
    expect(body).toMatch(/<code>V-020a<\/code> [A-Za-z]/);
    expect(body).toContain('placeholder="Why add these checks?"');
  });

  it("treats a pack with nothing adopted as a whole new set of rules", () => {
    const t = text(renderUpdates(read([offer(P1)], null), keeper).body);
    expect(t).toContain(UPDATE_WORDS.adopted_none);
    expect(t).toContain(UPDATE_WORDS.summary(1, 0, 0));
  });
});

describe("through the console", () => {
  it("serves /rules/updates to an approver and a viewer with Rules marked, from the console's own reader", async () => {
    const h = await consoleHarness();
    h.deps.rulePackUpdates = () => Promise.resolve(read([offer(P2)]));
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, "/rules/updates");
      expect(res.status, who).toBe(200);
      expect(res.body).toContain('<a href="/rules" aria-current="page">Rules');
      expect(text(res.body)).toContain("Added P-002");
      expect(dumpViolations(res.body)).toEqual([]);
      expect(plainViolations(screenText(res.body), { keepers: 1 })).toEqual([]);
    }
    expect((await h.get(ALICE, "/rules/updates")).body).toContain('name="v.serial" value="2"');
    const viewerUpdates = (await h.get(VIEWER, "/rules/updates")).body;
    const viewerMain = viewerUpdates.slice(viewerUpdates.indexOf("<main"), viewerUpdates.indexOf("</main>"));
    expect(viewerMain).not.toContain("<form");
    const rules = await h.get(ALICE, "/rules");
    expect(rules.body).toContain('href="/rules/updates"');
  });

  it("says the packs could not be read when the reader throws", async () => {
    const h = await consoleHarness();
    h.deps.rulePackUpdates = () => Promise.reject(new Error("bucket gone"));
    const res = await h.get(ALICE, "/rules/updates");
    expect(res.status).toBe(200);
    expect(text(res.body)).toContain(UPDATE_WORDS.unread);
    const none = await consoleHarness();
    expect(text((await none.get(ALICE, "/rules/updates")).body)).toContain(UPDATE_WORDS.none_wired);
  });
});

// the same page over the production readers: the release the ledger adopted, as stocked, verified from the built-in
// root with the index stocked beside it, and the pack that release carries under its index line.
describe("from a loaded release", () => {
  async function world(o: { line?: boolean } = {}) {
    const bytes = rulePackBytes(P2);
    const bucket = new Bucket();
    const r = release({ pack: bytes });
    stock(bucket, r, [
      indexText({ serial: 1, releases: [r], rulepacks: o.line === false ? [] : [rulePackLine(P2, bytes)] }),
    ]);
    const L = new Ledger();
    L.genesis([newKey(keeperId(1))], undefined, {
      install: {
        signing_rp_id: RP_ID,
        signing_origin: ORIGIN,
        console_origin: "https://console.wd.example.test",
        authority_bucket: L.bucket,
        release: { version: "1.4.2", release_sha256: r.sha, kernel_sha256: "b".repeat(64), seq: 15 },
        params: [],
        accepted_gaps: [],
      },
    });
    const state = fold(L.input(), L.now());
    const readers = packReaders({
      fold: () => Promise.resolve(state),
      packs: vendorPacksReader({ objects: () => bucket, builtInRoot: BUILT_IN, allowTestRoots: true }),
      bodies: () => null,
      nowMs: () => NOW.getTime(),
    });
    const h = await consoleHarness();
    h.deps.rulePackUpdates = readers.rulePackUpdates;
    h.deps.rulePacks = readers.rulePacks;
    return { h, state, r };
  }

  it("lists the fixture pack's changelog on Updates and its rules on the Rules page", async () => {
    const { h, state, r } = await world();
    expect(state.trust.adopted?.release_sha256).toBe(r.sha);
    const res = await h.get(ALICE, "/rules/updates");
    expect(res.status).toBe(200);
    const t = text(res.body);
    expect(t).toContain("Rule set 2, issued 12 Oct 2026");
    expect(t).toContain("Added P-002: Finds access keys that are still active.");
    expect(t).not.toContain(UPDATE_WORDS.none_wired);
    // The fixture index was first seen after this clock's now: the publication delay holds the Adopt back.
    expect(res.body).not.toContain('name="v.serial"');
    const rules = await h.get(ALICE, "/rules?source=pack");
    expect(text(rules.body)).toContain("P-002");
  });

  it("lists nothing from a pack the index does not sign", async () => {
    const { h } = await world({ line: false });
    const t = text((await h.get(ALICE, "/rules/updates")).body);
    expect(t).toContain(UPDATE_WORDS.none_newer);
    expect(t).not.toContain("P-002");
    expect(text((await h.get(ALICE, "/rules?source=pack")).body)).not.toContain("P-002");
  });
});
