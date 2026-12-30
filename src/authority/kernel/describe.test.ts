import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { GOOD, PRICES, WHEN_AND_SPEND } from "../__fixtures__/policy-samples.js";
import {
  bodyText,
  CLAIM_1,
  CREATED,
  facts,
  GENESIS,
  H,
  INSTALL_SHA256,
  INVITE,
  KEEPER_B,
  warrantCases,
} from "../__fixtures__/warrant.js";
import { AUTHORITY_KINDS, KIND_CLASSES, linkKindFor } from "./body.js";
import { canon } from "./canon.js";
import { FLOORS } from "./classes.js";
import {
  type DescribeRefusal,
  describeWarrant,
  durationWords,
  RENDERED_KINDS,
  SETTING_FORMATS,
  SETTING_WORDS,
  settingHeadline,
  settingValueText,
  WARRANT_DATA,
  type Warrant,
  type WarrantFacts,
} from "./describe.js";
import { MANAGED_TEMPLATES } from "./describe-templates.js";
import { enrolChallenge } from "./enrol.js";
import { FOLD_RULE_WORDS, FOLD_RULES_FORECLOSE } from "./fold-rule-words.js";
import { MAX_PARAMS, MAX_SHOWN, readGenesis } from "./genesis.js";
import { type RemovalStack, removalStackDigest } from "./kinds/removal-stacks.js";
import { POLICY_DEFAULTS, POLICY_KEY_TABLE, POLICY_KEYS, valueSha256 } from "./policykeys.js";
import { seal } from "./seal.js";
import type { Json } from "./strictjson.js";
import { FOLD_RULES } from "./trust.js";

const sha = (t: string): string => createHash("sha256").update(t).digest("hex");
const CASES = warrantCases(sha);

function ok(text: string, f = facts("quiet.narrow"), o?: { enrolling?: boolean }): Warrant {
  const r = describeWarrant(text, f, o);
  if (!r.ok) throw new Error(`refused: ${r.reason}`);
  return r.warrant;
}

function refused(text: string, f = facts("quiet.narrow"), o?: { enrolling?: boolean }): DescribeRefusal {
  const r = describeWarrant(text, f, o);
  if (r.ok) throw new Error("rendered");
  return r.reason;
}

const SUPPRESS = CASES.find((c) => c.kind === "suppress")?.text ?? "";

describe("describeWarrant: one sentence per kind", () => {
  it.each(CASES.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const w = ok(c.text, c.facts);
    expect(w.kind).toBe(c.kind);
    expect(w.sentence).toBe(c.sentence);
    expect(w.body_sha256).toBe(sha(c.text));
    expect(w.decision_seal).toEqual(seal(sha(c.text)));
    expect(w.install_seal).toEqual(seal(INSTALL_SHA256));
    for (const r of w.rows) {
      expect(r.label.length).toBeGreaterThan(0);
      expect(typeof r.value).toBe("string");
    }
  });

  // Every kind, genesis, regenesis, release.adopt, defend.settings and defend.order included, renders here, so the
  // test holds every kind to one case.
  it("renders long cluster and role ARNs and a signed zone with a UTC offset", () => {
    const path = Array(8)
      .fill("a".repeat(59) + "+=,@x")
      .join("/");
    const name = "a".repeat(100);
    for (const [kind, old, next] of [
      ["witness.bind", "WardensecWitnessKeeper", path],
      ["cluster.enrol", "WardensecClusterReader", path],
      ["cluster.enrol", "prod-eks", name],
      ["defend.order", "Europe/Lisbon", "Etc/GMT+5"],
    ] as const) {
      const c = CASES.find((x) => x.kind === kind && x.text.includes(old));
      if (!c) throw new Error("missing warrant");
      const w = ok(c.text.replaceAll(old, next), c.facts);
      expect(w.rows.some((r) => r.value.endsWith(next))).toBe(true);
      expect(refused(c.text.replaceAll(old, "bad value"), c.facts)).toBe("bad_field");
    }
  });

  it("covers every kind, and no kind twice", () => {
    expect(new Set(CASES.map((c) => c.kind))).toEqual(new Set(AUTHORITY_KINDS));
    expect(new Set(RENDERED_KINDS)).toEqual(new Set(AUTHORITY_KINDS));
    expect(CASES.length).toBe(new Set(CASES.map((c) => c.name)).size);
  });
});

describe("describeWarrant: the parts of a warrant", () => {
  it("renders every field as a label and value row, header fields included", () => {
    const w = ok(SUPPRESS);
    expect(w.rows).toEqual([
      { label: "Note", value: "Weekly review" },
      { label: "Rule", value: "V-014b" },
      { label: "Finding fingerprint", value: H("1") },
      { label: "Asset hash", value: H("2") },
      { label: "Up to severity", value: "High" },
      { label: "Finding", value: "f-7Hx2" },
      { label: "Reason", value: "Known batch job" },
      { label: "Ends", value: "2 November 2026, 12:00 UTC" },
      { label: "Kind of change", value: "Quiets one finding" },
      { label: "Policy before (hash)", value: H("c") },
      { label: "Policy after (hash)", value: H("d") },
      { label: "Drafted", value: "3 October 2026, 12:00 UTC" },
      { label: "Sign before", value: "3 October 2026, 12:15 UTC" },
      { label: "Approver", value: "k_01J9Q7AAAAAAAAAAAAAAAAAAAA" },
      { label: "Install", value: "acme-prod" },
      { label: "Account", value: "123456789012" },
      { label: "Record format", value: "wardensec.authority.v2" },
      { label: "Record kind", value: "suppress" },
      { label: "Install generation", value: "1" },
      { label: "Authority epoch", value: "1" },
      { label: "Epoch root (hash)", value: "None" },
      { label: "Record nonce", value: "AAAAAAAAAAAAAAAAAAAAAA" },
      { label: "Follows record", value: "41" },
      { label: "Previous record (hash)", value: H("a") },
    ]);
  });

  // The launch release has no Witness, so the line (still `witness_line`) says what the launch release does.
  it("says the class in words, the approvals, the wait, the reach and the ledger line", () => {
    const w = ok(SUPPRESS);
    expect(w.class_words).toBe("This quiets one finding and nothing else.");
    expect(w.quorum_line).toBe("Approvals needed: 1, yours.");
    expect(w.lock_line).toBe("It takes effect as soon as it has its approvals.");
    expect(w.blast_line).toBe("At most one finding is quieted.");
    expect(w.license_line).toBeNull();
    expect(w.witness_line).toBe(
      "Every approver can read what you sign in the console's Ledger, under these same check words. If it ever shows something else, freeze this key.",
    );
    expect(w.witness_line).not.toMatch(/Watchdog|mail/);
  });

  // A class pass quiets only the findings it names; a basis cut at its list limit counts the rest, which stay loud.
  it("says a class pass cut at its list limit quiets what it names, and how many it matches stay loud", () => {
    const c = CASES.find((x) => x.name === "accept_class with a basis cut at its list limit");
    expect(ok(c?.text ?? "", c?.facts).blast_line).toBe(
      "Quiets the 100 findings it names; the other 2 it matches today stay loud until an approver lets each one through.",
    );
    const whole = CASES.find((x) => x.name === "accept_class");
    expect(ok(whole?.text ?? "", whole?.facts).blast_line).toBe(
      "Quiets 3 findings today; may quiet at most 8 in any run.",
    );
  });

  it("says a pass.extend lets one finding through the pass it names, not a count of its own", () => {
    const c = CASES.find((x) => x.kind === "pass.extend");
    expect(ok(c?.text ?? "", c?.facts).blast_line).toBe(
      "Lets this one finding through the pass at record 44, while it is no louder than it is now.",
    );
  });

  it("puts the ceiling on the warrant in words: quiets today, and the most in any run", () => {
    const c = CASES.find((x) => x.kind === "policy.change");
    const w = ok(c?.text ?? "", c?.facts);
    expect(w.blast_line).toBe("Quiets 3 findings today; may quiet at most 8 in any run.");
    expect(w.lock_line).toBe(
      "It takes effect as soon as it has its approvals; past today's unlocked count it waits longer.",
    );
    expect(w.quorum_line).toBe("Approvals needed: 2, yours and 1 other approver's.");
    // The value in the setting's words, not its JSON.
    expect(w.rows).toContainEqual({ label: "Value", value: "High and above" });
    expect(w.rows).toContainEqual({ label: "Findings it quiets", value: "f-1, f-2, f-3" });
  });

  it("never states a plain floor wait as exact on a policy.change warrant, while keeping accepted facts unchanged", () => {
    const c = CASES.find((x) => x.kind === "policy.change");
    if (c === undefined) throw new Error("missing policy.change");
    // Solo quiet can be shortened (first week or signed solo lock) or lengthened (floors, notice, away).
    const soloQuiet = ok(c.text, { ...c.facts, keepers: 1, quorum: 1, solo: true });
    expect(soloQuiet.lock_line).toBe(
      "Its standard wait is 1 hour after the last approval, a waiting period because you are the only approver; the first week, this install's own approvals, notice or away mode may make it shorter or longer. Every approver is told first, and any approver may cancel it in that time.",
    );
    // Solo access/root cannot be shortened below the floor, only lengthened.
    const parsed = JSON.parse(c.text) as Record<string, unknown>;
    const accessBody = canon({
      ...parsed,
      effect: { ...(parsed.effect as Record<string, unknown>), class: "access" },
    });
    const soloAccess = ok(accessBody, {
      ...c.facts,
      class: "access",
      lock_row: "access",
      keepers: 1,
      quorum: 1,
      solo: true,
    });
    expect(soloAccess.lock_line).toBe(
      "It waits at least 1 hour after the last approval, a waiting period because you are the only approver; this install's own approvals, notice or away mode may make it longer. Every approver is told first, and any approver may cancel it in that time.",
    );
    // Ending away mode early is never held by away mode, so its warrant drops "or away mode".
    const awayEndBody = canon({
      ...parsed,
      change: { key: "assurance.away_until", op: "set", value: null },
      effect: { ...(parsed.effect as Record<string, unknown>), class: "root" },
    });
    const soloAwayEnd = ok(awayEndBody, {
      ...c.facts,
      class: "root",
      lock_row: "assurance.away_end",
      keepers: 1,
      quorum: 1,
      solo: true,
    });
    expect(soloAwayEnd.lock_line).toBe(
      "It waits at least 12 hours after the last approval, a waiting period because you are the only approver; this install's own approvals or notice may make it longer. Every approver is told first, and any approver may cancel it in that time.",
    );
    expect(soloAwayEnd.lock_line).not.toContain("away mode");
    // Loud is unlocked unless today's unlocked count is reached; restraint is always at once.
    const loudBody = canon({
      ...parsed,
      effect: { ...(parsed.effect as Record<string, unknown>), class: "loud" },
    });
    expect(
      ok(loudBody, { ...c.facts, class: "loud", lock_row: "none", keepers: 1, quorum: 1, solo: false }).lock_line,
    ).toBe("It takes effect as soon as it has its approvals; past today's unlocked count it waits longer.");
    const restraintBody = canon({
      ...parsed,
      link: { anchor: (parsed.link as { prev: Json }).prev },
      effect: { ...(parsed.effect as Record<string, unknown>), class: "restraint" },
    });
    expect(
      ok(restraintBody, { ...c.facts, class: "restraint", lock_row: "none", keepers: 1, quorum: 1, solo: false })
        .lock_line,
    ).toBe("It takes effect at once.");
    // Accepted/refused WarrantFacts values are unchanged: lock_s on policy.change is still refused.
    expect(describeWarrant(c.text, { ...c.facts, lock_s: 3600 })).toEqual({ ok: false, reason: "bad_facts" });
    expect(describeWarrant(c.text, { ...c.facts, solo: true })).toEqual({ ok: false, reason: "bad_facts" });
  });

  it("shows an observe or export row's own signer words, with the forwarding sentence when it adds a reader", () => {
    const fwd = "Collectors and scrapers commonly forward what they receive to services outside your environment.";
    const emf = CASES.find((x) => x.name === "policy.change observe.emf detailed");
    const w = ok(emf?.text ?? "", emf?.facts);
    expect(w.blast_line).toContain("reveal investigation and detection activity");
    expect(w.blast_line?.endsWith(fwd)).toBe(true);
    const hub = CASES.find((x) => x.name === "policy.change export.targets securityhub");
    const h = ok(hub?.text ?? "", hub?.facts);
    expect(h.blast_line).toContain("Security Hub administrator account sees the findings");
    expect(h.blast_line?.endsWith(fwd)).toBe(true);
    // A row without words of its own keeps the line it had.
    const digest = CASES.find((x) => x.kind === "policy.change");
    expect(ok(digest?.text ?? "", digest?.facts).blast_line).toBe(
      "Quiets 3 findings today; may quiet at most 8 in any run.",
    );
  });

  it("names the signer's key class, and says nothing when the console does not know it", () => {
    expect(ok(SUPPRESS, facts("quiet.narrow", { signer_key_class: "synced" })).key_class_line).toBe(
      "You sign with: Synced passkey (password manager or keychain).",
    );
    expect(ok(SUPPRESS, facts("quiet.narrow", { signer_key_class: "device_bound" })).key_class_line).toBe(
      "You sign with: Passkey on one device (as the key reports).",
    );
    expect(ok(SUPPRESS, facts("quiet.narrow", { signer_key_class: "attested_hardware" })).key_class_line).toBe(
      "You sign with: Hardware key, verified.",
    );
    expect(ok(SUPPRESS, facts("quiet.narrow", { signer_key_class: null })).key_class_line).toBeNull();
  });

  it("shows a solo waiting period, and a confirm from one approver to two waits 1 hour", () => {
    const c = CASES.find((x) => x.kind === "keeper.confirm");
    const w = ok(c?.text ?? "", c?.facts);
    expect(w.lock_line).toBe(
      "It waits 1 hour after the last approval, a waiting period because you are the only approver. Every approver is told first, and any approver may cancel it in that time.",
    );
    expect(FLOORS.locks["keeper.confirm.census_raise"].solo_lock_s).toBe(3_600);
  });

  it("hides the undo window of a stand-down while there is one approver", () => {
    const c = CASES.find((x) => x.kind === "defend.pause");
    expect(ok(c?.text ?? "", facts("standdown", { keepers: 2 })).class_words).toBe(
      "This lowers Warden's own defense at once. Another approver may undo it within 24 hours.",
    );
    expect(ok(c?.text ?? "", facts("standdown", { keepers: 1, quorum: 1 })).class_words).toBe(
      "This lowers Warden's own defense at once.",
    );
    expect(FLOORS.timing.countermand_window_s).toBe(86_400);
    expect(FLOORS.timing.freeze_lapse_s).toBe(259_200);
  });

  it("says when the license blocks", () => {
    const c = CASES.find((x) => x.kind === "license.install");
    expect(ok(c?.text ?? "", c?.facts).license_line).toBe(
      "Your license does not cover this. It will not take effect until a license that does is installed.",
    );
  });

  it("renders the record a body refers to under its own heading, one level deep", () => {
    const c = CASES.find((x) => x.kind === "approve");
    const w = ok(c?.text ?? "", c?.facts);
    expect(w.approving?.heading).toBe("You are approving");
    expect(w.approving?.sentence).toBe("Suppress one finding of rule V-014b for up to 30 days, until 2 November 2026.");
    expect(w.approving?.rows).toContainEqual({ label: "Rule", value: "V-014b" });
    // A confirm shows the accept, whose own invite is named by number only.
    const confirm = CASES.find((x) => x.kind === "keeper.confirm");
    const cw = ok(confirm?.text ?? "", confirm?.facts);
    expect(cw.approving?.heading).toBe("The passkeys being confirmed");
    expect(cw.approving?.approving).toBeNull();
    expect(cw.approving?.rows).toContainEqual({ label: "Invitation record", value: "42" });
  });

  it("states the digest switches, waits, daily caps and every declared pool field", () => {
    expect(settingValueText("digest.quiet_posts", true)).toBe("On");
    expect(settingValueText("digest.dashboard", false)).toBe("Off");
    expect(settingValueText("assurance.solo_locks", { "root.long": 172800 })).toBe(
      "The biggest changes to how it is controlled: 2 days",
    );
    expect(settingValueText("assurance.unlocked_caps", { defend_act: 3 })).toBe("Defend steps: 3 a day");
    const words = settingValueText("cognito.pools", {
      "us-east-1_pool1": { self_signup: true, auth_flows: ["ALLOW_USER_SRP_AUTH"], tier_min: "PLUS" },
    });
    for (const part of [
      "us-east-1_pool1",
      "Self sign-up allowed: Yes",
      "Sign-in flows: ALLOW_USER_SRP_AUTH",
      "Lowest tier: PLUS",
    ])
      expect(words).toContain(part);
  });

  it("formats durations as people say them", () => {
    expect(durationWords(3600)).toBe("1 hour");
    expect(durationWords(43_200)).toBe("12 hours");
    expect(durationWords(86_400)).toBe("24 hours");
    expect(durationWords(259_200)).toBe("72 hours");
    expect(durationWords(604_800)).toBe("7 days");
    expect(durationWords(1800)).toBe("30 minutes");
  });

  it("names every fold rule in plain words on the warrant, from the one words module", () => {
    const adopt = WARRANT_DATA.kinds["release.adopt"];
    const genesis = WARRANT_DATA.kinds.genesis;
    const spec = (k: typeof adopt, path: string) => k?.fields.find((f) => f.path === path);
    expect(spec(adopt, "fold_rules[]")?.notes?.by).toEqual(FOLD_RULE_WORDS);
    expect(spec(genesis, "install.release.fold_rules[]")?.notes?.by).toEqual(FOLD_RULE_WORDS);
    expect(Object.keys(FOLD_RULE_WORDS).sort()).toEqual(FOLD_RULES);
    const sentence = adopt?.sentence;
    expect(typeof sentence === "object" && sentence !== null && sentence.cases.restraint).toBe(FOLD_RULES_FORECLOSE);
    expect(typeof sentence === "object" && sentence !== null && sentence.cases.root).toBe(
      "Adopt Warden release {version}.",
    );
  });

  it("has words for every class and key class, and lock rows straight from floors.json", () => {
    for (const row of Object.keys(FLOORS.locks)) {
      const l = FLOORS.locks[row as keyof typeof FLOORS.locks];
      expect(WARRANT_DATA.locks[row]).toEqual([l.lock_s, l.solo_lock_s]);
    }
    expect(JSON.parse(JSON.stringify(WARRANT_DATA))).toEqual(WARRANT_DATA);
  });
});

describe("describeWarrant: the class is the console's word", () => {
  const named = (name: string) => {
    const c = CASES.find((x) => x.name === name);
    if (c === undefined) throw new Error(`no case ${name}`);
    return c;
  };

  it("refuses a class the signed link is not for", () => {
    expect(refused(named("policy.change").text, facts("restraint"))).toBe("bad_facts");
    expect(refused(named("defend.order_end").text, facts("loud"))).toBe("bad_facts");
    for (const c of CASES) {
      const link = (JSON.parse(c.text) as { link: Record<string, unknown> | null }).link;
      const drawn = link === null ? "none" : "anchor" in link ? "anchor" : "prev";
      for (const cls of KIND_CLASSES[c.kind]) {
        if (linkKindFor(c.kind, cls) !== drawn)
          expect(refused(c.text, { ...c.facts, class: cls }), c.name).toBe("bad_facts");
      }
    }
  });

  it("holds an approval to the class its signed record settles", () => {
    const c = named("approve");
    expect(ok(c.text, c.facts).class_signed).toBe(true);
    expect(refused(c.text, facts("root", { quorum: 2, lock_row: "root" }))).toBe("bad_facts");
  });

  it("never lets an install change be weaker than its strongest signed effect", () => {
    const text = named("install.params").text;
    const root = facts("root", { quorum: 2, lock_row: "root" });
    expect(ok(text, root).class_signed).toBe(true);
    expect(refused(text, facts("quiet", { lock_row: "quiet" }))).toBe("bad_facts");
    const body = JSON.parse(text) as { changes: Record<string, Json>[] };
    const louder = canon({ ...body, changes: body.changes.map((x) => ({ ...x, effect: "louder" })) } as Json);
    expect(ok(louder, facts("loud")).class_signed).toBe(false);
    expect(ok(louder, root).class_signed).toBe(false);
  });

  it("says a class no signed word settles only as the console's", () => {
    for (const c of CASES) {
      const w = ok(c.text, c.facts);
      if (KIND_CLASSES[c.kind].length === 1) expect(w.class_signed, c.name).toBe(true);
    }
    const w = ok(named("witness.channels loud").text, facts("loud"));
    expect(w.class_signed).toBe(false);
    expect(w.sentence).toBe("Set where the Watchdog sends alarms, notices and reports.");
  });

  it("says what a review and an end of a standing order do, not what their class does", () => {
    const review = named("defend.order_review");
    expect(ok(review.text, review.facts).class_words).toBe("This lets a signed order act without asking.");
    const end = named("defend.order_end");
    expect(ok(end.text, end.facts).class_words).toContain("This stops a signed order from acting");
  });
});

it("holds the managed templates a signature page shows equal to the shipped registry", () => {
  const shipped = JSON.parse(readFileSync(new URL("../../standing/registry.gen.json", import.meta.url), "utf8")) as {
    templates: {
      sha256: string;
      template: { id: string; version: number; sentence: string; bind: { targets: { action: string }[] } };
    }[];
  };
  expect(MANAGED_TEMPLATES).toEqual(
    shipped.templates.map(({ sha256, template: t }) => ({
      id: t.id,
      version: t.version,
      sha256,
      sentence: t.sentence,
      actions: [...new Set(t.bind.targets.map((b) => b.action))],
    })),
  );
});

describe("describeWarrant: refusals", () => {
  const parsed = JSON.parse(SUPPRESS) as Record<string, unknown>;

  it("refuses a body that is not canonical", () => {
    expect(refused(` ${SUPPRESS}`)).toBe("not_canonical");
    expect(refused(JSON.stringify({ ...parsed, ctx: "wardensec.authority.v2" }, null, 1))).toBe("not_canonical");
  });

  it("refuses a field it cannot show, at the top or nested", () => {
    expect(refused(canon({ ...parsed, extra: 1 }))).toBe("unknown_field");
    expect(refused(canon({ ...parsed, target: { ...(parsed.target as object), extra: "x" } }))).toBe("unknown_field");
    expect(refused(canon({ ...parsed, effect: { ...(parsed.effect as object), quiets: [{ a: 1 }] } }))).toBe(
      "bad_field",
    );
  });

  it("refuses a missing field and a field out of shape", () => {
    const { reason: _r, ...noReason } = parsed;
    expect(refused(canon(noReason))).toBe("missing_field");
    expect(refused(canon({ ...parsed, expires: "2026-11-31T12:00:00Z" }))).toBe("bad_field");
    expect(refused(canon({ ...parsed, target: { ...(parsed.target as object), max_severity: "severe" } }))).toBe(
      "bad_field",
    );
    expect(refused(canon({ ...parsed, expires: "2026-10-03T11:00:00Z" }))).toBe("bad_field");
  });

  it("refuses hidden characters in any text it would show", () => {
    expect(refused(canon({ ...parsed, reason: "ok‮evil" }))).toBe("hidden_character");
    expect(refused(canon({ ...parsed, reason: "zero​width" }))).toBe("hidden_character");
    expect(refused(canon({ ...parsed, note: "a⁦b" }))).toBe("bad_body");
  });

  it("refuses a header out of shape and a body of another domain", () => {
    expect(refused(canon({ ...parsed, actor: "alice" }))).toBe("bad_body");
    expect(refused(canon({ ...parsed, ctx: "wardensec.decision.v1" }))).toBe("bad_body");
  });

  it("refuses facts that do not fit the kind", () => {
    expect(refused(SUPPRESS, facts("root"))).toBe("bad_facts");
    expect(refused(SUPPRESS, facts("quiet"))).toBe("bad_facts"); // the signed effect says quiet.narrow
    expect(refused(SUPPRESS, facts("quiet.narrow", { lock_row: "root" }))).toBe("bad_facts");
    expect(refused(SUPPRESS, facts("quiet.narrow", { quorum: 3, keepers: 2 }))).toBe("bad_facts");
    expect(refused(SUPPRESS, facts("quiet.narrow", { solo: true, keepers: 2 }))).toBe("bad_facts");
    expect(refused(SUPPRESS, facts("quiet.narrow", { install_sha256: "x" }))).toBe("bad_facts");
    expect(refused(SUPPRESS, { ...facts("quiet.narrow"), signer_key_class: "yubikey" as never })).toBe("bad_facts");
  });

  it("refuses a referenced body whose hash is not the one named", () => {
    const c = CASES.find((x) => x.kind === "approve");
    const p = JSON.parse(c?.text ?? "") as Record<string, unknown>;
    expect(refused(canon({ ...p, ref: { seq: 45, body_sha256: H("0") } }), c?.facts)).toBe("ref_mismatch");
    expect(refused(canon({ ...p, ref_body_c14n: "{}", ref: { seq: 45, body_sha256: sha("{}") } }), c?.facts)).toBe(
      "bad_ref_body",
    );
  });

  it("never throws, whatever the input", () => {
    for (const t of ["", "null", "[]", "{}", "1", '"x"', SUPPRESS.slice(0, 40)]) {
      expect(describeWarrant(t, facts("quiet.narrow")).ok).toBe(false);
    }
    expect(describeWarrant(SUPPRESS, null as never).ok).toBe(false);
  });
});

describe("describeWarrant: extended warrant kinds", () => {
  it("shows first signature's every field, with an empty people list said in words and a null license as none", () => {
    const g = CASES.find((c) => c.kind === "genesis");
    const w = ok(g?.text ?? "", g?.facts);
    expect(w.class_words).toBe("This sets up who approves changes for this install.");
    expect(w.quorum_line).toBe("Approvals needed: none. This is your first signature.");
    expect(w.rows).toContainEqual({ label: "People who may read", value: "None" });
    expect(w.rows).toContainEqual({ label: "License", value: "None" });
    expect(w.rows).toContainEqual({ label: "Signing origin", value: "https://sign.acme.example" });
    expect(w.rows).toContainEqual({ label: "Passkey 1: algorithm", value: "ES256 (P-256)" });
    // The install facts readGenesis reads (release sequence, settings, accepted gaps) are shown; `notify` is gone from
    // the kernel's genesis, so it is not a row.
    expect(w.rows).toContainEqual({ label: "Release sequence", value: "1" });
    expect(w.rows).toContainEqual({ label: "Setting 1: name", value: "AlertEmail" });
    expect(w.rows.some((r) => r.label.startsWith("Notify"))).toBe(false);
    expect(readGenesis(g?.text ?? "").ok).toBe(true);
    expect(w.rows).toContainEqual({ label: "Hold every notice for review", value: "No" });
    expect(w.rows).toContainEqual({ label: "Co-founder invited", value: "Bo Cofounder" });
    expect(w.rows.some((r) => r.label === "Follows record")).toBe(false);
  });

  it("renders a first signature pre-body, whose claims sit inside approver, for enrolment", () => {
    const pre = JSON.parse(GENESIS) as { keeper: Record<string, unknown> };
    const { credentials: _c, ...keeper } = pre.keeper;
    const text = canon({ ...pre, keeper });
    const w = ok(text, facts("special"), { enrolling: true });
    expect(w.sentence).toBe("Set up who approves changes, with the passkeys you make now.");
    expect(w.enrol_challenge).toBe(enrolChallenge(JSON.parse(GENESIS)));
    expect(refused(GENESIS, facts("special"), { enrolling: true })).toBe("not_enrolling");
  });

  it("shows a JSON part of a Defend kind as its canonical text, hidden characters refused", () => {
    const c = CASES.find((x) => x.kind === "defend.settings");
    const w = ok(c?.text ?? "", c?.facts);
    expect(w.rows).toContainEqual({ label: "Limits", value: '{"acts_per_day":12}' });
    const p = JSON.parse(c?.text ?? "") as Record<string, unknown>;
    expect(refused(canon({ ...p, limits: { "a\u202e": 1 } }), c?.facts)).toBe("hidden_character");
    expect(refused(canon({ ...p, nonsense: 1 }), c?.facts)).toBe("unknown_field");
  });

  it("shows an empty scope list as none, and refuses a list that must not be empty when it is", () => {
    const c = CASES.find((x) => x.kind === "defend.order");
    const w = ok(c?.text ?? "", c?.facts);
    expect(w.rows).toContainEqual({ label: "Users it may freeze when they made them", value: "None" });
    expect(w.rows).toContainEqual({ label: "Accounts", value: "123456789012" });
    const p = JSON.parse(c?.text ?? "") as { scope: Record<string, unknown> };
    expect(refused(canon({ ...p, scope: { ...p.scope, accounts: [] } }), c?.facts)).toBe("bad_field");
  });
});

describe("describeWarrant: the derived enrolment pre-body", () => {
  const pre = bodyText("keeper.accept", {
    ref: { seq: 42, body_sha256: sha(INVITE) },
    ref_body_c14n: INVITE,
  });

  it("renders an enrolling body before its keys exist, and its challenge is enrolChallenge's", () => {
    const w = ok(pre, facts("special"), { enrolling: true });
    expect(w.sentence).toBe("Join as an approver with the passkeys you make now.");
    expect(w.enrol_challenge).toBe(enrolChallenge(JSON.parse(pre)));
    const full = bodyText("keeper.accept", { ...JSON.parse(pre), credentials: [CLAIM_1] });
    expect(enrolChallenge(JSON.parse(full))).toBe(w.enrol_challenge);
  });

  it("refuses a pre-body that already carries claims, and a kind that does not enrol", () => {
    const full = bodyText("keeper.accept", { ...JSON.parse(pre), credentials: [CLAIM_1] });
    expect(refused(full, facts("special"), { enrolling: true })).toBe("not_enrolling");
    expect(refused(SUPPRESS, facts("quiet.narrow"), { enrolling: true })).toBe("not_enrolling");
  });

  it("is plain data with no claim in the credential.add form either", () => {
    const add = bodyText("credential.add", {});
    const w = ok(add, facts("root", { lock_row: "credential.add" }), { enrolling: true });
    expect(w.sentence).toBe("Add a passkey to your approver.");
    expect(w.enrol_challenge).toBe(enrolChallenge(JSON.parse(add)));
    expect(KEEPER_B).toMatch(/^k_/);
    expect(CREATED).toMatch(/Z$/);
  });
});

// (the warrant words): a policy change names the setting by its Settings headline and says its value in the setting's
// own words, from the one table the console's Settings page reads. Only describe text changes: the body, its hash and
// both seals are what they were (the per-kind test above holds them on every kind).
describe("describeWarrant: a policy change in the setting's words", () => {
  const LLM = CASES.find((c) => c.name === "policy.change llm.enabled with the value before");

  it("gives every policy row a headline and a format the kernel and the signer know", () => {
    expect(Object.keys(SETTING_WORDS.headlines).sort()).toEqual([...POLICY_KEYS].sort());
    expect(Object.keys(SETTING_WORDS.formats).sort()).toEqual([...POLICY_KEYS].sort());
    for (const key of POLICY_KEYS) {
      expect(settingHeadline(key), key).not.toBe(key);
      const f = SETTING_WORDS.formats[key];
      expect(SETTING_FORMATS as readonly string[], key).toContain(f?.f);
      if (POLICY_KEY_TABLE[key]?.encoding === "permille") expect(f?.f, key).toBe("percent");
      const said = settingValueText(key, POLICY_DEFAULTS[key] ?? null, POLICY_DEFAULTS);
      expect(said.length, key).toBeGreaterThan(0);
      expect(said, key).not.toMatch(/^[[{"]|NaN|undefined|\[object/);
    }
    expect(WARRANT_DATA.setting_words).toBe(SETTING_WORDS);
  });

  it("says the headline and the value before and after, never the key or JSON", () => {
    const w = ok(LLM?.text ?? "", LLM?.facts);
    expect(w.sentence).toBe("Agents may read findings: On to Off.");
    expect(w.rows.slice(1, 4)).toEqual([
      { label: "Setting", value: "Agents may read findings" },
      { label: "Before", value: "On" },
      { label: "Change", value: "Set" },
    ]);
    expect(w.rows).toContainEqual({ label: "Value", value: "Off" });
    expect(JSON.stringify(w)).not.toContain("llm.enabled");
  });

  it("says only the value set when the console gives no value before", () => {
    const { before: _b, ...rest } = LLM?.facts ?? facts("restraint");
    const w = ok(LLM?.text ?? "", rest);
    expect(w.sentence).toBe("Agents may read findings: Off.");
    expect(w.rows.map((r) => r.label)).not.toContain("Before");
  });

  it("lists every item in the warrant, where Settings folds after six", () => {
    const accounts = Array.from({ length: 9 }, (_, i) => `11112222333${i}`);
    const v = { mode: "only", accounts };
    expect(settingValueText("scope.accounts", v)).toContain("and 3 more");
    expect(settingValueText("scope.accounts", v, {}, true)).toContain(accounts[8]);
  });

  it("refuses a value before that is not the one the body signed, or on another kind", () => {
    if (LLM === undefined) throw new Error("no case");
    expect(refused(LLM.text, { ...LLM.facts, before: false })).toBe("bad_facts");
    expect(refused(LLM.text, { ...LLM.facts, before: "true" })).toBe("bad_facts");
    expect(valueSha256(true)).toBe(sha("true"));
    expect(refused(SUPPRESS, { ...facts("quiet.narrow"), before: true })).toBe("bad_facts");
    const hidden = "a\u202eb";
    const body = bodyText("policy.change", {
      change: { key: "digest.timezone", op: "set", value: "Etc/UTC" },
      effect: { class: "loud", before_sha256: valueSha256(hidden), after_sha256: H("d") },
      reason: "x",
    });
    expect(refused(body, facts("loud", { before: hidden }))).toBe("hidden_character");
  });

  it("shows the value set for a key whose words name another key's value only where it has that value", () => {
    expect(settingValueText("scan.interval_seconds", 86_400, { "scan.anchor_utc": "06:00" })).toBe(
      "Every day at 06:00 UTC",
    );
    expect(settingValueText("scan.interval_seconds", 86_400)).toBe("Every day");
  });
});

// The setting words may fold a nested field into a count, an ARN into its name, or any
// value into "On", so two bodies could once give the same warrant. The Value row keeps the words and a "Value
// (exact)" row follows it with the signed value's canonical text: distinct signed values, distinct warrants.
describe("describeWarrant: a policy change's value is shown losslessly (fix v1-16th)", () => {
  const SAMPLES: Record<string, Json[]> = {
    ...GOOD,
    ...WHEN_AND_SPEND,
    ...PRICES,
    "cognito.pools": [
      { "us-east-1_abcdef": { self_signup: true, auth_flows: ["ALLOW_USER_SRP_AUTH"], tier_min: "PLUS" } },
    ],
    "assets.embers": [{ h: ["a".repeat(64)] }],
  };

  // Each value, and every value one field away from it: a leaf changed, a key dropped, an array emptied or grown.
  function variants(v: Json): Json[] {
    const out: Json[] = [v];
    if (typeof v === "string") out.push(`${v}z`);
    else if (typeof v === "number") out.push(v + 1);
    else if (typeof v === "boolean") out.push(!v);
    else if (Array.isArray(v)) {
      out.push([], [...v, ...v.slice(0, 1)]);
      v.forEach((x, i) => {
        for (const y of variants(x).slice(1)) out.push(v.map((z, j) => (j === i ? y : z)));
      });
    } else if (v !== null && typeof v === "object") {
      const o = v as Readonly<Record<string, Json>>;
      for (const k of Object.keys(o)) {
        const { [k]: _gone, ...rest } = o;
        out.push(rest);
        for (const y of variants(o[k] as Json).slice(1)) out.push({ ...o, [k]: y });
      }
    }
    return out;
  }

  function change(key: string, op: string, value: Json, subject?: string): string {
    return bodyText("policy.change", {
      change: subject === undefined ? { key, op, value } : { key, op, subject, value },
      effect: { class: "restraint", before_sha256: H("a"), after_sha256: H("b") },
      reason: "r",
    });
  }

  it("gives distinct warrants for distinct values of every policy row, over its samples and their mutations", () => {
    let shown = 0;
    for (const key of POLICY_KEYS) {
      const scalar = WARRANT_DATA.scalar_policy[key];
      const subject = scalar?.subjects?.find((value) => typeof value === "string");
      const samples = (SAMPLES[key] ?? [POLICY_DEFAULTS[key] ?? null]).flatMap(variants);
      if (scalar?.check.kind === "int") {
        const { min, max } = scalar.check;
        for (let value = min; value <= max && value < min + 96; value++) samples.push(value);
        samples.push(max, max + 1);
      }
      const unique = new Map(samples.map((value) => [canon(value), value]));
      for (const op of ["set", "add", "remove"]) {
        const seen = new Map<string, string>();
        for (const v of unique.values()) {
          const r = describeWarrant(change(key, op, v, subject), facts("restraint"));
          if (!r.ok) continue;
          shown += 1;
          const exact = canon(v);
          expect(r.warrant.rows, key).toContainEqual({ label: "Value (exact)", value: exact });
          const rows = JSON.stringify(r.warrant.rows);
          const prior = seen.get(rows);
          expect(prior === undefined || prior === exact, `${key} ${op}: ${prior} and ${exact}`).toBe(true);
          seen.set(rows, exact);
        }
      }
    }
    expect(shown).toBeGreaterThan(1000);
  });

  it("tells apart the reviewer's colliding pairs", () => {
    const rowsOf = (t: string): string => {
      const r = describeWarrant(t, facts("restraint"));
      if (!r.ok) throw new Error(r.reason);
      return JSON.stringify(r.warrant.rows);
    };
    const pool = (self_signup: boolean): Json => ({
      self_signup,
      auth_flows: ["ALLOW_USER_SRP_AUTH"],
      tier_min: "PLUS",
    });
    const pairs: [string, string][] = [
      [
        change("cognito.pools", "set", pool(true), "us-east-1_abcdef"),
        change("cognito.pools", "set", pool(false), "us-east-1_abcdef"),
      ],
      [
        change("assets.classes", "add", { match: { arn_pattern: "arn:aws:s3:::*" }, class: "signing_key" }),
        change("assets.classes", "add", { match: { tag: "tier=prod" }, class: "signing_key" }),
      ],
      [
        change("export.targets", "add", {
          ...(GOOD["export.targets"]?.[0] as Record<string, Json>),
          text_mode: "escaped",
        }),
        change("export.targets", "add", GOOD["export.targets"]?.[0] ?? null),
      ],
      [
        change("scope.clusters", "set", {
          mode: "only",
          clusters: ["arn:aws:eks:us-east-1:111111111111:cluster/home"],
        }),
        change("scope.clusters", "set", {
          mode: "only",
          clusters: ["arn:aws:eks:eu-west-1:222222222222:cluster/home"],
        }),
      ],
      [
        change("observe.otlp", "set", { signals: ["metrics"], endpoint_sha256: "a".repeat(64) }),
        change("observe.otlp", "set", { signals: ["metrics"], endpoint_sha256: "b".repeat(64) }),
      ],
      [
        change("assets.embers", "set", {
          salt: H("f"),
          count: 1,
          embers: [{ kind: "access_key", h: H("a"), type_label: "IAM access key" }],
        }),
        change("assets.embers", "set", {
          salt: H("f"),
          count: 1,
          embers: [{ kind: "access_key", h: H("b"), type_label: "IAM access key" }],
        }),
      ],
    ];
    for (const [a, b] of pairs) expect(rowsOf(a)).not.toBe(rowsOf(b));
  });
});

// Install › Parameters: an install.params warrant shows each change's clear value before, proven against its
// before_sha256, and OwnerEmail's says the old address is mailed; a value before that is not the signed one is refused.
describe("install.params values before", () => {
  const owner = () => {
    const c = CASES.find((x) => x.name === "install.params OwnerEmail with the value before");
    if (c === undefined) throw new Error("no case");
    return c;
  };

  it("shows the value before and after, the effect, and the old address's mail", () => {
    const c = owner();
    const w = ok(c.text, c.facts);
    const rows = Object.fromEntries(w.rows.map((r) => [r.label, r.value]));
    expect(rows["Setting 1: value before"]).toBe("old@example.test");
    expect(rows["Setting 1: value after"]).toBe("new@example.test");
    expect(rows["Setting 1: effect"]).toBe("Widens what can change Warden");
    // The subject changed: the move waits a day alone, and the note says so.
    expect(rows["Setting 1: who is told"]).toBe("The old address is mailed about this change while it waits.");
  });

  it("says Not shown for a value before it does not know, and refuses one that is not the signed one", () => {
    const c = owner();
    const unknown = ok(c.text, { ...c.facts, before: [null] });
    expect(unknown.rows.find((r) => r.label === "Setting 1: value before")?.value).toBe("Not shown");
    for (const before of [["other@example.test"], [], ["old@example.test", null], "old@example.test", [7]] as Json[]) {
      const r = describeWarrant(c.text, { ...c.facts, before });
      expect(r.ok ? null : r.reason, JSON.stringify(before)).toBe("bad_facts");
    }
    // Without the facts' values before, the warrant shows the hashes only.
    const bare = ok(c.text, { ...c.facts, before: undefined });
    expect(bare.rows.some((r) => r.label === "Setting 1: value before")).toBe(false);
  });
});

// An install setting left empty ("shown" is "" and its hash is the hash of nothing) is a value the genesis reader
// admits, so the first signature has to be able to show it.
describe("describeWarrant: the first signature's install settings", () => {
  const EMPTY_HASH = sha("");
  type Param = { stack: string; name: string; value_sha256: string; shown: string };
  const param = (i: number, shown: string, hash = sha(shown)): Param => ({
    stack: `s${i % 7}`,
    name: `P${i}`,
    value_sha256: hash,
    shown,
  });

  // The finished genesis (what readGenesis reads) and the pre-body the signer's enrolment page renders from it.
  function bodies(params: readonly Param[]): { full: string; pre: string } {
    const g = JSON.parse(GENESIS) as { install: Record<string, Json>; keeper: Record<string, Json> };
    const full = canon({ ...g, install: { ...g.install, params } as Json });
    const { credentials: _c, ...keeper } = g.keeper;
    const pre = canon({ ...g, install: { ...g.install, params } as Json, keeper });
    return { full, pre };
  }
  const describePre = (params: readonly Param[]) =>
    describeWarrant(bodies(params).pre, facts("special"), { enrolling: true });
  const valueRows = (w: Warrant) => w.rows.filter((r) => /^Setting \d+: value$/.test(r.label)).map((r) => r.value);

  it("knows the hash of nothing", () => {
    expect(EMPTY_HASH).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });

  it("shows an empty setting as Empty, with its hash row beside it", () => {
    const r = describePre([param(1, ""), param(2, "a@acme.example")]);
    if (!r.ok) throw new Error(`refused: ${r.reason} ${r.path}`);
    expect(valueRows(r.warrant)).toEqual(["Empty", "a@acme.example"]);
    expect(r.warrant.rows).toContainEqual({ label: "Setting 1: value (hash)", value: EMPTY_HASH });
  });

  it("shows an empty value whose hash is not the hash of nothing as Not shown, with its hash row beside it", () => {
    const hash = sha("a value the snapshot does not show");
    const r = describePre([param(1, "", hash), param(2, "")]);
    if (!r.ok) throw new Error(`refused: ${r.reason} ${r.path}`);
    expect(valueRows(r.warrant)).toEqual(["Not shown", "Empty"]);
    expect(r.warrant.rows).toContainEqual({ label: "Setting 1: value (hash)", value: hash });
  });

  it("shows a clear value only beside the hash it has: any other is Not shown, the hash row still there", () => {
    // The signature covers the hash; the warrant must not show a value it does not cover.
    const r = describePre([param(1, "alarms@corp", sha("attacker@x")), param(2, "ok@corp"), param(3, "x", EMPTY_HASH)]);
    if (!r.ok) throw new Error(`refused: ${r.reason} ${r.path}`);
    expect(valueRows(r.warrant)).toEqual(["Not shown", "ok@corp", "Not shown"]);
    expect(r.warrant.rows).toContainEqual({ label: "Setting 1: value (hash)", value: sha("attacker@x") });
    // A clear value with no hash beside it at all has nothing to be checked against.
    const { full: _f, pre } = bodies([param(1, "alarms@corp")]);
    const g = JSON.parse(pre) as { install: { params: Record<string, Json>[] } } & Record<string, Json>;
    const bare = canon({
      ...g,
      install: { ...g.install, params: [{ stack: "s1", name: "P1", shown: "alarms@corp" }] },
    });
    const w = describeWarrant(bare, facts("special"), { enrolling: true });
    if (!w.ok) throw new Error(`refused: ${w.reason} ${w.path}`);
    expect(valueRows(w.warrant)).toEqual(["Not shown"]);
  });

  it("does not widen text for any other field: a setting change's value after is still refused when empty", () => {
    const c = CASES.find((x) => x.name === "install.params OwnerEmail with the value before");
    const p = JSON.parse(c?.text ?? "") as { changes: Record<string, Json>[] } & Record<string, Json>;
    const r = describeWarrant(canon({ ...p, changes: [{ ...p.changes[0], shown: "" }] }), c?.facts as WarrantFacts);
    expect(r).toEqual({ ok: false, reason: "bad_field", path: "changes[].shown" });
  });

  it("names the field a refusal failed on, and never a value", () => {
    const bad = describePre([param(1, "line\u202eone")]);
    expect(bad).toEqual({ ok: false, reason: "hidden_character", path: "install.params[].shown" });
    const g = JSON.parse(GENESIS) as Record<string, Json>;
    const { credentials: _c, ...keeper } = g.keeper as Record<string, Json>;
    const extra = describeWarrant(canon({ ...g, keeper, surprise: 1 }), facts("special"), { enrolling: true });
    expect(extra).toEqual({ ok: false, reason: "unknown_field", path: "surprise" });
    const c = CASES.find((x) => x.name === "install.params OwnerEmail with the value before");
    const p = JSON.parse(c?.text ?? "") as Record<string, Json>;
    const { release_sha256: _r, ...noRelease } = p;
    expect(describeWarrant(canon(noRelease), c?.facts as WarrantFacts)).toEqual({
      ok: false,
      reason: "missing_field",
      path: "release_sha256",
    });
  });

  // Closure: whatever install.params list the genesis reader admits, the first signature can show.
  const LONG = `${"é".repeat(3000)}${"😀".repeat(1000)}`;
  const lists: readonly [string, readonly Param[]][] = [
    ["none", []],
    ["one empty", [param(0, "")]],
    ["all empty", Array.from({ length: 30 }, (_, i) => param(i, ""))],
    ["empty with a foreign hash", [param(0, "", H("9"))]],
    ["one char", [param(0, "x")]],
    ["200 code points", [param(0, "y".repeat(200))]],
    ["201 code points", [param(0, "y".repeat(201))]],
    ["the longest the reader admits", [param(0, "z".repeat(4096))]],
    ["the longest in code points beyond the BMP", [param(0, "😀".repeat(4096))]],
    [
      "a mix",
      Array.from({ length: 24 }, (_, i) => param(i, i % 3 === 0 ? "" : i % 3 === 1 ? "arn:aws:iam::1:role/r" : LONG)),
    ],
    ["MAX_PARAMS empty", Array.from({ length: MAX_PARAMS }, (_, i) => param(i, ""))],
    ["MAX_PARAMS mixed", Array.from({ length: MAX_PARAMS }, (_, i) => param(i, i % 2 === 0 ? "" : `v${i}`))],
    ["MAX_PARAMS longest", Array.from({ length: MAX_PARAMS }, (_, i) => param(i, "w".repeat(MAX_SHOWN)))],
  ];
  it.each(lists)("describes every list the reader admits: %s", (_name, params) => {
    const { full, pre } = bodies(params);
    const read = readGenesis(full);
    expect(read.ok, "the reader admits it").toBe(true);
    const r = describeWarrant(pre, facts("special"), { enrolling: true });
    if (!r.ok) throw new Error(`refused: ${r.reason} ${r.path}`);
    expect(r.warrant.enrol_challenge).toBe(enrolChallenge(JSON.parse(pre)));
    expect(valueRows(r.warrant)).toHaveLength(params.length);
  });

  it("agrees with the reader's own limits", () => {
    expect(MAX_PARAMS).toBe(200);
    expect(MAX_SHOWN).toBe(4096);
    expect(readGenesis(bodies([param(0, "z".repeat(MAX_SHOWN + 1))]).full).ok).toBe(false);
    expect(readGenesis(bodies(Array.from({ length: MAX_PARAMS + 1 }, (_, i) => param(i, ""))).full).ok).toBe(false);
  });
});

// A console-supplied removal projection may not show a start earlier than the computed instant plus the smallest
// lock the sheet's own lock data allows (the review's forged-projection probe).
describe("describeWarrant: the removal window is never earlier than its lock", () => {
  const NOW = Date.UTC(2026, 2, 1, 10);
  const HOUR = 3600_000;
  const stacks: RemovalStack[] = [["wardensec-preview-001", "us-east-1", "administrator", null]];
  const body = bodyText("install.decommission", {
    release_sha256: "a".repeat(64),
    reason: "retire",
    not_before: "2026-03-01T10:00:00Z",
    expires: "2026-03-15T10:00:00Z",
    stack_targets: stacks,
    stack_digest: removalStackDigest(stacks),
  } as never);
  const rfacts = (over: Record<string, unknown> = {}) =>
    facts("root", { lock_row: "install.decommission", keepers: 1, quorum: 1, solo: true, ...over } as never);
  const startOf = (r: ReturnType<typeof describeWarrant>) =>
    r.ok ? r.warrant.rows.find((row) => row.label === "Removal can start") : undefined;

  it("renders the actual root quorum and a zero pair lock in proposals and their countersignatures", () => {
    const approve = bodyText("approve", { ref: { seq: 41, body_sha256: sha(body) }, ref_body_c14n: body });
    const projection = { computed_ms: NOW, effective_ms: NOW, conditions: [] };
    const direct = rfacts({ keepers: 4, solo: false, quorum: 3, lock_s: 0, removal_projection: projection });
    const signing = { ...direct, lock_row: "root" as const };
    expect(ok(body, direct).quorum_line).toContain("3,");
    expect(startOf(describeWarrant(body, direct))?.value).toBe("2026-03-01T10:00:00Z");
    expect(ok(approve, signing).approving?.rows).toContainEqual({
      label: "Removal can start",
      value: "2026-03-01T10:00:00Z",
    });
    for (const [text, f] of [
      [body, direct],
      [approve, signing],
    ] as const) {
      for (const bad of [{ lock_s: -1 }, { quorum: 1 }, { quorum: 5 }, { lock_s: 1.5 }, { lock_s: 60 }]) {
        expect(refused(text, { ...f, ...bad })).toBe("bad_facts");
      }
    }
    const unrelated = CASES.find((c) => c.kind === "approve");
    if (!unrelated) throw new Error("missing countersignature");
    expect(refused(unrelated.text, { ...unrelated.facts, lock_s: 0 })).toBe("bad_facts");
  });

  it("refuses a solo projection effective before the computed instant", () => {
    const r = describeWarrant(
      body,
      rfacts({ removal_projection: { computed_ms: NOW, effective_ms: NOW - HOUR, conditions: [] } }),
    );
    expect(r).toMatchObject({ ok: false, reason: "bad_facts" });
    expect(startOf(r)).toBeUndefined();
  });

  it("shows a solo window an hour after the computed instant", () => {
    const r = describeWarrant(
      body,
      rfacts({ removal_projection: { computed_ms: NOW, effective_ms: NOW + HOUR, conditions: [] } }),
    );
    expect(startOf(r)?.value).toBe("2026-03-01T11:00:00Z");
  });

  it("refuses a window earlier than the lock the facts carry, whatever the conditions say", () => {
    const r = describeWarrant(
      body,
      rfacts({
        lock_s: 96 * 3600,
        removal_projection: { computed_ms: NOW, effective_ms: NOW + 72 * HOUR, conditions: [] },
      }),
    );
    expect(r).toMatchObject({ ok: false, reason: "bad_facts" });
  });

  it("shows a solo window at the solo lock and a pair window at the pair lock", () => {
    const solo = describeWarrant(
      body,
      rfacts({ removal_projection: { computed_ms: NOW, effective_ms: NOW + 72 * HOUR, conditions: [] } }),
    );
    expect(startOf(solo)?.value).toBe("2026-03-04T10:00:00Z");
    const pair = describeWarrant(
      body,
      facts("root", {
        lock_row: "install.decommission",
        keepers: 2,
        quorum: 2,
        solo: false,
        removal_projection: { computed_ms: NOW, effective_ms: NOW + 24 * HOUR, conditions: [] },
      } as never),
    );
    expect(startOf(pair)?.value).toBe("2026-03-02T10:00:00Z");
    const pairEarly = describeWarrant(
      body,
      facts("root", {
        lock_row: "install.decommission",
        keepers: 2,
        quorum: 2,
        solo: false,
        removal_projection: { computed_ms: NOW, effective_ms: NOW - HOUR, conditions: [] },
      } as never),
    );
    expect(pairEarly).toMatchObject({ ok: false, reason: "bad_facts" });
  });

  it("says the enforced start is the one that binds, on the sheet that shows a start", () => {
    const r = describeWarrant(
      body,
      rfacts({ removal_projection: { computed_ms: NOW, effective_ms: NOW + 72 * HOUR, conditions: [] } }),
    );
    if (!r.ok) throw new Error("expected a warrant");
    expect(startOf(r)?.value).toBe("2026-03-04T10:00:00Z");
    expect(r.warrant.sentence).toContain(
      "the start Warden enforces when it records the approvals is the one that binds",
    );
    expect(r.warrant.sentence).toContain("it can be later");
  });
});
