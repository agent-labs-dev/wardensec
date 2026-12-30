import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { AUTHORITY_KINDS, isAuthorityKind } from "../../authority/kernel/body.js";
import type { DecisionView, FoldState } from "../../authority/kernel/fold.js";
import { POLICY_DEFAULTS, POLICY_KEYS } from "../../authority/kernel/policykeys.js";
import { seal } from "../../authority/kernel/seal.js";
import type { HubVersion } from "../../authority/kernel/walk.js";
import { straySubject } from "../../authority/stray-subject.js";
import { viewerReadsFrom } from "../../authority/words/viewer-notice.js";
import { parseArgv } from "../../cli/args.js";
import { renderShow } from "../../cli/authority.js";
import { READ_LEDGER_PERMISSIONS, READ_LEDGER_WORDS } from "../../cli/words.js";
import { escHtml } from "../../render/escape.js";
import { selfCodeSpec } from "../../rules/selfcodes/index.js";
import { ALICE, consoleHarness, META, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { ROUTES } from "../routes/index.js";
import { SETTING_HEADLINES } from "../words/settings.js";
import { invite, K1, K3, Ledger, MIN, newKey, restraint, run, twoKeepers } from "./__fixtures__/authority.js";
import {
  kindLabel,
  LEDGER_ROUTES,
  ledgerBody,
  recordCheck,
  STRAY_TEXT_MAX,
  statusWords,
  whenInWords,
  whyBody,
  whyThisValue,
} from "./ledger.js";
import { waitingItem } from "./pending.js";

// the Ledger shows every record with kind, class in words, signers, seal and status, every refusal with its word, every
// stray with its key, version and when it was written; and every effective policy value says why it is that value. A
// stray's key is a writer's free text and never reaches the page raw.

const words = (sha: string) => seal(sha)?.words.join(" ") ?? "";

describe("the Ledger page", () => {
  it("leads with signed records and links separately to the verifier's Defend actions", () => {
    const t = twoKeepers();
    const body = ledgerBody(run(t.L), t.L.t, null, true, undefined, undefined, {
      kind: "absent",
      at: t.L.t,
      words: "Defend is not deployed.",
    });
    const records = body.indexOf("<h2>Records</h2>");
    const actions = body.indexOf('id="defend-record"');
    expect(records).toBeGreaterThanOrEqual(0);
    expect(actions).toBeGreaterThan(records);
    expect(body.slice(actions)).toContain('href="/defend">See Defend');
    expect(body.slice(actions)).toContain("kept by Warden's verifier apart from this signed record");
  });
  it("names every kind in action and result language", () => {
    for (const kind of AUTHORITY_KINDS) {
      expect(kindLabel(kind)).not.toMatch(/[._]/);
      expect(kindLabel(kind, true)).not.toMatch(/[._]/);
    }
    expect(kindLabel("witness.channels")).toBe("Alert destinations changed");
    expect(kindLabel("witness.channels", true)).toBe("Change alert destinations");
    expect(kindLabel("unknown.kind")).not.toContain("unknown.kind");
  });

  it("lists each record with kind, class in words, signers, seal and status", () => {
    const t = twoKeepers();
    const inv = invite(t.L, t.a, K3, "Cy");
    const s = run(t.L);
    const body = ledgerBody(s, t.L.t);
    expect(body).toContain("Invite an approver");
    expect(body).not.toContain("keeper.invite");
    expect(body).toContain("This changes who approves, with which passkeys, or what Warden trusts.");
    expect(body).toContain(words(inv.body_sha256));
    expect(body).toContain("Pending: 1 of 2 approvers");
    // the screen says "your first signature" and "check words" for genesis and its seal.
    expect(body).toMatch(
      /<tr><td data-label="Entry"><a href="\/ledger\/0">0<\/a><\/td><td data-label="What">Your first signature<\/td>/,
    );
    expect(body).not.toMatch(/Position|Strays/);
    // The signer by the display name genesis signed.
    expect(body).toContain("AB");
  });

  it("names who made the first signature in entry 0's Signers cell, from the keeper genesis founded", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const s = run(L);
    const founder = s.roster.keepers.find((k) => k.confirmed_seq === 0);
    expect(founder?.display).toBeTruthy();
    const row =
      /<tr><td data-label="Entry"><a href="\/ledger\/0">0<\/a><\/td>(.*?)<\/tr>/.exec(ledgerBody(s, L.t))?.[1] ?? "";
    const cells = [...row.matchAll(/<td data-label="[^"]+">(.*?)<\/td>/g)].map((m) => m[1]);
    expect(cells[2]).toBe(founder?.display);
    // Inverted: a roster with no keeper genesis founded leaves the cell empty rather than name someone else.
    const none = { ...s, roster: { ...s.roster, keepers: s.roster.keepers.map((k) => ({ ...k, confirmed_seq: 5 })) } };
    const empty =
      /<tr><td data-label="Entry"><a href="\/ledger\/0">0<\/a><\/td>(.*?)<\/tr>/.exec(ledgerBody(none, L.t))?.[1] ?? "";
    expect([...empty.matchAll(/<td data-label="[^"]+">(.*?)<\/td>/g)].map((m) => m[1])[2]).toBe("");
  });

  it("names the lock a waiting record took: the viewer's short hold, an approver's day", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const cam = "c".repeat(64);
    const viewer = L.put("people.set", K1, { email_hmac: cam, display: "Cam", role: "viewer" }, { key: a });
    const inv = invite(L, a, K3, "Cy");
    const s = run(L);
    const v = s.decisions.find((d) => d.body_sha256 === viewer.body_sha256);
    const i = s.decisions.find((d) => d.body_sha256 === inv.body_sha256);
    expect(v?.status).toBe("locked");
    expect(i?.status).toBe("locked");
    const body = ledgerBody(s, L.t);
    // The viewer line prints the time the viewer notice prints: rounded up, never before the record applies.
    const reads = viewerReadsFrom(v?.apply_at ?? 0);
    expect(reads).toBeGreaterThanOrEqual(v?.apply_at ?? 0);
    expect(reads % MIN).toBe(0);
    // The one cancel deadline is the end of the lock, the minute it falls in; the read-from time is said apart.
    const cancel = Math.floor((v?.effective_at ?? 0) / MIN) * MIN;
    expect(v?.effective_at).toBeLessThan(v?.apply_at ?? 0);
    expect(statusWords(v as DecisionView, L.t)).toBe(
      `Locked: any approver can cancel it before ${whenInWords(cancel)}, when the viewer hold of 15 minutes ends; it applies at ${whenInWords(reads)}`,
    );
    const odd = { ...(v as DecisionView), apply_at: Date.parse("2027-04-04T07:06:21Z") };
    expect(statusWords(odd, L.t)).toContain(`it applies at ${whenInWords(Date.parse("2027-04-04T07:07:00Z"))}`);
    // From the end of the lock a cancel is ignored, though the viewer cannot read yet.
    expect(statusWords(v as DecisionView, v?.effective_at ?? 0)).toBe(
      `Locked: it can no longer be canceled; it applies at ${whenInWords(reads)}`,
    );
    expect(statusWords(i as DecisionView, L.t)).toBe(
      `Locked until ${whenInWords(viewerReadsFrom(i?.apply_at ?? 0))} (a lock of 1 hour)`,
    );
    expect(body).toContain("(a lock of 1 hour)");
    const long = { ...(v as DecisionView), lock_s: 86_400 };
    expect(statusWords(long, L.t)).toBe(`Locked until ${whenInWords(reads)} (a lock of 1 day)`);
  });

  // Live: an adoption signed at 10:33:46 read "applies at 14 Dec 2026, 10:39 UTC" on Pending and "Locked until 14 Dec
  // 2026, 10:38 UTC" here. Both pages now name the same minute, rounded up, for every second the apply time falls on.
  it("names the same apply minute as Pending for a locked record, whatever its seconds", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const inv = invite(L, a, K3, "Cy");
    const s = run(L);
    const i = s.decisions.find((d) => d.body_sha256 === inv.body_sha256) as DecisionView;
    expect(i.status).toBe("locked");
    for (const second of ["00", "01", "46", "59"]) {
      const record = { ...i, apply_at: Date.parse(`2026-12-14T10:38:${second}Z`) };
      const minute = whenInWords(Date.parse(second === "00" ? "2026-12-14T10:38:00Z" : "2026-12-14T10:39:00Z"));
      const ledger = statusWords(record, L.t);
      const pending = waitingItem({ ...s, decisions: [record] }, record, L.t, null);
      expect(ledger, second).toContain(`Locked until ${minute} `);
      expect(pending, second).toContain(`it applies at ${minute}.`);
      const named = (text: string) => [...text.matchAll(/\d{1,2} \w{3} \d{4}, \d{2}:\d{2} UTC/g)].map(([m]) => m);
      expect(named(ledger), second).toEqual([minute]);
      expect(named(pending)[0], second).toBe(minute);
    }
  });

  it("names no end and no apply time for a sole approver's record whose notice is not sent", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const viewer = L.put("people.set", K1, { email_hmac: "c".repeat(64), display: "Cam", role: "viewer" }, { key: a });
    const v = run(L).decisions.find((d) => d.body_sha256 === viewer.body_sha256) as DecisionView;
    const words = statusWords({ ...v, notice_sent: false }, (v.effective_at as number) + MIN);
    expect(words).toContain("counts from the owner's notice");
    expect(words).not.toContain("applies at");
    expect(words).not.toContain("no longer");
  });

  it("names the cancel deadline as the minute the lock ends in, never the minute after", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const viewer = L.put("people.set", K1, { email_hmac: "c".repeat(64), display: "Cam", role: "viewer" }, { key: a });
    const v = run(L).decisions.find((d) => d.body_sha256 === viewer.body_sha256) as DecisionView;
    const off = {
      ...v,
      effective_at: Date.parse("2027-04-04T07:01:27Z"),
      apply_at: Date.parse("2027-04-04T07:06:27Z"),
    };
    const words = statusWords(off, Date.parse("2027-04-04T06:50:00Z"));
    expect(words).toContain(`cancel it before ${whenInWords(Date.parse("2027-04-04T07:01:00Z"))}`);
    expect(statusWords(off, Date.parse("2027-04-04T07:01:00Z"))).toContain("it can no longer be canceled");
  });

  it("names an applied viewer's end of cancel time and the time it applied, apart", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const viewer = L.put("people.set", K1, { email_hmac: "c".repeat(64), display: "Cam", role: "viewer" }, { key: a });
    const locked = run(L).decisions.find((d) => d.body_sha256 === viewer.body_sha256);
    const after = (locked?.apply_at ?? 0) - L.t + MIN;
    const v = run(L, after).decisions.find((d) => d.body_sha256 === viewer.body_sha256);
    expect(v?.status).toBe("applied");
    expect(statusWords(v as DecisionView, L.t + after)).toBe(
      `Effective since ${whenInWords(v?.effective_at)}, the end of its cancel time; it applied at ${whenInWords(viewerReadsFrom(locked?.apply_at ?? 0))}`,
    );
  });

  it("lists every stray with its key, version and time, escaped and fenced, never as a link", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const base = L.hub[0] as HubVersion;
    const hostile = `r/<script>alert(1)</script>"${"x".repeat(300)}`;
    L.hub.push({ ...base, key: hostile, version_id: `<img src=x onerror=alert(1)>`, lm: L.t + 30_000 });
    const s = run(L);
    expect(s.strays).toHaveLength(1);
    const body = ledgerBody(s, L.t);
    expect(body).not.toContain("<script>");
    expect(body).not.toContain("<img");
    expect(body).toContain("‹r/&lt;script&gt;alert(1)&lt;/script&gt;&quot;");
    expect(body).toContain("‹&lt;img src=x onerror=alert(1)&gt;›");
    expect(body).toContain("bad_key");
    // Cut to its bound, so a flood of long keys cannot make the page any size the writer likes.
    expect(body).not.toContain("x".repeat(STRAY_TEXT_MAX));
    expect(body).not.toMatch(/<a [^>]*r\/&lt;script/);
  });

  it("lists a refused record with the kernel's closed word", () => {
    const t = twoKeepers();
    const inv = invite(t.L, t.a, K3);
    t.L.put("approve", t.a.keeper, Ledger.ref(inv), { key: t.a, refused: true });
    const s = run(t.L);
    const body = ledgerBody(s, t.L.t);
    expect(s.refused.map((r) => r.reason)).toContain("self_approval");
    expect(body).toContain("self_approval");
  });

  it("says so when it could only read part of the ledger, and never says 'no record' over a degraded fold", () => {
    const t = twoKeepers();
    const s: FoldState = { ...run(t.L), degraded: "unread" as FoldState["degraded"] };
    expect(ledgerBody(s, t.L.t)).toContain("could not read the whole signed record");
  });
});

describe("why is it this value", () => {
  it("uses the Settings label for every policy value", () => {
    const t = twoKeepers();
    const state = run(t.L);
    for (const key of POLICY_KEYS) {
      const value = whyThisValue(state, key, t.L.t);
      if (value === null) throw new Error(`Missing policy value ${key}`);
      expect(whyBody(value)).toContain(`<h1>${escHtml(SETTING_HEADLINES[key] ?? key)}</h1>`);
    }
  });

  it("names the current scope and its default with raw values folded", () => {
    const body = whyBody({
      key: "scope.accounts",
      default_value: POLICY_DEFAULTS["scope.accounts"] ?? null,
      value: { mode: "only", accounts: ["123456789012"] },
      steps: [],
    });
    const [summary, details] = body.split('<details class="fold">');
    expect(summary).toContain("<h1>AWS accounts Warden watches</h1>");
    expect(summary).toContain("Only 123456789012");
    expect(summary).toContain("All accounts");
    expect(summary).not.toContain("{");
    expect(details).toContain("<summary>Details</summary>");
    expect(details).toContain("{");
  });

  it("names the default, then the record that changed it, and agrees with the fold's value", () => {
    const t = twoKeepers();
    const change = restraint(t.L, t.a, "assurance.critical_hold", 900, 1200);
    const s = run(t.L);
    const why = whyThisValue(s, "assurance.critical_hold", t.L.t);
    expect(why?.default_value).toBe(POLICY_DEFAULTS["assurance.critical_hold"]);
    expect(why?.value).toBe(s.policy["assurance.critical_hold"]);
    expect(why?.steps).toEqual([
      expect.objectContaining({ op: "set", value: 1200, by: change.body_sha256, seq: change.seq, outcome: "applies" }),
    ]);
    const body = whyBody(why as NonNullable<typeof why>);
    expect(body).toContain(words(change.body_sha256));
    expect(body).toContain(`position ${change.seq}`);
    expect(body).toContain(whenInWords(change.lm));
    expect(ledgerBody(s, t.L.t)).toContain('href="/ledger/value/assurance.critical_hold"');
    // The value is named by its setting's headline and said in words; the key sits muted beside it.
    const li =
      /<li><a href="\/ledger\/value\/assurance\.critical_hold">([^<]+)<\/a> <code class="muted">assurance\.critical_hold<\/code>: ([^<]+)<\/li>/.exec(
        ledgerBody(s, t.L.t),
      );
    expect(li?.[1]).not.toBe("assurance.critical_hold");
    expect(li?.[2]).not.toMatch(/^1200\b/);
  });

  it("says a key no change touched is its default", () => {
    const t = twoKeepers();
    const why = whyThisValue(run(t.L), "assurance.critical_hold", t.L.t);
    expect(why?.steps).toEqual([]);
    expect(whyBody(why as NonNullable<typeof why>)).toContain("No signed change touched this setting.");
  });

  it("marks a change whose expiry passed as expired, and the value falls back", () => {
    const t = twoKeepers();
    restraint(t.L, t.a, "assurance.critical_hold", 900, 1200);
    const s = run(t.L);
    const list = s.policy_changes["assurance.critical_hold"] ?? [];
    const first = list[0];
    if (first === undefined) throw new Error("no change");
    const expired: FoldState = {
      ...s,
      policy_changes: { ...s.policy_changes, "assurance.critical_hold": [{ ...first, expires_ms: t.L.t - 1000 }] },
    };
    const why = whyThisValue(expired, "assurance.critical_hold", t.L.t);
    expect(why?.steps[0]?.outcome).toBe("expired");
    expect(why?.value).toBe(POLICY_DEFAULTS["assurance.critical_hold"]);
  });

  it("is null for a key that is not a policy key, and the route serves every policy key", () => {
    const t = twoKeepers();
    expect(whyThisValue(run(t.L), "no.such_key", t.L.t)).toBeNull();
    const route = LEDGER_ROUTES.find((r) => r.template === "/ledger/value/:key");
    for (const key of POLICY_KEYS) expect(route?.pattern.test(`/ledger/value/${key}`), key).toBe(true);
    expect(route?.pattern.test("/ledger/value/../x")).toBe(false);
  });
});

describe("the Ledger routes", () => {
  it("say the ledger could not be read when the console has no reader, never an empty ledger", async () => {
    const h = await consoleHarness();
    const res = await h.get(VIEWER, "/ledger");
    expect(res.status).toBe(503);
    expect(res.body).toContain("could not read the signed record");
    expect(res.body).not.toContain("No record beyond first signature");
  });

  it("opens the stray finding with only its own fenced object and reason, or reports a missing read", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const base = L.hub[0] as HubVersion;
    L.hub.push({ ...base, key: "<b>foreign</b>" }, { ...base, key: "unrelated-object" });
    const state = run(L);
    const target = state.strays.find((s) => s.key === "<b>foreign</b>");
    if (!target) throw new Error("expected the stray");
    const f = {
      ...META,
      title: selfCodeSpec("AUTHORITY_STRAY").title,
      facts: { code: "AUTHORITY_STRAY", subject: straySubject(target) },
    };
    const h = await consoleHarness([f]);
    expect((await h.get(VIEWER, `/${f.finding_id}`)).body).toContain("could not identify");
    h.deps.authority = {
      fold: () => Promise.resolve(state),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    const res = await h.get(VIEWER, `/${f.finding_id}`);
    expect(res.status).toBe(200);
    expect(res.body).toContain("‹&lt;b&gt;foreign&lt;/b&gt;›");
    expect(res.body).toContain("The key is outside the allowed record names.");
    expect(res.body).not.toContain("unrelated-object");
  });

  it("lead a populated ledger with its signed Records, then Defend's own record, then the rest", async () => {
    const t = twoKeepers();
    restraint(t.L, t.a, "assurance.critical_hold", 900, 1200);
    const h = await consoleHarness();
    h.clock.now = new Date(t.L.t);
    h.deps.config.installedScanner = true;
    h.deps.authority = {
      fold: () => Promise.resolve(run(t.L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    const body = (await h.get(VIEWER, "/ledger")).body;
    const main = body.slice(body.indexOf("<main"), body.indexOf("</main>"));
    const heads = [...main.matchAll(/<h2>([^<]+)<\/h2>/g)].map((m) => m[1]);
    expect(heads[0]).toBe("Records");
    expect(heads[1]).toBe("Defend's actions");
    expect(heads.at(-1)).toBe("Policy values set by the signed record");
    expect(main.indexOf('id="defend-record"')).toBeGreaterThan(main.indexOf("<h2>Records</h2>"));
    expect(main).toContain("assurance.critical_hold");
  });
  it("serve a viewer the ledger and why a value is what it is", async () => {
    const t = twoKeepers();
    restraint(t.L, t.a, "assurance.critical_hold", 900, 1200);
    const h = await consoleHarness();
    h.clock.now = new Date(t.L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(t.L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    const ledger = await h.get(VIEWER, "/ledger");
    expect(ledger.status).toBe(200);
    expect(ledger.body).toContain("Approver confirmed");
    expect(ledger.body).not.toContain("keeper.confirm");
    const remedy = /href="(\/ledger\/value\/assurance\.critical_hold)"/.exec(ledger.body)?.[1];
    expect(remedy).toBeDefined();
    const why = await h.get(ALICE, remedy ?? "");
    expect(why.status).toBe(200);
    expect(why.body).toContain(`<h1>${SETTING_HEADLINES["assurance.critical_hold"]}</h1>`);
    expect((await h.get(ALICE, "/ledger/value/no.such_key")).status).toBe(404);
  });
});

// One ledger. Nothing reads the older decision ledger any more; /decisions answers 301 to the Ledger and every address
// that drafted or recorded a D- record answers 410 before it reads the request.
describe("one ledger: the decision ledger retired", () => {
  function withFold(h: Awaited<ReturnType<typeof consoleHarness>>) {
    const t = twoKeepers();
    h.clock.now = new Date(t.L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(t.L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
  }

  it("answers /decisions with 301 to /ledger, and the old config page with 301 to Settings", async () => {
    const h = await consoleHarness();
    const d = await h.get(VIEWER, "/decisions");
    expect(d.status).toBe(301);
    expect(d.headers.location).toBe("/ledger");
    const c = await h.get(ALICE, "/decisions/config");
    expect(c.status).toBe(301);
    expect(c.headers.location).toBe("/settings");
  });

  it("links a viewer to the signed record and offline verification", async () => {
    const h = await consoleHarness();
    withFold(h);
    const state = await h.deps.authority?.fold();
    const install = state?.status === "folded" ? state.install : undefined;
    expect(install?.genesis_lm).toBeDefined();
    expect((await h.get(VIEWER, "/ledger")).body).toContain('href="/ledger/0"');
    const record = await h.get(VIEWER, "/ledger/0");
    expect(record.status).toBe(200);
    expect(record.body).toContain('<a href="/genesis">Your first signature</a>');
    const signed = record.body.match(/<section id="signed-lines">([\s\S]*?)<\/section>/)?.[1] ?? "";
    const lines = signed.match(/<li>/g)?.length ?? 0;
    expect(lines).toBeGreaterThan(0);
    expect(signed).toContain(`Verified · ${lines} signed lines`);
    expect(record.body).toContain("AB");
    expect(record.body).toContain(install?.genesis_hash);
    expect(record.body).toContain(whenInWords(install?.genesis_lm));
    expect(record.body).not.toContain("warden authority export");
    expect(record.body).toContain("No AWS permissions needed.");
    const verification = record.body.split('id="check-record"')[1]?.split("</section>")[0] ?? "";
    expect(verification).toContain("Ask your auditor for the signed record export");
    expect(verification).not.toContain("wardensec-auditor");
    expect(verification).not.toContain("For the first command");
    const offline = verification.match(/<span class="terminal-command">[\s\S]*?<\/button><\/span>/g) ?? [];
    expect(offline).toHaveLength(2);
    for (const [i, block] of offline.entries()) {
      expect(block).toContain(i ? "warden authority show --at" : "warden authority verify --from ledger.export");
      expect(block).toContain("Runs on your machine with read access to ledger.export. No AWS permissions needed.");
      expect(block).not.toMatch(/Danger|administrator|wardensec-auditor|· wardensec/);
    }
    expect(record.body).toContain("warden authority verify --from ledger.export");
    expect(record.body).toContain("<code>install:</code>");
    expect(record.body).toContain("warden authority show --at");
    const second = await h.get(VIEWER, "/ledger/1");
    expect(second.body).toContain("warden authority verify --from");
    const again = (second.body.match(/<span class="terminal-command">[\s\S]*?<\/button><\/span>/g) ?? []).filter(
      (block) => block.includes("--from ledger.export"),
    );
    expect(again).toHaveLength(2);
    for (const block of again) {
      expect(block).toContain("Runs on your machine with read access to ledger.export. No AWS permissions needed.");
      expect(block).not.toMatch(/Danger|administrator|wardensec-auditor|· wardensec/);
    }
    expect(second.body).toContain("<h2>Check this record yourself</h2>");
    expect(second.body).toContain('<code class="mono">warden authority export --out ledger.export</code>');
    expect(second.body).toContain("wardensec-auditor");
    expect(second.body).toContain(READ_LEDGER_WORDS);
    expect(second.body).not.toMatch(/audit role/i);
    // The who line names no role that the launcher assumes for other commands (not authority), nor "without run-log facts".
    const whoMatch = /<section class="card" id="check-record"><h2>[^<]+<\/h2><p>([^<]+)<\/p>/.exec(second.body);
    const who = whoMatch?.[1] ?? "";
    expect(who).not.toBe("");
    const launcher = readFileSync(new URL("../../../launcher/warden", import.meta.url), "utf8");
    const launcherAssumedRoles = [
      ...new Set([...launcher.matchAll(/role\/(Wardensec-[A-Za-z0-9-]+)/g)].map((m) => m[1])),
    ];
    expect(launcherAssumedRoles).toContain("Wardensec-Installer");
    for (const assumed of launcherAssumedRoles) expect(who, assumed).not.toContain(assumed);
    expect(who).not.toContain("without run-log facts");
    for (const perm of [
      ...READ_LEDGER_PERMISSIONS.signedRecordsBucket.actions,
      ...READ_LEDGER_PERMISSIONS.hubRole.actions,
      READ_LEDGER_PERMISSIONS.hubRole.role,
      ...READ_LEDGER_PERMISSIONS.runLogGroup.actions,
      ...READ_LEDGER_PERMISSIONS.ledgerKey.actions,
    ]) {
      expect(who, perm).toContain(perm);
    }
    // Record 1 end to end, and every printed command parses through parseArgv.
    expect(second.status).toBe(200);
    expect(second.body).toContain("<h2>Check this record yourself</h2>");
    expect(second.body).toContain("<code>decision: 1 keeper.invite</code>");
    for (const html of [record.body, second.body]) {
      const commands = [
        ...html.matchAll(/<code class="mono">warden ([^<]+)<\/code> <button type="button" data-copy>Copy<\/button>/g),
      ].map((m) => m[1] ?? "");
      expect(commands).toHaveLength(html === record.body ? 2 : 3);
      for (const cmd of commands) expect(() => parseArgv(cmd.split(" ")), cmd).not.toThrow();
    }
    expect((await h.get(VIEWER, "/ledger/999999")).status).toBe(404);
  });

  // Each record's own check: the instant its fold is read at (rounded up to the second, so the record is in it) and
  // the line of `authority show` that is this record.
  it("gives each record its own offline check, at its own instant, and guards non-finite timestamps", async () => {
    expect(isAuthorityKind("policy.change")).toBe(true);
    const page = recordCheck(12, Date.UTC(2026, 9, 1, 8, 30, 15, 250), "policy.change");
    expect(page).toContain(
      '<code class="mono">warden authority show --at 2026-10-01T08:30:16Z --from ledger.export</code> <button type="button" data-copy>Copy</button></span> This record is its line that starts <code>decision: 12 policy.change</code>.',
    );
    // A real folded policy.change record prints the exact decision line prefix that `authority show` emits.
    const t = twoKeepers();
    const change = restraint(t.L, t.a, "assurance.critical_hold", 900, 1200);
    const folded = run(t.L);
    const h = await consoleHarness();
    h.clock.now = new Date(t.L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(folded),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };
    const rec = await h.get(VIEWER, `/ledger/${change.seq}`);
    expect(rec.status).toBe(200);
    const expectedLine = `decision: ${change.seq} policy.change`;
    expect(rec.body).toContain(`<code>${expectedLine}</code>`);
    const shown = renderShow({
      input: t.L.input(),
      now: t.L.now(),
      aws_answers: 0,
      state: folded,
      from: "export",
      skewed: false,
      report: null,
    });
    expect(shown.some((line) => line.startsWith(expectedLine))).toBe(true);
    expect(recordCheck(3, Date.UTC(2026, 9, 1, 8, 30, 15), "keeper.invite")).toContain("--at 2026-10-01T08:30:15Z ");
    for (const bad of [undefined, Number.NaN, Number.POSITIVE_INFINITY]) {
      const fallback = recordCheck(4, bad, "keeper.confirm");
      expect(fallback).toContain(
        '<code class="mono">warden authority show --from ledger.export</code> <button type="button" data-copy>Copy</button></span> This record is its line that starts <code>decision: 4 keeper.confirm</code>.',
      );
      expect(fallback).not.toContain("--at ");
    }
    expect(page.indexOf("authority export")).toBeLessThan(page.indexOf("authority verify --from"));
    expect(page.indexOf("authority verify --from")).toBeLessThan(page.indexOf("authority show --at"));
    const commands = [
      ...page.matchAll(/<code class="mono">warden ([^<]+)<\/code> <button type="button" data-copy>Copy<\/button>/g),
    ].map((m) => m[1] ?? "");
    expect(commands).toHaveLength(3);
    for (const cmd of commands) expect(() => parseArgv(cmd.split(" ")), cmd).not.toThrow();
  });

  it("shows no earlier decisions on the Ledger", async () => {
    const h = await consoleHarness();
    withFold(h);
    const res = await h.get(ALICE, "/ledger");
    expect(res.status).toBe(200);
    expect(res.body).not.toContain('id="earlier"');
    expect(res.body).not.toContain("Earlier decisions");
  });

  // the 410 routes are deleted, so each old write address matches no route and answers 404.
  it("serves no decision-ledger write address, and a post to one writes nothing", async () => {
    const h = await consoleHarness();
    const before = await h.state.getDecisionHead();
    const paths = [
      "/f/AAAAAAAAAA/draft",
      "/f/AAAAAAAAAA/decide",
      "/config/draft",
      "/config/decide",
      "/config/admin/draft",
      "/config/admin/decide",
      "/config/admin/secret",
      "/decisions/D-01J9Q700000000000000000000/draft",
      "/decisions/D-01J9Q700000000000000000000/decide",
    ];
    expect(paths.filter((p) => ROUTES.some((r) => r.pattern.test(p)))).toEqual([]);
    for (const path of paths) {
      for (const who of [ALICE, VIEWER]) {
        const res = await h.post(who, path, { note: "x", action: "approve" });
        expect(res.status, `${who} ${path}`).toBe(404);
      }
    }
    const after = await h.state.getDecisionHead();
    expect(after?.head).toEqual(before?.head);
    expect(after?.etag).toEqual(before?.etag);
  });
});

it("reads the exact same signed scope on Genesis and record zero without an auditor export", async () => {
  const h = await consoleHarness();
  const L = new Ledger();
  L.genesis([newKey(K1)], undefined, {
    policy: [{ key: "scope.accounts", op: "set", value: { mode: "only", accounts: ["111122223333"] } }],
  });
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => null,
    outcomes: new SignOutcomes(),
  };
  const main = async (path: string) => (await h.get(VIEWER, path)).body.split("<main")[1]?.split("</main>")[0] ?? "";
  const record = await main("/ledger/0");
  const genesis = await main("/genesis");
  const lines = (s: string) => [...s.matchAll(/<li>(.*?)<\/li>/g)].map((m) => m[1]?.replace(/<[^>]+>/g, ""));
  const fromRecord = lines(record.split('id="signed-lines"')[1]?.split("</section>")[0] ?? "");
  const fromGenesis = lines(genesis.split('class="mono readback"')[1]?.split("</ul>")[0] ?? "");
  expect(fromRecord.join(" ")).toContain("Only 111122223333");
  expect(fromGenesis).toEqual(fromRecord);
  for (const html of [record, genesis])
    expect(html.replace(/<[^>]*>/g, "")).not.toMatch(/\{|Policy: the defaults|\bcarried\b|\bgeneration\b|position 0/);
  expect(record).not.toContain("warden authority export");
  expect(record).toContain(`Verified · ${fromRecord.length} signed lines`);
});

it("checks the online export and offline commands separately for every ledger position", async () => {
  const t = { L: new Ledger(), a: newKey(K1) };
  t.L.genesis([t.a]);
  invite(t.L, t.a, K3);
  restraint(t.L, t.a, "assurance.critical_hold", 900, 1200);
  const change = restraint(t.L, t.a, "assurance.critical_hold", 1200, 1500);
  const state = run(t.L);
  const h = await consoleHarness();
  h.clock.now = new Date(t.L.t);
  h.deps.authority = {
    fold: async () => state,
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => null,
    outcomes: new SignOutcomes(),
  };
  expect(change.seq).toBeGreaterThan(2);
  if (change.seq === null) throw new Error("unrecorded change");
  for (let seq = 0; seq <= change.seq; seq++) {
    const path = `/ledger/${seq}`;
    const res = await h.get(VIEWER, path);
    expect(res.status, path).toBe(200);
    const blocks =
      (res.body.split('id="check-record"')[1]?.split("</section>")[0] ?? "").match(
        /<span class="terminal-command">[\s\S]*?<\/button><\/span>/g,
      ) ?? [];
    const offline = blocks.filter((b) => b.includes("--from ledger.export"));
    const online = blocks.filter((b) => b.includes("warden authority export --out ledger.export"));
    expect(offline, path).toHaveLength(2);
    expect(online, path).toHaveLength(seq === 0 ? 0 : 1);
    for (const block of offline) {
      expect(block, path).toContain(
        "Runs on your machine with read access to ledger.export. No AWS permissions needed.",
      );
      expect(block, path).not.toMatch(/Danger|administrator|wardensec-auditor|· wardensec/);
    }
    for (const block of online) {
      expect(block, path).toContain("Runs on the setup machine as wardensec-auditor in the Warden account and Region.");
      expect(block, path).not.toMatch(/Danger|administrator|No AWS permissions needed/);
    }
  }
});

it("keeps the two offline checks and export identity independent of sequence", () => {
  for (const seq of [...Array.from({ length: 11 }, (_, i) => i), 300]) {
    const path = `/ledger/${seq}`;
    const res = { body: recordCheck(seq, Date.UTC(2026, 9, 1), seq === 0 ? null : "policy.change") };
    const blocks =
      (res.body.split('id="check-record"')[1]?.split("</section>")[0] ?? "").match(
        /<span class="terminal-command">[\s\S]*?<\/button><\/span>/g,
      ) ?? [];
    const offline = blocks.filter((b) => b.includes("--from ledger.export"));
    const online = blocks.filter((b) => b.includes("warden authority export --out ledger.export"));
    expect(offline, path).toHaveLength(2);
    expect(online, path).toHaveLength(seq === 0 ? 0 : 1);
    for (const block of offline) {
      expect(block, path).toContain(
        "Runs on your machine with read access to ledger.export. No AWS permissions needed.",
      );
      expect(block, path).not.toMatch(/Danger|administrator|wardensec-auditor|· wardensec/);
    }
    for (const block of online) {
      expect(block, path).toContain("Runs on the setup machine as wardensec-auditor in the Warden account and Region.");
      expect(block, path).not.toMatch(/Danger|administrator|No AWS permissions needed/);
    }
  }
});
