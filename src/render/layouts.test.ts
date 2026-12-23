import { describe, expect, it } from "vitest";
import { LLM_CLAIMS_DISCARDED as STAGE_CLAIMS_DISCARDED } from "../llm/stage.js";
import { CLUSTER_LOG_OFF, ENDPOINT_REFUSED, ENDPOINT_UNRESOLVED, ORG_ADMIN_ONLY } from "../model/receipt.js";
import {
  ACCT_A,
  ACCT_B,
  ACCT_C,
  baselineInput,
  boardInput,
  coverage,
  coverageInput,
  dailyInput,
  E_EV2,
  failedInput,
  finding,
  noisyInput,
  quietInput,
  RUNBOOKS_URL,
  receipt,
  reminderItem,
  resolvedFinding,
  SHA_A,
  SHA_B,
  standing,
  T_EV,
} from "./__fixtures__/digest.js";
import {
  MAX_BLOCKS,
  MAX_PAYLOAD_BYTES,
  messageText,
  payloadBytes,
  type SlackMessage,
  TEXT_MAX_CHARS,
  toThread,
} from "./blocks.js";
import { UNTRUSTED_MAX } from "./escape.js";
import { renderDigest, renderedText } from "./index.js";
import {
  boardUrl,
  buildDoc,
  buildRemovalOrder,
  buildRunReply,
  buildThread,
  CELL_ABANDONED,
  type Ctx,
  chooseContentLayout,
  chooseLayout,
  consequenceOf,
  coverageCounts,
  coverageLine,
  degradedByModelOnly,
  estateUnread,
  footerLines,
  isBoardDay,
  LINK_LABELS,
  LLM_CLAIMS_DISCARDED,
  llmProse,
  notMeasuredLines,
  overranLine,
  policyProse,
  readGaps,
  receiptDetail,
  renderItem,
  renderReminder,
  rulesBlind,
  standingProse,
  stepBreached,
  stepOverran,
  watchedInstead,
} from "./layouts.js";
import { neverPost, neverPostThread } from "./neverPost.js";
import { DigestInput } from "./types.js";

function render(raw: unknown) {
  const r = renderDigest(raw);
  if (!r.ok) throw new Error(`refused: ${JSON.stringify(r.violations)}`);
  return r;
}

describe("layouts", () => {
  // When a run resolves 63 coverage gaps at once, the resolved line must not list every
  // id, ran past a context element, and the clip cut one id in half, which the gate refuses (TRUNCATED_ID). The
  // line names MAX_LISTED and counts the rest by rule; the board carries every one.
  it("resolved: names the first few, counts the rest by rule, and a run with 63 resolved still posts", () => {
    const input = dailyInput();
    const many = Array.from({ length: 63 }, (_, i) =>
      resolvedFinding("V-025", `cov-${i}`, i % 2 === 0 ? ACCT_A : ACCT_B, "Coverage gap: collector receipt not OK"),
    );
    input.resolved = [...input.resolved, ...many];
    input.counts = { ...input.counts, resolved: input.resolved.length };
    const r = render(input);
    const text = renderedText(r);
    expect(text).toMatch(/resolved: (f\/\S+ \([^)]*\) · ){3}f\/\S+ \([^)]*\) · \+61 more on the board \(V-025 ×61\)/);
    expect(neverPost(DigestInput.parse(input), { doc: r.doc, messages: r.messages })).toEqual([]);
    expect(neverPostThread(DigestInput.parse(input), r.thread).ok).toBe(true);
  });

  it("daily: header, coverage, delta, policy, standing, items, analysis, resolved, suppressions, footer", () => {
    const r = render(dailyInput());
    expect(r.layout).toBe("daily");
    const text = renderedText(r);
    expect(text).toMatchSnapshot();
    const lines = text.split("\n");
    expect(lines[0]).toBe(
      "WARDEN · 2026-09-08 06:00Z · run 01J9Q3ZK2M7HX8ABCDEFGHJKMN · COMPLETE (log-volume capped: prod-acct/us-west-2)",
    );
    expect(lines[1]).toBe(
      "coverage: accounts 4/4 · regions 17/17 · clusters 1/1 watched from AWS · Warden runs inside 1/1 · collectors 11/11 OK · controls 11/11 · chain " +
        `${dailyInput().chain.prev.slice(0, 6)}→${dailyInput().chain.cur.slice(0, 6)}`,
    );
    expect(lines[2]).toBe(
      "delta: NEW 3 · CHANGED 1 · RESOLVED 2 · REOPENED 0 · UNOBSERVED 0 · open CRIT 2 (oldest 9 d) · open HIGH 14 · board 41 · suppressed 5 (S-0012 expires in 6 d)",
    );
    expect(lines[3]).toBe("policy: +1 known_external_accounts (acct-D, expires 2026-12-01) · suppressions unchanged");
    expect(lines[4]).toMatch(
      /^standing CRIT: f\/[1-9A-HJ-NP-Za-km-z]{10} V-010 acct-B since 2026-08-30 · f\/[1-9A-HJ-NP-Za-km-z]{10} V-009 prod-acct since 2026-09-06$/,
    );
    expect(text).toContain(
      "*CRITICAL · NEW · V-004* — 3 access keys minted on 3 users in 8 s by ‹ci-deployer-2›(user-7) [prod-acct]",
    );
    expect(text).toContain("why: T1098.001 additional cloud credentials · V-004");
    expect(text).toContain(
      "ev: t/4b1c9e0a t/4b1d2f77 t/4b1e0c13 e/9Qa2Ttz7 · first seen 2026-09-08 03:12Z · owner ‹team=platform›",
    );
    expect(text).toContain(
      "next: R-04 GetAccessKeyLastUsed per key (read-only) → unknown owner: deactivate (not delete), watch 14 d",
    );
    expect(text).toMatch(/suppress: f\/[1-9A-HJ-NP-Za-km-z]{10} in the console\. Draft an exception\./);
    expect(text).toContain(
      "*CRITICAL · NEW · V-002* — ScheduleKeyDeletion on the org-trail CMK ‹alias/audit-trail-cmk›(res-412) (alias ‹audit-trail-cmk-alias-that-is-rather-long-and-k…›) [acct-B]",
    );
    expect(text).toContain(
      "*HIGH · CHANGED · V-013a* — weak-IMDS instance set grew 2 → 5; new instances outside allowlisted ASG (LT ‹lt-payments-api›(res-91)) [prod-acct/us-west-2]",
    );
    expect(text).toContain("change: MetadataOptions.HttpTokens required→optional ×3");
    expect(text).toContain("ANALYSIS (verified 3/3) g-01 · credential_theft_chain");
    expect(text).toContain("(t/4b1c9e0a t/5a3f0e9d t/6b41c2a7)");
    expect(text).toMatch(
      /resolved: f\/\S+ \(V-002 Trail logging restored, acct-B\) · f\/\S+ \(V-013a Weak-IMDS instance gone, prod-acct\)/,
    );
    expect(text).toContain(
      "suppressions expiring &lt;=7 d: S-0012 (V-013a, owner:x) — renew: sign a new decision in the console",
    );
    // Slack links, not bare URLs: the fine print is a line, and the 150-character bundle URL is behind a word.
    expect(text).toContain(
      `<https://us-east-1.console.aws.amazon.com/s3/object/wardensec-state-123456789012-abcdefgh?prefix=wardensec/wardensec/findings/01J9Q3ZK2M7HX8ABCDEFGHJKMN.json.gz|run bundle> · <${RUNBOOKS_URL}|runbooks>`,
    );
    expect(text).toMatch(
      /image sha256:[0-9a-f]{4}… · rules v1.4 · policy [0-9a-f]{6}@c0ffee1 · llm 2 calls \$0\.31 \(provider p1\) · no push destination$/,
    );
    // Items in order: CRITICAL audit_log before identity, then NEW HIGH, then CHANGED HIGH.
    const order = ["V-002", "V-004", "V-009", "V-013a"].map((r) => text.indexOf(`· ${r}* —`));
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(r.messages).toHaveLength(1);
    expect(r.messages[0]?.text).toMatch(
      /^WARDEN · 2026-09-08 06:00Z · run 01J9Q3ZK2M7HX8ABCDEFGHJKMN · COMPLETE \(log-volume capped: prod-acct\/us-west-2\) — CRITICAL · NEW · V-002 — /,
    );
  });

  it("quiet: one line plus the standing CRIT line, mandatory", () => {
    const r = render(quietInput());
    expect(r.layout).toBe("quiet");
    const text = renderedText(r);
    expect(text).toMatchSnapshot();
    const lines = text.split("\n");
    expect(lines[0]).toBe(
      `WARDEN · 2026-09-09 06:00Z · run 01J9Q6M7A2B3C4DEFGHJKMNPQR · COMPLETE · no change · accounts 4/4 · regions 17/17 · clusters 1/1 watched from AWS · Warden runs inside 1/1 · collectors 11/11 · controls 11/11 · open CRIT 2 (oldest 10 d) · open HIGH 14 · below-threshold NEW 1 · CHANGED 0 (board) · chain ${quietInput().chain.prev.slice(0, 6)}→${quietInput().chain.cur.slice(0, 6)}`,
    );
    expect(lines[1]).toMatch(/^standing CRIT: /);
    expect(text).not.toContain("*");
  });

  it("baseline: BASELINE header, first-run controls note, baseline line, CRIT items, HIGH overflow, suggested deployers", () => {
    const r = render(baselineInput());
    expect(r.layout).toBe("baseline");
    const text = renderedText(r);
    expect(text).toMatchSnapshot();
    const lines = text.split("\n");
    expect(lines[0]).toBe("WARDEN · 2026-09-01 06:00Z · run 01J8A0B1C2D3E4FGHJKMNPQRST · BASELINE");
    expect(lines[1]).toBe(
      "coverage: accounts 4/4 · regions 17/17 · clusters 1/1 watched from AWS · Warden runs inside 1/1 · collectors 11/11 OK · controls 8/8 (C1, C1h, C2 NA on first run)",
    );
    expect(lines[2]).toBe(
      "baseline: 18,422 evidence records · 47 standing findings on the board (CRIT 3 · HIGH 21 · MED 23) · behavioral rules LEARNING",
    );
    expect(lines[3]).toBe(
      "every CRIT listed below as an item; all HIGH ids in the overflow block; everything becomes PERSISTING tomorrow and re-renders on reminder days",
    );
    expect(lines[4]).toBe(
      "suggested allowlists.deployer_principals, a signed policy change (&gt;=90 % of 24 h write events, IaC-shaped sessions): ‹arn:aws:iam::1234…:role/gitops-deployer›, ‹iac-apply-role›",
    );
    expect(text).toContain("*CRITICAL · BASELINE · V-004*");
    expect(text).toContain("*CRITICAL · BASELINE · V-002*");
    expect(text).not.toContain("*HIGH · BASELINE · V-009*");
    expect(text).not.toContain("· NEW ·");
    expect(text).toMatch(
      /overflow: f\/\S+ · V-009 · new OIDC provider with no matching EKS cluster issuer · \[acct-C\]/,
    );
  });

  it("partial: state first, coverage matrix second, nothing called clean, rules-only note", () => {
    const r = render(coverageInput());
    expect(r.layout).toBe("coverage");
    const text = renderedText(r);
    expect(text).toMatchSnapshot();
    const lines = text.split("\n");
    expect(lines[0]).toBe("WARDEN · 2026-09-10 06:03Z · run 01J9Q9P1D5E6F7GHJKMNPQRSTV · PARTIAL");
    expect(lines[1]).toBe(
      "coverage: acct-C: FAILED AssumeRole AccessDenied (all collectors) · prod-acct/eu-west-1: PARTIAL cloudtrail-events Throttled (14 pages skipped, reached_from 2026-09-09T11:40Z) · prod-acct: SUSPECT_ZERO C2 (no Warden event in the global region) · k8s: OK",
    );
    expect(lines[2]).toBe("→ 12 findings UNOBSERVED; no RESOLVED emitted for acct-C or prod-acct log rules");
    expect(lines[3]).toBe(
      "delta: NEW 1 · CHANGED 0 · RESOLVED 0 · UNOBSERVED 12 · open CRIT 2 (oldest 9 d) · open HIGH 14",
    );
    expect(text).toContain(
      "*HIGH · NEW · V-025* — watched account role no longer assumable (hub-trail evidence t/7c0a91be) [acct-C]",
    );
    expect(text).toContain("next: R-01 compare the live trust document");
    expect(text).toContain("llm: narrative unavailable (LLM_REJECTED: 1 invariant violation) — rules-only digest");
    expect(text).not.toMatch(/no change|all clear/i);
  });

  it("failed: step and retained baseline, static reason, no findings", () => {
    const r = render(failedInput());
    expect(r.layout).toBe("failed");
    const text = renderedText(r);
    expect(text).toMatchSnapshot();
    const lines = text.split("\n");
    expect(lines[0]).toBe(
      "WARDEN · 2026-09-11 06:01Z · run 01J9QC4G8H9J0KMNPQRSTVWXYZ · FAILED at step collect (baseline retained from run 01J9Q9P1D5E6F7GHJKMNPQRSTV)",
    );
    expect(lines[1]).toBe(
      "reason: STS AssumeRole Wardensec-Spoke-ReadOnly denied in all 3 watched accounts (ExternalId mismatch?) — no findings computed",
    );
    expect(r.messages[0]?.blocks.length).toBeLessThanOrEqual(4);
  });

  it("standing-CRIT reminder: OPEN d+N item outside max_items, in either message", () => {
    const input = dailyInput();
    const item = renderReminder(reminderItem(14), {
      table: input.handles,
      accounts: input.accounts,
      packs: ["core"],
      detector_packs: ["core"],
    });
    expect(item.full).toMatchSnapshot();
    expect(item.full.split("\n")[0]).toBe(
      "*CRITICAL · OPEN d+14 · V-010* — wildcard Action and Resource without Condition on ‹AdminAccessInline›(res-5) [acct-B]",
    );
    expect(item.full).toContain("ev: e/9Qa2Ttz7 · first seen 2026-08-25 06:00Z · open 14 d");
    expect(item.uncapped).toBe(true);
    input.items.push(reminderItem(14));
    const r = render(input);
    expect(renderedText(r)).toContain("*CRITICAL · OPEN d+14 · V-010*");
    expect(() =>
      renderReminder(reminderItem(14) && keyBurstOpen(), {
        table: {},
        accounts: {},
        packs: ["core"],
        detector_packs: ["core"],
      }),
    ).toThrow();
  });

  it("chooses the layout on items at or above min_severity, not raw delta counts", () => {
    const input = quietInput();
    expect(chooseLayout(DigestInput.parse(input))).toBe("quiet");
    const belowThreshold = { ...quietInput() };
    belowThreshold.items = [
      {
        ...reminderItem(3),
        finding: {
          ...reminderItem(3).finding,
          state: "NEW",
          severity: { floor: "low", ceiling: "medium", assigned: "medium", reasons: [] },
        },
        reminder_days: undefined,
      },
    ];
    expect(chooseLayout(DigestInput.parse(belowThreshold))).toBe("quiet");
    // A below-threshold self finding (INFO CRD_GROUPS_UNREADABLE) is board-only: the day stays quiet.
    const selfBelow = quietInput();
    const selfFinding = reminderItem(3).finding;
    selfBelow.items = [
      {
        ...reminderItem(3),
        finding: {
          ...selfFinding,
          rule_id: "V-025",
          mode: "meta",
          state: "NEW",
          resources: [],
          severity: { floor: "info", ceiling: "info", assigned: "info", reasons: [] },
        },
        reminder_days: undefined,
      },
    ];
    expect(chooseLayout(DigestInput.parse(selfBelow))).toBe("quiet");
    const notClean = quietInput();
    const first = notClean.coverage.receipts[0];
    if (first !== undefined) {
      first.status = "PARTIAL";
      first.reason = "Throttled";
      first.next_token_exhausted = false;
    }
    expect(chooseLayout(DigestInput.parse(notClean))).toBe("coverage");
    const failedControl = quietInput();
    failedControl.coverage.controls = { pass: 10, fail: 1, na: 0 };
    expect(chooseLayout(DigestInput.parse(failedControl))).toBe("coverage");
  });

  it("a never-post refusal at render posts DEGRADED at step render, the state the ledger records", () => {
    const input = failedInput();
    input.run.state = "DEGRADED";
    input.run.failure = { step: "render", code: "REDACTION_FAILURE" };
    const r = render(input);
    expect(r.layout).toBe("failed");
    const lines = renderedText(r).split("\n");
    expect(lines[0]).toBe(
      "WARDEN · 2026-09-11 06:01Z · run 01J9QC4G8H9J0KMNPQRSTVWXYZ · DEGRADED at step render (baseline retained from run 01J9Q9P1D5E6F7GHJKMNPQRSTV)",
    );
    expect(lines[1]).toBe(
      "reason: the never-post gate refused the rendered digest — findings withheld; the bundle is intact",
    );
    const complete = failedInput();
    complete.run.state = "COMPLETE";
    complete.run.failure = { step: "render", code: "REDACTION_FAILURE" };
    expect(DigestInput.safeParse(complete).success).toBe(false);
  });

  it("footer: no runbooks link without a console, which serves them; the zero policy sha names no commit", () => {
    const input = dailyInput();
    input.footer.console_url = undefined;
    input.footer.policy_git_sha = "0000000";
    const text = renderedText(render(input));
    const lines = text.split("\n");
    expect(lines.at(-2)).toBe(
      "<https://us-east-1.console.aws.amazon.com/s3/object/wardensec-state-123456789012-abcdefgh?prefix=wardensec/wardensec/findings/01J9Q3ZK2M7HX8ABCDEFGHJKMN.json.gz|run bundle>",
    );
    expect(lines.at(-1)).toMatch(/^image sha256:[0-9a-f]{4}… · rules v1\.4 · policy [0-9a-f]{6} · llm 2 calls /);
    expect(text).not.toContain("runbooks");
    expect(text).not.toContain("@0000000");
    expect(text).not.toContain("example-org");
  });

  it("an UNOBSERVED CRITICAL shows beside the open count and stays on the standing line, tagged", () => {
    const input = dailyInput();
    input.unobserved_open = { critical: 1, high: 2 };
    const unobserved = {
      ...(input.standing_crit[0] as (typeof input.standing_crit)[number]),
      state: "UNOBSERVED" as const,
    };
    input.standing_crit = [unobserved, ...input.standing_crit.slice(1)];
    const text = renderedText(render(input));
    expect(text).toContain("open CRIT 2 (oldest 9 d) (+1 unobserved) · open HIGH 14 (+2 unobserved)");
    expect(text).toMatch(/standing CRIT: f\/[1-9A-HJ-NP-Za-km-z]+ V-010 acct-B since 2026-08-30 \(unobserved\)/);
  });

  it("a collection cut short is a partial read: the regions with no receipt are named, and only they are not OK", () => {
    const input = dailyInput();
    const absent = new Set(["eu-west-1", "ap-southeast-1"]);
    input.coverage.receipts = input.coverage.receipts.filter(
      (r) => !(r.collector === "ec2" && r.account === ACCT_B && r.region !== undefined && absent.has(r.region)),
    );
    const parsed = DigestInput.parse(input);
    // The volume cap is expected and counts as reported; the two unvisited cells are what did not.
    expect(coverageLine(parsed, ctxOf(parsed), false)).toBe(
      "coverage: accounts 4/4 · regions 15/17 · clusters 1/1 watched from AWS · Warden runs inside 1/1 · collectors 11/11 OK · controls 11/11",
    );
    const r = render(input);
    expect(r.layout).toBe("coverage");
    expect(renderedText(r)).toContain("2 regions with no receipt (acct-B/eu-west-1; acct-B/ap-southeast-1)");
    // A cell never visited has no receipt to be not-OK: the consequence must not call the day clean.
    const run = r.thread.replies.map((x) => messageText(x.message)).find((t) => t.startsWith("*The run")) ?? "";
    expect(run).toContain(
      "2 planned regions were never visited, so a scope with no finding in it is not yet a scope that is clean.",
    );
    expect(run).not.toContain("Every planned read finished");
  });

  it("a planned collector with no receipt is absent: the denominator keeps it, no region counts OK", () => {
    const input = dailyInput();
    input.coverage.planned_collectors = [...input.coverage.planned_collectors, "lambda"];
    const parsed = DigestInput.parse(input);
    expect(coverageLine(parsed, ctxOf(parsed), false)).toBe(
      "coverage: accounts 4/4 · regions 0/17 · clusters 1/1 watched from AWS · Warden runs inside 1/1 · collectors 11/12 OK (absent: lambda) · controls 11/11",
    );
    const r = render(input);
    expect(r.layout).toBe("coverage");
    expect(renderedText(r)).toContain("absent: lambda");
  });

  it("re-posts an unconfirmed delivery with the label", () => {
    const input = dailyInput();
    input.run.reposted_unconfirmed = true;
    const doc = buildDoc(DigestInput.parse(input));
    expect(doc.header).toContain("re-posted (unconfirmed delivery)");
    const r = render(input);
    expect(messageText(r.messages[0] as never)).toContain("re-posted (unconfirmed delivery)");
    // The quiet layout carries the label too: a heartbeat after an unconfirmed delivery says so.
    const quiet = quietInput();
    quiet.run.reposted_unconfirmed = true;
    expect(renderedText(render(quiet)).split("\n")[0]).toContain("no change · re-posted (unconfirmed delivery) · ");
  });
});

function keyBurstOpen() {
  const item = reminderItem(1);
  return { ...item, finding: { ...item.finding, state: "NEW" as const }, reminder_days: undefined };
}

describe("weekly board", () => {
  it("appends every open CRIT/HIGH, counts by rule and 30-day expiries to the day's content on board_weekday", () => {
    const input = boardInput();
    expect(isBoardDay(input.now, "mon")).toBe(true);
    expect(isBoardDay(dailyInput().now, "mon")).toBe(false);
    const r = render(input);
    expect(r.layout).toBe("board");
    const text = renderedText(r);
    expect(text).toMatchSnapshot();
    expect(text).toContain("WEEKLY BOARD · open CRIT 1 · open HIGH 1");
    expect(text).toMatch(
      /f\/[1-9A-HJ-NP-Za-km-z]{10} · V-010 · wildcard Action and Resource without Condition on ‹AdminAccessInline›\(res-5\) · \[acct-B\] · age 20 d · owner ‹team=platform›/,
    );
    expect(text).toMatch(
      /f\/[1-9A-HJ-NP-Za-km-z]{10} · V-009 · OIDC provider with no matching EKS cluster issuer · \[acct-C\] · age 6 d/,
    );
    expect(text).toContain("by rule: V-009 1 · V-010 1");
    expect(text).toContain("suppressions expiring &lt;=30 d: S-0012 (V-013a, owner:x) in 21 d");
    // The daily content is still there, before the board; the board sits before the footer.
    expect(text.indexOf("*CRITICAL · NEW · V-002*")).toBeLessThan(text.indexOf("WEEKLY BOARD"));
    expect(text.indexOf("WEEKLY BOARD")).toBeLessThan(text.indexOf("|run bundle>"));
  });

  it("a board day without the board input is an invariant error; another weekday ignores it", () => {
    const missing = boardInput();
    missing.board = undefined;
    expect(() => buildDoc(DigestInput.parse(missing))).toThrow("weekly board day reached without board input");
    const tuesday = boardInput();
    tuesday.settings.board_weekday = "tue";
    const doc = buildDoc(DigestInput.parse(tuesday));
    expect(doc.layout).toBe("daily");
    expect(doc.board).toBeUndefined();
  });

  it("a quiet board day carries the board after the quiet line", () => {
    const input = quietInput();
    input.now = "2026-09-14T06:20:00Z";
    input.board = boardInput().board;
    const r = render(input);
    expect(r.layout).toBe("board");
    const text = renderedText(r);
    expect(text).toContain("no change");
    expect(text).toContain("WEEKLY BOARD");
  });
});

// The thread is the product: the parent is what everyone reads, the replies are what an engineer acts on.
// A hundred-plus findings in one message is read by nobody.
function ctxOf(input: DigestInput): Ctx {
  return {
    table: input.handles,
    accounts: input.accounts,
    packs: input.packs,
    detector_packs: input.detector_packs,
  };
}

describe("evidence in full and compact digest next steps", () => {
  it.each([
    ["V-001", "R-02", "Secret material inline in workload configuration", /credential|secret/i],
    ["V-003", "R-05", "IAM user created", /user|principal/i],
    ["V-028", "R-05", "Administrator access is assigned to an individual user", /assignment/i],
    ["V-019", "R-03", "GuardDuty finding of high or critical severity to triage", /GuardDuty finding/i],
    ["V-008", "R-06", "RDS database publicly accessible", /public access|network/i],
    ["V-008", "R-06", "Snapshot copied, exported or restored", /destination|restore/i],
    ["V-005", "R-11", "Signing volume far above the principal's usual", /key activity|signing/i],
    ["V-006", "R-11", "Key alias moved to a different key", /alias/i],
    ["V-007", "R-08", "Wildcard signing grants", /key policy|grant/i],
    ["V-029", "R-09", "Exec or attach into a pod", /audit/i],
    ["V-031", "R-09", "Workload runs a privileged container", /workload|pod spec/i],
    ["V-011", "R-12", "Queue policy admits callers outside your organization", /resource policy/i],
    ["V-100", "R-13", "Account has no password policy", /password policy/i],
    ["V-018", "R-14", "Secret reads refused in volume", /secret|caller/i],
    ["V-026", "R-14", "Compute and AI hijack", /caller|capacity/i],
    ["V-027", "R-14", "Bucket versioning suspended", /bucket/i],
    ["V-032", "R-14", "Command run on hosts through SSM", /invocation/i],
    ["V-037", "R-14", "Frontend asset integrity", /origin|deployment/i],
    ["V-038", "R-14", "HSM backup retention changed", /CloudHSM/i],
  ] as const)("reviews the evidence for %s %s %s", (id, remediation_template, title, expected) => {
    const ctx = ctxOf(DigestInput.parse(dailyInput()));
    for (const state of ["NEW", "UNOBSERVED"] as const) {
      const item = {
        finding: finding(id, title, { title, remediation_template, state }),
        what: [{ kind: "text" as const, text: title }],
      };
      const rendered = renderItem(item, ctx);
      for (const text of [rendered.full, rendered.compact]) {
        const next = text.split("next: ")[1]?.split(/\n|suppress:/)[0];
        expect(next).toMatch(state === "UNOBSERVED" ? /missing read|coverage/i : expected);
        expect(next).not.toMatch(
          /deactivate|detach|CancelKeyDeletion|restore via|remove the|raise the budget|GetAccessKeyLastUsed|GetPolicyVersion/,
        );
      }
    }
  });
});

describe("parent prose counts", () => {
  it("reports both directions when one allowlist key gained and lost entries in the same run", () => {
    const input = DigestInput.parse(dailyInput());
    input.policy = {
      config_changed: false,
      allowlists: [{ key: "known_external_accounts", added: 2, removed: 1, details: [] }],
      suppressions: { added: 0, removed: 0, changed: 0 },
    };
    expect(policyProse(input, ctxOf(input))).toBe(
      "Policy changed: 2 accounts added to and 1 account removed from the known-external list · suppressions unchanged",
    );
  });

  it("keeps the single-direction wording, in the singular", () => {
    const input = DigestInput.parse(dailyInput());
    input.policy = {
      config_changed: false,
      allowlists: [{ key: "image_registries", added: 0, removed: 1, details: [] }],
      suppressions: { added: 0, removed: 0, changed: 0 },
    };
    expect(policyProse(input, ctxOf(input))).toBe(
      "Policy changed: 1 registry removed from the image-registry list · suppressions unchanged",
    );
  });

  // "1 regions did not report" is machine voice.
  it("says one region and one cluster in the singular", () => {
    const input = dailyInput();
    const cov = coverage();
    const region = cov.receipts.find((r) => r.collector === "ec2" && r.account === ACCT_B);
    if (region !== undefined)
      Object.assign(region, { status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    const cluster = cov.receipts.find((r) => r.cluster !== undefined && r.account === ACCT_A);
    if (cluster !== undefined)
      Object.assign(cluster, { status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    input.coverage = cov;
    input.resolved = [];
    const text = messageText(render(input).thread.parent);
    expect(text).toContain(
      "Warden set out to read 4 accounts, 17 regions and 1 cluster (1 of 1 watched from AWS · Warden runs inside 0 of 1). 1 region, 1 cluster and 2 collectors did not report; each is named on the <https://wardensec.example.test/coverage|coverage> page with its cause.",
    );
  });

  it("counts every cluster in the environment, names what did not finish, and says what a cluster watched from AWS only costs", () => {
    const input = dailyInput();
    const cov = coverage();
    // Two more EKS clusters exist in the estate, and nothing reads them from inside. Omitting them from the
    // denominator hid the gap; multi-cluster coverage counts them and states the consequence.
    cov.clusters = [
      ...cov.clusters,
      {
        account: ACCT_B,
        region: "us-west-2",
        name: "other-cluster",
        resident: false,
        observation: "aws" as const,
        observed_from_aws: true,
        inside_reason: "NoInClusterReader" as const,
      },
      {
        account: ACCT_B,
        region: "us-east-1",
        name: "third-cluster",
        resident: false,
        observation: "aws" as const,
        observed_from_aws: true,
        inside_reason: "NoInClusterReader" as const,
      },
    ];
    // A collector denied in one scope: a gap, unlike the volume cap, which has its own sentence.
    const denied = cov.receipts.find((r) => r.collector === "iam" && r.account === ACCT_B);
    if (denied !== undefined)
      Object.assign(denied, { status: "FAILED", reason: "AccessDenied", next_token_exhausted: false });
    input.coverage = cov;
    input.resolved = [];
    const parsed = DigestInput.parse(input);
    // The same denominator on every line: the record, the parent, the scoreboard.
    expect(coverageLine(parsed, ctxOf(parsed), false)).toContain(
      "clusters 3/3 watched from AWS · Warden runs inside 1/3 · collectors 10/11 OK (iam FAILED(AccessDenied) acct-B)",
    );
    const r = render(input);
    const parent = messageText(r.thread.parent);
    expect(parent).toContain(
      "Warden set out to read 4 accounts, 17 regions and 3 clusters (3 of 3 watched from AWS · Warden runs inside 1 of 3). 1 collector did not report; it is named on the <https://wardensec.example.test/coverage|coverage> page with its cause.",
    );
    expect(parent).not.toContain("clusters did not report");
    const run = r.thread.replies.map((x) => messageText(x.message)).find((t) => t.startsWith("*The run")) ?? "";
    expect(run).toContain("*Clusters*\n3 of 3 watched from AWS · Warden runs inside 1 of 3");
    // The summary names the consequence rather than the internal arrangement.
    expect(run).not.toContain("other clusters are in the environment");
    expect(run).toContain(
      "Warden runs inside 1 of your 3 clusters. The other 2 are watched from AWS only — their settings, access and control-plane logs — which cannot show what is written in pod specs and ConfigMaps, so the hard-coded credentials check (V-001) does not cover them.",
    );
    // A collector that did not finish is named with its cause, one tap down — and so is every cluster short of a
    // ratio that no receipt already names, so a number in a ratio always has something under it.
    expect(run).toContain(
      "*What failed, and what to do*\nacct-B/us-west-2/other-cluster — Warden does not run inside it: watched from AWS only, so the hard-coded credentials check (V-001) does not cover it",
    );
    expect(run).toContain(
      "acct-B/us-east-1/third-cluster — Warden does not run inside it: watched from AWS only, so the hard-coded credentials check (V-001) does not cover it",
    );
    expect(run).toContain("iam — read access denied: acct-B");
  });

  // The sentence a reader who never saw the design acts on. It reads right for one other cluster, says nothing
  // when Warden runs inside every cluster, and never says "Warden runs inside 0" of a home cluster whose own read
  // did not land: Warden does run there, and the receipt line says why the read is missing.
  it("says where Warden runs and what the AWS-side watch cannot show, in the singular, the plural and at zero", () => {
    const other = (name: string) => ({
      account: ACCT_B,
      region: "us-west-2" as const,
      name,
      resident: false,
      observation: "aws" as const,
      observed_from_aws: true,
      inside_reason: "NoInClusterReader" as const,
    });
    const sentence = (extra: readonly string[], homeRead = true): string => {
      const input = quietInput();
      input.coverage.clusters.push(...extra.map(other));
      if (!homeRead) {
        const k8s = input.coverage.receipts.find((x) => x.collector === "k8s");
        const row = input.coverage.clusters[0];
        if (k8s === undefined || row === undefined) throw new Error("fixture");
        Object.assign(k8s, { status: "FAILED", reason: "AccessDenied", next_token_exhausted: false });
        Object.assign(row, { inside_read_at: undefined, inside_reason: "AccessDenied" });
      }
      const parsed = DigestInput.parse(input);
      return consequenceOf(parsed, ctxOf(parsed));
    };
    expect(sentence([])).toBe(
      "Every planned read finished, so a scope with no finding in it is a scope that is clean.",
    );
    expect(sentence(["batch"])).toContain(
      " Warden runs inside 1 of your 2 clusters. The other 1 is watched from AWS only — its settings, access and control-plane logs — which cannot show what is written in pod specs and ConfigMaps, so the hard-coded credentials check (V-001) does not cover it.",
    );
    expect(sentence(["batch", "reports", "web"])).toContain(
      " Warden runs inside 1 of your 4 clusters. The other 3 are watched from AWS only — their settings, access and control-plane logs — which cannot show what is written in pod specs and ConfigMaps, so the hard-coded credentials check (V-001) does not cover them.",
    );
    const homeFailed = sentence(["batch"], false);
    expect(homeFailed).not.toContain("Warden runs inside 0");
    expect(homeFailed).toContain(
      " Both of your clusters were watched from AWS only this run — their settings, access and control-plane logs — which cannot show what is written in pod specs and ConfigMaps, so the hard-coded credentials check (V-001) does not cover them.",
    );
    const onlyHomeFailed = sentence([], false);
    expect(onlyHomeFailed).toContain(" Your 1 cluster was watched from AWS only this run — its settings,");
    expect(onlyHomeFailed).toContain("does not cover it.");
    for (const s of [sentence(["batch"]), homeFailed, onlyHomeFailed]) {
      expect(s).not.toMatch(/read from inside|cloud side|inside read/);
    }
  });
});

// The operator's rule: it works every time unless it is the human's fault, and then it says what to fix. Three
// kinds of not-OK, three renderings: expected by design prints nothing on the parent, a misconfiguration is one
// line with the fix, and only a real failure is a failure.
describe("expected conditions are not failures", () => {
  const runReplyOf = (r: ReturnType<typeof render>): string =>
    r.thread.replies.map((x) => messageText(x.message)).find((t) => t.startsWith("*The run")) ?? "";
  const boardReplyOf = (r: ReturnType<typeof render>): string =>
    r.thread.replies.map((x) => messageText(x.message)).find((t) => t.startsWith("*Weekly review")) ?? "";

  // only a cluster whose exclusion is written down in the register renders as an expected condition.
  // A cluster nobody read from inside is SKIPPED(NoInClusterReader), which is not expected — asserted below.
  it("clusters the register excludes stay in every denominator, quiet in the channel and named on the board", () => {
    const input = quietInput();
    const others = ["batch", "reports", "web"];
    input.coverage.clusters.push(
      ...others.map((name) => ({
        account: ACCT_B,
        region: "eu-central-1" as const,
        name,
        resident: false,
        observation: "excluded" as const,
        observed_from_aws: true,
        inside_reason: "ByPolicy" as const,
      })),
    );
    for (const name of others) {
      input.coverage.receipts.push(
        receipt({
          collector: "k8s",
          account: ACCT_B,
          cluster: name,
          status: "SKIPPED",
          reason: "ByPolicy",
          next_token_exhausted: false,
          pages: 0,
          items: 0,
        }),
      );
    }
    const r = render(input);
    expect(r.layout).toBe("quiet");
    const text = renderedText(r);
    // Counted, not subtracted: the denominator is four, and the day is still quiet because the exclusion is a
    // declared gap and not a read that failed.
    expect(text).toContain(
      "clusters 4/4 watched from AWS · Warden runs inside 1/4 · collectors 11/11 · controls 11/11",
    );
    expect(text).not.toContain("ByPolicy");
    const parent = messageText(r.thread.parent);
    expect(parent).toContain(
      "Warden read 4 accounts, 17 regions and 4 clusters (4 of 4 watched from AWS · Warden runs inside 1 of 4), every self-check passed, and nothing was left unread; 3 clusters were not read, as configured.",
    );
    const run = runReplyOf(r);
    expect(run).toContain("*Clusters*\n4 of 4 watched from AWS · Warden runs inside 1 of 4");
    expect(run).toContain("*Collectors*\n11 of 11 finished");
    expect(run).toContain("3 clusters were not read, as configured.");
    expect(run).not.toContain("other clusters are in the environment");
    expect(neverPostThread(DigestInput.parse(input), r.thread).ok).toBe(true);
  });

  it("a key policy that refuses everyone is a read this build does not make: stated on the parent, one weekly line", () => {
    const input = boardInput();
    const kms = input.coverage.receipts.find((x) => x.collector === "kms");
    if (kms === undefined) throw new Error("fixture");
    // The kms collector's shape: the scope drained (OK), the refused keys are declared with their denominator,
    // and the receipt recorded the call that refused them.
    kms.declared = [{ code: "KeyPolicyRefusedRead", subject: "keys", counted: 3, total: 40, members_hash: SHA_A }];
    kms.errors = [{ api: "kms:DescribeKey", code: "AccessDeniedException", count: 3 }];
    const parsed = DigestInput.parse(input);
    expect(coverageLine(parsed, ctxOf(parsed), false)).toContain("collectors 11/11 OK · controls 11/11");
    const r = render(input);
    expect(r.layout).toBe("board");
    const parent = messageText(r.thread.parent);
    // A declared read is stated, never silent: "nothing was left unread" is false while one exists.
    expect(parent).toContain(
      "every self-check passed, and the only reads not made are the ones it declares by design (kms: 3 of 40 keys; on the weekly board)",
    );
    expect(parent).not.toContain("nothing was left unread");
    expect(parent).not.toContain("did not report");
    expect(parent).not.toContain("unchecked");
    const run = runReplyOf(r);
    expect(run).not.toContain("Reads Warden does not make");
    expect(run).toContain(
      "a scope with no finding in it is a scope that is clean. The 1 read Warden declares it does not make is the one exception, stated apart.",
    );
    // The weekly line carries the call and the code the receipt recorded: what the operator sees in CloudTrail.
    expect(boardReplyOf(r)).toContain(
      "*Not measured by this build*\nkms — 3 of 40 keys refuse Warden's read by their own policy, to everyone including the account's admins (DescribeKey AccessDeniedException) (prod-acct/us-east-1)",
    );
    // On any other day the gap is in the bundle and on the trust line, and nowhere else in the thread.
    const tuesday = { ...boardInput(), now: "2026-09-15T06:20:00Z", coverage: input.coverage };
    const weekday = render(tuesday);
    expect(renderedText(weekday)).not.toContain("Not measured by this build");
    expect(messageText(weekday.thread.parent)).toContain("declares by design (kms: 3 of 40 keys; on the weekly board)");
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    expect(neverPostThread(DigestInput.parse(tuesday), weekday.thread).ok).toBe(true);
    // The uncountable form — PARTIAL(ResourcePolicy), nothing declared — is still expected, and still quiet.
    Object.assign(kms, { status: "PARTIAL", reason: "ResourcePolicy", declared: undefined, errors: [] });
    expect(messageText(render(input).thread.parent)).toContain("nothing was left unread");
  });

  it("findings a read this build does not make left UNOBSERVED are listed once a week, by kind, and count nowhere", () => {
    const input = boardInput();
    const gap = {
      ...standing("V-010", "group-1", ACCT_B, "2026-08-30T06:00:00Z"),
      state: "UNOBSERVED" as const,
      title: "Group-inherited grants not evaluated: a group record was not read this run",
      facts: { code: "GROUP_GRANTS_UNOBSERVED", declared_unobserved: true },
    };
    input.not_measured = [gap, { ...gap, account: ACCT_C }];
    const r = render(input);
    const parent = messageText(r.thread.parent);
    expect(parent).not.toContain("unchecked");
    expect(parent).not.toContain("Group-inherited");
    expect(boardReplyOf(r)).toMatch(/^\*Not measured by this build\*\n[a-z][^\n]* — 2 findings \(acct-B, acct-C\)$/m);
    expect(neverPostThread(DigestInput.parse(input), r.thread).ok).toBe(true);
  });

  it("a declared gap with a config cause is one line with the fix, and the parent counts it as a config change", () => {
    const input = dailyInput();
    const s3 = input.coverage.receipts.find((x) => x.collector === "s3");
    if (s3 === undefined) throw new Error("fixture");
    s3.declared = [
      { code: "TrailBucketRegionMismatch", subject: "trail_bucket", counted: 1, total: 1, members_hash: SHA_A },
    ];
    input.awaiting_config = 1;
    const r = render(input);
    expect(r.layout).toBe("daily");
    expect(messageText(r.thread.parent)).toContain(
      "nothing was left unread; 1 log stream hit its volume cap, as configured. 1 read needs a config change (in the thread).",
    );
    const run = runReplyOf(r);
    expect(run).toContain(
      "*What needs a config change*\ns3 — the trail bucket is outside the region this install may dial: add its region to TRAIL_BUCKET_REGION in the values file and re-render (prod-acct/us-east-1)\n1 finding waits on those changes.",
    );
    expect(run).not.toContain("What failed");
  });

  it("the router refusing the pinned model is a config change, with the router's own words", () => {
    const input = quietInput();
    input.run.state = "DEGRADED";
    input.llm = { status: "unavailable", code: "LLM_KEY_INVALID", detail: "401 invalid api key", calls: 0, usd: 0 };
    const r = render(input);
    // A refusal by the model layer is not an unread estate: the day is quiet, and the run state is the record.
    expect(r.layout).toBe("quiet");
    expect(renderedText(r)).toContain("run 01J9Q6M7A2B3C4DEFGHJKMNPQR · DEGRADED · no change");
    expect(messageText(r.thread.parent)).toContain(
      "nothing was left unread. The model layer needs a config change (in the thread).",
    );
    expect(runReplyOf(r)).toContain(
      "*What needs a config change*\nmodel — the router refused the pinned model (LLM_KEY_INVALID: 401 invalid api key); the router rejected the key: replace the router key in the sink's secret",
    );
    expect(neverPostThread(DigestInput.parse(input), r.thread).ok).toBe(true);
  });

  it("a read the allow set grants and the role was denied names the stack to redeploy", () => {
    const input = coverageInput();
    const iam = input.coverage.receipts.find((x) => x.collector === "iam" && x.account === ACCT_C);
    if (iam === undefined) throw new Error("fixture");
    iam.expected_actions_denied = ["iam:GetAccountAuthorizationDetails"];
    const r = render(input);
    expect(r.layout).toBe("coverage");
    const parent = messageText(r.thread.parent);
    expect(parent).toContain("12 unchecked");
    expect(parent).toContain(
      "did not report, and self-check C2 failed; each is named on the <https://wardensec.example.test/coverage|coverage> page with its cause. 1 read needs a config change (in the thread).",
    );
    expect(runReplyOf(r)).toContain(
      "iam — read access denied (AssumeRole AccessDenied): acct-C (2 pages) — Warden's role is denied iam:GetAccountAuthorizationDetails: redeploy the watched account stack in acct-C (R-14)",
    );
  });

  // A denial whose layer the collector named has a fix the allow set cannot supply, and the line says which;
  // a denial with no named layer, or one the R-14 line answers, keeps today's wording.
  it("a denied read whose cause the receipt carries names the layer and its fix", () => {
    const input = coverageInput();
    const at = (collector: string) => {
      const r = input.coverage.receipts.find((x) => x.collector === collector && x.account === ACCT_C);
      if (r === undefined) throw new Error("fixture");
      return r;
    };
    at("iam").errors = [{ api: "iam:ListRoles", code: "AccessDeniedException", count: 3, cause: "ScpDeny" }];
    at("ec2").errors = [{ api: "ec2:DescribeInstances", code: "AccessDenied", count: 1, cause: "VpceDeny" }];
    at("orgs").errors = [
      { api: "organizations:DescribeOrganization", code: "AccessDenied", count: 1, cause: "ResourcePolicy" },
    ];
    const parsed = DigestInput.parse(input);
    const r = render(parsed);
    const run = runReplyOf(r);
    expect(run).toMatch(
      /iam — read access denied \(ListRoles AccessDeniedException\): acct-C[^\n]* — a service control policy denies iam:ListRoles to Warden's role in acct-C; no role change lifts it — amend the SCP or exempt the role/,
    );
    // The ec2 group spans every acct-C region; the layer line is the one receipt's whatever error dominates.
    expect(run).toMatch(
      /ec2 — read access denied[^\n]*: acct-C[^\n]* — the VPC endpoint policy denies ec2:DescribeInstances; fix the endpoint policy in the hub stack/,
    );
    expect(run).toMatch(
      /orgs — read access denied \(DescribeOrganization AccessDenied\): acct-C[^\n]* — the resource's own policy refuses the read/,
    );
    // The layer clause is the config change: one per account, counted on the parent like a redeploy.
    expect(messageText(r.thread.parent)).toContain("1 read needs a config change (in the thread).");
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    // A cause the allow set answers, or none, is the R-14 line or the bare line: nothing is added here.
    at("iam").errors = [{ api: "iam:ListRoles", code: "AccessDeniedException", count: 3, cause: "IdentityPolicy" }];
    at("ec2").errors = [{ api: "ec2:DescribeInstances", code: "AccessDenied", count: 1 }];
    const bare = runReplyOf(render(DigestInput.parse(input)));
    expect(bare).toMatch(/iam — read access denied \(ListRoles AccessDeniedException\): acct-C[^\n]*\n/);
    expect(bare).not.toMatch(/(iam|ec2) — [^\n]*(denies|refuses)/);
  });

  // A denial the estate's own layer made has one fix, and the line names exactly that one: a redeploy lifts
  // no SCP, and "redeploy the hub stack" beside "no role change lifts it" told the operator to do nothing and
  // then that it would not work.
  it("an estate-layer denial names the layer clause alone, never the redeploy line, and the parent still counts the config change", () => {
    const input = coverageInput();
    const rds = input.coverage.receipts.find((x) => x.collector === "rds");
    if (rds === undefined) throw new Error("fixture");
    const scp = { api: "rds:DescribeDBInstances", code: "AccessDeniedException", count: 1, cause: "ScpDeny" as const };
    Object.assign(rds, { status: "FAILED", reason: "AccessDenied", next_token_exhausted: false, errors: [scp] });
    const layer =
      /rds — read access denied \(DescribeDBInstances AccessDeniedException\): [^\n]* — a service control policy denies rds:DescribeDBInstances to Warden's role in [^\n;]*; no role change lifts it — amend the SCP or exempt the role/;
    const redeploy =
      /rds — [^\n]*Warden's role is denied rds:DescribeDBInstances: redeploy the (?:hub|watched account) stack in [^\n]*\(R-14\)/;
    // The shape the collectors write now: the action is not in the allow set's complaint at all.
    let r = render(input);
    expect(runReplyOf(r)).toMatch(layer);
    expect(runReplyOf(r)).not.toMatch(redeploy);
    expect(messageText(r.thread.parent)).toContain("1 read needs a config change (in the thread).");
    expect(neverPostThread(DigestInput.parse(input), r.thread).ok).toBe(true);
    // The shape a collector wrote before it learned to skip the action under an estate layer: the cause wins.
    rds.expected_actions_denied = ["rds:DescribeDBInstances"];
    r = render(input);
    expect(runReplyOf(r)).toMatch(layer);
    expect(runReplyOf(r)).not.toMatch(redeploy);
    expect(messageText(r.thread.parent)).toContain("1 read needs a config change (in the thread).");
    // No cause at all: the allow set's complaint stands, and the fix is the redeploy.
    rds.errors = [{ api: scp.api, code: scp.code, count: 1 }];
    r = render(input);
    expect(runReplyOf(r)).toMatch(redeploy);
    expect(runReplyOf(r)).not.toMatch(/rds — [^\n]*service control policy/);
    expect(messageText(r.thread.parent)).toContain("1 read needs a config change (in the thread).");
    // Mixed causes on one receipt: one denial the layer made, one the allow set answers — both fixes, as today.
    rds.errors = [scp, { api: "rds:DescribeDBClusters", code: "AccessDeniedException", count: 1 }];
    r = render(input);
    expect(runReplyOf(r)).toMatch(redeploy);
    expect(runReplyOf(r)).toMatch(/rds — [^\n]*service control policy denies rds:DescribeDBInstances/);
  });

  it("self-checks count what did not apply apart from what failed, and say why each did not apply", () => {
    expect(runReplyOf(render(coverageInput()))).toContain("*Self-checks*\n10 passed · 1 failed (C2)");
    const baseline = render(baselineInput());
    expect(renderedText(baseline)).toContain("controls 8/8 (C1, C1h, C2 NA on first run)");
    expect(runReplyOf(baseline)).toContain("*Self-checks*\n8 passed · 3 n/a (C1, C1h, C2)");
    // A warming C1b on any later run is the steady state of a quiet scope: out of the denominator, and named with its
    // reason on the line and the scoreboard rather than left as a count a reader has to explain.
    const input = dailyInput();
    const events = input.coverage.receipts.find((x) => x.collector === "cloudtrail-events");
    if (events === undefined) throw new Error("fixture");
    events.controls = [
      {
        control_id: "C1b",
        scope: { account: ACCT_A, region: "us-east-1" },
        status: "NA",
        observed: { write_count_25h: 0, median_daily: null, warm_days: 3, reason: "warming" },
        expected: { min_warm_days: 7, median_fraction: 0.2 },
      },
    ];
    input.coverage.controls = { pass: 11, fail: 0, na: 1 };
    const r = render(input);
    expect(r.layout).toBe("daily");
    expect(renderedText(r)).toContain("controls 11/11 (C1b NA: warming)");
    expect(renderedText(r)).not.toContain("11/12");
    expect(runReplyOf(r)).toContain("*Self-checks*\n11 passed · 1 n/a (C1b: warming)");
    expect(messageText(r.thread.parent)).toContain("every self-check passed");
  });

  it("a real failure is still a failure: the coverage layout, the unchecked count, the cause", () => {
    const r = render(coverageInput());
    expect(r.layout).toBe("coverage");
    const parent = messageText(r.thread.parent);
    expect(parent).toContain("part of the environment unread");
    expect(parent).toContain("12 unchecked");
    const run = runReplyOf(r);
    expect(run).toContain("12 findings could not be re-checked, so none of them were marked fixed");
    expect(run).toContain("*What failed, and what to do*");
    expect(run).toContain("cloudtrail-events — throttled: prod-acct/eu-west-1 (6 pages)");
  });

  it("estateUnread: every receipt expected is a read environment; a failed self-check over them is not", () => {
    const input = quietInput();
    for (const r of input.coverage.receipts) {
      if (r.collector === "kms") Object.assign(r, { status: "PARTIAL", reason: "ResourcePolicy" });
      if (r.collector === "k8s")
        Object.assign(r, { status: "SKIPPED", reason: "ByPolicy", next_token_exhausted: false });
    }
    expect(estateUnread(input.coverage)).toBe(false);
    expect(chooseContentLayout(DigestInput.parse(input))).toBe("quiet");
    // a cluster nobody read from inside is part of the estate that went unread. The day cannot render
    // quiet over it, whatever else is clean.
    const unread = structuredClone(input);
    for (const r of unread.coverage.receipts) {
      if (r.collector === "k8s")
        Object.assign(r, { status: "SKIPPED", reason: "NoInClusterReader", next_token_exhausted: false });
    }
    expect(estateUnread(unread.coverage)).toBe(true);
    expect(chooseContentLayout(DigestInput.parse(unread))).toBe("coverage");
    input.coverage.controls = { pass: 10, fail: 1, na: 0 };
    expect(estateUnread(input.coverage)).toBe(true);
    expect(chooseContentLayout(DigestInput.parse(input))).toBe("coverage");
  });

  it("a DEGRADED run is quiet only when the model layer is all that degraded it", () => {
    const model = quietInput();
    model.run.state = "DEGRADED";
    model.run.degraded_by = ["LLM_KEY_INVALID"];
    model.llm = { status: "unavailable", code: "LLM_KEY_INVALID", calls: 0, usd: 0 };
    expect(degradedByModelOnly(DigestInput.parse(model))).toBe(true);
    expect(chooseContentLayout(DigestInput.parse(model))).toBe("quiet");
    // Evidence rejected at normalise: every receipt is OK and the rules never saw the records. main posted the
    // coverage layout for this run, and so does this — with the trust line saying why, not "nothing was left
    // unread" over evidence nobody evaluated (I1).
    const rejected = quietInput();
    rejected.run.state = "DEGRADED";
    rejected.run.degraded_by = ["NORMALISE_REJECTED"];
    const parsed = DigestInput.parse(rejected);
    expect(degradedByModelOnly(parsed)).toBe(false);
    expect(chooseContentLayout(parsed)).toBe("coverage");
    const r = render(rejected);
    expect(r.layout).toBe("coverage");
    const parent = messageText(r.thread.parent);
    expect(parent).toContain("Nothing new, but part of the environment was unread");
    expect(parent).not.toContain("nothing was left unread");
    expect(parent).toContain(
      "Every scope reported, but the rules did not see everything that was read (NORMALISE_REJECTED). The run ledger records what was left out, and a scope with no finding in it is not yet a scope that is clean.",
    );
    expect(renderedText(r)).not.toMatch(/no change|all clear/i);
    const reply = buildRunReply(parsed, ctxOf(parsed), 0, 0);
    expect(reply.consequence).toContain("the rules did not see everything that was read (NORMALISE_REJECTED)");
    expect(reply.consequence).not.toContain("is a scope that is clean");
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    // Both at once: the model note does not excuse the other.
    const both = quietInput();
    both.run.state = "DEGRADED";
    both.run.degraded_by = ["NORMALISE_REJECTED", "LLM_UNAVAILABLE"];
    both.llm = { status: "unavailable", code: "LLM_UNAVAILABLE", calls: 0, usd: 0 };
    expect(chooseContentLayout(DigestInput.parse(both))).toBe("coverage");
    // A composer that passed no notes: the model note alone decides, and a DEGRADED run whose model layer did
    // not refuse was degraded by something else.
    const bare = quietInput();
    bare.run.state = "DEGRADED";
    expect(chooseContentLayout(DigestInput.parse(bare))).toBe("coverage");
    expect(messageText(render(bare).thread.parent)).toContain(
      "the rules did not see everything that was read (DEGRADED)",
    );
  });

  // The runner records STEP_<NAME>_BREACHED for a step that breached its wall with on_breach "degraded" and
  // unions it into the digest's degrade notes. The model layer being out of credits on the same run is the
  // owner's own example: a day whose rules never finished must not read as a clean day because the model note
  // sat beside the breach.
  it("a breached step is a reason whatever the model layer said: coverage layout, the step named in plain words, and the gate refuses a quiet day over it", () => {
    const both = quietInput();
    both.run.state = "DEGRADED";
    both.run.degraded_by = ["LLM_KEY_EXHAUSTED", "STEP_CORRELATE_BREACHED"];
    both.llm = { status: "unavailable", code: "LLM_KEY_EXHAUSTED", calls: 0, usd: 0 };
    const parsed = DigestInput.parse(both);
    expect(degradedByModelOnly(parsed)).toBe(false);
    expect(rulesBlind(parsed)).toEqual(["STEP_CORRELATE_BREACHED"]);
    expect(chooseContentLayout(parsed)).toBe("coverage");
    const r = render(both);
    expect(r.layout).toBe("coverage");
    const parent = messageText(r.thread.parent);
    expect(parent).toContain("Nothing new, but part of the environment was unread");
    expect(parent).not.toContain("nothing was left unread");
    expect(parent).toContain(
      "Every scope reported, but the correlate step ran out of time; this run's findings are incomplete. The run ledger records what was left out, and a scope with no finding in it is not yet a scope that is clean. The model layer needs a config change (in the thread).",
    );
    expect(parent).not.toContain("STEP_CORRELATE_BREACHED");
    const reply = buildRunReply(parsed, ctxOf(parsed), 0, 0);
    expect(reply.consequence).toBe(
      "the correlate step ran out of time; this run's findings are incomplete, so a scope with no finding in it is not yet a scope that is clean.",
    );
    expect(renderedText(r)).not.toMatch(/no change|all clear/i);
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    // The gate's own allClear: the quiet layout rendered for a clean run is refused against this run's input.
    const quiet = render(quietInput());
    expect(neverPostThread(parsed, quiet.thread).ok).toBe(false);
    expect(neverPostThread(parsed, quiet.thread).violations.map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    expect(
      neverPostThread(
        DigestInput.parse({ ...both, run: { ...both.run, degraded_by: ["LLM_KEY_EXHAUSTED"] } }),
        quiet.thread,
      ).ok,
    ).toBe(true);
    // The token is the runner's record of the breach, and it is read whatever the state field says.
    const partial = quietInput();
    partial.run.state = "PARTIAL";
    partial.run.degraded_by = ["STEP_RULES_BREACHED"];
    expect(chooseContentLayout(DigestInput.parse(partial))).toBe("coverage");
    expect(messageText(render(partial).thread.parent)).toContain("the rules step ran out of time");
    // Two steps read as one clause; a composition note keeps its token beside them.
    const three = quietInput();
    three.run.state = "DEGRADED";
    three.run.degraded_by = ["STEP_DIFF_BREACHED", "NORMALISE_REJECTED", "STEP_RULES_BREACHED"];
    expect(messageText(render(three).thread.parent)).toContain(
      "Every scope reported, but the diff and rules steps ran out of time; this run's findings are incomplete and the rules did not see everything that was read (NORMALISE_REJECTED).",
    );
  });

  // The collect step grades a run PARTIAL for a cell it abandoned at the step deadline as well as for a receipt
  // it cannot call clean; the abandoned cell writes no receipt, and another collector's receipt in the same
  // region keeps the region from reading as unvisited.

  it("the model step's own breach is the model layer's: a rules-only day that says the check ran out of time, never an unread environment", () => {
    const both = quietInput();
    both.run.state = "DEGRADED";
    both.run.degraded_by = ["LLM_REJECTED", "STEP_MODEL_BREACHED"];
    both.llm = { status: "rejected", code: "LLM_STAGE_ERROR", calls: 0, usd: 0, violations: 1 };
    const parsed = DigestInput.parse(both);
    expect(degradedByModelOnly(parsed)).toBe(true);
    expect(rulesBlind(parsed)).toEqual([]);
    expect(chooseContentLayout(parsed)).not.toBe("coverage");
    const r = render(both);
    expect(r.layout).not.toBe("coverage");
    const text = renderedText(r);
    expect(text).toContain("the model step ran out of time");
    expect(text).not.toContain("findings are incomplete");
    expect(text).not.toContain("STEP_MODEL_BREACHED");
  });
  // The collect walls are on_breach "partial", and the round-2 reading of the state alone was overwritten by
  // any later DEGRADED: the runner now records the breach for those walls too, and the note is read like the
  // others — the out-of-credits day over a hung collect cell is not a clean day.
  it("a collect wall the stage never returned from is a breach like the others: coverage layout, the step in plain words, and the gate refuses a quiet day over it", () => {
    const both = quietInput();
    both.run.state = "DEGRADED";
    both.run.degraded_by = ["LLM_KEY_EXHAUSTED", "STEP_COLLECT_AWS_BREACHED"];
    both.llm = { status: "unavailable", code: "LLM_KEY_EXHAUSTED", calls: 0, usd: 0 };
    const parsed = DigestInput.parse(both);
    expect(degradedByModelOnly(parsed)).toBe(false);
    expect(rulesBlind(parsed)).toEqual(["STEP_COLLECT_AWS_BREACHED"]);
    expect(chooseContentLayout(parsed)).toBe("coverage");
    const r = render(both);
    expect(r.layout).toBe("coverage");
    const parent = messageText(r.thread.parent);
    expect(parent).toContain(
      "Every scope reported, but the AWS collect step ran out of time; this run's findings are incomplete. The run ledger records what was left out, and a scope with no finding in it is not yet a scope that is clean. The model layer needs a config change (in the thread).",
    );
    expect(parent).not.toContain("nothing was left unread");
    expect(parent).not.toContain("STEP_COLLECT_AWS_BREACHED");
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    const quiet = render(quietInput());
    expect(neverPostThread(parsed, quiet.thread).violations.map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    // The cluster read's wall, and the state the table gives it, read the same way.
    expect(stepBreached("STEP_COLLECT_K8S_BREACHED")).toBe("Kubernetes collect");
    const k8s = quietInput();
    k8s.run.state = "PARTIAL";
    k8s.run.degraded_by = ["STEP_COLLECT_K8S_BREACHED"];
    expect(chooseContentLayout(DigestInput.parse(k8s))).toBe("coverage");
    expect(messageText(render(k8s).thread.parent)).toContain(
      "the Kubernetes collect step ran out of time; this run's findings are incomplete",
    );
  });

  // A stage that returned inside the grace but past its wall has whole output: the runner records STEP_<NAME>_OVERRAN,
  // the state stands, and the digest owes the reader one line of fine print and no doubt about the findings above it.
  it("a step that overran its wall with its output whole never blinds: the day stays quiet or daily, one line of fine print, and the gate lets the quiet day post", () => {
    expect(stepOverran("STEP_RULES_OVERRAN")).toBe("rules");
    expect(stepOverran("STEP_RULES_BREACHED")).toBeUndefined();
    const quiet = quietInput();
    quiet.run.state = "DEGRADED";
    quiet.run.degraded_by = ["STEP_RULES_OVERRAN"];
    const parsed = DigestInput.parse(quiet);
    expect(rulesBlind(parsed)).toEqual([]);
    expect(chooseContentLayout(parsed)).toBe("quiet");
    const r = render(quiet);
    expect(r.layout).toBe("quiet");
    const text = renderedText(r);
    expect(text).toContain("run 01J9Q6M7A2B3C4DEFGHJKMNPQR · DEGRADED · no change");
    expect(r.doc.tail).toContain("run: the rules step overran its wall; its output is whole");
    expect(text).not.toContain("findings are incomplete");
    expect(text).not.toContain("ran out of time");
    expect(text).not.toContain("STEP_RULES_OVERRAN");
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    // Beside the model layer's own note the run is still the model layer's day.
    const both = quietInput();
    both.run.state = "DEGRADED";
    both.run.degraded_by = ["LLM_KEY_EXHAUSTED", "STEP_RULES_OVERRAN"];
    both.llm = { status: "unavailable", code: "LLM_KEY_EXHAUSTED", calls: 0, usd: 0 };
    expect(degradedByModelOnly(DigestInput.parse(both))).toBe(true);
    expect(render(both).layout).toBe("quiet");
    expect(renderedText(render(both))).toContain("run: the rules step overran its wall; its output is whole");
    // Two steps read as one line; a daily and a coverage day carry it in the same place.
    const daily = dailyInput();
    daily.run.state = "DEGRADED";
    daily.run.degraded_by = ["STEP_DIFF_OVERRAN", "STEP_RULES_OVERRAN"];
    expect(overranLine(daily)).toBe("run: the diff and rules steps overran their walls; their output is whole");
    const d = render(daily);
    expect(d.layout).toBe("daily");
    expect(d.doc.tail).toContain("run: the diff and rules steps overran their walls; their output is whole");
    // A collect overrun on a day the receipts make: the line records the wall and claims nothing whole beside
    // "did not report".
    const cov = coverageInput();
    cov.run.degraded_by = ["STEP_COLLECT_AWS_OVERRAN"];
    const c = render(cov);
    expect(c.layout).toBe("coverage");
    expect(c.doc.tail).toContain("run: the AWS collect step overran its wall");
    expect(renderedText(c)).not.toContain("output is whole");
    expect(neverPostThread(DigestInput.parse(cov), c.thread).ok).toBe(true);
    // An overrun beside a breach: the breach blinds, the overrun is fine print, and the two are never confused.
    const mixed = quietInput();
    mixed.run.state = "DEGRADED";
    mixed.run.degraded_by = ["STEP_RULES_OVERRAN", "STEP_DIFF_BREACHED"];
    expect(rulesBlind(DigestInput.parse(mixed))).toEqual(["STEP_DIFF_BREACHED"]);
    const m = render(mixed);
    expect(m.layout).toBe("coverage");
    expect(messageText(m.thread.parent)).toContain("the diff step ran out of time; this run's findings are incomplete");
    expect(messageText(m.thread.parent)).not.toContain("rules step");
    expect(m.doc.tail).toContain("run: the rules step overran its wall; its output is whole");
  });

  // For the two collect steps a grace return is also the abandonment path: the wall rejects every queued cell
  // and the stage returns PARTIAL with the receipts it finished. The renderer trusts a collect OVERRAN no
  // further than the stage's own evidence — a run that read less than the estate never posts as a clean day.
  it("a collect overrun the stage's evidence contradicts is the breach it is: coverage layout, the step in plain words once, no whole claim, and the gate refuses the quiet day", () => {
    // (a) COLLECT_PARTIAL beside the OVERRAN with every recorded receipt OK: the stage graded the run, and the
    // model layer out of credits beside it does not make it the model's day.
    const cut = quietInput();
    cut.run.state = "DEGRADED";
    cut.run.degraded_by = ["LLM_KEY_EXHAUSTED", "COLLECT_PARTIAL", "STEP_COLLECT_AWS_OVERRAN"];
    cut.llm = { status: "unavailable", code: "LLM_KEY_EXHAUSTED", calls: 0, usd: 0 };
    const parsed = DigestInput.parse(cut);
    expect(estateUnread(parsed.coverage)).toBe(false);
    expect(degradedByModelOnly(parsed)).toBe(false);
    expect(rulesBlind(parsed)).toEqual(["STEP_COLLECT_AWS_OVERRAN", "COLLECT_PARTIAL"]);
    expect(chooseContentLayout(parsed)).toBe("coverage");
    const r = render(cut);
    expect(r.layout).toBe("coverage");
    const parent = messageText(r.thread.parent);
    expect(parent).toContain("Nothing new, but part of the environment was unread");
    expect(parent).toContain(
      "Every scope reported, but the AWS collect step ran out of time; this run's findings are incomplete and the rules did not see everything that was read (COLLECT_PARTIAL). The run ledger records what was left out, and a scope with no finding in it is not yet a scope that is clean. The model layer needs a config change (in the thread).",
    );
    expect(parent).not.toContain("abandoned a planned read");
    expect(parent).not.toContain("nothing was left unread");
    const text = renderedText(r);
    expect(text).not.toContain("output is whole");
    expect(text).not.toContain("STEP_COLLECT_AWS_OVERRAN");
    expect(overranLine(parsed)).toBeUndefined();
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    const quiet = render(quietInput());
    expect(neverPostThread(parsed, quiet.thread).violations.map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    // The state the stage itself leaves, with no later degrade: the same reading, the clause once.
    const partial = quietInput();
    partial.run.state = "PARTIAL";
    partial.run.degraded_by = ["COLLECT_PARTIAL", "STEP_COLLECT_AWS_OVERRAN"];
    expect(rulesBlind(DigestInput.parse(partial))).toEqual(["STEP_COLLECT_AWS_OVERRAN"]);
    const p = render(partial);
    expect(p.layout).toBe("coverage");
    expect(messageText(p.thread.parent)).toContain(
      "Every scope reported, but the AWS collect step ran out of time; this run's findings are incomplete.",
    );
    expect(renderedText(p)).not.toContain("output is whole");
    // (b) The masking case: a standing expected PARTIAL beside the abandoned cell must not explain the grade
    // away, or the run that read less than the estate posts the quiet layout with a whole line under it.
    const masked = quietInput();
    masked.run.state = "DEGRADED";
    masked.run.degraded_by = ["LLM_KEY_EXHAUSTED", "COLLECT_PARTIAL", "STEP_COLLECT_AWS_OVERRAN"];
    masked.llm = { status: "unavailable", code: "LLM_KEY_EXHAUSTED", calls: 0, usd: 0 };
    const kms = masked.coverage.receipts.find((x) => x.collector === "kms");
    if (kms === undefined) throw new Error("fixture");
    Object.assign(kms, { status: "PARTIAL", reason: "ResourcePolicy" });
    const m = DigestInput.parse(masked);
    expect(estateUnread(m.coverage)).toBe(false);
    expect(rulesBlind(m)).toContain("STEP_COLLECT_AWS_OVERRAN");
    expect(chooseContentLayout(m)).toBe("coverage");
    const mr = render(masked);
    expect(mr.layout).toBe("coverage");
    expect(messageText(mr.thread.parent)).toContain("the AWS collect step ran out of time");
    expect(messageText(mr.thread.parent)).not.toContain("nothing was left unread");
    expect(renderedText(mr)).not.toContain("output is whole");
    expect(neverPostThread(m, mr.thread).ok).toBe(true);
    expect(neverPostThread(m, quiet.thread).violations.map((v) => v.code)).toContain("FALSE_ALL_CLEAR");
    // A planned cell with no receipt beside the note reads the same way without any PARTIAL grade: here the
    // resident cluster, on the Kubernetes collect's own wall.
    const silent = quietInput();
    silent.run.state = "PARTIAL";
    silent.run.degraded_by = ["STEP_COLLECT_K8S_OVERRAN"];
    silent.coverage.receipts = silent.coverage.receipts.filter((x) => x.collector !== "k8s");
    const s = DigestInput.parse(silent);
    expect(estateUnread(s.coverage)).toBe(true);
    expect(rulesBlind(s)).toEqual(["STEP_COLLECT_K8S_OVERRAN"]);
    const sr = render(silent);
    expect(sr.layout).toBe("coverage");
    expect(renderedText(sr)).not.toContain("output is whole");
    expect(neverPostThread(s, sr.thread).ok).toBe(true);
    // (c) The note alone with every planned cell receipted is the stage's word that nothing was abandoned:
    // the PARTIAL is the wall's, the day is quiet, and the fine print says so.
    const whole = quietInput();
    whole.run.state = "PARTIAL";
    whole.run.degraded_by = ["STEP_COLLECT_AWS_OVERRAN"];
    const w = DigestInput.parse(whole);
    expect(rulesBlind(w)).toEqual([]);
    expect(chooseContentLayout(w)).toBe("quiet");
    const wr = render(whole);
    expect(wr.layout).toBe("quiet");
    expect(wr.doc.tail).toContain("run: the AWS collect step overran its wall; its output is whole");
    expect(renderedText(wr)).not.toContain("findings are incomplete");
    expect(neverPostThread(w, wr.thread).ok).toBe(true);
    // (d) A step whose stage returns whole values or nothing keeps its line and blinds nothing, beside the
    // stage's grade included: the grade is the receipts' story, not the rules step's.
    const rules = quietInput();
    rules.run.state = "DEGRADED";
    rules.run.degraded_by = ["STEP_RULES_OVERRAN"];
    expect(rulesBlind(DigestInput.parse(rules))).toEqual([]);
    expect(render(rules).layout).toBe("quiet");
    expect(render(rules).doc.tail).toContain("run: the rules step overran its wall; its output is whole");
  });

  // A DEGRADED state is explained by a degrading wall's overrun (rows 5-9: the state is that wall's) and by nothing
  // else that leaves no note. The collect walls grade PARTIAL, so a DEGRADED with only a collect overrun beside it was
  // written by something silent, and silence reads as rules-blind.
  it("a DEGRADED that only a collect overrun sits beside is unexplained: the bare state is the reason, never a quiet day", () => {
    const bare = quietInput();
    bare.run.state = "DEGRADED";
    bare.run.degraded_by = ["STEP_COLLECT_AWS_OVERRAN"];
    const parsed = DigestInput.parse(bare);
    expect(rulesBlind(parsed)).toEqual(["DEGRADED"]);
    expect(chooseContentLayout(parsed)).toBe("coverage");
    const r = render(bare);
    expect(messageText(r.thread.parent)).toContain("the rules did not see everything that was read (DEGRADED)");
    expect(renderedText(r)).not.toContain("output is whole");
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    expect(neverPostThread(parsed, render(quietInput()).thread).ok).toBe(false);
    // A degrading wall's own overrun explains its state, beside a collect overrun or alone.
    const explained = quietInput();
    explained.run.state = "DEGRADED";
    explained.run.degraded_by = ["STEP_COLLECT_AWS_OVERRAN", "STEP_DIFF_OVERRAN"];
    expect(rulesBlind(DigestInput.parse(explained))).toEqual([]);
    expect(render(explained).layout).toBe("quiet");
    expect(render(explained).doc.tail).toContain(
      "run: the AWS collect and diff steps overran their walls; their output is whole",
    );
  });

  // The quiet line's DEGRADED needs its cause beside it: a model step that passed its wall with verified
  // verdicts printed nothing, because the status line is undefined for verified and the wall suffix hung off it.
  it("the model step passing its wall with its verdicts in hand is said on a quiet day, never a bare DEGRADED", () => {
    for (const [note, status] of [
      ["STEP_MODEL_OVERRAN", "verified"],
      ["STEP_MODEL_BREACHED", "cached"],
    ] as const) {
      const quiet = quietInput();
      quiet.run.state = "DEGRADED";
      quiet.run.degraded_by = [note];
      quiet.llm = { status, calls: 2, usd: 0.31 };
      const parsed = DigestInput.parse(quiet);
      // The breach is the model layer's note; the overrun is no note at all to the chooser.
      if (note === "STEP_MODEL_BREACHED") expect(degradedByModelOnly(parsed)).toBe(true);
      expect(rulesBlind(parsed)).toEqual([]);
      const r = render(quiet);
      expect(r.layout).toBe("quiet");
      expect(r.doc.tail).toContain("llm: the model step overran its wall; its verdicts are complete");
      expect(overranLine(parsed)).toBeUndefined();
      expect(renderedText(r)).not.toContain("findings are incomplete");
      expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    }
    // With a failed status the status line carries the wall, as before.
    const failed = quietInput();
    failed.run.state = "DEGRADED";
    failed.run.degraded_by = ["LLM_KEY_EXHAUSTED", "STEP_MODEL_OVERRAN"];
    failed.llm = { status: "unavailable", code: "LLM_KEY_EXHAUSTED", calls: 0, usd: 0 };
    expect(render(failed).doc.tail).toContain(
      "llm: narrative unavailable (LLM_KEY_EXHAUSTED) — rules-only digest; the model step overran its wall",
    );
  });

  it("a PARTIAL run none of whose receipts explain it was cut short: coverage layout, never quiet", () => {
    const cut = quietInput();
    cut.run.state = "PARTIAL";
    cut.run.degraded_by = ["COLLECT_PARTIAL"];
    expect(estateUnread(cut.coverage)).toBe(false);
    expect(rulesBlind(DigestInput.parse(cut))).toEqual([CELL_ABANDONED]);
    expect(chooseContentLayout(DigestInput.parse(cut))).toBe("coverage");
    const r = render(cut);
    expect(r.layout).toBe("coverage");
    expect(messageText(r.thread.parent)).toContain(
      "Every scope reported, but the collect step abandoned a planned read at its deadline and wrote no receipt for it; this run's findings are incomplete.",
    );
    expect(neverPostThread(DigestInput.parse(cut), r.thread).ok).toBe(true);
    expect(neverPostThread(DigestInput.parse(cut), render(quietInput()).thread).ok).toBe(false);
    // A manifest with no notes says the same thing through its state alone.
    const bare = quietInput();
    bare.run.state = "PARTIAL";
    expect(chooseContentLayout(DigestInput.parse(bare))).toBe("coverage");
    // Regression: the planner-written cluster skips of a multi-cluster estate must not be read as receipts
    // that EXPLAIN a PARTIAL. They are scopes excluded before any call, and the collect stage grades PARTIAL only
    // from cells it ran — so CELL_ABANDONED, the only mechanism that names a planned read the collect step
    // dropped at its deadline without writing a receipt, has to survive them. It did not: taking
    // `NoInClusterReader` out of EXPECTED_SKIP turned this sentence off on every run, forever.
    const estate = quietInput();
    estate.run.state = "PARTIAL";
    estate.run.degraded_by = ["COLLECT_PARTIAL"];
    for (const name of ["batch", "reports", "web"]) {
      estate.coverage.clusters.push({
        account: ACCT_A,
        region: "eu-central-1",
        name,
        resident: false,
        observation: "aws" as const,
        observed_from_aws: true,
        inside_reason: "NoInClusterReader" as const,
      });
      estate.coverage.receipts.push(
        receipt({
          collector: "k8s",
          account: ACCT_A,
          cluster: name,
          status: "SKIPPED",
          reason: "NoInClusterReader",
          next_token_exhausted: false,
          pages: 0,
          items: 0,
        }),
      );
    }
    const parsedEstate = DigestInput.parse(estate);
    expect(rulesBlind(parsedEstate)).toEqual([CELL_ABANDONED]);
    // And the clause it feeds still reaches the reader: the parent's sentence takes the estate-unread branch on
    // this day, so the run reply is where the cause is named.
    expect(consequenceOf(parsedEstate, ctxOf(parsedEstate))).toContain(
      "the collect step abandoned a planned read at its deadline and wrote no receipt for it",
    );
    // A PARTIAL the receipts do explain is the receipts' story: an expected PARTIAL is still a quiet day, and a
    // read that did not finish is the coverage layout by the receipt, not by this test.
    const expected = quietInput();
    expected.run.state = "PARTIAL";
    expected.run.degraded_by = ["COLLECT_PARTIAL"];
    const kms = expected.coverage.receipts.find((x) => x.collector === "kms");
    if (kms === undefined) throw new Error("fixture");
    Object.assign(kms, { status: "PARTIAL", reason: "ResourcePolicy" });
    expect(rulesBlind(DigestInput.parse(expected))).toEqual([]);
    expect(chooseContentLayout(DigestInput.parse(expected))).toBe("quiet");
  });

  it("a denied read past the five-group cap keeps its remediation line", () => {
    const input = coverageInput();
    input.coverage.receipts = coverage().receipts;
    input.coverage.receipts.push(receipt({ collector: "ec2", account: ACCT_A, region: "us-east-1" }));
    const ec2 = input.coverage.receipts.filter((x) => x.collector === "ec2" && x.account !== ACCT_A);
    const reasons = ["Throttled", "Timeout", "ByteBudget", "ReadFailed", "PaginationIncomplete"] as const;
    reasons.forEach((reason, i) => {
      for (const r of ec2.slice(i * 2, i * 2 + 2))
        Object.assign(r, { status: "PARTIAL", reason, next_token_exhausted: false });
    });
    const iam = input.coverage.receipts.find((x) => x.collector === "iam" && x.account === ACCT_B);
    const rds = input.coverage.receipts.find((x) => x.collector === "rds");
    if (iam === undefined || rds === undefined) throw new Error("fixture");
    Object.assign(iam, {
      status: "FAILED",
      reason: "AccessDenied",
      next_token_exhausted: false,
      expected_actions_denied: ["iam:GetAccountAuthorizationDetails"],
    });
    Object.assign(rds, { status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    const r = render(input);
    const run = runReplyOf(r);
    // Five two-scope groups come first; the one-scope denied group is sixth and the one-scope rds group seventh.
    expect(run).toContain("+1 further gap; all of them are in the run bundle.");
    expect(run).toContain(
      "iam — read access denied: acct-B (2 pages) — Warden's role is denied iam:GetAccountAuthorizationDetails: redeploy the watched account stack in acct-B (R-14)",
    );
    expect(run).not.toContain("rds — throttled");
    expect(messageText(r.thread.parent)).toContain("1 read needs a config change (in the thread).");
  });

  it("a resident cluster the config skipped is not read in full, and the parent says so as configured", () => {
    const input = quietInput();
    const k8s = input.coverage.receipts.find((x) => x.collector === "k8s");
    const row = input.coverage.clusters[0];
    if (k8s === undefined || row === undefined) throw new Error("fixture");
    Object.assign(k8s, { status: "SKIPPED", reason: "ByPolicy", next_token_exhausted: false });
    // A run that skipped the read writes the reason on the row, never a read timestamp: the manifest and the
    // receipt say the same thing or one of them is lying.
    Object.assign(row, { inside_read_at: undefined, inside_reason: "ByPolicy" });
    const parsed = DigestInput.parse(input);
    expect(coverageCounts(parsed.coverage, ctxOf(parsed)).clusters).toEqual([0, 1]);
    const r = render(input);
    expect(r.layout).toBe("quiet");
    expect(renderedText(r)).toContain("clusters 1/1 watched from AWS · Warden runs inside 0/1 · collectors 11/11");
    const parent = messageText(r.thread.parent);
    expect(parent).toContain(
      "every self-check passed, and nothing was left unread; 1 cluster was not read, as configured.",
    );
    expect(parent).not.toContain("did not report");
    const reply = buildRunReply(parsed, ctxOf(parsed), 0, 0);
    expect(reply.fields).toContain("*Clusters*\n1 of 1 watched from AWS · Warden runs inside 0 of 1");
    expect(reply.consequence).toContain("is a scope that is clean. 1 cluster was not read, as configured.");
    expect(neverPostThread(parsed, r.thread).ok).toBe(true);
    // The cluster that was read is read in full only when its receipt is OK.
    Object.assign(k8s, { status: "OK", reason: undefined, next_token_exhausted: true });
    Object.assign(row, { inside_read_at: "2026-09-08T06:00:00.000Z", inside_reason: undefined });
    expect(coverageCounts(DigestInput.parse(input).coverage, ctxOf(parsed)).clusters).toEqual([1, 1]);
  });

  it("n/a controls are joined with semicolons once any names a reason, so a bare control does not borrow its neighbour's", () => {
    const input = dailyInput();
    const events = input.coverage.receipts.find((x) => x.collector === "cloudtrail-events");
    const iam = input.coverage.receipts.find((x) => x.collector === "iam");
    if (events === undefined || iam === undefined) throw new Error("fixture");
    const na = (control_id: "C1b" | "C4" | "C8", observed: Record<string, string> | null) => ({
      control_id,
      scope: { account: ACCT_A, region: "us-east-1" as const },
      status: "NA" as const,
      observed,
      expected: null,
    });
    events.controls = [na("C1b", { reason: "warming" }), na("C8", { reason: "receipt_not_ok" })];
    iam.controls = [na("C4", null)];
    input.coverage.controls = { pass: 11, fail: 0, na: 3 };
    const r = render(input);
    expect(renderedText(r)).toContain("controls 11/11 (C1b NA: warming; C4 NA; C8 NA: receipt_not_ok)");
    expect(runReplyOf(r)).toContain("*Self-checks*\n11 passed · 3 n/a (C1b: warming; C4; C8: receipt_not_ok)");
  });

  it("findings a policy held are on the board apart from the build's gaps, with a fix line where the policy is a config value", () => {
    const input = boardInput();
    const skipped = receipt({ collector: "ec2", account: ACCT_B, region: "us-west-2" });
    Object.assign(skipped, { status: "SKIPPED", reason: "ByPolicy", next_token_exhausted: false, pages: 0, items: 0 });
    input.coverage.receipts = input.coverage.receipts.map((x) =>
      x.collector === "ec2" && x.account === ACCT_B && x.region === "us-west-2" ? skipped : x,
    );
    const heldAt = (key: string) => ({
      ...standing("V-010", key, ACCT_B, "2026-08-30T06:00:00Z"),
      state: "UNOBSERVED" as const,
      region: "us-west-2" as const,
      title: "An instance profile grants admin to every machine in the region",
      facts: {},
    });
    const held = heldAt("group-1");
    input.not_read_by_policy = [held, heldAt("group-2")];
    const r = render(input);
    expect(boardReplyOf(r)).toMatch(
      /^\*Not read by this environment's policy\*\n[a-z][^\n]* — 2 findings \(acct-B\)$/m,
    );
    expect(boardReplyOf(r)).not.toContain("Not measured by this build");
    expect(runReplyOf(r)).toContain(
      "*What needs a config change*\nregions — 2 findings wait on us-west-2, which the regions list excludes: add it to regions in config.yaml and re-render (acct-B)",
    );
    expect(messageText(r.thread.parent)).toContain("1 read needs a config change (in the thread).");
    expect(neverPostThread(DigestInput.parse(input), r.thread).ok).toBe(true);
    // The resident cluster with kubernetes.enabled false: the same, with the value to set.
    const cluster = boardInput();
    const k8s = cluster.coverage.receipts.find((x) => x.collector === "k8s");
    if (k8s === undefined) throw new Error("fixture");
    Object.assign(k8s, { status: "SKIPPED", reason: "ByPolicy", next_token_exhausted: false });
    cluster.not_read_by_policy = [{ ...held, account: ACCT_A, region: undefined, cluster: "reference-cluster" }];
    expect(runReplyOf(render(cluster))).toContain(
      "k8s — 1 finding waits on the resident cluster, which kubernetes.enabled: false excludes: set it to true in config.yaml and re-render (prod-acct)",
    );
    // A key policy that refuses everyone is the estate's: stated on the board, no fix line.
    const key = boardInput();
    key.not_read_by_policy = [{ ...held, region: "us-east-1" }];
    expect(boardReplyOf(render(key))).toContain("*Not read by this environment's policy*");
    expect(runReplyOf(render(key))).not.toContain("*What needs a config change*");
    // An account-wide finding beside the excluded region: the region's skip did not hold it, so no regions line.
    input.not_read_by_policy = [{ ...held, region: undefined }];
    const wide = render(input);
    expect(runReplyOf(wide)).not.toContain("regions — ");
    expect(runReplyOf(wide)).not.toContain("*What needs a config change*");
    expect(boardReplyOf(wide)).toContain("*Not read by this environment's policy*");
  });

  it("the account-wide S3 read with no route is a config change, with the host to add", () => {
    const input = dailyInput();
    const s3 = input.coverage.receipts.find((x) => x.collector === "s3");
    if (s3 === undefined) throw new Error("fixture");
    s3.declared = [{ code: "S3ControlUnrouted", subject: "account_pab", counted: 1, total: 1, members_hash: SHA_A }];
    s3.errors = [{ api: "s3control:GetPublicAccessBlock", code: "S3ControlUnrouted", count: 1 }];
    input.awaiting_config = 1;
    const r = render(input);
    expect(r.layout).toBe("daily");
    expect(messageText(r.thread.parent)).toContain(
      "nothing was left unread; 1 log stream hit its volume cap, as configured. 1 read needs a config change (in the thread).",
    );
    expect(runReplyOf(r)).toContain(
      "*What needs a config change*\ns3 — the account-wide S3 setting was not read: config network.proxied_home_hosts does not list this account's S3 Control host, so the egress proxy refuses it; name the account in the console at /settings#s-scope-accounts and the next release the install adopts lists its host (prod-acct/us-east-1)\n1 finding waits on those changes.",
    );
    // A config cause is named every run, never parked on the weekly board.
    expect(boardReplyOf(render({ ...boardInput(), coverage: input.coverage }))).not.toContain("S3 setting");
    expect(neverPostThread(DigestInput.parse(input), r.thread).ok).toBe(true);
  });

  it("the trail-bucket fix names the bucket's region when the gap carries one", () => {
    const input = dailyInput();
    const s3 = input.coverage.receipts.find((x) => x.collector === "s3");
    if (s3 === undefined) throw new Error("fixture");
    s3.declared = [
      { code: "TrailBucketRegionMismatch", subject: "trail_bucket", counted: 1, total: 1, members_hash: SHA_A },
    ];
    s3.errors = [{ api: "s3:GetBucketLocation", code: "TrailBucketRegionMismatch", count: 1 }];
    const parsed = DigestInput.parse(input);
    const without = buildRunReply(parsed, ctxOf(parsed), 0, 0).gaps.join("\n");
    // The receipt's own code is the gap's code: not repeated as an error.
    expect(without).toContain(
      "s3 — the trail bucket is outside the region this install may dial: add its region to TRAIL_BUCKET_REGION in the values file and re-render (prod-acct/us-east-1)",
    );
    // The gap's schema is the model's; a region on it is read when present and never required.
    const gap = parsed.coverage.receipts.find((x) => x.collector === "s3")?.declared?.[0];
    if (gap === undefined) throw new Error("fixture");
    Object.assign(gap, { region: "eu-central-1" });
    expect(buildRunReply(parsed, ctxOf(parsed), 0, 0).gaps.join("\n")).toContain(
      "s3 — the trail bucket is outside the region this install may dial: add its region (eu-central-1) to TRAIL_BUCKET_REGION in the values file and re-render (prod-acct/us-east-1)",
    );
  });

  it("denied reads count per account: one stack redeploy fixes every denied read in it", () => {
    const input = coverageInput();
    for (const r of input.coverage.receipts) {
      if (r.account !== ACCT_C) continue;
      if (r.collector === "iam") r.expected_actions_denied = ["iam:GetAccountAuthorizationDetails"];
      if (r.collector === "ec2") r.expected_actions_denied = ["ec2:DescribeInstances"];
    }
    expect(messageText(render(input).thread.parent)).toContain("1 read needs a config change (in the thread).");
    const hub = input.coverage.receipts.find((x) => x.collector === "iam" && x.account === ACCT_A);
    if (hub === undefined) throw new Error("fixture");
    hub.expected_actions_denied = ["iam:GetAccountAuthorizationDetails"];
    expect(messageText(render(input).thread.parent)).toContain("2 reads need a config change (in the thread).");
  });

  it("a quiet write stream is a failed self-check with its numbers and what to check, not an unfinished read", () => {
    const input = dailyInput();
    input.coverage.receipts.push(
      receipt({
        collector: "cloudtrail-events",
        account: ACCT_A,
        region: "us-west-2",
        status: "PARTIAL",
        reason: "WriteStreamQuiet",
        pages: 4,
        controls: [
          {
            control_id: "C1b",
            scope: { account: ACCT_A, region: "us-west-2" },
            status: "FAIL",
            observed: { write_count_25h: 2, median_daily: 40, warm_days: 12 },
            expected: {
              min_write_count: 8,
              median_daily: 40,
              check: {
                trail: ["IsLogging", "LatestDeliveryTime"],
                events_25h: ["StopLogging", "UpdateTrail", "DeleteTrail", "PutEventSelectors"],
              },
            },
          },
        ],
      }),
    );
    input.coverage.controls = { pass: 11, fail: 1, na: 0 };
    input.resolved = [];
    input.counts = { ...input.counts, resolved: 0 };
    const r = render(input);
    expect(r.layout).toBe("coverage");
    const run = runReplyOf(r);
    expect(run).toContain(
      "*What failed, and what to do*\ncloudtrail-events — far less write activity than usual: check the trail's IsLogging and LatestDeliveryTime, and the 25 h window for StopLogging, UpdateTrail, DeleteTrail or PutEventSelectors: prod-acct/us-west-2 (2 writes in 25 h, at least 8 expected, median 40 a day over 12 days)",
    );
    expect(run).toContain("self-check C1b failed");
    expect(run).not.toContain("planned read did not finish");
    expect(run).toContain("*Collectors*\n11 of 11 finished");
    expect(run).toContain("1 failed (C1b)");
    expect(messageText(r.thread.parent)).toContain("self-check C1b failed");
    // The single-message matrix names the check beside the receipt.
    expect(renderedText(r)).toContain(
      "PARTIAL cloudtrail-events WriteStreamQuiet (pages read 4, C1b: write stream far quieter than the scope's 30-day median: check the trail's IsLogging and LatestDeliveryTime, and the 25 h window for StopLogging, UpdateTrail, DeleteTrail or PutEventSelectors)",
    );
    expect(neverPostThread(DigestInput.parse(input), r.thread).ok).toBe(true);
  });
});

// The parent's grammar: header, standfirst, rows, action, divider, trust, provenance — seven blocks at
// most, in one order, on every layout at every finding count. These tests are the conformance suite: a change
// that reshapes the parent has to change one of them, deliberately.
// A thread's replies now carry the run and, on board day, the board beside the findings. Tests that mean "the
// Nth finding" say so, rather than counting positions that a fixed role can shift.
// Every row the parent names, with its label and its console link stripped back to the label.
function namedRows(text: string): string[] {
  return text.split("\n").filter((l) => /^[\u{1F534}\u{1F7E0}\u{1F7E1}\u{26AA}] /u.test(l));
}

describe("parent", () => {
  // Astral code points in a character class need the u flag, or the surrogate halves match alone.
  const ROW_RE = /^[\u{1F534}\u{1F7E0}\u{1F7E1}\u{26AA}] /u;
  const parentOf = (raw: unknown) => {
    const r = render(raw);
    return { message: r.thread.parent, text: messageText(r.thread.parent), thread: r.thread };
  };
  const kinds = (m: SlackMessage): string =>
    m.blocks
      .map((b) =>
        b.type === "section"
          ? b.fields === undefined
            ? "S"
            : "F"
          : b.type === "context"
            ? "C"
            : b.type === "header"
              ? "H"
              : "D",
      )
      .join("");

  it("daily: the verdict, the trend, the rows, the action, then the fine print — seven blocks", () => {
    const { message, text } = parentOf(dailyInput());
    expect(text).toMatchSnapshot();
    // The shape is the grammar, and the last three blocks are always divider, trust, provenance.
    expect(kinds(message)).toBe("HSSSDCC");
    expect(message.blocks.length).toBeLessThanOrEqual(7);
    const lines = text.split("\n").filter((l) => l.length > 0);
    // A header is plain text: counts and static vocabulary, never an estate string, never markup.
    expect(lines[0]).toBe("4 findings need a look: 2 critical, 2 high");
    expect(lines[0]).toMatch(/^[A-Za-z0-9 ,.:;()'-]+$/);
    // The standfirst is one line of clauses in a fixed order, zeroes dropped.
    expect(lines[1]).toBe("*3 new today* · 1 worse · 2 fixed · open: 2 critical, 14 high");
    expect(lines[2]).toBe("*What needs a look*");
    // Every row carries the rail and the severity word: colour alone fails a colour-blind reader.
    const rows = lines.filter((l) => ROW_RE.test(l));
    expect(rows).toHaveLength(4);
    for (const row of rows)
      expect(row).toMatch(/^[\u{1F534}\u{1F7E0}\u{1F7E1}\u{26AA}] \*(CRITICAL|HIGH|MEDIUM|LOW|CRIT|MED|INFO)\*/u);
    // The one call to action, and it points at the console rather than at a wall of replies.
    expect(text).toContain(
      "*Where to act:* open <https://wardensec.example.test/findings|all findings> in the console",
    );
    // Provenance is never demoted: this is the line that proves which code said what.
    expect(text).toContain("run 01J9Q3ZK2M7HX8ABCDEFGHJKMN · COMPLETE · 2026-09-08 06:00Z");
    expect(text).toContain(`<${boardUrl(DigestInput.parse(dailyInput()))}|run bundle>`);
    expect(text).toMatch(/image sha256:[0-9a-f]{4}… · rules v1\.4 · policy [0-9a-f]{6}@c0ffee1/);
    // No line above the divider would read the same tomorrow. The coverage ratios are gone from it.
    expect(text.split("run 01J9Q3")[0]).not.toMatch(/\b\d+\/\d+\b/);
  });

  it("names each finding once, links it to its own console page, and discloses only those", () => {
    const { text, thread } = parentOf(dailyInput());
    const rows = namedRows(text);
    expect(rows).toHaveLength(4);
    // Every row opens the finding it names. The link is on the label, not the id: the id is the first field the
    // width ladder drops, and a row that gave up its id would be a row with no way into the console.
    for (const row of rows) expect(row).toMatch(/<https:\/\/wardensec\.example\.test\/f\/[1-9A-HJ-NP-Za-km-z]{10}\|/);
    // What the post carries is what the parent may claim to have disclosed.
    const thread2 = buildThread(DigestInput.parse(dailyInput()));
    expect(thread2.disclosed).toHaveLength(4);
    expect(thread.replies.every((r) => r.finding_id === undefined)).toBe(true);
  });

  it("quiet: a header, one sentence, the oldest thing open, and the fine print", () => {
    const { message, text } = parentOf(quietInput());
    expect(text).toMatchSnapshot();
    expect(kinds(message)).toBe("HSSDCC");
    expect(text.split("\n")[0]).toBe("Nothing new today");
    expect(text).toContain("Nothing new since the last run. Still open: 2 critical, 14 high");
    expect(text).toContain("*Still the oldest thing open*");
    // No action line: on a day with nothing to do, the shortness is the message.
    expect(text).not.toContain("Where to action");
    // The complete form prints its zero rather than omitting the clause.
    expect(text).toContain("every self-check passed, and nothing was left unread");
  });

  it("failed: no counts anywhere, and never a word that reads as all-clear", () => {
    const { message, text } = parentOf(failedInput());
    expect(text).toMatchSnapshot();
    expect(kinds(message)).toBe("HSSDCC");
    expect(text.split("\n")[0]).toBe("Warden did not complete this run");
    expect(text).toContain("today is unmeasured, not clean");
    expect(text).toContain("*Nothing to act on:*");
    expect(text).toContain("Nothing was measured, so no count in this message would mean anything");
    // A grid of numbers on a run that measured nothing is a lie told in a convincing format.
    expect(text.split("run 01J")[0]).not.toMatch(/\b\d+ (critical|high|new|fixed)\b/);
  });

  it("coverage: the header says the read was partial and the standfirst says what that costs", () => {
    const { text } = parentOf(coverageInput());
    expect(text).toMatchSnapshot();
    expect(text.split("\n")[0]).toContain("part of the environment unread");
    // The cost is counted on the standfirst and said once, in reply 1; the trust line names what did not report.
    expect(text).toContain("open: 2 critical, 14 high · 12 unchecked");
    expect(text).not.toContain("Silence from an unread scope");
    expect(text).toContain(
      "5 regions and 4 collectors did not report, and self-check C2 failed; each is named on the <https://wardensec.example.test/coverage|coverage> page with its cause.",
    );
  });

  it("40 findings of one kind: four rows at most, three messages at most, and nothing dropped in silence", () => {
    const { text, thread } = parentOf(noisyInput());
    expect(text).toMatchSnapshot();
    const rows = namedRows(text);
    expect(rows.length).toBeLessThanOrEqual(4);
    expect(rows[0]).toContain("×40");
    expect(rows[0]).toContain("something credential-shaped is written into workload configuration");
    // The whole point of the change: a forty-finding day is a parent and one reply, not a parent and twenty-four.
    expect(thread.replies.map((r) => r.role)).toEqual(["run"]);
    // Findings past `max_items` are counted and sent somewhere they exist, never dropped.
    const stated = Number(/(\d+) more of the 40 are not named here/.exec(text)?.[1] ?? "0");
    const covered = rows.reduce((n, r) => n + Number(/×(\d+)/.exec(r)?.[1] ?? "1"), 0);
    expect(stated + covered).toBe(40);
  });

  it("a grouped row states every severity in its group, not the first member's", () => {
    const input = noisyInput();
    for (const item of input.items.slice(0, 3)) {
      item.finding.severity = { floor: "high", ceiling: "critical", assigned: "critical", reasons: [] };
    }
    input.counts = { ...input.counts, open_critical: 3, open_high: 37 };
    const text = messageText(render(input).thread.parent);
    expect(text).toContain("🔴 *CRITICAL* ×3, 🟠 *HIGH* ×37 — something credential-shaped is written");
    expect(text).not.toContain("×40");
  });

  it("drops the id from every row rather than from some, and never drops a place", () => {
    // A field carried on some rows and not others reads as an accident. The place is the field a reader needs
    // most, so the ladder gives up the id first and the label last.
    const { text } = parentOf(dailyInput());
    const rows = namedRows(text);
    const withId = rows.filter((r) => / · f\//.test(r));
    expect(withId.length === 0 || withId.length === rows.length).toBe(true);
    for (const row of rows) expect(row).toContain(" — ");
  });
});

describe("thread", () => {
  it("a changed value the gate would refuse is reported as the path that changed, not the value", () => {
    // The first diff run on the estate rendered material straight into `change:` — keyed hashes (`Arn_h`,
    // `Url_h`) and account ids among them — and the never-post gate refused the whole digest for it.
    const input = DigestInput.parse(dailyInput());
    const changed = input.items.find((i) => i.finding.change !== undefined && i.finding.change.length > 0);
    expect(changed).toBeDefined();
    const finding = (changed as (typeof input.items)[number]).finding;
    finding.change = [
      { path: "material.Url_h", from_hash: SHA_A, to_hash: SHA_B, from: "a".repeat(32), to: "b".repeat(32) },
      { path: "material.Owner", from_hash: SHA_A, to_hash: SHA_B, from: "111122223333", to: "444455556666" },
      { path: "material.AccessKey", from_hash: SHA_A, to_hash: SHA_B, from: "none", to: "AKIAIOSFODNN7EXAMPLE" },
      { path: "material.HttpTokens", from_hash: SHA_A, to_hash: SHA_B, from: "required", to: "optional" },
      // An account id in JSON is as often a number as a string, and a number must not skip a check.
      { path: "material.OwnerId", from_hash: SHA_A, to_hash: SHA_B, from: 111122223333, to: 444455556666 },
      { path: "material.Port", from_hash: SHA_A, to_hash: SHA_B, from: 443, to: 8080 },
      { path: "material.Enabled", from_hash: SHA_A, to_hash: SHA_B, from: true, to: false },
    ];
    const item = renderItem(changed as (typeof input.items)[number], ctxOf(input));
    const text = item.full;
    expect(text).toContain("Url_h changed");
    expect(text).toContain("Owner changed");
    expect(text).toContain("AccessKey changed");
    // The one an operator can read still reads.
    expect(text).toContain("HttpTokens required→optional");
    expect(text).toContain("OwnerId changed");
    // A number that is only a number still reads, and so does a boolean.
    expect(text).toContain("Port 443→8080");
    expect(text).toContain("Enabled true→false");
    expect(text).not.toContain("111122223333");
    expect(text).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(text).not.toContain("a".repeat(32));
  });

  it("the standing-critical line groups by kind once it passes what a person can hold", () => {
    // Past MAX_LISTED the line runs long enough for Slack to truncate it mid-word.
    const input = DigestInput.parse(dailyInput());
    const one = input.standing_crit[0];
    expect(one).toBeDefined();
    const base = one as (typeof input.standing_crit)[number];
    input.standing_crit = [
      ...Array.from({ length: 9 }, (_, i) => ({
        ...base,
        finding_id: `f/${"a".repeat(9)}${i}`,
        account: i % 2 === 0 ? ACCT_A : ACCT_B,
        age_days: i,
      })),
      { ...base, finding_id: "f/bbbbbbbbbb", state: "UNOBSERVED" as const, age_days: 3 },
    ];
    const line = standingProse(input, ctxOf(input)) as string;
    expect(line).toMatch(/^Still open and critical: 10 × /);
    expect(line).toContain("oldest 8 days");
    expect(line).toContain("1 unobserved");
    expect(line).toContain("All of them are on the board in the run bundle.");
    // Four or fewer still read one by one: the count is not an improvement on the names.
    input.standing_crit = input.standing_crit.slice(0, 3);
    expect(standingProse(input, ctxOf(input))).not.toContain("×");
  });

  it("an ATT&CK id never appears without its plain-English gloss", () => {
    const r = render(dailyInput());
    for (const reply of r.thread.replies) {
      const text = messageText(reply.message);
      for (const m of text.matchAll(/T[0-9]{4}(?:\.[0-9]{3})?/g)) {
        expect(text).toMatch(new RegExp(`[A-Za-z] \\(ATT&amp;CK ${m[0].replace(".", "\\.")}\\)`));
      }
    }
  });

  it("untrusted text stays tagged, escaped and truncated wherever a name reaches a message", () => {
    const text = renderedText(render(dailyInput()));
    expect(text).toContain("‹audit-trail-cmk-alias-that-is-rather-long-and-k…›");
    expect(text).not.toContain("audit-trail-cmk-alias-that-is-rather-long-and-keeps-going");
    for (const m of text.matchAll(/‹([^›]*)›/g)) expect((m[1] as string).length).toBeLessThanOrEqual(UNTRUSTED_MAX);
  });

  // `messages[0]` is what an install that cannot thread receives, and it must not describe a thread.
  it("the single-message rendering promises no replies", () => {
    for (const make of [dailyInput, noisyInput, coverageInput]) {
      const text = renderedText(render(make()));
      expect(text).not.toContain("reply in this thread");
      expect(text).not.toContain("not detailed here");
      expect(text).not.toContain("detailed in the replies below");
    }
  });

  it("every message in the thread is bounded and passes the never-post gate on its own", () => {
    for (const make of [dailyInput, quietInput, coverageInput, baselineInput, failedInput, noisyInput, boardInput]) {
      const input = DigestInput.parse(make());
      const r = render(make());
      for (const m of [r.thread.parent, ...r.thread.replies.map((rep) => rep.message)]) {
        expect(payloadBytes(m)).toBeLessThanOrEqual(MAX_PAYLOAD_BYTES);
        expect(m.blocks.length).toBeLessThanOrEqual(MAX_BLOCKS);
        expect(m.text.length).toBeLessThanOrEqual(TEXT_MAX_CHARS);
        expect(neverPost(input, { doc: r.doc, messages: [m] })).toEqual([]);
      }
    }
  });

  // A resource name is data: it is neutralised and tagged, and it is displayed, never run. Judging it as the
  // digest's own prose let anyone who can name a Kubernetes object refuse the digest every day.
  it("a mutating command inside an environment name does not refuse the digest", () => {
    const input = noisyInput();
    input.handles = { ...input.handles, "res-101": "payments-rm -rf-restore" };
    const r = renderDigest(input);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const all = [r.thread.parent, ...r.thread.replies.map((rep) => rep.message)].map(messageText).join("\n");
    expect(renderedText(r)).toContain("‹payments-rm -rf-restore›");
    expect(all.length).toBeGreaterThan(0);
    // The digest's own words are still judged: the same string outside a tag refuses the post.
    const rogue = noisyInput();
    const item = rogue.items[0];
    if (item === undefined) throw new Error("fixture");
    item.what = [...item.what, { kind: "text", text: "run rm -rf / to clear it" }];
    expect(renderDigest(rogue).ok).toBe(false);
  });

  // A reply the gate refuses is one of the three fixed roles, and each speaks for the whole
  // run. There is nothing to drop without saying less than the parent claims, so the render is refused and the
  // failure layout posts in its place.
  it("a refused role reply refuses the render rather than posting a thread that says less", () => {
    const input = DigestInput.parse(noisyInput());
    const thread = toThread(buildThread(input));
    const broken = structuredClone(thread.replies[0]?.message as SlackMessage);
    const first = broken.blocks[0];
    if (first?.type !== "section" || first.text === undefined) throw new Error("fixture");
    first.text.text = `${first.text.text}\nping @channel about this`;
    const gate = neverPostThread(input, { parent: thread.parent, replies: [{ role: "run", message: broken }] });
    expect(gate.violations.map((v) => v.code)).toContain("MENTION");
    expect(gate.parent_ok).toBe(true);
    expect(gate.refused_replies).toEqual([0]);
  });

  it("the gate applies to a reply exactly as it does to the parent", () => {
    const input = DigestInput.parse(dailyInput());
    const doc = buildDoc(input);
    const rogue = structuredClone(toThread(buildThread(input)).replies[0]?.message as SlackMessage);
    const first = rogue.blocks[0];
    if (first?.type !== "section" || first.text === undefined) throw new Error("fixture");
    first.text.text = `${first.text.text}\nping @channel about this`;
    expect(neverPost(input, { doc, messages: [rogue] }).map((v) => v.code)).toContain("MENTION");
  });
});

describe("reply 1's consequence names the right defect", () => {
  const runReply = (raw: unknown): string => {
    const r = render(raw);
    const reply = r.thread.replies.find((x) => x.role === "run");
    return reply === undefined ? "" : messageText(reply.message);
  };

  it("calls an unfinished read an unfinished read, and a failed self-check a failed self-check", () => {
    const raw = dailyInput();
    const input = DigestInput.parse(raw);
    // One collector read everything and had a self-check fail on it. Counting "collectors that are not OK"
    // called that an unfinished read, which names the wrong defect and hides the right one.
    const receipts = input.coverage.receipts.map((r) =>
      r.collector === "iam"
        ? {
            ...r,
            status: "SUSPECT_ZERO" as const,
            reason: "ControlFailed" as const,
            controls: [
              {
                control_id: "C2" as const,
                scope: { account: r.account },
                status: "FAIL" as const,
                observed: 0,
                expected: 1,
              },
            ],
          }
        : { ...r, status: "OK" as const, reason: undefined, next_token_exhausted: true },
    );
    // No RESOLVED under a non-OK receipt: the gate refuses that, correctly, and it is not what this measures.
    const text = runReply({
      ...raw,
      coverage: { ...input.coverage, receipts },
      resolved: [],
      counts: { ...input.counts, resolved: 0 },
      unobserved: undefined,
    });
    expect(text).toContain("self-check C2 failed");
    expect(text).toMatch(/[0-9]+ scopes? read as empty where there is always something/);
    expect(text).not.toContain("planned read did not finish");
  });

  it("prints no zero where a consequence belongs", () => {
    for (const fixture of [dailyInput(), quietInput(), coverageInput(), noisyInput()]) {
      expect(runReply(fixture)).not.toMatch(/^0 findings could not be re-checked/m);
    }
  });
});

describe("model check", () => {
  const withVerdicts = () => {
    const input = dailyInput();
    const first = input.items[0];
    const second = input.items[1];
    if (first === undefined || second === undefined) throw new Error("fixture");
    first.verdict = {
      verdict: "supported",
      reason: "three CreateAccessKey events by one principal in the window",
      ev: T_EV,
    };
    second.verdict = {
      verdict: "contradicted",
      reason: "the value is a public identifier, not a credential",
      ev: E_EV2,
    };
    input.llm = {
      status: "verified",
      calls: 4,
      usd: 0.41,
      provider_name: "p1",
      checked: { asked: 3, supported: 1, contradicted: 1, unsupported: 1 },
    };
    return input;
  };

  it("verdicts beside a refused narrative say both: the verdicts stand, the narrative was refused", () => {
    const input = dailyInput();
    input.llm = {
      status: "verified",
      code: "LLM_UNAVAILABLE",
      calls: 4,
      usd: 0.2,
      provider_name: "p1",
      checked: { asked: 3, supported: 2, contradicted: 0, unsupported: 1 },
    };
    const r = render(input);
    expect(renderedText(r)).toContain("llm: narrative unavailable (LLM_UNAVAILABLE); the verdicts are complete");
    expect(messageText(r.thread.parent)).toContain("The model checked 3 of the findings");
  });

  it("says which ceiling the stage stopped at, and never calls it an outage", () => {
    const cut = dailyInput();
    cut.llm = { status: "rules_only", code: "LLM_OUTPUT_TRUNCATED", calls: 2, usd: 0.45, provider_name: "p1" };
    expect(renderedText(render(cut))).toContain(
      "llm: the answer did not fit the output ceiling (LLM_OUTPUT_TRUNCATED) — rules-only digest",
    );
    const spent = dailyInput();
    spent.llm = { status: "rules_only", code: "LLM_SPEND_CAP", calls: 1, usd: 0.25, provider_name: "p1" };
    const text = renderedText(render(spent));
    expect(text).toContain("llm: stopped on the run's spend ceiling (LLM_SPEND_CAP) — rules-only digest");
    expect(text).not.toContain("narrative unavailable");
  });

  // A day whose one finding-claims batch failed the seeded-claim test must not say "the answer did not fit" —
  // and before that the run exited 3 for it. The batch is discarded on its own; the line says that, counting violations
  // as the note carries them.
  it("a discarded model check is said as that, never as a ceiling or an outage, and passes the gate", () => {
    expect(LLM_CLAIMS_DISCARDED).toBe(STAGE_CLAIMS_DISCARDED);
    const input = dailyInput();
    input.llm = {
      status: "rules_only",
      code: LLM_CLAIMS_DISCARDED,
      calls: 1,
      usd: 0.07,
      violations: 1,
      provider_name: "p1",
      checked: { asked: 12, supported: 0, contradicted: 0, unsupported: 0 },
    };
    const text = renderedText(render(input));
    expect(text).toContain(
      "llm: model check discarded (LLM_CLAIMS_DISCARDED: 1 invariant violation) — rules-only digest",
    );
    expect(text).not.toContain("output ceiling");
    expect(text).not.toContain("narrative unavailable");
    expect(llmProse(input)).toBe(
      "AI check: withheld — the second opinion did not pass its own checks. Everything above comes from the rules.",
    );
    // One batch the gate refused with three violations is three violations, not three batches failing a seed
    // test that never ran.
    const three = dailyInput();
    three.llm = { ...input.llm, violations: 3 };
    const t3 = renderedText(render(three));
    expect(t3).toContain("(LLM_CLAIMS_DISCARDED: 3 invariant violations)");
    expect(t3).not.toContain("batch");
  });

  it("asked and unanswered is said as that, never as zero verified", () => {
    const input = dailyInput();
    input.llm = {
      status: "rejected",
      code: "LLM_REJECTED",
      calls: 3,
      usd: 0.15,
      violations: 2,
      checked: { asked: 40, supported: 0, contradicted: 0, unsupported: 0 },
    };
    const r = render(input);
    const parent = messageText(r.thread.parent);
    expect(parent).toContain(
      "The model was asked about 40 of the findings and gave no usable answer this run; they stand unverified.",
    );
    expect(parent).not.toContain("0 verified");
    const run = r.thread.replies.map((x) => messageText(x.message)).find((s) => s.startsWith("*The run")) ?? "";
    expect(run).toContain("*Model check*\nasked about 40 · no usable answer this run");
    expect(run).not.toContain("0 of 40 verified");
  });

  it("marks the parent row, tallies on the run reply and says so on the trust line", () => {
    const r = render(withVerdicts());
    // The verdict is an annotation on the row a reader sees first; the sentence behind it is on the finding's
    // console page, beside the record it was decided from.
    const parent = messageText(r.thread.parent);
    expect(parent).toContain(" \u2713");
    expect(parent).toContain(" \u2717");
    expect(parent).toContain(
      "The model checked 3 of the findings against their records: 1 verified, 1 disputed, 1 unsettled.",
    );
    const run = r.thread.replies.map((x) => messageText(x.message)).find((t) => t.startsWith("*The run"));
    expect(run).toContain("*Model check*\n1 of 3 verified \u00b7 1 disputed \u00b7 1 open");
    const gate = neverPostThread(DigestInput.parse(withVerdicts()), r.thread);
    expect(gate.violations).toEqual([]);
    expect(gate.ok).toBe(true);
  });

  it("says nothing about a model check that was not asked", () => {
    const r = render(dailyInput());
    const text = renderedText(r);
    expect(text).not.toContain("Model check");
    expect(text).not.toContain("The model checked");
  });
});

describe("a self finding whose remedy is not its rule's template", () => {
  // V-025's template is R-01, and this check's own copy is R-15's. A finding that took its rule's template would
  // tell a reader to diff the live trust document over a gap that has nothing to do with one.
  it("carries its own copy and runbook wherever the digest renders it", () => {
    const input = DigestInput.parse(dailyInput());
    const ctx = {
      table: input.handles,
      accounts: input.accounts,
      packs: input.packs,
      detector_packs: input.detector_packs,
    };
    const item = {
      finding: finding("V-025", "scope-grew", {
        title: "Declared unread scope grew",
        mode: "meta" as const,
        severity: { floor: "medium" as const, ceiling: "medium" as const, assigned: "medium" as const, reasons: [] },
        resources: [],
        evidence: [],
        facts: {
          code: "COVERAGE_SCOPE_GREW",
          subject: "account_pab",
          collector: "s3",
          was: 1,
          now: 2,
          total: 2,
          membership_changed: false,
        },
        attack: { attck: [], sources: ["aws DR-04", "H4"] },
        remediation_template: "R-01" as const,
      }),
      what: [{ kind: "text" as const, text: "declared unread scope grew: 1 \u2192 2 of 2" }],
    };
    // The single-message `next:` line and the removal order cite the same runbook, and neither cites R-01.
    const full = renderItem(item, ctx).full;
    expect(full).toContain("next: R-15 ");
    expect(full).not.toContain("next: R-01 ");
    const order = buildRemovalOrder(
      [item, { ...item, finding: finding("V-025", "scope-grew-2", item.finding) }],
      ctx,
      "scope",
      "rest",
    );
    expect(order.tasks[0]?.heading).toContain("runbook R-15");
    expect(order.tasks[0]?.instruction).toContain("Compare the declared gap's members");
    expect(order.tasks[0]?.instruction).not.toContain("Diff the live trust document");
  });
});

// A coverage gap is one fact about the estate, and V-025 files one finding per collector and scope. The digest
// states the fact; the board keeps the findings. What must survive is that a quieter statement is never a quieter
// day: an unread scope may not be omitted, and it may not be made to look clean.
describe("a coverage gap is stated once, and never made to look clean", () => {
  it("reports blocked member scopes separately from a collector that actually ran", () => {
    const input = coverageInput();
    const denied = receipt({
      account: ACCT_C,
      collector: "iam",
      region: "global",
      status: "FAILED",
      reason: "AccessDenied",
      errors: [{ api: "sts:AssumeRole", code: "AccessDenied", count: 1 }],
      expected_actions_denied: ["sts:AssumeRole"],
      api_calls: 0,
      pages: 0,
      items: 0,
      bytes: 0,
      duration_ms: 0,
      next_token_exhausted: false,
    });
    input.coverage = {
      ...input.coverage,
      planned_collectors: ["iam"],
      regions_by_account: {},
      receipts: [denied],
    };
    const context = render(input).doc.context;
    expect(context.join(" ")).toContain("acct-C. sts:AssumeRole was denied.");
    expect(context).not.toContain("coverage: ");

    input.coverage.receipts.push(
      receipt({
        account: ACCT_C,
        collector: "eks",
        status: "FAILED",
        reason: "AccessDenied",
        errors: [{ api: "eks:ListClusters", code: "AccessDenied", count: 1 }],
        next_token_exhausted: false,
      }),
    );
    const mixed = render(input).doc.context.join(" ");
    expect(mixed).toContain("ListClusters AccessDenied");
    expect(mixed).not.toContain("(all collectors)");
  });

  // Three of four accounts with no spoke role: every read in them fails, and V-025 files one HIGH per collector.
  function threeAccountsUnread(): DigestInput {
    const raw = coverageInput();
    const cov = coverage();
    const unread = [ACCT_B, ACCT_C];
    cov.receipts = cov.receipts.map((r) =>
      unread.includes(r.account)
        ? {
            ...r,
            status: "FAILED" as const,
            reason: "AccessDenied" as const,
            items: 0,
            pages: 0,
            next_token_exhausted: false,
            errors: [{ api: "sts:AssumeRole", code: "AccessDenied", count: 1 }],
          }
        : r,
    );
    raw.coverage = cov;
    // The rule's own output for that: one finding per collector in each unread account, and nothing else today.
    raw.items = unread.flatMap((account) =>
      ["iam", "orgs", "ec2", "kms", "s3"].map((collector) => ({
        finding: finding("V-025", `gap-${account}-${collector}`, {
          title: "Coverage gap: collector receipt not OK",
          mode: "meta" as const,
          severity: { floor: "high" as const, ceiling: "high" as const, assigned: "high" as const, reasons: [] },
          account,
          region: "us-east-1" as const,
          resources: [],
          evidence: [],
          facts: { code: "COVERAGE_GAP", subject: collector, collector, status: "FAILED" },
          attack: { attck: [], sources: ["aws DR-04"] },
          remediation_template: "R-01" as const,
        }),
        what: [{ kind: "text" as const, text: `the ${collector} read did not finish` }],
      })),
    );
    raw.resolved = [];
    raw.analysis = undefined;
    return DigestInput.parse(raw);
  }

  it("holds ten findings of one fact out of the list, and says the fact everywhere it has to be said", () => {
    const input = threeAccountsUnread();
    expect(input.items).toHaveLength(10);
    const r = render(input);
    const parent = messageText(r.thread.parent);
    // Not ten rows, and not one either: no coverage finding is named, because none of them is news. What the
    // parent names instead is the thing that has been open longest, which is what a day with no news names.
    expect(parent).toContain("*Still the oldest thing open*");
    expect(parent).not.toContain("*What needs a look*");
    for (const item of input.items) expect(parent).not.toContain(item.finding.finding_id);
    // The header is the phone's notification, and it says the estate was not read in full.
    expect(parent.split("\n")[0]).toContain("part of the environment was unread");
    // The trust line names the accounts, and nothing in the message reads as clean.
    expect(parent).toContain("2 of 4 accounts");
    expect(parent).toContain("did not report");
    expect(parent).not.toMatch(/nothing was left unread|Every planned read finished/);
    // And the findings are counted where they live, so the collapse is quieter and never invisible.
    const run = r.thread.replies.map((x) => messageText(x.message)).find((t) => t.startsWith("*The run")) ?? "";
    expect(run).toContain("Warden files one coverage finding per read that did not happen: 10 this run");
    expect(run).toContain("*What failed, and what to do*");
    expect(chooseLayout(input)).toBe("coverage");
  });

  it("keeps every other V-025 code an item: a failed control is one fact about one thing", () => {
    const input = threeAccountsUnread();
    const control = {
      finding: finding("V-025", "control-failed", {
        title: "Silent-zero control failed",
        mode: "meta" as const,
        severity: { floor: "high" as const, ceiling: "high" as const, assigned: "high" as const, reasons: [] },
        account: ACCT_A,
        resources: [],
        evidence: [],
        facts: { code: "CONTROL_FAILED", subject: "C2", control: "C2" },
        attack: { attck: [], sources: ["aws DR-04"] },
        remediation_template: "R-01" as const,
      }),
      what: [{ kind: "text" as const, text: "a silent-zero control failed" }],
    };
    const raw = DigestInput.parse({ ...input, items: [...input.items, control] });
    const parent = messageText(render(raw).thread.parent);
    expect(parent).toContain(control.finding.finding_id);
  });
});

describe("the footer with a board", () => {
  const BOARD_URL =
    "https://us-east-1.console.aws.amazon.com/s3/object/wardensec-state-123456789012-abcdefgh?prefix=wardensec/wardensec/dashboard/index.html";
  const SWITCH_ROLE_URL =
    "https://signin.aws.amazon.com/switchrole?account=123456789012&roleName=wardensec-analyst&displayName=wardensec-analyst";
  const BUNDLE_URL =
    "https://us-east-1.console.aws.amazon.com/s3/object/wardensec-state-123456789012-abcdefgh?prefix=wardensec/wardensec/findings/01J9Q3ZK2M7HX8ABCDEFGHJKMN.json.gz";
  const CONSOLE = "https://wardensec.example.test";

  // An install that serves a console sends its reader there. The board object and the switch-role page were the
  // way in before the console existed, and a digest that offered all four would be offering two front doors.
  it("links to the console, and drops the board object and the switch-role page it replaces", () => {
    const input = dailyInput();
    input.footer.board_url = BOARD_URL;
    input.footer.switch_role_url = SWITCH_ROLE_URL;
    const four = `<${CONSOLE}/|open in Warden> · <${CONSOLE}/findings|all findings> · <${BUNDLE_URL}|run bundle> · <${RUNBOOKS_URL}|runbooks>`;
    expect(footerLines(DigestInput.parse(input))[0]).toBe(four);
    const text = renderedText(render(input));
    expect(text.split("\n").at(-2)).toBe(four);
    expect(text).not.toContain(BOARD_URL);
    expect(text).not.toContain(SWITCH_ROLE_URL);
    // The thread parent's provenance line carries the same cluster (provenanceFor), through the same builder.
    const r = renderDigest(input);
    const parentText = r.ok ? messageText(r.thread.parent) : "";
    const runLine = parentText.split("\n").find((l) => l.startsWith("run 01J9Q3ZK2M7HX8ABCDEFGHJKMN")) ?? "";
    expect(runLine.endsWith(four)).toBe(true);
  });

  // A console-less install is supported, and it gets exactly the links it had before the console existed.
  it("falls back to the state bucket without a console, board and switch-role links included, and no runbooks link", () => {
    const input = dailyInput();
    input.footer.console_url = undefined;
    input.footer.board_url = BOARD_URL;
    input.footer.switch_role_url = SWITCH_ROLE_URL;
    const four = `<${BUNDLE_URL}|run bundle> · <${BOARD_URL}|board> · <${SWITCH_ROLE_URL}|switch role>`;
    expect(footerLines(DigestInput.parse(input))[0]).toBe(four);
    expect(renderedText(render(input)).split("\n").at(-2)).toBe(four);
    // And no row carries a finding link either: there is no page to open.
    const r = renderDigest(input);
    const parentText = r.ok ? messageText(r.thread.parent) : "";
    expect(parentText).not.toContain("|f/");
    expect(parentText).toContain("*Where to read them:* the run bundle below carries all 4");
  });

  it("omits the board and switch-role links without a board, and the runbooks link without a console", () => {
    const input = dailyInput();
    input.footer.console_url = undefined;
    input.footer.board_url = BOARD_URL;
    const lines = renderedText(render(input)).split("\n");
    expect(lines.at(-2)).toBe(`<${BUNDLE_URL}|run bundle> · <${BOARD_URL}|board>`);
    const bare = dailyInput();
    bare.footer.console_url = undefined;
    expect(footerLines(DigestInput.parse(bare))[0]).toBe(`<${BUNDLE_URL}|run bundle>`);
    expect(LINK_LABELS).toEqual([
      "run bundle",
      "board",
      "switch role",
      "runbooks",
      "open in Warden",
      "all findings",
      "coverage",
    ]);
  });

  // No transport is pinned. The provenance line is the one line that proves which code said
  // nothing was wrong; it may not invent a workspace to fill the slot, and it may not go silent about where this run
  // went either.
  it("says there is no push destination rather than naming a workspace that does not exist", () => {
    const input = dailyInput();
    const parsed = DigestInput.parse(input);
    const line = footerLines(parsed)[1] ?? "";
    expect(line).toContain("no push destination");
    expect(line).not.toContain("slack");
    expect(line).not.toContain("pinned");
    // And the thread parent's provenance line, through the same builder.
    const r = renderDigest(parsed);
    const parentText = r.ok ? messageText(r.thread.parent) : "";
    expect(parentText).toContain("no push destination");
  });
});

describe("board_weekday never", () => {
  it("is never a board day", () => {
    expect(isBoardDay("2026-09-14T06:00:00Z", "mon")).toBe(true);
    expect(isBoardDay("2026-09-14T06:00:00Z", "never")).toBe(false);
  });
});

// one collector's service not open must not zero the regions it was missing from, and a read that did not complete
// names its call, AWS's error and the class of host it went to.
describe("coverage: services not open and the call behind a reason", () => {
  const A_REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1", "eu-central-1"] as const;

  it("a region whose only gap is a service not open is read, and the coverage line names the gap", () => {
    const input = dailyInput();
    for (const region of A_REGIONS) {
      input.coverage.receipts.push(
        receipt({
          collector: "dataservices",
          account: ACCT_A,
          region,
          errors: [{ api: "mq:ListBrokers", code: "ProxyDenied", count: 1 }],
          declared: [{ code: ENDPOINT_REFUSED, subject: "mq", counted: 1, total: 1, members_hash: SHA_A, region }],
        }),
      );
    }
    const parsed = DigestInput.parse(input);
    expect(coverageCounts(parsed.coverage, ctxOf(parsed)).regions).toEqual([17, 17]);
    expect(coverageLine(parsed, ctxOf(parsed), false)).toContain("regions 17/17 (dataservices not open in 5)");
  });

  // a host with no address is its own note, apart from a refused one, and its gap line names the host class.
  it("a host with no address is noted apart from a refused host, and the gap line names its class", () => {
    const input = dailyInput();
    const region = "ap-northeast-3" as const;
    input.coverage.receipts.push(
      receipt({
        collector: "dataservices",
        account: ACCT_A,
        region: A_REGIONS[0],
        errors: [{ api: "mq:ListBrokers", code: "ProxyDenied", count: 1 }],
        declared: [
          { code: ENDPOINT_REFUSED, subject: "mq", counted: 1, total: 1, members_hash: SHA_A, region: A_REGIONS[0] },
        ],
      }),
      receipt({
        collector: "dataservices",
        account: ACCT_A,
        region,
        errors: [{ api: "memorydb:DescribeClusters", code: "EGRESS_RESOLVE_FAILED", count: 1 }],
        declared: [
          { code: ENDPOINT_UNRESOLVED, subject: "memorydb", counted: 1, total: 1, members_hash: SHA_A, region },
        ],
      }),
    );
    const parsed = DigestInput.parse(input);
    expect(coverageLine(parsed, ctxOf(parsed), false)).toContain(
      "(dataservices not open in 1; dataservices unresolved in 1)",
    );
    expect(notMeasuredLines(parsed, ctxOf(parsed)).join("\n")).toContain("regional host (regional_api) has no address");
  });

  it("a failed read keeps its region unread and names the API, the error and the host class", () => {
    const input = dailyInput();
    const failed = receipt({
      collector: "dataservices",
      account: ACCT_A,
      region: "eu-west-1",
      status: "PARTIAL",
      reason: "ReadFailed",
      errors: [{ api: "elasticache:DescribeUpdateActions", code: "InvalidParameterValueException", count: 1 }],
    });
    input.coverage.receipts.push(failed);
    const parsed = DigestInput.parse(input);
    expect(receiptDetail(failed)).toBe("DescribeUpdateActions InvalidParameterValueException, regional_api");
    expect(receiptDetail({ errors: [{ api: "iam:GetRole", code: "AccessDenied", count: 1 }] })).toContain("global_api");
    const c = coverageCounts(parsed.coverage, ctxOf(parsed));
    expect(c.regions).toEqual([16, 17]);
    expect(c.collectorNotes.join("; ")).toContain(
      "dataservices PARTIAL(ReadFailed: DescribeUpdateActions InvalidParameterValueException, regional_api)",
    );
  });
});

// A read that cannot apply where the install runs is not a gap in the run, but it is never hidden: the coverage line
// names it apart, and the run's gaps carry it as data a page can put in words beside the reads that did fail.
describe("coverage: reads that cannot apply here", () => {
  const orgsNa = () =>
    receipt({
      collector: "orgs",
      account: ACCT_A,
      region: "global",
      errors: [{ api: "organizations:ListAccounts", code: "AccessDeniedException", count: 1 }],
      declared: [
        { code: ORG_ADMIN_ONLY, subject: "org_accounts", counted: 1, total: 1, members_hash: SHA_A },
        { code: ORG_ADMIN_ONLY, subject: "org_policies", counted: 1, total: 1, members_hash: SHA_B },
      ],
    });

  it("counts the collector OK, keeps the run's collector notes empty and names the reads apart on the coverage line", () => {
    const input = dailyInput();
    input.coverage.receipts.push(orgsNa());
    const parsed = DigestInput.parse(input);
    const c = coverageCounts(parsed.coverage, ctxOf(parsed));
    expect(c.collectorNotes).toEqual([]);
    expect(coverageLine(parsed, ctxOf(parsed), false)).toContain("not applicable here: orgs 2 reads");
  });

  it("lists each gap as data: not applicable with its reason and subject, a refusal, and a read a budget stopped", () => {
    const input = dailyInput();
    input.coverage.receipts.push(
      orgsNa(),
      receipt({
        collector: "eks-audit",
        account: ACCT_A,
        cluster: "web",
        errors: [{ api: "logs:DescribeLogStreams", code: "AuthenticatorStreamAbsent", count: 1 }],
        declared: [
          { code: CLUSTER_LOG_OFF, subject: "authenticator_stream", counted: 1, total: 1, members_hash: SHA_A },
        ],
      }),
      receipt({
        collector: "identity-center",
        account: ACCT_A,
        region: "us-east-1",
        status: "PARTIAL",
        reason: "AccessDenied",
        next_token_exhausted: false,
        errors: [{ api: "sso:ListPermissionSets", code: "AccessDeniedException", count: 1 }],
      }),
      receipt({
        collector: "cloudtrail-events",
        account: ACCT_A,
        region: "us-east-1",
        status: "PARTIAL",
        reason: "BudgetExhausted",
        next_token_exhausted: false,
      }),
    );
    const parsed = DigestInput.parse(input);
    expect(readGaps(parsed.coverage)).toEqual([
      {
        kind: "not_applicable",
        collector: "orgs",
        account: ACCT_A,
        place: "global",
        reason: ORG_ADMIN_ONLY,
        subject: "org_accounts",
      },
      {
        kind: "not_applicable",
        collector: "orgs",
        account: ACCT_A,
        place: "global",
        reason: ORG_ADMIN_ONLY,
        subject: "org_policies",
      },
      {
        kind: "not_applicable",
        collector: "eks-audit",
        account: ACCT_A,
        place: "web",
        reason: CLUSTER_LOG_OFF,
        subject: "authenticator_stream",
      },
      {
        kind: "refused",
        collector: "identity-center",
        account: ACCT_A,
        place: "us-east-1",
        reason: "AccessDenied",
        api: "sso:ListPermissionSets",
      },
      {
        kind: "stopped",
        collector: "cloudtrail-events",
        account: ACCT_A,
        place: "us-east-1",
        reason: "BudgetExhausted",
      },
    ]);
  });

  it("the parent's declared sentence names reads that cannot apply where Warden runs apart from the reads it declines", () => {
    const input = boardInput();
    input.coverage.receipts.push(orgsNa());
    const r = render(input);
    const parent = messageText(r.thread.parent);
    expect(parent).toContain("orgs: 2 reads that cannot apply where Warden runs");
    expect(parent).not.toContain("1 of 1 org accounts");
  });

  it("a cluster whose audit log is switched off is not watched from AWS, however clean its audit receipt", () => {
    const inside = receipt({
      collector: "k8s",
      account: ACCT_A,
      cluster: "web",
      status: "SKIPPED",
      reason: "NoInClusterReader",
      next_token_exhausted: false,
    });
    const audit = (declared: boolean) =>
      receipt({
        collector: "eks-audit",
        account: ACCT_A,
        cluster: "web",
        ...(declared
          ? {
              declared: [{ code: CLUSTER_LOG_OFF, subject: "audit_stream", counted: 1, total: 1, members_hash: SHA_A }],
            }
          : {}),
      });
    expect(watchedInstead(inside, { receipts: [inside, audit(false)] } as never)).toBe(true);
    expect(watchedInstead(inside, { receipts: [inside, audit(true)] } as never)).toBe(false);
  });
});
