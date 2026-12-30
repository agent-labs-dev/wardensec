import { describe, expect, it, vi } from "vitest";
import { fold } from "../../../authority/kernel/fold.js";
import { checkSpec } from "../../../authority/kernel/policykeys/row.js";
import { POLICY_DEFAULTS, POLICY_KEY_TABLE, type PolicyRow } from "../../../authority/kernel/policykeys.js";
import { emailHmac } from "../../../authority/people-hmac.js";
import { DERIVERS } from "../../../gate/derived/index.js";
import { RunId } from "../../../model/primitives.js";
import { dashboardInput } from "../../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../../render/dashboard.js";
import { DashboardInput } from "../../../render/dashboard-types.js";
import { escHtml } from "../../../render/escape.js";
import { checkDraft, fillDraftForm } from "../../../signer/__fixtures__/draft-roundtrip.js";
import { manifestFor } from "../../../state/__fixtures__/fakes.js";
import { keeperId, Ledger, newKey, RP_ID } from "../../../testing/authority-ledger.js";
import { defendTestLicense, TEST_LICENSE_KEYS } from "../../../testing/license-keys.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, DAY, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { describeReceipts, gapActionFor, stepBudgetAction } from "../../words/run-gaps.js";
import { DERIVED_AWS_EFFECT } from "../../words/settings.js";
import { SECTION_ROWS } from "./state.js";
import { awsChangesLine, computedFormEffect } from "./waits.js";

vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

const HMAC_KEY = Buffer.alloc(32, 7);

function withLedger(L: Ledger, a: ReturnType<typeof newKey>, withBasis = false) {
  return {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity: { email: string }) => (identity.email === ALICE ? a.keeper : null),
    emailHmac: (email: string) => (email === ALICE ? "a".repeat(64) : emailHmac(HMAC_KEY, email)),
    ...(withBasis
      ? {
          quietBasis: () =>
            Promise.resolve({
              run_id: "01JA0000000000000000000000",
              report_hash: "e".repeat(64),
              quiets: [],
              quiets_total: 0,
            }),
        }
      : {}),
    outcomes: new SignOutcomes(),
  };
}

async function signedHarness(withBoard = false) {
  const L = new Ledger();
  const a = newKey(keeperId(1));
  const token = defendTestLicense(L.account, L.t - DAY);
  L.genesis([a], undefined, { license: token });
  const h = await consoleHarness(undefined, { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
  h.clock.now = new Date(L.t);
  h.deps.authority = withLedger(L, a, withBoard);
  h.deps.license = async () => ({
    status: fold(L.input(), L.now()).license,
    now: L.now(),
    keys: TEST_LICENSE_KEYS.ok ? TEST_LICENSE_KEYS.keys : [],
  });
  if (withBoard) {
    const runId = RunId.parse("01M2AEN8G00000000000000000");
    const board = sweepDashboardInput(
      DashboardInput.parse({
        ...dashboardInput(),
        run: {
          ...dashboardInput().run,
          run_id: runId,
          started: "2026-09-12T05:00:00.000Z",
          finished: "2026-09-12T05:05:00.000Z",
        },
      }),
    );
    await h.state.putManifest(
      manifestFor(runId, {
        instance_id: h.state.instance_id,
        profile: "full",
        started: "2026-09-12T05:00:00.000Z",
        finished: "2026-09-12T05:05:00.000Z",
      }),
    );
    await h.state.putDashboardInput(runId, board);
  }
  return { L, a, h };
}

describe("Settings, Rules, and Runs forms through the shared harness", () => {
  it("computes effect, wait dates, undo, and AWS impact across Settings change forms", async () => {
    const { h, L, a } = await signedHarness();
    const t1 = L.t;
    const settings1 = (await everySection(h, ALICE)).body;

    // Every standard policy key shown on Settings — including scope pickers — carries computed change-effect guidance
    // on its own change page, naming the actual AWS stack targets for derived keys and "nothing." only for non-derived keys.
    const derived = new Set(DERIVERS.flatMap((d) => d.rows));
    const shownKeys = Object.values(SECTION_ROWS).flat();
    expect(shownKeys.length).toBeGreaterThan(5);
    const wrongDerived: string[] = [];
    for (const key of shownKeys) {
      if (key === "rules.custom" || key === "rules.vendor_pack" || key === "defend.policy") continue;
      expect(POLICY_KEY_TABLE[key], key).toBeDefined();
      const changePage = await h.get(ALICE, `/settings/change/${key}`);
      expect(changePage.status, key).toBe(200);
      if (key === "assets.embers") {
        expect(changePage.body).toContain("warden embers create");
        continue;
      }
      expect(changePage.body, key).toContain("data-change-effect=");
      expect(changePage.body, key).toContain("Changes in AWS:");
      if (derived.has(key)) {
        if (changePage.body.includes("Changes in AWS: nothing.")) wrongDerived.push(key);
        const expectedTarget = DERIVED_AWS_EFFECT[key];
        expect(expectedTarget, `missing DERIVED_AWS_EFFECT target for ${key}`).toBeDefined();
        expect(changePage.body, key).toContain(escHtml(`Changes in AWS: updates ${expectedTarget}.`));
      } else {
        expect(changePage.body, key).toContain("Changes in AWS: nothing.");
      }
    }
    expect(wrongDerived).toEqual([]);
    // Verify exact actual stack targets for every derived key, including Regions egress/reconciliation and SBOM hub+org.
    for (const key of derived) {
      expect(DERIVED_AWS_EFFECT[key], `missing target for deriver key ${key}`).toBeDefined();
      const output = expect(awsChangesLine(key), key);
      const expected = `Changes in AWS: updates ${DERIVED_AWS_EFFECT[key]}.`;
      if (key === "intel.advisories.sbom_export" || key === "intel.advisories.sbom_admin_account")
        output.toContain(expected);
      else output.toBe(expected);
    }
    const sbomChange = await h.get(ALICE, "/settings/change/intel.advisories.sbom_export");
    expect(sbomChange.body).toContain(escHtml("AWS cannot limit this permission to Warden's bucket."));
    expect(awsChangesLine("scope.regions")).toContain("main AWS stack");
    expect(awsChangesLine("scope.regions")).toContain("egress Regions");
    expect(awsChangesLine("scope.regions")).toContain("the stack that checks AWS's global services");
    expect(awsChangesLine("scope.regions")).not.toContain("regional event-forwarding stacks");
    expect(awsChangesLine("scope.accounts")).toContain("organization stack");
    expect(awsChangesLine("scope.accounts")).toContain("Defend's member stacks");
    expect(awsChangesLine("scope.clusters")).toContain("member stack");
    expect(awsChangesLine("sensors.flowlogs")).toContain("flow-log sensor");
    expect(awsChangesLine("sensors.flowlogs")).toContain("main AWS stack");
    expect(awsChangesLine("intel.advisories.fetch")).toContain("advisory-feed");
    expect(awsChangesLine("intel.advisories.fetch")).toContain("main AWS stack");
    expect(awsChangesLine("witness.channels")).toContain("webhook egress");
    for (const aiKey of [
      "llm.enabled",
      "agents.models",
      "agents.allow_global_profile",
      "agents.model_target",
    ] as const) {
      expect(awsChangesLine(aiKey)).toContain("AI model");
      expect(awsChangesLine(aiKey)).toContain("main AWS stack");
    }
    for (const sbomKey of ["intel.advisories.sbom_export", "intel.advisories.sbom_admin_account"] as const) {
      expect(awsChangesLine(sbomKey)).toContain("main AWS stack");
      expect(awsChangesLine(sbomKey)).toContain("organization stack");
    }

    // Computed integer effects match each row's classify direction (never static prose).
    const state = fold(L.input(), L.now());
    const intRows = shownKeys
      .map((k) => POLICY_KEY_TABLE[k])
      .filter((r): r is PolicyRow => {
        if (r === undefined || r.shape !== "value") return false;
        const spec = checkSpec(r.check);
        return spec?.kind === "int" && typeof POLICY_DEFAULTS[r.key] === "number";
      });
    expect(intRows.length).toBeGreaterThan(2);
    for (const row of intRows) {
      const before = POLICY_DEFAULTS[row.key] as number;
      const spec = checkSpec(row.check) as { kind: "int"; min: number; max: number };
      const eff = computedFormEffect(state, { kind: "keeper", keeper: a.keeper, intent: "x" }, row, before);
      expect(eff, row.key).not.toBeNull();
      expect(eff?.summaryText, row.key).not.toContain("Lowering or raising this value waits 12 hours.");
      if (before > spec.min) {
        const lower = row.classify({ op: "set", before, after: before - 1 });
        if (lower.ok) expect(eff?.intPreview?.lower?.cls, `${row.key} lower`).toBe(lower.class);
      }
      if (before < spec.max) {
        const higher = row.classify({ op: "set", before, after: before + 1 });
        if (higher.ok) expect(eff?.intPreview?.higher?.cls, `${row.key} higher`).toBe(higher.class);
      }
    }

    // Pause watching uses the danger button styling and carries computed wait and what stops vs keeps.
    expect(settings1).toContain("button danger");
    expect(settings1).toContain("Pause watching");
    expect(settings1).toContain("Stops:");
    expect(settings1).toContain("Keeps:");

    // Approver invite and Slack wait dates are computed from the clock and move when time moves.
    expect(settings1).toContain("data-invite-earliest");
    expect(settings1).toContain("Review the invite");
    expect(settings1).toContain("data-slack-earliest");
    expect(settings1).toContain("data-slack-prereqs");
    const inviteDate1 = /data-invite-earliest[^>]*>([^<]+)</.exec(settings1)?.[1] ?? "";
    const slackDate1 = /data-slack-earliest[^>]*>([^<]+)</.exec(settings1)?.[1] ?? "";
    expect(inviteDate1).not.toBe("");
    expect(slackDate1).not.toBe("");

    // Advance the clock by 5 days and verify both computed dates advance (never static prose).
    L.t = t1 + 5 * DAY;
    h.clock.now = new Date(L.t);
    const settings2 = (await everySection(h, ALICE)).body;
    const inviteDate2 = /data-invite-earliest[^>]*>([^<]+)</.exec(settings2)?.[1] ?? "";
    const slackDate2 = /data-slack-earliest[^>]*>([^<]+)</.exec(settings2)?.[1] ?? "";
    expect(inviteDate2).not.toBe(inviteDate1);
    expect(slackDate2).not.toBe(slackDate1);

    // Date fields on quieter-capable settings use datetime-local with UTC label, and non-quieter forms omit Ends on.
    const quieter = (await h.get(ALICE, "/settings/change/rules.shadow_days")).body;
    expect(quieter).toContain('type="datetime-local"');
    expect(quieter).toContain("(UTC)");
    const nonQuieter = (await h.get(ALICE, "/settings/change/digest.timezone")).body;
    const tzForm = nonQuieter.slice(nonQuieter.indexOf("<form"), nonQuieter.indexOf("</form>"));
    expect(tzForm).not.toContain('name="expires"');

    // Licence folds verification checks under top-level verdict without fence glyphs.
    const licStart = settings1.indexOf('id="licence"');
    const licSection = settings1.slice(licStart, settings1.indexOf("</section>", licStart));
    expect(licSection).not.toContain("‹");
    expect(licSection).toContain("data-license-verdict");
  });

  it("drafts, signs, and folds per-rule turn-off through the shared harness", async () => {
    const { L, a, h } = await signedHarness(true);
    const res = await h.get(ALICE, "/rules/V-001");
    expect(res.status).toBe(200);
    expect(res.body).toContain('id="turn-off"');
    const formValues = fillDraftForm(res.body, "policy.change", { note: "Temporary quiet window for V-001." });
    const body = await checkDraft({ L, a, h }, "policy.change", formValues);
    expect(body.change).toEqual({ key: "rules.status", op: "set", subject: "V-001", value: "shadow" });
  });

  it("drafts, signs, and folds optional built-in rule set adoption through the shared harness", async () => {
    const { L, a, h } = await signedHarness();
    const res = await h.get(ALICE, "/rules/updates");
    expect(res.status).toBe(200);
    expect(res.body).toContain('data-optional-set="crypto-signing"');
    const cardStart = res.body.indexOf('data-optional-set="crypto-signing"');
    const cardHtml = res.body.slice(cardStart, res.body.indexOf("</section>", cardStart));
    const formValues = fillDraftForm(cardHtml, "policy.change", { note: "Enable cryptographic signing rules." });
    const body = await checkDraft({ L, a, h }, "policy.change", formValues);
    expect(body.change).toEqual({ key: "rules.packs", op: "add", value: "crypto-signing" });
  });

  it("refuses a self-watching rule turn-off at the pre-check and drafts nothing", async () => {
    const { L, h } = await signedHarness(true);
    const page = await h.get(ALICE, "/rules/V-002");
    expect(page.status).toBe(200);
    expect(page.body).toContain("Cannot be turned off: it watches Warden itself.");
    expect(page.body).not.toContain('action="/authority/policy.change/draft"');

    // Submitting a forged draft directly to the authority route is refused and drafts nothing.
    const before = L.hub.length;
    const intent = h.intent(ALICE, "authority-draft");
    const post = await h.post(ALICE, "/authority/policy.change/draft", {
      intent,
      key: "rules.status",
      op: "set",
      subject: "V-002",
      v: '"shadow"',
      note: "Attempted quiet of self-watching rule.",
    });
    expect(post.status).not.toBe(200);
    expect(post.body).not.toContain("/warrant#");
    expect(L.hub.length).toBe(before);

    // Without a readable scan board, even a normal rule turn-off is refused at pre-check and drafts nothing.
    const noBoard = await signedHarness(false);
    const nbBefore = noBoard.L.hub.length;
    const nbPage = await noBoard.h.get(ALICE, "/rules/V-001");
    const nbValues = fillDraftForm(nbPage.body, "policy.change", { note: "Quiet without board." });
    const nbPost = await noBoard.h.post(ALICE, "/authority/policy.change/draft", nbValues);
    expect(nbPost.status).toBe(422);
    expect(nbPost.body).not.toContain("/warrant#");
    expect(noBoard.L.hub.length).toBe(nbBefore);
  });

  it("renders only matching rows on /settings?find= with exact match count and omits the full settings body", async () => {
    const { h } = await signedHarness();
    const res = await h.get(ALICE, "/settings?find=digest.timezone");
    expect(res.status).toBe(200);
    expect(res.body).toContain("data-find-results");
    expect(res.body).not.toContain('<div class="settings">');
    expect(res.body).toContain('data-found="digest.timezone"');
    const start = res.body.indexOf("data-find-results");
    const block = res.body.slice(start, res.body.indexOf("</div>", start));
    const items = block.match(/<li\b/g) ?? [];
    expect(items.length).toBeGreaterThan(0);
    expect(block).toContain(`${items.length} ${items.length === 1 ? "match" : "matches"} for`);
  });

  it("shows computed manual-scan allowance and pre-filled reason on /runs#run-now", async () => {
    const { h } = await signedHarness();
    const byFinding = await h.get(ALICE, "/runs?finding=V-001");
    expect(byFinding.status).toBe(200);
    expect(byFinding.body).toContain('id="run-now"');
    expect(byFinding.body).toContain("Allowed now");
    expect(byFinding.body).toContain("minimum gap");
    expect(byFinding.body).toContain("today");
    expect(byFinding.body).toContain("Re-check a fix for V-001");
    expect(byFinding.body).toContain('action="/runs/request"');

    const byReason = await h.get(ALICE, "/runs?reason=Verify+after+rotation");
    expect(byReason.status).toBe(200);
    expect(byReason.body).toContain("Verify after rotation");
  });

  it("renders Write-a-rule as a numbered 5-step wizard with grouped pickers and no raw id pre-selected", async () => {
    const { h } = await signedHarness();
    const step1 = await h.get(ALICE, "/rules/new");
    expect(step1.status).toBe(200);
    expect(step1.body).toContain('class="wizard-steps"');
    expect(step1.body).toContain('aria-current="step"');
    expect(step1.body).toContain('data-watch="asset"');
    expect(step1.body).toContain('data-watch="event"');
    expect(step1.body).toContain('type="checkbox" name="calls"');
    expect(step1.body).not.toContain('name="calls" multiple');
    expect(step1.body).toContain('id="rw-calls-search"');
    expect(step1.body).toContain("Choose a kind");
    expect(step1.body).toContain("<optgroup");
    expect(step1.body).not.toMatch(/<option value="iam\.role" selected/);

    const viewer = await h.get(VIEWER, "/rules");
    expect(viewer.status).toBe(200);
    expect(viewer.body).toContain("data-auto-submit");
    const filterForm = /<form class="rules-filters[\s\S]*?<\/form>/.exec(viewer.body)?.[0] ?? "";
    expect(filterForm).toContain("<noscript>");
    expect(filterForm).toMatch(/<noscript>[\s\S]*?<button type="submit"/);
  });

  it("hides per-rule turn-off while a turn-off waits and once a rule is held silent", async () => {
    const { L, a, h } = await signedHarness(true);
    const page = await h.get(ALICE, "/rules/V-001");
    const values = fillDraftForm(page.body, "policy.change", { note: "Temporary quiet for V-001" });
    await checkDraft({ L, a, h }, "policy.change", values);

    // While the turn-off is pending/locked, neither /rules/V-001 nor /rules offers a second turn-off form/link.
    const waitingRule = await h.get(ALICE, "/rules/V-001");
    expect(waitingRule.body).toContain("data-turn-off-pending");
    expect(waitingRule.body).not.toContain('action="/authority/policy.change/draft"');
    const waitingList = await h.get(ALICE, "/rules");
    expect(waitingList.body).toContain("Turn-off waiting");

    // Once the timelock elapses and V-001 is held silent, no turn-off form or row link is offered.
    L.t += 2 * DAY;
    h.clock.now = new Date(L.t);
    const silentRule = await h.get(ALICE, "/rules/V-001");
    expect(silentRule.body).toContain("data-rule-held-silent");
    expect(silentRule.body).not.toContain('action="/authority/policy.change/draft"');
    const silentList = await h.get(ALICE, "/rules");
    expect(silentList.body).not.toContain('href="/rules/V-001#turn-off"');

    // Custom rule pending unset suppresses the second turn-off form on /rules/CR-001.
    const baseFold = fold(L.input(), L.now());
    const customRuleJson = JSON.stringify({
      v: 1,
      id: "CR-001",
      title: "Custom check",
      what: "Finds public buckets.",
      severity: "high",
      fields_sha256: "0".repeat(64),
      match: { over: "asset", kind: "s3.bucket", where: [{ field: "public", op: "eq", value: true }] },
      techniques: [],
      fix: "Make private.",
    });
    const fakePendingSha = "b".repeat(64);
    const customFold = {
      ...baseFold,
      policy: {
        ...baseFold.policy,
        "rules.custom": {
          "CR-001": { version: 1, status: "live", severity: "high", body: customRuleJson },
        },
      },
      decisions: [
        ...baseFold.decisions,
        {
          body_sha256: fakePendingSha,
          kind: "policy.change" as const,
          status: "locked" as const,
          need: 1,
          counted: [a.keeper],
          effective_at: L.t + 12 * 3600_000,
          apply_at: L.t + 12 * 3600_000,
        },
      ],
    };
    const origAuth = h.deps.authority;
    h.deps.authority = {
      ...(origAuth as object),
      fold: () => Promise.resolve(customFold),
      body: (sha: string) =>
        Promise.resolve(
          sha === fakePendingSha
            ? JSON.stringify({ change: { key: "rules.custom", op: "unset", subject: "CR-001" } })
            : null,
        ),
    } as never;
    const customPendingPage = await h.get(ALICE, "/rules/CR-001");
    expect(customPendingPage.status).toBe(200);
    expect(customPendingPage.body).toContain("data-turn-off-pending");
    expect(customPendingPage.body).not.toContain('action="/authority/policy.change/draft"');

    // Missing/unreadable decision body (no cache entry) OR >50 pending policy changes suppresses turn-off forms and discloses unread.
    const unreadableSha = "c".repeat(64);
    h.deps.authority = {
      ...(origAuth as object),
      fold: () =>
        Promise.resolve({
          ...customFold,
          decisions: [
            ...baseFold.decisions,
            {
              body_sha256: unreadableSha,
              kind: "policy.change" as const,
              status: "pending" as const,
              need: 1,
              counted: [],
              effective_at: null,
              apply_at: null,
            },
          ],
        }),
      body: () => Promise.resolve(null),
    } as never;
    const missingBodyCustom = await h.get(ALICE, "/rules/CR-001");
    expect(missingBodyCustom.body).toContain("data-turn-off-unread");
    expect(missingBodyCustom.body).not.toContain('action="/authority/policy.change/draft"');
    const missingBodyBuiltin = await h.get(ALICE, "/rules/V-003");
    expect(missingBodyBuiltin.body).toContain("data-turn-off-unread");
    expect(missingBodyBuiltin.body).not.toContain('action="/authority/policy.change/draft"');

    const manyPending = Array.from({ length: 51 }, (_, i) => ({
      body_sha256: i.toString(16).padStart(64, "d"),
      kind: "policy.change" as const,
      status: "pending" as const,
      need: 1,
      counted: [],
      effective_at: null,
      apply_at: null,
    }));
    h.deps.authority = {
      ...(origAuth as object),
      fold: () => Promise.resolve({ ...customFold, decisions: [...baseFold.decisions, ...manyPending] }),
      body: () => Promise.resolve(JSON.stringify({ change: { key: "scan.manual_max_per_day", op: "set", value: 4 } })),
    } as never;
    const truncatedPage = await h.get(ALICE, "/rules/V-003");
    expect(truncatedPage.body).toContain("data-turn-off-unread");
    expect(truncatedPage.body).not.toContain('action="/authority/policy.change/draft"');

    // When authority.fold() throws, loadRuleBook treats pending turn-offs as unread (never offering a silent duplicate draft).
    h.deps.authority = {
      ...(origAuth as object),
      fold: () => Promise.reject(new Error("ledger unreachable")),
    } as never;
    const foldFailedPage = await h.get(ALICE, "/rules/V-003");
    expect(foldFailedPage.status).toBe(200);
    expect(foldFailedPage.body).toContain("data-turn-off-unread");
    expect(foldFailedPage.body).toContain("could not be read");
    expect(foldFailedPage.body).not.toContain('action="/authority/policy.change/draft"');
  });

  it("excludes adopted optional rule sets and discloses unread ledger on /rules/updates", async () => {
    const { L, a, h } = await signedHarness(false);
    const upd = await h.get(ALICE, "/rules/updates");
    const start = upd.body.indexOf('data-optional-set="crypto-signing"');
    expect(start).toBeGreaterThan(-1);
    const card = upd.body.slice(start, upd.body.indexOf("</section>", start));
    await checkDraft({ L, a, h }, "policy.change", fillDraftForm(card, "policy.change", { note: "Adopt set" }));
    L.t += 2 * DAY;
    h.clock.now = new Date(L.t);

    // Adopted set must be excluded.
    const afterAdopt = await h.get(ALICE, "/rules/updates");
    expect(afterAdopt.body).not.toContain('data-optional-set="crypto-signing"');

    // When the ledger read fails, disclose unread and offer NO optional set cards.
    (h.deps.authority as { fold: () => Promise<unknown> }).fold = () => Promise.reject(new Error("ledger read failed"));
    const unread = await h.get(ALICE, "/rules/updates");
    expect(unread.status).toBe(200);
    expect(unread.body).toContain("data-optional-sets-unread");
    expect(unread.body).not.toContain("data-optional-set=");
  });

  it("points ByPolicy gaps to the matching scope control and distinguishes lambda scope exclusions from Inspector coverage", () => {
    const acctAct = gapActionFor("ByPolicy");
    expect(acctAct.href).toBe("/settings#w-accounts");
    const regAct = gapActionFor("ByPolicy", { collector: "ec2", region: "ap-south-1" });
    expect(regAct.href).toBe("/settings#w-regions");
    const clusAct = gapActionFor("ByPolicy", { collector: "k8s-workloads", cluster: "prod-eks" });
    expect(clusAct.href).toBe("/settings#w-clusters");

    // Scope-walker excluded account writes lambda ByPolicy on region: "global" -> MUST point to Accounts, never Inspector.
    const lambdaExcludedAcct = gapActionFor("ByPolicy", { collector: "lambda", region: "global" });
    expect(lambdaExcludedAcct.href).toBe("/settings#w-accounts");
    expect(lambdaExcludedAcct.text).not.toContain("Inspector");

    // Scope-walker excluded Region writes lambda ByPolicy alongside sibling ByPolicy / ClustersNotEnumerated receipts -> Regions.
    const excludedRegionReceipts = [
      { collector: "lambda", account: "111122223333", region: "ap-south-1", status: "SKIPPED", reason: "ByPolicy" },
      { collector: "ec2", account: "111122223333", region: "ap-south-1", status: "SKIPPED", reason: "ByPolicy" },
      {
        collector: "eks",
        account: "111122223333",
        region: "ap-south-1",
        status: "SKIPPED",
        reason: "ClustersNotEnumerated",
      },
    ] as const;
    const [excludedLambdaGap] = describeReceipts([excludedRegionReceipts[0]], () => undefined, excludedRegionReceipts);
    expect(excludedLambdaGap?.regionExcluded).toBe(true);
    const lambdaExcludedReg = gapActionFor(excludedLambdaGap?.reason, excludedLambdaGap);
    expect(lambdaExcludedReg.href).toBe("/settings#w-regions");
    expect(lambdaExcludedReg.text).not.toContain("Nothing to do");

    // Watched Region where Inspector covers Lambda (sibling regional collectors ran OK) -> Nothing to do: AWS Inspector.
    const watchedRegionReceipts = [
      { collector: "lambda", account: "111122223333", region: "us-east-1", status: "SKIPPED", reason: "ByPolicy" },
      { collector: "inspector2", account: "111122223333", region: "us-east-1", status: "OK" },
      { collector: "ec2", account: "111122223333", region: "us-east-1", status: "OK" },
    ] as const;
    const [inspectorLambdaGap] = describeReceipts([watchedRegionReceipts[0]], () => undefined, watchedRegionReceipts);
    expect(inspectorLambdaGap?.inspectorCovered).toBe(true);
    const lambdaInspector = gapActionFor(inspectorLambdaGap?.reason, inspectorLambdaGap);
    expect(lambdaInspector.href).toBeUndefined();
    expect(lambdaInspector.text).toContain("Nothing to do: AWS Inspector covers these functions.");

    // Standalone ambiguous regional lambda ByPolicy receipt (no sibling evidence) gives qualified guidance.
    const lambdaAmbiguous = gapActionFor("ByPolicy", { collector: "lambda", region: "us-east-1" });
    expect(lambdaAmbiguous.href).toBe("/settings#w-regions");
    expect(lambdaAmbiguous.text).toContain("AWS Inspector");

    const stepAct = stepBudgetAction("STEP_COLLECT_AWS_BREACHED");
    expect(stepAct?.text).not.toMatch(/step time budget/i);
    expect(stepAct?.href).toBe("/settings#w-schedule");
  });
});
