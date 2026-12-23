import { describe, expect, it, vi } from "vitest";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import { policyRow } from "../../authority/kernel/policykeys.js";
import { withFindingHasher } from "../../fieldpolicy/finding-value.js";
import {
  type EventRecord,
  type EvidenceRecord,
  eidFor,
  type Finding,
  type JsonValue,
  sha256Hex,
  stateKeys,
} from "../../model/index.js";
import { knownGoodCandidatesOf } from "../../model/known-good.js";
import { HandleTable } from "../../normalise/handles.js";
import { Clock, notaryDeps } from "../../notary/__fixtures__/notary.js";
import { createNotary } from "../../notary/handler.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import { DashboardInput, StoredDashboard } from "../../render/dashboard-types.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  healthyReceipts,
  NOW,
  nextHandle,
  RUN_ID,
  receipt,
} from "../../rules/__fixtures__/estate.js";
import { minutesAgo, replicate } from "../../rules/__fixtures__/V-027.js";
import { cite, makeFinding, resourceOf } from "../../rules/build.js";
import { V009 } from "../../rules/core/V-009.js";
import { V023 } from "../../rules/core/V-023.js";
import { V027 } from "../../rules/core/V-027.js";
import { buildRuleCtx, RuleCtxInput } from "../../rules/ctx.js";
import { runEngine } from "../../rules/engine.js";
import { buildDashboardInput, buildDigestInput } from "../../run/digest.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../../testing/authority-run.js";
import { licensedLedger } from "../../testing/policy-change.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { POLICY_DRAFT_ACTION } from "../authority/policy-form.js";
import { advisorSection } from "./insights.js";
import { exceptionsSection } from "./settings/exceptions.js";

vi.mock("../../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const NOW_MS = Date.parse(NOW);
const OUTSIDE_A = "000000000101";
const OUTSIDE_B = "000000000202";
const OUTSIDE_C = "000000000303";

const HASH = (s: string) => sha256Hex(s).slice(0, 32);

function makeRecord(
  kind: EvidenceRecord["kind"],
  stableId: string,
  api: string,
  resourceType: string,
  assetClass: EvidenceRecord["asset_class"],
  region: string,
  material: Record<string, JsonValue>,
): EvidenceRecord {
  return {
    eid: eidFor(kind, ACCOUNT, region, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: {
      api,
      account: ACCOUNT,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: {},
    },
    resource: { type: resourceType, stable_id_h: HASH(stableId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: assetClass,
    collector_run_id: RUN_ID,
  };
}

function kmsEvidence(
  id: string,
  manager: "CUSTOMER" | "AWS",
  usage: "SIGN_VERIFY" | "ENCRYPT_DECRYPT",
): EvidenceRecord {
  return makeRecord("kms.key", id, "kms:DescribeKey", "AWS::KMS::Key", "signing_key", "us-east-1", {
    Arn_h: HASH(id),
    KeyManager: manager,
    KeyUsage: usage,
    KeyState: "Enabled",
  });
}

function minimalBoard(
  findings: readonly Finding[],
  evidence: readonly EvidenceRecord[],
  events: readonly EventRecord[] = [],
) {
  const handles = new HandleTable();
  const coverage = {
    accounts: [ACCOUNT],
    regions_by_account: { [ACCOUNT]: ["us-east-1"] },
    clusters: [],
    receipts: [receipt("kms", { region: "us-east-1" })],
    controls: { pass: 1, fail: 0, na: 0 },
    org_mode: "none" as const,
    planned_collectors: ["kms" as const],
    cluster_reads: {},
  };
  const digest = buildDigestInput({
    now: NOW,
    run: {
      run_id: RUN_ID,
      instance_id: "abcdefgh",
      started: NOW,
      state: "COMPLETE",
      degraded_by: [],
    },
    baseline: {
      run_id: null,
      repost: false,
      unconfirmed: false,
      bootstrap: true,
      repostFingerprints: new Set(),
    },
    coverage,
    chain: { prev: "0".repeat(64), cur: "1".repeat(64) },
    findings,
    lifecycle: null,
    suppressions: [],
    policyDelta: null,
    model: null,
    evidence,
    events: [],
    warmDays: 0,
    handles,
    accounts: [{ id: ACCOUNT }],
    failedAccounts: [],
    settings: {
      max_items: 20,
      min_severity: "medium",
      critical_reminder_days: 1,
      high_reminder_days: 7,
      board_weekday: "mon",
    },
    footer: {
      image_digest: `sha256:${"a".repeat(64)}`,
      rulepack_version: "1.0.0",
      policy_git_sha: "b".repeat(40),
      policy_hash: "c".repeat(64),
      region: "us-east-1",
      state_bucket: "wardensec-state-123456789012-abcdefgh",
    },
    canaries: [],
    detector_packs: ["core"],
    packs: ["core"],
  });
  return buildDashboardInput({
    digest,
    findings,
    evidence: new Map(evidence.map((e) => [e.eid, e])),
    events,
    coverage,
    handles,
    verdicts: null,
    suppressions: [],
    accounts: [{ id: ACCOUNT }],
    finished: NOW,
    links: {
      bundle_url: "https://example.invalid/bundle",
      board_url: "https://example.invalid/board",
      run_page_url: "https://example.invalid/run",
    },
    history: null,
  });
}

describe("unadopted pack inputs on Home", () => {
  it("counts customer-managed KMS signing keys in the board and shows the unadopted pack gap until adopted", async () => {
    const ev = [
      kmsEvidence("k1", "CUSTOMER", "SIGN_VERIFY"),
      kmsEvidence("k2", "CUSTOMER", "SIGN_VERIFY"),
      kmsEvidence("k3", "CUSTOMER", "ENCRYPT_DECRYPT"),
      kmsEvidence("k4", "AWS", "SIGN_VERIFY"),
    ];
    const board = DashboardInput.parse(minimalBoard([], ev));
    expect(board).not.toHaveProperty("known_good_candidates");
    const h = await consoleHarness([], { empty: true });
    await h.state.putDashboardInput(RUN_ID, board);
    expect(StoredDashboard.safeParse(h.bucket.getJson(stateKeys.dashboardCurrent(h.state.scope))).success).toBe(true);
    expect(board.pack_inputs).toEqual([{ pack: "crypto-signing", kind: "kms.key", observed: 2 }]);

    const snap = await new DemoScenario("quiet").snapshot();
    const unadopted = advisorSection(snap, board, false, undefined, undefined, ["core"]);
    expect(unadopted).toContain(
      "2 KMS signing keys were found; the signing-key pack that watches their use is not adopted.",
    );
    expect(unadopted).toContain('href="/rules"');

    const adopted = advisorSection(snap, board, false, undefined, undefined, ["core", "crypto-signing"]);
    expect(adopted).not.toContain("pack-crypto-signing");

    const { pack_inputs: _older, ...olderBoard } = board;
    const legacy = advisorSection(snap, DashboardInput.parse(olderBoard), false, undefined, undefined, ["core"]);
    expect(legacy).not.toContain("pack-crypto-signing");
    expect(legacy).not.toContain("0 KMS signing");
  });
});

describe("known-good external account candidates from the scan", () => {
  it("extracts outside accounts from open V-009, V-023 and V-027 findings and offers prefilled signed changes", async () => {
    const orgRecord = makeRecord(
      "orgs.account",
      "org-1",
      "organizations:ListAccounts",
      "AWS::Organizations::Account",
      "none",
      "global",
      {
        Id: ACCOUNT,
        Status: "ACTIVE",
      },
    );
    const roleRecord = makeRecord(
      "iam.role",
      "role-1",
      "iam:GetAccountAuthorizationDetails",
      "AWS::IAM::Role",
      "identity",
      "global",
      {
        Arn_h: HASH("role-1"),
        RoleName_h: HASH("vendor-role"),
        AssumeRolePolicyDocument: {
          Statement: [
            {
              Effect: "Allow",
              Action: ["sts:AssumeRole"],
              Principal: { AWS: [{ h: HASH(OUTSIDE_A), kind: "root", account: OUTSIDE_A }] },
            },
          ],
        },
      },
    );
    const ecrRecord = makeRecord(
      "ecr.repository",
      "ecr-1",
      "ecr:DescribeRepositories",
      "AWS::ECR::Repository",
      "registry",
      "us-east-1",
      {
        Arn_h: HASH("ecr-1"),
        ImageTagMutability: "IMMUTABLE",
        PolicyRead: "present",
        Policy: {
          Statement: [
            {
              Effect: "Allow",
              Action: ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
              Principal: { AWS: [{ account: OUTSIDE_B }] },
            },
          ],
        },
      },
    );

    const replEvent = replicate(minutesAgo(5), OUTSIDE_C);
    const ctx = buildRuleCtx(
      RuleCtxInput.parse(
        baseInput({
          evidence: [orgRecord, roleRecord, ecrRecord],
          events: [replEvent],
          receipts: [...healthyReceipts(), receipt("ecr", { region: "us-east-1" })],
        }),
      ),
    );

    const out = withFindingHasher(HASH, () => runEngine([V009, V023, V027], ctx, "detect"));
    const board = sweepDashboardInput(
      DashboardInput.parse(minimalBoard(out.findings, [orgRecord, roleRecord, ecrRecord], [replEvent])),
    );
    const h = await consoleHarness([], { empty: true });
    await h.state.putDashboardInput(RUN_ID, board);
    expect(
      StoredDashboard.safeParse(h.bucket.getJson(stateKeys.dashboardRunInput(h.state.scope, RUN_ID))).success,
    ).toBe(true);
    expect((await h.state.getDashboardCurrent())?.input.known_good_candidates).toEqual(board.known_good_candidates);
    const accounts = (board.known_good_candidates ?? []).map((c) => `${c.rule_id}:${c.account}`).sort();
    expect(accounts).toEqual([`V-009:${OUTSIDE_A}`, `V-023:${OUTSIDE_B}`, `V-027:${OUTSIDE_C}`]);

    const fold = {
      policy: { "allowlists.known_external_accounts": [] },
      exceptions: [],
      roster: { keepers: [] },
    } as unknown as FoldState;

    const html = exceptionsSection(
      fold,
      null,
      { kind: "keeper", intent: "tok-1" },
      NOW_MS,
      board.known_good_candidates,
    );
    expect(html).toContain(OUTSIDE_A);
    expect(html).toContain(OUTSIDE_B);
    expect(html).toContain(OUTSIDE_C);
    expect(html).toContain('name="key" value="allowlists.known_external_accounts"');
    expect(html).toContain(`name="v.id" value="${OUTSIDE_A}"`);
    expect(html).toContain("Nothing is trusted until");

    const partial = exceptionsSection(
      fold,
      null,
      { kind: "keeper", intent: "tok-1" },
      NOW_MS,
      board.known_good_candidates,
      "read failed",
    );
    expect(partial).toContain(OUTSIDE_A);
    expect(partial).toContain("read failed");
    const older = exceptionsSection(fold, null, { kind: "keeper", intent: "tok-1" }, NOW_MS, undefined);
    expect(older).toContain("No candidates suggested by this scan.");
  });

  it("submits a candidate form with a bare YYYY-MM-DD date through the policy draft route and returns the signer handoff", async () => {
    const { L, k } = licensedLedger();
    const clock = new Clock(L.t);
    const notary = createNotary(notaryDeps(L, clock).deps);
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(fold(L.input(), L.now())),
      invoke: (p) => notary(p),
      keeperOf: (identity) => (identity.email === ALICE ? k.keeper : null),
      outcomes: new SignOutcomes(),
      quietBasis: () =>
        Promise.resolve({ run_id: "run-2026-10-05", report_hash: "e".repeat(64), quiets: [], quiets_total: 0 }),
    };

    const expiresDay = new Date(L.t + 14 * 86_400_000).toISOString().slice(0, 10);
    const res = await h.post(
      ALICE,
      POLICY_DRAFT_ACTION,
      {
        key: "allowlists.known_external_accounts",
        op: "add",
        "v.id": OUTSIDE_A,
        "v.reason": "Vendor audit partner",
        "v.expires": expiresDay,
        expires: expiresDay,
        note: "Record approved vendor account.",
      },
      AUTHORITY_DRAFT_FORM,
    );
    expect(res.status).toBe(200);
    expect(res.body).toContain("https://sign.wardensec.example.com/warrant#");
    const m = /href="https:\/\/sign\.wardensec\.example\.com\/warrant#([A-Za-z0-9_-]+)"/.exec(res.body);
    if (m === null) throw new Error("expected signer handoff link");
    const handoff = JSON.parse(Buffer.from(m[1] ?? "", "base64url").toString("utf8")) as { body: string };
    const body = JSON.parse(handoff.body) as { change: { value: { id: string; expires: string } } };
    expect(body.change.value).toMatchObject({ id: OUTSIDE_A, expires: expiresDay });

    // The kernel's own check stays strict on invalid dates.
    const row = policyRow("allowlists.known_external_accounts");
    expect(row?.check({ id: OUTSIDE_A, reason: "Vendor", expires: "not-a-date" })).toBe(false);
    expect(row?.check({ id: OUTSIDE_A, reason: "Vendor", expires: expiresDay })).toBe(true);
    expect(row?.check({ id: OUTSIDE_A, reason: "Vendor", expires: `${expiresDay}T00:00:00Z` })).toBe(true);
  });

  it("wires unadopted pack inputs through the Home route and hides them once the ledger adopts the pack", async () => {
    const ev = [kmsEvidence("k1", "CUSTOMER", "SIGN_VERIFY"), kmsEvidence("k2", "CUSTOMER", "SIGN_VERIFY")];
    const board = DashboardInput.parse(minimalBoard([], ev));

    const h = await consoleHarness([], { empty: true });
    h.clock.now = new Date(NOW_MS);
    await h.state.putBytes(
      stateKeys.dashboardCurrent(h.state.scope),
      Buffer.from(JSON.stringify(board), "utf8"),
      "application/json",
    );

    let unread = false;
    let packs: readonly string[] = ["core"];
    h.deps.authority = {
      fold: () =>
        unread
          ? Promise.reject(new Error("unavailable"))
          : Promise.resolve({
              policy: { "rules.packs": [...packs] },
              exceptions: [],
              roster: { keepers: [], invites: [] },
              people: [],
              channels: [],
            } as unknown as FoldState),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: new SignOutcomes(),
    };

    const beforeAdopt = await h.get(VIEWER, "/");
    expect(beforeAdopt.status).toBe(200);
    expect(beforeAdopt.body).toContain('data-sect="pack-inputs"');
    expect(beforeAdopt.body).toContain(
      "2 KMS signing keys were found; the signing-key pack that watches their use is not adopted.",
    );

    packs = ["core", "crypto-signing"];
    const afterAdopt = await h.get(VIEWER, "/");
    expect(afterAdopt.status).toBe(200);
    expect(afterAdopt.body).not.toContain("pack-crypto-signing");
    unread = true;
    const failed = await h.get(VIEWER, "/");
    expect(failed.body).toContain("Signing-key pack adoption could not be read from the ledger.");
    expect(failed.body).not.toContain("the signing-key pack that watches their use is not adopted");
  });

  it("excludes accounts in run coverage when orgs is skipped and counts only pull-permitting Allow statements for V-023", () => {
    const watchedSibling = "000000000404";
    const nonPullExternal = "000000000505";
    const deniedExternal = "000000000606";
    const ecrRecord = makeRecord(
      "ecr.repository",
      "ecr-filter",
      "ecr:DescribeRepositories",
      "AWS::ECR::Repository",
      "registry",
      "us-east-1",
      {
        Arn_h: HASH("ecr-filter"),
        ImageTagMutability: "IMMUTABLE",
        PolicyRead: "present",
        Policy: {
          Statement: [
            {
              Effect: "Allow",
              Action: ["ecr:BatchGetImage"],
              Principal: { AWS: [{ account: watchedSibling }, { account: OUTSIDE_B }] },
            },
            {
              Effect: "Allow",
              Action: ["ecr:DescribeImages", "ecr:PutImage"],
              Principal: { AWS: [{ account: nonPullExternal }] },
            },
            {
              Effect: "Deny",
              Action: ["ecr:BatchGetImage"],
              Principal: { AWS: [{ account: deniedExternal }] },
            },
          ],
        },
      },
    );

    const finding = makeFinding(
      V023,
      { now: NOW },
      {
        conditionKeys: ["repo_external", ecrRecord.eid],
        mode: "state",
        account: ACCOUNT,
        region: "us-east-1",
        resources: [resourceOf(ecrRecord)],
        evidence: [cite(ecrRecord, ["material.Policy"])],
        facts: { check: "repo_external" },
        attack: { attck: [], sources: [] },
        exposure: { internet: false, external_principal: true },
      },
    );

    const candidates = knownGoodCandidatesOf([finding], new Map([[ecrRecord.eid, ecrRecord]]), [], {
      regions_by_account: { [ACCOUNT]: ["us-east-1"], [watchedSibling]: ["us-east-1"] },
    });
    expect(candidates.map((c) => c.account)).toEqual([OUTSIDE_B]);
  });
});
