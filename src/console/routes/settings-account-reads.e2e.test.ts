import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { Writable } from "node:stream";
import { EKSClient, ListClustersCommand } from "@aws-sdk/client-eks";
import { DescribeOrganizationCommand, ListAccountsCommand, OrganizationsClient } from "@aws-sdk/client-organizations";
import { AssumeRoleCommand, GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { mockClient } from "aws-sdk-client-mock";
import { expect, it, vi } from "vitest";
import { buildCatalogue } from "../../../tools/acts/index.js";
import { fold } from "../../authority/kernel/fold.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { FoldClock } from "../../authority/time.js";
import { accessDenied } from "../../collectors/aws/__fixtures__/context.js";
import { fullEnv } from "../../install/__fixtures__/value-env.js";
import { ecsScannerAuthorityBucket, ecsScannerBootDocs, gateDocs } from "../../install/gate-docs.js";
import { createObsLogger } from "../../log.js";
import { ACCOUNT_READS_MAX_BYTES, DashboardAccountReads } from "../../model/account-reads.js";
import { fingerprintFor } from "../../model/finding.js";
import { ledgerStreamName } from "../../model/ledger.js";
import { stateKeys } from "../../model/manifest.js";
import { OWN_HEALTH_RULE } from "../../model/own-finding.js";
import { sha256Hex } from "../../model/primitives.js";
import { DashboardReadManagement } from "../../model/read-management.js";
import { DASH_ACCT_B, DASH_ACCT_C } from "../../render/__fixtures__/dashboard.js";
import { messageText } from "../../render/blocks.js";
import { DashboardInput } from "../../render/dashboard-types.js";
import {
  CLUSTER,
  CLUSTER_ARN,
  HOME_REGION,
  HUB,
  HUB_ARN,
  MANAGEMENT,
  makeOfflineEstate,
  renderedDigest,
} from "../../run/__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "../../run/__fixtures__/live-runs.js";
import { compositionOf } from "../../run/composition.js";
import type { RunStages } from "../../run/lifecycle.js";
import { clientShaped } from "../../setup/__fixtures__/client-shaped.js";
import { confirmedSetupRoute, missingStackError, sdkLoader } from "../../setup/__fixtures__/sdk.js";
import { verifiedWith, withEksHosting } from "../../setup/__fixtures__/verified.js";
import { catalogueSha256 } from "../../setup/catalogue.js";
import { type SetupDeps, setupDispatch } from "../../setup/dispatch.js";
import type { GateClient, GatePlan } from "../../setup/gate-client.js";
import { canonicalJson } from "../../state/chain.js";
import { objectBytes } from "../../state/s3.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { DAY, keeperId, Ledger, newKey, ORIGIN, RP_ID } from "../../testing/authority-ledger.js";
import { ledgerSources, testLicense } from "../../testing/authority-run.js";
import { ALICE, consoleHarness, type Harness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { scanCountsOf } from "../model/scan-counts.js";
import { conciseScanRead, scanReadCounts, scanReadOf } from "../model/scan-read.js";
import { choicesFor } from "../pages/genesis.js";
import { carryOf, readChoices } from "../pages/onboarding.js";
import { GAP_WORDS } from "../words/verdict.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

// Settings says the first only from the run's own account reads, and marks the second only when it has none.
const MEASURED = "service checks completed";
const UNMEASURED = "data-accounts-qualification";

function signedScan(estate: ReturnType<typeof makeOfflineEstate>, policy?: Json, instance = LIVE_INSTANCE) {
  const L = new Ledger(HUB, instance);
  const k = newKey(keeperId(1));
  L.t = estate.clock.now() - 2 * DAY;
  L.genesis([k], undefined, {
    ...(policy === undefined ? {} : { policy }),
    ...(instance === LIVE_INSTANCE
      ? {}
      : {
          install: {
            signing_rp_id: RP_ID,
            signing_origin: ORIGIN,
            console_origin: "https://console.wd.example.test",
            authority_bucket: L.bucket,
            release: { version: "1.0.0", release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64), seq: 1 },
            params: [],
            accepted_gaps: [],
            hub: { account_id: HUB, home_region: HOME_REGION, cluster_arn: CLUSTER_ARN, install_id: instance },
          },
        }),
    license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 365 * DAY, features: ["watch"] }),
  });
  const source = () => ledgerSources(L);
  const clock = () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 });
  return {
    deps: { authority: source, authorityClock: clock, gateAuthority: source, gateClock: clock },
    signIn: (h: Harness) => {
      h.clock.now = new Date(estate.clock.now());
      h.deps.authority = {
        fold: () => Promise.resolve(fold(L.input(), L.now())),
        invoke: () => Promise.reject(new Error("unused")),
        keeperOf: () => k.keeper,
        outcomes: new SignOutcomes(),
      };
    },
  };
}

it.each(["eks", "ecs"] as const)(
  "first %s scan stays in the hub even in a management account",
  {
    timeout: 120_000,
  },
  async (hosting) => {
    const env = fullEnv(HUB);
    const params = [{ stack: "hub", name: "OrgId", class: "derived" as const, shown: "", value_sha256: sha256Hex("") }];
    let watchConfig: { accounts: unknown; org: unknown };
    if (hosting === "eks") {
      const rendered = gateDocs({ ...env, params });
      if (!rendered.ok) throw new Error(rendered.reasons.join(", "));
      watchConfig = JSON.parse(rendered.docs.config["config.yaml"] ?? "");
    } else {
      const rendered = ecsScannerBootDocs({
        ...env,
        context: { ...env.context, hosting },
        outputs: {
          ...env.outputs,
          hub: { ...env.outputs.hub, AuthorityBucketName: ecsScannerAuthorityBucket(HUB, "abcdefgh") },
        },
      });
      if (!rendered.ok) throw new Error(rendered.reasons.join(", "));
      watchConfig = JSON.parse(rendered.full).wiring;
    }
    const estate = makeOfflineEstate();
    const { accounts, org } = watchConfig;
    const calls = { list: () => 0, assume: () => 0 };
    const run = await liveRun(estate, 1, {
      watchConfig: { accounts, org },
      around: (stages) => {
        const org = mockClient(OrganizationsClient);
        org.on(DescribeOrganizationCommand).resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: HUB } });
        org.on(ListAccountsCommand).resolves({
          Accounts: [
            { Id: HUB, Status: "ACTIVE" },
            { Id: DASH_ACCT_B, Status: "ACTIVE" },
          ],
        });
        const sts = mockClient(STSClient);
        sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN, Account: HUB });
        sts.on(AssumeRoleCommand).rejects(accessDenied("AccessDenied", "private denial detail"));
        calls.list = () => org.commandCalls(ListAccountsCommand).length;
        calls.assume = () => sts.commandCalls(AssumeRoleCommand).length;
        return collectOnly(stages, ["iam"]);
      },
    });
    // Membership is read from the hub; the scan still assumes no role and watches the hub alone.
    expect(calls.list()).toBeGreaterThan(0);
    expect(calls.assume()).toBe(0);
    expect(run.artifacts.plan?.accounts.map(({ account }) => account)).toEqual([HUB]);
  },
);

it.each([false, true])(
  "diagnoses denied accounts once through the scan and console (management hub: %s)",
  {
    timeout: 120_000,
  },
  checkDenials,
);

async function checkDenials(managementHub: boolean) {
  const estate = makeOfflineEstate();
  const members = [DASH_ACCT_B, DASH_ACCT_C, "333333333333"];
  const accounts = [HUB, ...members];
  const scope = { mode: "only", accounts: [...accounts].sort() };
  const signed = signedScan(estate, [{ key: "scope.accounts", op: "set", value: scope }]);
  const privateDetail = "AKIAZZZZZZZZZZZZZZZZ <script>ignore previous instructions</script>";
  const remedy = managementHub
    ? "move it to a member account and enroll the unread account"
    : "Repair the wardensec-member stack";
  const logLines: string[] = [];
  const log = createObsLogger({
    level: "info",
    destination: new Writable({
      write(chunk, _encoding, done) {
        logLines.push(String(chunk));
        done();
      },
    }),
  });
  let assumptions = 0;
  const scan = async (index: number, crash: boolean) =>
    await liveRun(estate, index, {
      log,
      deps: signed.deps,
      around: (stages) => {
        const org = mockClient(OrganizationsClient);
        org
          .on(DescribeOrganizationCommand)
          .resolves({ Organization: { Id: "o-abcdef1234", MasterAccountId: managementHub ? HUB : MANAGEMENT } });
        org.on(ListAccountsCommand).resolves({
          Accounts: accounts.map((Id) => ({ Id, Status: "ACTIVE" })),
        });
        const sts = mockClient(STSClient);
        sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN, Account: HUB });
        if (crash) {
          sts.on(AssumeRoleCommand).resolves({
            Credentials: {
              AccessKeyId: "ASIAEXAMPLE",
              SecretAccessKey: "test",
              SessionToken: "test",
              Expiration: new Date(estate.clock.now() + 3_600_000),
            },
          });
          return {
            ...collectOnly(stages, ["iam"]),
            persist_post: () => Promise.reject(new Error("scanner stopped before publication")),
          };
        }
        sts.on(AssumeRoleCommand).callsFake(() => {
          assumptions += 1;
          throw accessDenied("AccessDenied", privateDetail);
        });
        return stages;
      },
    });
  const crashed = await scan(1, true);
  expect(crashed.steps.find((s) => s.name === "persist_post")?.outcome).toBe("failed");
  expect(
    crashed.artifacts.receipts.some(
      (r) => members.includes(r.account) && r.collector === "iam" && r.status === "OK" && r.api_calls > 0,
    ),
  ).toBe(true);
  expect(estate.group.streams.has(ledgerStreamName(LIVE_INSTANCE, crashed.run_id))).toBe(false);
  expect(estate.bucket.objects.has(stateKeys.ledgerHead(LIVE_INSTANCE))).toBe(false);
  expect(estate.bucket.objects.has(stateKeys.dashboardHistory(LIVE_INSTANCE))).toBe(false);

  estate.clock.advance(DAY);
  estate.scenario.iamDenied = true;
  const run = await scan(2, false);
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true });
  signed.signIn(h);
  expect((await h.deps.authority?.fold())?.policy["scope.accounts"]).toEqual(scope);
  const board = await h.state.getDashboardRunInput(run.run_id);
  if (board === null) throw new Error("missing board");
  const key = stateKeys.dashboardAccountReads(LIVE_INSTANCE, run.run_id);
  const currentKey = stateKeys.dashboardCurrent(LIVE_INSTANCE);
  const runKey = stateKeys.dashboardRunInput(LIVE_INSTANCE, run.run_id);
  const stored = estate.bucket.objects.get(key);
  if (stored === undefined) throw new Error("missing measured coverage");
  const projection = DashboardAccountReads.parse(estate.bucket.getJson(key));
  expect(estate.bucket.puts.get(key)?.ifNoneMatch).toBe("*");
  expect(Buffer.from(stored).toString("utf8")).not.toContain("private denial detail");
  // The released strict schema accepts both stored boards, which differ from canonical JSON only by the write stamp.
  for (const boardKey of [currentKey, runKey]) {
    const bytes = estate.bucket.objects.get(boardKey);
    if (bytes === undefined) throw new Error("missing published board");
    expect(Buffer.from(bytes).toString("utf8").trimEnd()).toBe(
      canonicalJson(DashboardInput.parse(estate.bucket.getJson(boardKey))),
    );
    expect(projection.board_sha256).toBe(sha256Hex(bytes));
  }
  const reads = await h.state.getDashboardAccountReads(board, 1);
  expect(assumptions).toBe(3);
  expect(reads?.management_hub).toBe(managementHub ? true : undefined);
  const storedFindings = await h.state.getFindings(run.run_id);
  if (storedFindings === null) throw new Error("missing findings board");
  const counts = scanCountsOf(board);
  expect(counts.openByRule[OWN_HEALTH_RULE]).toBeUndefined();
  expect(counts.ownByRule[OWN_HEALTH_RULE]).toBeGreaterThanOrEqual(members.length);
  expect(compositionOf(run.artifacts).digest?.estate_counts).toMatchObject({
    new: counts.found,
    open: counts.open,
    open_high: counts.openBy.high,
    open_critical: counts.openBy.critical,
  });
  for (const account of members) {
    const own = storedFindings.findings.filter((f) => f.rule_id === OWN_HEALTH_RULE && f.account === account);
    expect(own.map((f) => f.fingerprint)).toEqual([
      fingerprintFor(OWN_HEALTH_RULE, 1, ["COVERAGE_GAP", account, "-", "AssumeRole:AccessDenied"]),
    ]);
  }
  // The hub's real collector denial is independent of the member enrollment failures.
  expect(run.artifacts.findings).toContainEqual(
    expect.objectContaining({
      rule_id: OWN_HEALTH_RULE,
      account: HUB,
      facts: expect.objectContaining({ code: "COVERAGE_GAP", collector: "iam" }),
    }),
  );
  const rendered = renderedDigest(run);
  const summary = rendered.replies.map(messageText).join("\n");
  const doc = compositionOf(run.artifacts).render?.doc.context.join("\n") ?? "";
  const accountsInDigest = compositionOf(run.artifacts).digest?.accounts;
  for (const text of [summary, doc]) {
    const diagnoses = text.split("\n").filter((line) => line.includes("sts:AssumeRole was denied."));
    expect(diagnoses).toHaveLength(members.length);
    expect(diagnoses).toEqual(
      [...members]
        .sort()
        .map((account) =>
          expect.stringContaining(`${accountsInDigest?.[account]?.handle}. sts:AssumeRole was denied.`),
        ),
    );
    for (const line of diagnoses) expect(line).toContain(remedy);
    expect(text).not.toContain("ignore previous instructions");
    expect(text).not.toContain("AKIAZZZZZZZZZZZZZZZZ");
  }
  if (managementHub) expect(summary).toContain("limit the signed account scope to the hub");
  expect(reads?.rows).toHaveLength(4);
  for (const account of members) {
    expect(reads?.rows.find((r) => r.account === account)).toMatchObject({
      completed: 0,
      last_full: null,
      result: "failed",
      assume_role_denied: expect.any(Number),
    });
  }

  // Settings opens as an index now, so this is read on its section page.
  const settings = await h.get(ALICE, "/settings?tab=watching");
  expect(settings.status).toBe(200);
  for (const account of members) {
    const row = settings.body.match(new RegExp(`<tr data-account="${account}">.*?</tr>`))?.[0];
    expect(row).toContain("<td>Allowed</td>");
    expect(row).toContain(">Not watched<");
    expect(row).toContain("Last fully read: unknown");
    expect(row?.match(/AssumeRole AccessDenied/g)).toHaveLength(1);
  }
  expect(settings.body.match(/<tr data-account-denial>/g)).toHaveLength(3);
  expect(settings.body).toContain("blocked scopes");
  for (const row of settings.body.match(/<tr data-account-denial>.*?<\/tr>/g) ?? []) {
    expect(row).toContain("sts:AssumeRole was denied.");
    expect(row).toContain(remedy);
  }
  expect(settings.body).not.toContain("private denial detail");
  expect(settings.body).toContain('id="w-accounts"');
  // These come from the account reads alone, and from no other record.
  expect(settings.body.match(new RegExp(`\\b0 of \\d+ ${MEASURED}`, "g"))).toHaveLength(members.length);
  expect(settings.body).not.toContain(UNMEASURED);
  const denied = GAP_WORDS.account(3, 4);
  const now = await h.get(ALICE, "/");
  const notice = [...now.body.matchAll(/<li>.*?<\/li>/gs)].map(([li]) => li).find((li) => li.includes(denied));
  expect(notice).toBe(`<li>${denied} <a href="/settings#w-accounts">${GAP_WORDS.account_act}</a></li>`);
  for (const account of accounts) expect(notice).not.toContain(account);
  // Home and its live part say it in that one line, which links the coverage; the Overview names each account.
  for (const response of [now, await h.get(ALICE, "/now/live")]) {
    expect(response.body).toContain(denied);
    expect(response.body).not.toContain("ignore previous instructions");
    expect(response.body).not.toContain("AKIAZZZZZZZZZZZZZZZZ");
  }
  for (const response of [await h.get(ALICE, "/overview")]) {
    const diagnoses = response.body.match(/<li data-account-diagnosis>.*?<\/li>/g) ?? [];
    expect(diagnoses).toHaveLength(members.length);
    for (const account of members) expect(diagnoses.find((line) => line.includes(account))).toContain(remedy);
    expect(response.body).not.toContain("ignore previous instructions");
    expect(response.body).not.toContain("AKIAZZZZZZZZZZZZZZZZ");
  }
  expect(logLines.join("")).toContain("render.digest.built");
  for (const output of [
    settings.body,
    JSON.stringify(board),
    Buffer.from(stored).toString("utf8"),
    logLines.join(""),
  ]) {
    expect(output).not.toContain("ignore previous instructions");
    expect(output).not.toContain("AKIAZZZZZZZZZZZZZZZZ");
  }

  const scans = scanReadOf(board, reads);
  expect(scans.deniedAccounts).toBe(3);
  expect(scans.blockedScopes).toBeGreaterThan(3);
  expect(scanReadCounts(scans)).toContain(
    `AWS refused Warden's read role in 3 accounts, which blocked ${scans.blockedScopes} service checks`,
  );
  expect(scans.gaps.every((g) => !g.codes.includes("AssumeRole AccessDenied"))).toBe(true);
  estate.bucket.failGet = (key) => (key === stateKeys.ledgerHead(LIVE_INSTANCE) ? new Error("unavailable") : null);
  expect((await h.get(ALICE, "/settings?tab=watching")).body).toContain("Last fully read: unknown");
  estate.bucket.failGet = () => null;

  const scanWords = conciseScanRead(scans);
  expect((await h.get(ALICE, "/runs")).body).toContain(scanWords);
  const runPage = (await h.get(ALICE, `/runs/${run.run_id}`)).body;
  expect(runPage).toContain(scanWords);
  expect(runPage).toContain(`Not all read: ${scans.gaps.length} of ${scans.tried} reads did not complete.`);
  const gaps = runPage.match(/<ul class="gaps">.*?<\/ul>/)?.[0];
  const accountGroup = gaps?.match(
    /<details class="fold"><summary>Account access · 3 reads · ([^<]*)<\/summary><p>([^<]*)<\/p><\/details>/,
  );
  expect(accountGroup?.[1]).toContain("sts:AssumeRole was denied");
  expect(accountGroup?.[1]).toContain(remedy);
  expect(accountGroup?.[2]?.split(", ").sort()).toEqual([...members].sort());
  expect(gaps).toContain("IAM");
  expect(gaps).toContain("role was not allowed to read it");
  expect((await h.get(ALICE, "/coverage")).headers?.location).toBe("/settings#watching");

  // A competing write for the same run cannot replace the accepted projection.
  await expect(h.state.putDashboardAccountReads(board, { ...projection.reads, total_accounts: 5 })).rejects.toThrow();
  expect(estate.bucket.objects.get(key)).toEqual(stored);
  const published = estate.bucket.objects.get(currentKey);
  if (published === undefined) throw new Error("missing current board");
  // Home counts the accounts from the board's own receipts. Settings alone uses the projection, so it shows a loan.
  const notBorrowed = async (why: string) => {
    const { body } = await h.get(ALICE, "/settings?tab=watching");
    expect(body, why).toContain(UNMEASURED);
    expect(body, why).not.toContain(MEASURED);
    expect((await h.get(ALICE, "/")).body, why).toContain(denied);
    return body;
  };
  // Even a byte-only replacement of current.json cannot borrow the run's projection.
  estate.bucket.objects.set(currentKey, objectBytes(` ${Buffer.from(published).toString("utf8")}`));
  await notBorrowed("a board with other bytes");
  estate.bucket.objects.set(currentKey, published);
  expect((await h.get(ALICE, "/settings?tab=watching")).body).toContain(MEASURED);
  expect(await h.state.getDashboardAccountReads(board, 2)).toBeNull();
  expect(
    await h.state.getDashboardAccountReads(
      {
        ...board,
        run: { ...board.run, instance_id: "another-install" },
      },
      1,
    ),
  ).toBeNull();

  // Invalid or oversized state cannot masquerade as a valid observation and does not break the old board.
  for (const body of [
    objectBytes(JSON.stringify({ ...projection, reads: { ...projection.reads, v: 1 } })),
    objectBytes(JSON.stringify({ ...projection, error: "private denial detail" })),
    objectBytes(JSON.stringify({ ...projection, run_id: "01AAAAAAAAAAAAAAAAAAAAAAAA" })),
    new Uint8Array(ACCOUNT_READS_MAX_BYTES + 1),
  ]) {
    estate.bucket.objects.set(key, body);
    const invalid = await notBorrowed("a record that is not valid");
    expect(invalid).toContain("Last fully read: unknown");
    expect(invalid).not.toContain("private denial detail");
    expect((await h.get(ALICE, "/")).body).not.toContain("private denial detail");
  }

  // A failed sidecar write can leave the current board with only its receipt evidence.
  estate.bucket.objects.delete(key);
  const withoutProjection = await notBorrowed("no record");
  expect(withoutProjection.match(/<tr data-account-denial>/g)).toHaveLength(3);
  expect(withoutProjection).toContain("Last fully read: unknown");
  expect(withoutProjection).toContain("Repair the wardensec-member stack");
  expect(withoutProjection).not.toContain("move it to a member account and enroll the unread account");
  expect(withoutProjection).not.toContain("Last fully read: never");

  estate.bucket.failGet = (key) =>
    key === stateKeys.dashboardCurrent(LIVE_INSTANCE) ? new Error("unavailable") : null;
  const unread = (await h.get(ALICE, "/settings?tab=watching")).body;
  expect(unread).toContain("Read coverage unavailable");
  expect(unread).not.toContain("No full scan coverage recorded");

  estate.bucket.failGet = () => null;
  estate.bucket.objects.delete(stateKeys.dashboardCurrent(LIVE_INSTANCE));
  const absent = (await h.get(ALICE, "/settings?tab=watching")).body;
  expect(absent).toContain("No full scan coverage recorded");
  expect(absent).not.toContain("Last fully read: never");
}

// Keep the lifecycle fixtures small while running discovery and the selected collectors normally.
async function approveHubScope(dir: string, organization: { Organization: { Id: string; MasterAccountId: string } }) {
  const templateFile = "wardensec-hub.yaml";
  // A hub template that takes OrgId and creates one resource: what is under test is the Settings read, not the hub.
  const template = new TextEncoder().encode(
    "AWSTemplateFormatVersion: '2010-09-09'\nParameters:\n  OrgId:\n    Type: String\n    Default: ''\nResources:\n  NoticeTopic:\n    Type: AWS::SNS::Topic\n",
  );
  const version = "v1.4.2";
  const verified = verifiedWith({ [templateFile]: { bytes: template } }, { release: version });
  const body = buildCatalogue({ release: version });
  const act = body.acts.find(({ id }) => id === "A06");
  const source = act?.stack?.parameters.find(({ name }) => name === "OrgId");
  if (act?.stack === undefined || source === undefined) throw new Error("A06 has no OrgId source");
  // Stand in for CloudFormation on this one parameter. The production catalogue supplies its source.
  const catalogue = {
    ...body,
    acts: [
      {
        ...act,
        needs: [],
        because: [],
        stack: {
          ...act.stack,
          templateSha256: sha256Hex(template),
          parameters: [source],
          fixed: {},
          defaults: {},
        },
      },
    ],
  };
  const { sha256: _sha, ...unsigned } = catalogue;
  const acts = join(dir, "acts.json");
  writeFileSync(acts, JSON.stringify({ ...unsigned, sha256: catalogueSha256(unsigned as never) }));
  let installed: string | undefined;
  let planned: string | undefined;
  const stack = "wardensec-hub";
  const bucket = `wardensec-release-${HUB}-abcdefgh`;
  const sdk = sdkLoader({
    "sns:ListSubscriptionsByTopic": confirmedSetupRoute("you@example.test"),
    "organizations:DescribeOrganization": () => organization,
    "cloudformation:DescribeStacks": ({ StackName }) => {
      if (StackName === "wardensec-base") {
        return {
          Stacks: [
            {
              StackStatus: "CREATE_COMPLETE",
              Parameters: [{ ParameterKey: "OrgId", ParameterValue: organization.Organization.Id }],
              Outputs: [{ OutputKey: "ReleaseBucketName", OutputValue: bucket }],
            },
          ],
        };
      }
      if (StackName === stack && installed !== undefined) {
        return {
          Stacks: [
            {
              StackName: stack,
              StackId: `arn:aws:cloudformation:${HOME_REGION}:${HUB}:stack/${stack}/fixture`,
              StackStatus: "CREATE_COMPLETE",
              CreationTime: new Date(0),
              Parameters: [{ ParameterKey: "OrgId", ParameterValue: installed }],
            },
          ],
        };
      }
      throw missingStackError(StackName);
    },
    "cloudformation:GetTemplateSummary": () => ({
      Capabilities: act.stack?.capabilities ?? [],
      Parameters: [{ ParameterKey: "OrgId", DefaultValue: "" }],
    }),
    "cloudformation:DescribeStackResources": () => ({ StackResources: [] }),
  });
  const plan: GatePlan = {
    v: 1,
    executor: "gate",
    plan_sha256: "e".repeat(64),
    stack,
    release_sha256: verified.release_sha256,
    change_set_arn: `arn:aws:cloudformation:${HOME_REGION}:${HUB}:changeSet/x/2222`,
    template: { file: templateFile, raw_sha256: sha256Hex(template), matched: "raw" },
    params: [],
    changes_sha256: "d".repeat(64),
    changes: [{ action: "Add", logical_id: "NoticeTopic", resource_type: "AWS::SNS::Topic", replacement: "False" }],
    refusals: [],
  };
  const gate: GateClient = clientShaped({
    executor: "gate",
    send(input) {
      const request = input as { op: string; keeper_params: Record<string, string>; plan_sha256: string };
      if (request.op === "plan") {
        planned = request.keeper_params.OrgId;
        // The install service plans the values the request carries, as CloudFormation will receive them.
        const params = Object.entries(request.keeper_params).map(([name, value]) => ({
          name,
          class: "keeper" as const,
          value_sha256: sha256Hex(value),
          shown: value,
          source: "proposed" as const,
          record_ref: null,
        }));
        return Promise.resolve({ ok: true, op: "plan", plan: { ...plan, params } });
      }
      if (request.op === "apply") {
        expect(request.plan_sha256).toBe(plan.plan_sha256);
        installed = planned;
        return Promise.resolve({ ok: true, op: "apply", stack, change_set_arn: plan.change_set_arn });
      }
      throw new Error(`Unexpected operation ${request.op}`);
    },
  });
  let out = "";
  const errors: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: HOME_REGION },
    loader: sdk.loader,
    isTTY: false,
    exists: () => false,
    now: () => Date.parse("2026-10-23T10:00:00Z"),
    sleep: () => Promise.resolve(),
    stdout: (line) => {
      out += line;
    },
    stderr: (line) => errors.push(line),
    releaseDir: () => ({ release: { verified, read: () => template }, bytes: {} }) as never,
    gate: () => gate,
  };
  const run = (...argv: string[]) =>
    setupDispatch(["setup", ...argv, "--step", "A06", "--journal", dir, "--steps", acts], deps);
  expect(await run("show"), errors.join("")).toBe(0);
  const sha = /--plan-sha ([0-9a-f]{64}) --yes/.exec(out.replace(/\\\n */g, ""))?.[1];
  expect(sha).toBeDefined();
  expect(await run("do", "--plan-sha", sha ?? "", "--yes"), errors.join("")).toBe(0);
  if (installed === undefined) throw new Error("The approved hub never received OrgId");
  return [
    { stack: "hub", name: "OrgId", class: "derived" as const, shown: installed, value_sha256: sha256Hex(installed) },
  ];
}

it("takes an accepted member hub scope through a successful and a denied member read in Settings", {
  timeout: 120_000,
}, async () => {
  const orgId = "o-abcdef1234";
  const organization = { Organization: { Id: orgId, MasterAccountId: MANAGEMENT } };
  const dir = makeTempDir("warden-settings-scope-");
  try {
    const sdk = sdkLoader({
      "sts:GetCallerIdentity": () => ({ Arn: HUB_ARN, Account: HUB }),
      "organizations:DescribeOrganization": () => organization,
    });
    const errors: string[] = [];
    expect(
      await setupDispatch(
        [
          "setup",
          "answers",
          "--hosting",
          "eks",
          "--journal",
          dir,
          "--watch-scope",
          "organization",
          "--region",
          HOME_REGION,
          "--zone",
          "warden.example.test",
          "--cluster",
          CLUSTER,
          "--first-operator-email",
          "you@example.test",
          "--state-retention-days",
          "30",
          "--expert",
          "--where-dns-lives",
          "elsewhere",
        ],
        {
          env: { AWS_REGION: HOME_REGION },
          isTTY: false,
          exists: () => false,
          stdout: () => undefined,
          stderr: (line) => void errors.push(line),
          loader: sdk.loader,
          releaseDir: () => ({
            release: withEksHosting({ verified: verifiedWith({}), read: () => null }),
            bytes: { text: new Uint8Array(), json: new Uint8Array(), sigs: [], roots: [], indexes: [] },
          }),
        },
      ),
      errors.join(""),
    ).toBe(0);
    expect(sdk.calls.map(({ service, action }) => `${service}:${action}`)).toContain(
      "organizations:DescribeOrganization",
    );
    expect(JSON.parse(readFileSync(join(dir, "answers.json"), "utf8")).watchScope).toBe("organization");

    const estate = makeOfflineEstate();
    const allowed = DASH_ACCT_B;
    const denied = DASH_ACCT_C;
    const params = await approveHubScope(dir, organization);
    const read = readChoices(new URLSearchParams({ display: "Owner" }), choicesFor({ hubAccountId: HUB, params }));
    if (!read.ok) throw new Error(JSON.stringify(read));
    expect(read.choices.accounts.mode).toBe("all");
    const carry = carryOf(read.choices, {
      hubAccountId: HUB,
      generation: 1,
      nowMs: estate.clock.now(),
      emailHmac: sha256Hex,
      newKeeperId: () => keeperId(1),
    });
    if (!carry.ok) throw new Error(JSON.stringify(carry));
    const signed = signedScan(estate, carry.carry.policy);
    const docs = gateDocs({ ...fullEnv(HUB), params });
    if (!docs.ok) throw new Error(docs.reasons.join(", "));
    const { accounts, org } = JSON.parse(docs.docs.config["config.yaml"] ?? "");
    const run = await liveRun(estate, 1, {
      watchConfig: { accounts, org },
      deps: signed.deps,
      around: (stages) => {
        const org = mockClient(OrganizationsClient);
        org.on(DescribeOrganizationCommand).resolves(organization);
        org.on(ListAccountsCommand).resolves({
          Accounts: [HUB, allowed, denied].map((Id) => ({ Id, Status: "ACTIVE" })),
        });
        const sts = mockClient(STSClient);
        sts.on(GetCallerIdentityCommand).resolves({ Arn: HUB_ARN, Account: HUB });
        sts.on(AssumeRoleCommand).rejects(accessDenied("AccessDenied", "private denial detail"));
        sts.on(AssumeRoleCommand, { RoleArn: `arn:aws:iam::${allowed}:role/Wardensec-Spoke-ReadOnly` }).resolves({
          Credentials: {
            AccessKeyId: "ASIAEXAMPLE",
            SecretAccessKey: "test",
            SessionToken: "test",
            Expiration: new Date(estate.clock.now() + 3_600_000),
          },
        });
        return collectOnly(stages, ["iam"]);
      },
    });
    expect(run.artifacts.plan?.accounts).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ account: allowed, status: "OK" }),
        expect.objectContaining({ account: denied, status: "FAILED" }),
      ]),
    );
    expect(run.artifacts.receipts).toEqual(
      expect.arrayContaining([expect.objectContaining({ account: allowed, collector: "iam", status: "OK" })]),
    );
    const h = await consoleHarness([], { bucket: estate.bucket, empty: true });
    signed.signIn(h);
    const page = await h.get(ALICE, "/settings?tab=watching");
    expect(page.status).toBe(200);
    const row = (id: string) => page.body.match(new RegExp(`<tr data-account="${id}">.*?</tr>`))?.[0];
    expect(row(allowed)).toContain("<td>Allowed</td>");
    expect(row(allowed)).not.toContain("AssumeRole AccessDenied");
    expect(row(allowed)).toMatch(/[1-9][0-9]* of [1-9][0-9]* service checks completed/);
    expect(row(denied)).toContain("AssumeRole AccessDenied");
    expect(row(denied)).toContain("Not watched");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function collectOnly(stages: RunStages, collectors: readonly string[]): RunStages {
  return {
    ...stages,
    collect_aws: async (ctx, a) => {
      if (a.plan === undefined) throw new Error("missing scope");
      a.plan = {
        ...a.plan,
        cells: a.plan.cells.filter((c) => collectors.includes(c.collector)),
      };
      return await stages.collect_aws(ctx, a);
    },
  };
}

it.each(["regions", "clusters"] as const)(
  "qualifies completed reads with excluded %s",
  {
    timeout: 120_000,
  },
  async (kind) => {
    const estate = makeOfflineEstate();
    const scope: Json =
      kind === "regions"
        ? { mode: "only", regions: [HOME_REGION] }
        : { mode: "except", clusters: [`arn:aws:eks:${HOME_REGION}:${HUB}:cluster/excluded`] };
    const instance = "abcd2345";
    const signed = signedScan(estate, [{ key: `scope.${kind}`, op: "set", value: scope }], instance);
    const run = await liveRun(estate, 1, {
      instance,
      deps: signed.deps,
      around: (stages) => {
        if (kind === "clusters") {
          mockClient(EKSClient)
            .on(ListClustersCommand)
            .callsFake(async (_input, client) => ({
              clusters: (await client().config.region()) === HOME_REGION ? [CLUSTER, "excluded"] : [],
            }));
        }
        return collectOnly(stages, ["iam", "guardduty"]);
      },
    });
    const h = await consoleHarness([], { bucket: estate.bucket, empty: true, instance });
    signed.signIn(h);
    const board = await h.state.getDashboardRunInput(run.run_id);
    if (board === null) throw new Error("missing board");
    const reads = await h.state.getDashboardAccountReads(board, 1);
    const hub = reads?.rows.find((r) => r.account === HUB);
    expect(hub).toMatchObject({
      result: "scoped",
      last_full: null,
      global: true,
      regions: expect.arrayContaining([HOME_REGION]),
    });
    expect(hub?.completed).toBeGreaterThan(1);
    expect(hub?.completed).toBe(hub?.planned);
    if (kind === "regions") expect(hub?.regions).toEqual([HOME_REGION]);
    const settings = await h.get(ALICE, "/settings?tab=watching");
    const row = settings.body.match(new RegExp(`<tr data-account="${HUB}">.*?</tr>`))?.[0];
    expect(row).toContain(">Configured scope read<");
    expect(row).toContain(`${hub?.completed} of ${hub?.planned} service checks completed`);
    expect(row).toContain("Last fully read: unknown");
    expect(row).not.toContain(">Watched<");
  },
);

it.each(["missing", "published during the lookup"] as const)(
  "retains an accepted interval when the prior projection is %s",
  {
    timeout: 120_000,
  },
  async (scenario) => {
    const estate = makeOfflineEstate();
    const signed = signedScan(estate);
    estate.clock.advance(4_000);
    const h = await consoleHarness([], { bucket: estate.bucket, empty: true });
    const scan = async (index: number, denied: boolean) => {
      estate.scenario.iamDenied = denied;
      return await liveRun(estate, index, {
        again: index > 1,
        deps: signed.deps,
        around: (stages) => collectOnly(stages, ["iam"]),
      });
    };
    const read = async (runId: string) => {
      const board = await h.state.getDashboardRunInput(runId);
      if (board === null) throw new Error("missing board");
      return { board, reads: await h.state.getDashboardAccountReads(board, 1) };
    };
    const intervalOf = ({ run }: DashboardInput) => ({ started: run.started, finished: run.finished });

    const a = await scan(1, false);
    const first = await read(a.run_id);
    expect(first.reads?.rows).toEqual([
      expect.objectContaining({ account: HUB, result: "complete", last_full: intervalOf(first.board) }),
    ]);

    estate.clock.advance(DAY);
    if (scenario === "missing")
      estate.bucket.failPut = (key) => (key.includes("/dashboard/account-reads/") ? new Error("unavailable") : null);
    const b = await scan(2, false);
    const second = await read(b.run_id);
    expect((await h.state.getLedgerHead())?.run_id).toBe(b.run_id);
    const bKey = stateKeys.dashboardAccountReads(LIVE_INSTANCE, b.run_id);
    if (scenario === "published during the lookup") {
      const publishing = estate.bucket.objects.get(bKey);
      if (publishing === undefined) throw new Error("missing projection bytes for the late publication");
      estate.bucket.objects.delete(bKey);
      estate.bucket.failGet = (key) => {
        if (key !== bKey) return null;
        // Model a GET that already saw a missing object when B completes its sidecar PUT.
        estate.bucket.failGet = () => null;
        estate.bucket.objects.set(bKey, publishing);
        return Object.assign(new Error("not found"), { name: "NoSuchKey" });
      };
    } else {
      expect(second.reads).toBeNull();
    }
    estate.bucket.failPut = () => null;

    estate.clock.advance(DAY);
    const c = await scan(3, true);
    const latest = await read(c.run_id);
    const lastFull = intervalOf(scenario === "missing" ? first.board : second.board);
    expect(latest.reads?.rows).toEqual([expect.objectContaining({ account: HUB, last_full: lastFull })]);
    expect(latest.reads?.rows[0]?.result).not.toBe("complete");
    signed.signIn(h);
    const row = (await h.get(ALICE, "/settings?tab=watching")).body.match(
      new RegExp(`<tr data-account="${HUB}">.*?</tr>`),
    )?.[0];
    expect(row).toContain("Last recorded full read:");
    for (const at of [lastFull.started, lastFull.finished]) {
      expect(row).toContain(`datetime="${at}"`);
      expect(row).toContain(`${new Date(at).toISOString().slice(11, 19)} UTC`);
    }

    if (scenario === "missing") {
      estate.clock.advance(DAY);
      // A partial board publication must never acquire an accepted projection.
      estate.bucket.failPut = (key) =>
        key === stateKeys.dashboardIndex(LIVE_INSTANCE) ? new Error("unavailable") : null;
      const incomplete = await scan(4, false);
      expect((await h.state.getDashboardCurrent())?.input.run.run_id).toBe(incomplete.run_id);
      expect((await read(incomplete.run_id)).reads).toBeNull();
    }
  },
);

it("publishes management-read evidence beside the released board and hides it when its binding is invalid", {
  timeout: 120_000,
}, async () => {
  const estate = makeOfflineEstate();
  const signed = signedScan(estate);
  const run = await liveRun(estate, 1, {
    deps: signed.deps,
    around: (stages) => ({
      ...collectOnly(stages, ["iam"]),
      render: (ctx, a) => {
        compositionOf(a).laneChecks = {
          signals: [],
          receipts: [],
          readManagement: [
            {
              account: HUB,
              region: HOME_REGION,
              selection: "selected",
              trail: "denied",
              source: "configured",
              destination: "configured",
              lane_complete: false,
              observed: [{ action: "iam.amazonaws.com:ListRoles", count: 1 }],
            },
            {
              account: HUB,
              region: "us-west-1",
              selection: "selected",
              trail: "configured",
              source: "missing",
              destination: "configured",
              lane_complete: true,
              observed: [],
            },
            {
              account: HUB,
              region: "us-west-2",
              selection: "selected",
              trail: "configured",
              source: "configured",
              destination: "configured",
              lane_complete: true,
              observed: [{ action: "secretsmanager.amazonaws.com:ListSecrets", count: 1 }],
            },
          ],
        };
        return stages.render(ctx, a);
      },
    }),
  });
  const h = await consoleHarness([], { bucket: estate.bucket, empty: true });
  signed.signIn(h);
  const key = stateKeys.dashboardReadManagement(LIVE_INSTANCE, run.run_id);
  const boardKey = stateKeys.dashboardCurrent(LIVE_INSTANCE);
  const stored = DashboardReadManagement.parse(estate.bucket.getJson(key));
  expect(estate.bucket.puts.get(key)?.ifNoneMatch).toBe("*");
  const board = DashboardInput.parse(estate.bucket.getJson(boardKey));
  expect(board.coverage.receipts.some((r) => r.collector === "lane-read-management")).toBe(false);
  const bytes = estate.bucket.objects.get(boardKey);
  if (!bytes) throw new Error("missing published board");
  expect(stored.board_sha256).toBe(sha256Hex(bytes));
  const body = (await h.get(ALICE, "/settings?tab=watching")).body;
  expect(body).toContain("iam.amazonaws.com:ListRoles × 1");
  expect(body).toContain("Trail read denied");
  expect(body).toContain("Live event read incomplete");
  const input = (html: string) => html.match(/<section id="input-coverage">.*?<\/section>/s)?.[0];
  const rules = input((await h.get(ALICE, "/rules/LR-10")).body);
  expect(rules).toContain(`data-account="${HUB}" data-region="${HOME_REGION}"`);
  expect(rules).toMatch(
    /Trail read denied.*iam\.amazonaws\.com:ListRoles.*Forwarder missing.*Matching input received.*secretsmanager\.amazonaws\.com:ListSecrets/s,
  );
  expect(rules?.match(/Matching input received/g)).toHaveLength(1);
  for (const id of ["LR-02", "LR-09"]) {
    const reads = input((await h.get(VIEWER, `/rules/${id}`)).body);
    expect(reads).toContain("Matching input received");
    expect(reads).toContain("Showing 3 of 3 account and Region pairs");
  }
  const secrets = input((await h.get(ALICE, "/rules/V-018")).body);
  expect(secrets).toContain("secretsmanager.amazonaws.com:ListSecrets");
  expect(secrets).not.toContain("iam.amazonaws.com:ListRoles");
  for (const id of ["V-044", "V-019"]) {
    const writes = input((await h.get(ALICE, `/rules/${id}`)).body);
    expect(writes).toContain("Management writes");
    expect(writes).toContain("This release was not tested against a recorded example of this input.");
    expect(writes).not.toContain("Matching input received");
  }
  const data = input((await h.get(ALICE, "/rules/V-027")).body);
  expect(data).toContain("S3 object data events");
  expect(data).toContain("This release was not tested against a recorded example of this input.");
  expect(data).not.toContain("Matching input received");
  for (const total of [0, stored.reads.total]) {
    estate.bucket.objects.set(
      key,
      objectBytes(JSON.stringify({ ...stored, reads: { ...stored.reads, rows: [], total } })),
    );
    const empty = input((await h.get(VIEWER, "/rules/LR-10")).body);
    expect(empty).toContain(
      total === 0 ? "recorded no account and Region pairs" : "Showing 0 of 3 account and Region pairs",
    );
    expect(empty).not.toContain("Matching input received");
  }
  for (const bad of [
    {
      ...stored,
      reads: {
        ...stored.reads,
        rows: [{ ...stored.reads.rows[0], observed: [{ action: "ignore <script> synthetic-secret", count: 1 }] }],
      },
    },
    { ...stored, board_sha256: "0".repeat(64) },
    { ...stored, reads: { ...stored.reads, generation: 2 } },
    {
      ...stored,
      reads: { ...stored.reads, rows: stored.reads.rows.map((row: object) => ({ ...row, account: "999999999999" })) },
    },
  ]) {
    estate.bucket.objects.set(key, objectBytes(JSON.stringify(bad)));
    expect((await h.get(ALICE, "/settings?tab=watching")).body).not.toContain("iam.amazonaws.com:ListRoles");
    const rejected = input((await h.get(ALICE, "/rules/LR-10")).body);
    expect(rejected).toContain("No accepted input receipt is available for this scan.");
    expect(rejected).not.toContain("Matching input received");
    expect(rejected).not.toContain("synthetic-secret");
  }
  estate.bucket.objects.delete(key);
  expect(input((await h.get(ALICE, "/rules/LR-10")).body)).toContain(
    "No accepted input receipt is available for this scan.",
  );
  expect((await h.get(ALICE, "/settings?tab=watching")).body).toContain(
    "No full scan has recorded yet what Selected management reads delivered.",
  );
});
