import { createPublicKey } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { type Container, DescribeTasksCommand, type Task } from "@aws-sdk/client-ecs";
import { mockClient } from "aws-sdk-client-mock";
import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../../authority/time.js";
import { TunnelRefused } from "../../awslite/proxy.js";
import { consoleHarness, VIEWER } from "../../console/__fixtures__/signing.js";
import { readSnapshot, sentenceText } from "../../console/model/cases.js";
import { projectLive } from "../../console/model/live.js";
import { caseParts } from "../../console/pages/case.js";
import { casesParts } from "../../console/pages/cases.js";
import { caseNoticeSection } from "../../console/pages/settings/alerts.js";
import { FakeS3 } from "../../lane/__fixtures__/fake-s3.js";
import { s3LeaseApi, takeRunLease } from "../../lane/s3-lease.js";
import { createObsLogger } from "../../log.js";
import { LEADS_KEPT_MAX, LeadRecord } from "../../model/agents-result.js";
import { CaseIndex, MODEL_FOUND_CASE_WORDS } from "../../model/case-index.js";
import { sha256Hex, stateKeys } from "../../model/index.js";
import { RunObjectsList } from "../../model/ledger.js";
import { normaliseCloudTrailRecord } from "../../normalise/events.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { DashboardProposals, knownGoodProposals } from "../../normalise/known-good-proposals.js";
import * as history from "../../notify/alert-publishes.js";
import { dueCaseNotices, sentSetOf } from "../../notify/case-notice.js";
import {
  CASE_NOTICE_RETRY_WAITS_MS,
  CaseNoticeIntent,
  CaseNoticeOutbox,
  caseNoticeReference,
} from "../../notify/case-outbox-shapes.js";
import { readCaseNoticeStatus } from "../../notify/case-outbox-status.js";
import { DeliveryBook } from "../../notify/delivery.js";
import { SEND_TEST_DRAFT, WebhookBody } from "../../notify/destination.js";
import { slackWebhookFingerprint } from "../../notify/slack-webhook.js";
import { DAY, HOUR, keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { ledgerSources } from "../../testing/authority-run.js";
import { type PinnedRequest, verifyWebhook } from "../../witness/courier/webhook.js";
import { HUB, IMAGE_DIGEST, makeOfflineEstate, NOTICE_PUBLISHED } from "../__fixtures__/estate.js";
import { attackedEstate, LIVE_INSTANCE, liveRun } from "../__fixtures__/live-runs.js";
import { sealResult } from "../agents/result.js";
import { compositionOf } from "../composition.js";
import { deployedStageSeams, type RunStages, stagedCourierKey } from "../lifecycle.js";
import { buildLiveSnapshot, writeLiveSnapshot } from "../live-snapshot.js";

import { setPriorAgents } from "./common.js";

// (wiring audit 2, A8 and D2): persist_post writes the run's case index once, listed in the run's objects list, points
// cases/current at it, and writes the console's live snapshot from code; the agents step rewrites the snapshot with its
// work. Run through the production stages on the offline estate.

const proxy = "http://wardensec-egress:3128";
const snapshotOf = (bucket: { getJson(k: string): unknown }) => {
  const read = readSnapshot(bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
  if (!read.ok) throw new Error(`snapshot refused at ${read.path}`);
  return read.value;
};

describe("signed JSON Send test", () => {
  const target = "C-0000000c";
  const url = "https://hooks.example.com/test";
  const other = "https://hooks.example.com/other";
  const value = "test-only-courier-value".repeat(2);

  async function deliver(mount: string | null, applied = true) {
    const estate = makeOfflineEstate();
    const instance = "aaaaaaab";
    const actor = keeperId(1);
    const key = newKey(actor);
    const ledger = new Ledger(HUB, instance);
    ledger.t = estate.clock.now() - 2 * DAY;
    const fp = slackWebhookFingerprint;
    ledger.genesis([key], undefined, {
      channels: [
        { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
        { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: actor },
        { channel_id: target, role: "report", kind: "webhook", format: "json", fp: fp(url) },
        { channel_id: "C-0000000d", role: "alarm", kind: "webhook", format: "json", fp: fp(other) },
      ],
      egress: { hosts: ["hooks.example.com"] },
    });
    if (applied)
      ledger.put(
        "secret.stage",
        actor,
        { secret: "notify_address", value_id: "v_hook", fingerprint: fp(url) },
        { key },
      );
    ledger.put(
      "secret.stage",
      actor,
      { secret: "webhook_signing_key", value_id: "v_key", fingerprint: fp(value) },
      { key },
    );
    ledger.wait(DAY + HOUR);
    const posts: PinnedRequest[] = [];
    const run = await liveRun(estate, 1, {
      instance,
      gate: async () => ({ run: true, trigger: "manual", sentence: "Test requested.", send_test: target }),
      deps: {
        authority: () => ledgerSources(ledger),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
        slackWebhooks: async () => [url, other],
        courierSigner: (ctx, expected) => {
          if (mount !== null) {
            mkdirSync(ctx.run.paths.pushStagedDir, { recursive: true });
            writeFileSync(join(ctx.run.paths.pushStagedDir, "webhook_signing_key"), mount);
          }
          return stagedCourierKey(ctx, expected);
        },
        slackTransport: {
          ...deployedStageSeams({ HTTPS_PROXY: proxy }).slackTransport,
          resolve: () => Promise.reject(new Error("unexpected target lookup")),
          transport: (request) => {
            posts.push(request);
            return Promise.resolve({ status: 200 });
          },
        },
      },
    });
    expect(run.state).toBe("COMPLETE");
    const scope = { instance_id: instance, profile: "full" as const };
    const book = DeliveryBook.parse(estate.bucket.getJson(stateKeys.delivery(scope)));
    const notices = book.targets[target]?.history.filter((h) => h.message === "notice");
    return { posts, notices, estate, scope };
  }

  it("signs exactly one fixed test for the selected channel, separately from normal reports", async () => {
    const { posts, notices, estate, scope } = await deliver(value);
    const tests = posts.filter((p) => p.body.includes("wardensec.test"));
    expect(tests).toHaveLength(1);
    expect(posts.filter((p) => p.body.includes("wardensec.run"))).toHaveLength(2);
    expect(posts.map((p) => p.proxy)).toEqual([proxy, proxy, proxy]);
    const post = tests[0];
    if (!post) throw new Error("missing test");
    expect(post.url.href).toBe(url);
    const published = estate.bucket.getJson(stateKeys.courierKey(scope)) as { public_key: string };
    const check = {
      headers: post.headers,
      body: post.body,
      publicKey: createPublicKey(published.public_key),
      nowS: Math.floor(estate.clock.now() / 1000),
      recordFirst: () => true,
      expectTarget: target,
    };
    const verdict = await verifyWebhook(check);
    if (!verdict.ok) throw new Error(verdict.why);
    expect(WebhookBody.parse(JSON.parse(post.body))).toEqual({
      text: SEND_TEST_DRAFT.subject,
      wardensec: { v: 2, type: "wardensec.test", delivery_id: verdict.delivery_id, target_id: target },
    });
    expect(await verifyWebhook({ ...check, body: `${post.body} ` })).toEqual({ ok: false, why: "signature" });
    expect(notices).toMatchObject([{ outcome: "delivered" }]);
  });

  it.each([null, "wrong".repeat(8)])("sends nothing with a missing or mismatched signing key (%#)", async (mount) => {
    const { posts, notices } = await deliver(mount);
    expect(posts).toEqual([]);
    expect(notices).toMatchObject([{ outcome: "failed", reason: "unstaged" }]);
  });

  it("refuses a test when the mounted address has no applied stage", async () => {
    const { posts, notices } = await deliver(value, false);
    expect(posts.some((p) => p.body.includes("wardensec.test"))).toBe(false);
    expect(notices).toMatchObject([{ outcome: "failed", reason: "unstaged" }]);
  });
});

describe("persist_post persists the cases and the live snapshot", () => {
  it.each([true, false])(
    "records both accepted run and case sends without changing acceptance on receipt failure (%s)",
    async (fail) => {
      const writer = vi.spyOn(history, "recordNotice");
      if (fail) writer.mockRejectedValue(new Error("history unavailable"));
      const { estate, attacked } = await attackedEstate();
      expect(attacked.state).toBe("COMPLETE");
      for (const kind of ["run", "case"])
        expect(writer).toHaveBeenCalledWith(expect.anything(), expect.any(Number), kind, expect.stringMatching(/^m-/));
      const outbox = CaseNoticeOutbox.parse(estate.bucket.getJson(stateKeys.caseNoticeOutbox(LIVE_INSTANCE)));
      expect(outbox.rows.some((r) => r.state === "provider_accepted" && r.source_run_id === attacked.run_id)).toBe(
        true,
      );
      if (!fail)
        expect(estate.bucket.getJson(`wardensec/${LIVE_INSTANCE}/notify/alert-publishes.json`)).toMatchObject({
          rows: expect.arrayContaining([expect.objectContaining({ watcher: "run" })]),
        });
    },
  );

  it("stores only eligible deployment roles and outbound ranges from the completed full scan", async () => {
    const estate = makeOfflineEstate();
    const issuer = `arn:aws:iam::${HUB}:role/pipeline/deploy`;
    const address = "198.51.100.7";
    const run = await liveRun(estate, 1, {
      around: (stages) => ({
        ...stages,
        rules: (ctx, a) => {
          const c = compositionOf(a);
          const at = new Date(estate.clock.now() - 60_000).toISOString();
          const { handles, keyed } = c;
          for (const [i, eventName] of ["CreateChangeSet", "ExecuteChangeSet", "UpdateStack"].entries()) {
            const e = normaliseCloudTrailRecord(
              {
                eventName,
                eventTime: at,
                eventSource: "cloudformation.amazonaws.com",
                awsRegion: "us-east-1",
                eventID: `4b1c9e0a-1234-4abc-8def-0123456789a${i}`,
                recipientAccountId: HUB,
                sourceIPAddress: "203.0.113.8",
                ...(i === 2 ? { errorCode: "AccessDenied" } : {}),
                userIdentity: {
                  type: "AssumedRole",
                  accountId: HUB,
                  arn: `arn:aws:sts::${HUB}:assumed-role/deploy/session`,
                  sessionContext: { sessionIssuer: { type: "Role", arn: issuer } },
                },
              },
              {
                keyed,
                handles,
                ipClass: c.ipClass,
                orgAccounts: new Set([HUB]),
                observe: (tid, observation) => c.eventObservations?.set(tid, observation),
              },
            );
            if (!e.ok) throw new Error(e.detail);
            a.events.push(e.record);
          }
          // Collection is closed by now and its results are frozen.
          const { egress } = c.ec2;
          c.ec2 = {
            ...c.ec2,
            egress: {
              ...egress,
              addresses: [...egress.addresses, address, "198.51.100.8"],
              nat_gateway_ips: [...egress.nat_gateway_ips, address],
            },
          };
          for (const [kind, api, item] of [
            ["ec2.address", "ec2:DescribeAddresses", { AllocationId: "eipalloc-12345678", PublicIp: address }],
            [
              "ec2.nat_gateway",
              "ec2:DescribeNatGateways",
              {
                NatGatewayId: "nat-12345678",
                State: "available",
                NatGatewayAddresses: [{ PublicIp: address }],
              },
            ],
          ] as const) {
            const record = normaliseEvidence(kind, item, {
              keyed,
              handles,
              run_id: ctx.run.run_id,
              account: HUB,
              region: "us-east-1",
              observed_at: at,
              source: { api, page: 1, response_sha256: sha256Hex(JSON.stringify(item)) },
            });
            if (!record.ok) throw new Error(record.detail);
            a.evidence.push(record.record);
          }
          return stages.rules(ctx, a);
        },
      }),
    });
    expect(run.state).toBe("COMPLETE");
    const key = stateKeys.dashboardProposals(LIVE_INSTANCE, run.run_id);
    const saved = DashboardProposals.parse(estate.bucket.getJson(key));
    expect(saved.proposals).toEqual([
      { list: "allowlists.deployer_principals", value: issuer, support: 2, why: "iac_calls" },
      { list: "network.org_egress_cidrs", value: "198.51.100.10/32", support: 1, why: "elastic_ip" },
      { list: "network.org_egress_cidrs", value: "198.51.100.20/32", support: 1, why: "nat_gateway" },
      { list: "network.org_egress_cidrs", value: `${address}/32`, support: 2, why: "nat_gateway" },
    ]);
    expect(
      knownGoodProposals(
        { completedFull: true, scanId: saved.run_id, proposals: saved.proposals },
        { deployer_principals: [issuer], org_egress_cidrs: ["198.51.100.0/24"] },
      ),
    ).toEqual([]);
    expect(estate.bucket.puts.get(key)?.ifNoneMatch).toBe("*");
  });

  it("a run with the agents off still writes the cases and the snapshot", async () => {
    const { estate, attacked } = await attackedEstate();
    expect(attacked.state).toBe("COMPLETE");
    const key = stateKeys.runCases(LIVE_INSTANCE, attacked.run_id);
    const index = CaseIndex.parse(estate.bucket.getJson(key));
    expect(index.run_id).toBe(attacked.run_id);
    expect(index.cases.some((c) => c.status === "active_attack")).toBe(true);
    // Written once, with If-None-Match, and listed in the run's objects list, so the record's seal binds its bytes.
    expect(estate.bucket.puts.get(key)?.ifNoneMatch).toBe("*");
    const listed = RunObjectsList.parse(estate.bucket.getJson(stateKeys.objects(LIVE_INSTANCE, attacked.run_id)));
    expect(listed.map((o) => o.key)).toContain(key);
    expect(listed.map((o) => o.key)).toContain(stateKeys.caseNoticeIntent(LIVE_INSTANCE, attacked.run_id));
    const outbox = CaseNoticeOutbox.parse(estate.bucket.getJson(stateKeys.caseNoticeOutbox(LIVE_INSTANCE)));
    const notice = outbox.rows.find((r) => r.kind === "under_attack");
    expect(notice).toMatchObject({ state: "provider_accepted", source_run_id: attacked.run_id });
    expect(
      NOTICE_PUBLISHED.some((m) => m.message.includes(`Notice ID: ${caseNoticeReference(notice?.id ?? "")}`)),
    ).toBe(true);
    expect((estate.bucket.getJson(stateKeys.casesCurrent(LIVE_INSTANCE)) as { run_id: string }).run_id).toBe(
      attacked.run_id,
    );

    const snap = snapshotOf(estate.bucket);
    expect(snap.version).toBe(`${attacked.run_id}.code`);
    expect(snap.agent.state).toBe("rules_only");
    // The same cases the index holds, the attack first, its estate names fenced as Estate parts.
    expect(snap.cases.map((c) => c.case_id).sort()).toEqual(index.cases.map((c) => c.case_id).sort());
    const attack = snap.cases[0];
    expect(attack?.status).toBe("active_attack");
    expect(attack?.actors.length).toBeGreaterThan(0);
    expect(attack?.actors.every((a) => typeof a.value.estate === "string")).toBe(true);
    expect(attack?.timeline.every((t) => t.cites.every((e) => attack.evidence.some((x) => x.id === e)))).toBe(true);
    expect(attack?.narrative).toEqual([]);
    expect(attack?.narrative_off?.join("")).toContain("agents are off");
    // A free install: Defend is off, so no plan is offered and the case says why.
    expect(attack?.response.state).toBe("nothing_to_suggest");
    expect(snap.plans).toEqual([]);
    expect(snap.needs_you.some((n) => n.case_id === attack?.case_id && n.href === `/c/${attack?.case_id}`)).toBe(true);
    // Nothing the agents write is claimed for a run they did not run in.
    expect(snap.harden).toBeUndefined();
    expect(snap.agents_view).toBeUndefined();
    expect(snap.triage).toBeUndefined();
  }, 60_000);

  it("keeps the run published when its standalone delivery receipt fails and shows a later read failure in both views", async () => {
    const estate = makeOfflineEstate();
    const failed: string[] = [];
    estate.bucket.failPut = (k) => {
      if (!k.endsWith(".delivery.json")) return null;
      failed.push(k);
      return new Error("write failed");
    };
    const run = await liveRun(estate, 1);
    const key = stateKeys.runDelivery(LIVE_INSTANCE, run.run_id);
    expect(failed).toContain(key);
    expect(run.state).toBe("COMPLETE");
    expect(estate.bucket.getJson(stateKeys.post(LIVE_INSTANCE, run.run_id))).toMatchObject({ run_id: run.run_id });
    expect(snapshotOf(estate.bucket).version).toContain(run.run_id);
    const h = await consoleHarness([], { empty: true, instance: LIVE_INSTANCE, bucket: estate.bucket });
    estate.bucket.failGet = (k) => (k === key ? new Error("read failed") : null);
    for (const path of ["/runs", `/runs/${run.run_id}`]) {
      const page = await h.get(VIEWER, path);
      expect(page.status).toBe(200);
      expect(page.body).toContain(run.run_id);
      expect(page.body).toContain("Slack and webhook delivery record could not be read. (read failed)");
    }
  }, 60_000);

  it("holds transition mail and the case pointer if the run ledger refuses the commit", async () => {
    const estate = makeOfflineEstate();
    const first = await liveRun(estate, 1);
    estate.clock.advance(60 * 60 * 1000);
    estate.scenario.plants = true;
    estate.scenario.planted_at = new Date(estate.clock.now() - 30 * 60 * 1000).toISOString();
    estate.group.failPut = new Error("ledger unavailable in fixture");
    const uncommitted = await liveRun(estate, 2, { again: true });
    expect(estate.bucket.objects.has(stateKeys.dashboardProposals(LIVE_INSTANCE, uncommitted.run_id))).toBe(false);
    expect(estate.bucket.objects.has(stateKeys.caseNoticeIntent(LIVE_INSTANCE, uncommitted.run_id))).toBe(true);
    expect(estate.bucket.getJson(stateKeys.casesCurrent(LIVE_INSTANCE))).toMatchObject({ run_id: first.run_id });
    expect(NOTICE_PUBLISHED.some((m) => m.message.includes("Notice ID:"))).toBe(false);
  }, 60_000);

  const writerInstance = "aaaaaaab";
  const scannerImage = (digest: string) =>
    `${HUB}.dkr.ecr.us-east-1.amazonaws.com/wardensec/${writerInstance}/wardensec@${digest}`;
  const taskId = "1".repeat(32);
  const base = `arn:aws:ecs:us-east-1:${HUB}:`;
  const scanner = `${base}task-definition/wardensec-scanner`;
  const assumed = `arn:aws:sts::${HUB}:assumed-role`;
  type WriterFault = {
    missing?: true;
    arn?: string;
    live?: Task;
    container?: Container;
    describeFailed?: true;
    currentRevision?: string;
    resourceStatus?: string;
    loseLease?: true;
  };

  async function writerInstall(mode: "fresh" | "drained" | "legacy-sent" | "ecs", fault: WriterFault = {}) {
    const ecs = mode === "ecs";
    const fresh = mode === "fresh" || ecs;
    const instance = writerInstance;
    const estate = makeOfflineEstate();
    const actor = keeperId(1);
    const authority = new Ledger(HUB, instance);
    authority.t = estate.clock.now() - 2 * DAY;
    const accepted = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx";
    const lost = "https://hooks.slack.com/services/T0ABC123/B0ABC123/zyxwvutsrqponmlkjihgfedc";
    const denied = "https://hooks.slack.com/services/T0ABC123/B0ABC123/deniedproxyrefusedhook01";
    const unsigned = "https://hooks.slack.com/services/T0ABC123/B0ABC123/abacabadabacabaeabacabad";
    authority.genesis([newKey(actor)], undefined, {
      channels: [
        { channel_id: "C-0000000a", role: "alarm", kind: "email", fp: "1".repeat(64) },
        { channel_id: "C-0000000b", role: "notice", kind: "email", fp: "2".repeat(64), keeper_id: actor },
        {
          channel_id: "C-0000000c",
          role: "alarm",
          kind: "webhook",
          format: "chat",
          fp: slackWebhookFingerprint(accepted),
        },
        {
          channel_id: "C-0000000d",
          role: "report",
          kind: "webhook",
          format: "chat",
          fp: slackWebhookFingerprint(lost),
        },
        {
          channel_id: "C-0000000e",
          role: "alarm",
          kind: "webhook",
          format: "chat",
          fp: slackWebhookFingerprint(denied),
        },
      ],
      egress: { hosts: ["hooks.slack.com"] },
    });
    const deliveries: { url: string; body: string }[] = [];
    const deps: NonNullable<Parameters<typeof liveRun>[2]>["deps"] = {
      authority: () => ledgerSources(authority),
      authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      slackWebhooks: async () => [accepted, lost, denied, unsigned],
      slackTransport: {
        ...deployedStageSeams({ HTTPS_PROXY: proxy }).slackTransport,
        resolve: () => Promise.reject(new Error("unexpected target lookup")),
        transport: ({ url, body }) => {
          deliveries.push({ url: url.href, body });
          if (url.href === denied)
            return Promise.reject(new TunnelRefused("hooks.slack.com:443", 403, "EGRESS_HOST_REFUSED", undefined));
          return url.href === lost
            ? Promise.reject(new Error("provider accepted but acknowledgement was lost"))
            : Promise.resolve({ status: 200 });
        },
      },
    };
    const task = {
      account: HUB,
      region: "us-east-1",
      taskId,
      clusterArn: `${base}cluster/wardensec`,
      taskArn: `${base}task/wardensec/${taskId}`,
    };
    // Keep the stack and task in agreement except when testing the revision check itself.
    const definition = fault.live?.taskDefinitionArn ?? `${scanner}:1`;
    const bucket = `wardensec-state-${HUB}-${instance}`;
    const ecsRun = ecs
      ? {
          deps: {
            ...deps,
            s3Path: () => ({
              ec2: { send: async () => ({}) },
              cfn: {
                describeStacks: async () => ({ items: [], next: null }),
                describeStackResources: async (_stack: string, id: string) => [
                  {
                    logicalResourceId: id,
                    resourceType: "AWS::ECS::TaskDefinition",
                    physicalResourceId: fault.currentRevision ?? definition,
                    resourceStatus: fault.resourceStatus ?? "CREATE_COMPLETE",
                  },
                ],
              },
            }),
          },
          around: (stages: RunStages): RunStages => ({
            ...stages,
            async persist_post(ctx, a) {
              const { run } = ctx;
              const clock = { now: run.clock.now() };
              const api = s3LeaseApi({ s3: new FakeS3(clock), bucket, instanceId: instance, name: "scanner" });
              const lease = await takeRunLease(api, `${taskId}-01234567`, () => clock.now);
              if (lease.status !== "held") throw new Error("scanner lease");
              const stillHeld = async () => {
                if (fault.loseLease) {
                  const outbox = CaseNoticeOutbox.parse(estate.bucket.getJson(key));
                  if (outbox.rows.some((row) => row.state === "attempting")) await lease.release();
                }
                return lease.stillHeld();
              };
              const hub = await ctx.broker.hub();
              const identity = vi.spyOn(ctx.broker, "hub").mockResolvedValue({
                ...hub,
                identity_mode: "ecs-task-role",
                arn: fault.arn ?? `${assumed}/Wardensec-Hub-ReadOnly/${taskId}`,
              });
              const client = ctx.clients.client("ecs", { account: hub.account, region: run.home_region });
              const describe = mockClient(client);
              describe.on(DescribeTasksCommand, { cluster: task.clusterArn, tasks: [task.taskArn] }).resolves({
                failures: fault.describeFailed ? [{ arn: task.taskArn, reason: "MISSING" }] : [],
                tasks: [
                  {
                    ...task,
                    launchType: "FARGATE",
                    desiredStatus: "RUNNING",
                    lastStatus: "RUNNING",
                    taskDefinitionArn: definition,
                    overrides: { containerOverrides: [{ name: "container" }] },
                    containers: [
                      {
                        name: "container",
                        lastStatus: "RUNNING",
                        image: scannerImage(IMAGE_DIGEST),
                        ...fault.container,
                      },
                    ],
                    ...fault.live,
                  },
                ],
              });
              try {
                return await stages.persist_post(
                  {
                    ...ctx,
                    run: {
                      ...run,
                      env: { WARDEN_RUNTIME: "ecs" },
                      config: {
                        ...run.config,
                        hosting: "ecs",
                        config: { ...run.config.config, state: { ...run.config.config.state, bucket } },
                      },
                      ...(fault.missing ? {} : { ecsWriter: { task, stillHeld } }),
                    },
                  },
                  a,
                );
              } finally {
                identity.mockRestore();
                describe.restore();
                await lease.release();
              }
            },
          }),
        }
      : {};
    const key = stateKeys.caseNoticeOutbox(instance);
    const casePosts = () => deliveries.filter((x) => x.body.includes("Notice ID:"));
    const noticeMail = () => NOTICE_PUBLISHED.filter((m) => m.message.includes("Notice ID:"));
    await liveRun(estate, 1, { instance, deps, ...(fresh ? {} : { caseWriter: "held" }) });
    estate.clock.advance(HOUR);
    estate.scenario.plants = true;
    estate.scenario.planted_at = new Date(estate.clock.now() - HOUR / 2).toISOString();
    const warnings: string[] = [];
    const log = createObsLogger({ level: "warn", destination: { write: (line) => warnings.push(line) } });
    const attack = await liveRun(estate, 2, {
      instance,
      again: true,
      log,
      deps,
      ...(fresh ? {} : { caseWriter: "overlap" }),
      ...ecsRun,
    });
    const intent = CaseNoticeIntent.parse(estate.bucket.getJson(stateKeys.caseNoticeIntent(instance, attack.run_id)));
    return {
      instance,
      estate,
      deps,
      ecsRun,
      accepted,
      lost,
      denied,
      key,
      casePosts,
      noticeMail,
      warnings,
      log,
      attack,
      intent,
    };
  }

  const refusals: [string, WriterFault][] = [
    ["no writer", { missing: true }],
    ["wrong role", { arn: `${assumed}/Wardensec-Ecs-Preview/${taskId}` }],
    ["mismatched role session", { arn: `${assumed}/Wardensec-Hub-ReadOnly/${"2".repeat(32)}` }],
    ["another cluster", { live: { clusterArn: `${base}cluster/other` } }],
    ["wrong task family", { live: { taskDefinitionArn: `${base}task-definition/wardensec-preview:1` } }],
    ["stale scanner revision", { currentRevision: `${scanner}:2` }],
    ["unsettled scanner resource", { resourceStatus: "UPDATE_IN_PROGRESS" }],
    ["task override", { live: { overrides: { cpu: "1024" } } }],
    [
      "container override",
      { live: { overrides: { containerOverrides: [{ name: "container", command: ["preview"] }] } } },
    ],
    ["wrong image digest", { container: { image: scannerImage(`sha256:${"c".repeat(64)}`) } }],
    ["task not running", { live: { lastStatus: "STOPPED" } }],
    ["task stopping", { live: { desiredStatus: "STOPPED" } }],
    ["container not running", { container: { lastStatus: "STOPPED" } }],
    ["DescribeTasks failures", { describeFailed: true }],
    ["lease lost after outbox reservation", { loseLease: true }],
  ];

  it.each(refusals)(
    "refuses ECS case notices with %s",
    async (_, fault) => {
      const { estate, key, intent, warnings, casePosts, noticeMail } = await writerInstall("ecs", fault);
      expect(intent.candidates.some((c) => c.kind === "under_attack")).toBe(true);
      const outbox = CaseNoticeOutbox.parse(estate.bucket.getJson(key));
      expect(outbox.ownership).toBe("held");
      if (fault.loseLease) {
        expect(outbox.rows.length).toBeGreaterThan(0);
        expect(outbox.rows.every((row) => row.state === "pending" && row.attempt_at === undefined)).toBe(true);
      } else {
        expect(outbox.rows).toEqual([]);
      }
      expect(casePosts()).toEqual([]);
      expect(noticeMail()).toEqual([]);
      expect(warnings.map((line) => JSON.parse(line))).toContainEqual(
        expect.objectContaining({
          msg: "push.notify.undelivered",
          destination: "case_outbox",
          reason: "CASE_NOTICE_WRITER_UNPROVED",
        }),
      );
    },
    60_000,
  );

  it.each(["fresh", "drained", "legacy-sent", "ecs"] as const)(
    "uses the rendered writer contract on a %s install",
    async (mode) => {
      const {
        instance,
        estate,
        deps,
        ecsRun,
        accepted,
        lost,
        denied,
        key,
        casePosts,
        noticeMail,
        warnings,
        log,
        attack,
        intent,
      } = await writerInstall(mode);
      const fresh = mode === "fresh" || mode === "ecs";
      const legacySent = mode === "legacy-sent";
      if (mode === "ecs") expect(warnings.join("")).not.toContain("CASE_NOTICE_WRITER_UNPROVED");
      if (legacySent) {
        const sent = intent.candidates.map(({ case_id, kind, since }) => ({
          key: `${case_id}|${kind}|${since}`,
          since,
        }));
        expect(sent.length).toBeGreaterThan(0);
        estate.bucket.putJson(stateKeys.caseNotices({ instance_id: instance, profile: "log" }), { v: 1, sent });
      }
      let receiptKey = stateKeys.runDelivery(instance, attack.run_id);
      if (!fresh) {
        expect(CaseNoticeOutbox.parse(estate.bucket.getJson(key))).toMatchObject({ ownership: "held", rows: [] });
        expect(casePosts()).toEqual([]);
        expect(noticeMail()).toEqual([]);
        estate.clock.advance(1_000);
        const recovered = await liveRun(estate, 3, { instance, again: true, log, deps, profile: "log" });
        receiptKey = stateKeys.runDelivery({ instance_id: instance, profile: "log" }, recovered.run_id);
      }
      const outbox = CaseNoticeOutbox.parse(estate.bucket.getJson(key));
      expect(outbox.ownership).toBe("exclusive");
      if (legacySent) {
        expect(outbox.rows).toEqual([]);
        expect(casePosts()).toEqual([]);
        expect(noticeMail()).toEqual([]);
        return;
      }
      expect(estate.bucket.getJson(receiptKey)).toMatchObject({
        channels: expect.arrayContaining([
          expect.objectContaining({ channel_id: "C-0000000c", kind: "slack", outcome: "sent" }),
          expect.objectContaining({ channel_id: "C-0000000e", kind: "slack", outcome: "refused" }),
        ]),
      });
      const mail = outbox.rows.find(
        (r) => r.source_run_id === attack.run_id && r.kind === "under_attack" && r.target === undefined,
      );
      expect(mail).toMatchObject({ source_profile: "full", state: "provider_accepted" });
      const rows = outbox.rows.filter((r) => r.notice_id === mail?.id);
      expect(rows).toHaveLength(3);
      // A channel that failed got its one more try in the same run.
      const failedTwice = [
        expect.objectContaining({ outcome: "send_failed" }),
        expect.objectContaining({ outcome: "send_failed" }),
      ];
      expect(rows).toContainEqual(
        expect.objectContaining({
          state: "pending",
          tries: failedTwice,
          target: expect.objectContaining({ channel_id: "C-0000000e" }),
        }),
      );
      const blocked = warnings.filter((line) => line.includes("PROXY_REFUSED"));
      expect(blocked.length).toBeGreaterThan(0);
      expect(blocked.join("")).not.toContain("hooks.slack.com");
      expect(rows).toContainEqual(
        expect.objectContaining({
          state: "provider_accepted",
          target: expect.objectContaining({ channel_id: "C-0000000c" }),
        }),
      );
      expect(rows).toContainEqual(
        expect.objectContaining({
          state: "pending",
          tries: failedTwice,
          target: expect.objectContaining({ channel_id: "C-0000000d" }),
        }),
      );
      const ref = caseNoticeReference(mail?.id ?? "");
      expect(noticeMail().filter((m) => m.message.includes(ref))).toHaveLength(1);
      expect(
        casePosts()
          .filter((m) => m.body.includes(ref))
          .map((x) => x.url)
          .sort(),
      ).toEqual([accepted, lost, lost, denied, denied].sort());
      const html = caseNoticeSection(
        await readCaseNoticeStatus(instance, async (k) => estate.bucket.objects.get(k) ?? null),
      );
      expect(html).toContain("2 of 8 tries failed, next try at the first scan after");
      expect(html).not.toContain("Warden no longer sends to this place");
      expect(html).toContain(
        "Accepted means the mail service, Slack or your webhook took the alert. For email, ask the recipient to check their inbox.",
      );

      estate.clock.advance((CASE_NOTICE_RETRY_WAITS_MS[1] ?? 0) + 1_000);
      const retry = await liveRun(estate, 4, { instance, again: true, deps, ...ecsRun });
      expect(estate.bucket.getJson(stateKeys.runDelivery(instance, retry.run_id))).toMatchObject({
        channels: expect.arrayContaining([
          expect.objectContaining({ channel_id: "C-0000000d", kind: "slack", outcome: "failed" }),
          expect.objectContaining({ channel_id: "C-0000000e", kind: "slack", outcome: "refused" }),
        ]),
      });
      expect(noticeMail().filter((m) => m.message.includes(ref))).toHaveLength(0);
      // The accepted post is never repeated; both the lost post and the proxy-refused post stay retryable on later runs
      // with the same Notice ID (rather than dropped as a retired target). A later try waits for the next scan.
      const posts = casePosts().filter((m) => m.body.includes(ref));
      expect(posts.filter((m) => m.url === accepted)).toHaveLength(1);
      expect(posts.filter((m) => m.url === lost)).toHaveLength(3);
      expect(posts.filter((m) => m.url === denied)).toHaveLength(3);
      // After reverse drain, alpha.2 sees the same logical episode through its shipped
      // selection algorithm even when it observes a different attack onset.
      if (mail === undefined) throw new Error("the notice was not recorded");
      const predecessor = { ...mail, at: mail.detected_at, since: mail.detected_at, dark: [] };
      const legacy = new Set(
        ["full", "log"].flatMap((profile) => {
          const scope = { instance_id: instance, profile: profile as "full" | "log" };
          const bytes = estate.bucket.objects.get(stateKeys.caseNotices(scope));
          const sent = sentSetOf(bytes === undefined ? null : JSON.parse(Buffer.from(bytes).toString("utf8")));
          if (sent === null) throw new Error("legacy rollback ledger was unreadable");
          return [...sent];
        }),
      );
      expect(dueCaseNotices([predecessor], legacy).due).toEqual([]);
    },
    // Under load this took 42.3 s. The rendered writer is checked across successive complete runs.
    130_000,
  );

  it("the agents step rewrites the snapshot with its triage calls and the Agents page's view", async () => {
    const { estate, attacked } = await attackedEstate({ agents: true });
    const snap = snapshotOf(estate.bucket);
    expect(snap.version).toBe(`${attacked.run_id}.agents`);
    expect(snap.agent.state).toBe("on");
    expect(snap.agents_view?.runs.map((r) => r.run_id)).toContain(attacked.run_id);
    expect(snap.agents_view?.calls).toBeGreaterThan(0);
    expect(snap.triage?.length).toBeGreaterThan(0);
    expect(snap.triage?.every((t) => t.call === "needs_look")).toBe(true);
    expect(snap.cases.some((c) => c.status === "active_attack")).toBe(true);
  }, 60_000);

  it("never writes a snapshot the console's seam would refuse; the last good one stands", async () => {
    const estate = makeOfflineEstate();
    await liveRun(estate, 1);
    const before = estate.bucket.objects.get(stateKeys.liveSnapshot(LIVE_INSTANCE));
    expect(before).toBeDefined();
    const puts: Uint8Array[] = [];
    const logged: string[] = [];
    const store = { putLiveSnapshotBytes: async (b: Uint8Array) => void puts.push(b) };
    const log = {
      info: () => undefined,
      error: (e: string, f: { code?: string }) => void logged.push(`${e}:${f.code}`),
    };
    const input = {
      run_id: "01J9Q7ZZZZZZZZZZZZZZZZZZZZ" as never,
      at: "2026-10-23T08:00:00.000Z" as never,
      // A case whose finding id is off its shape: the strict seam refuses the whole snapshot.
      cases: {
        cases: [
          {
            case: {
              case_id: "a".repeat(64),
              merged_from: [],
              seed_fingerprints: ["a".repeat(64)],
              opened_at: "2026-10-23T07:00:00.000Z",
              updated_at: "2026-10-23T08:00:00.000Z",
              status: "suspected",
              phase: "live",
              severity: "high",
              severity_because: null,
              headline: { id: "nope", slots: {} },
              narrative: [],
              timeline: [],
              actors: [],
              swarm: null,
              blast_radius: null,
              confidence: {
                level: "weak",
                basis: {
                  statements_confirmed: 0,
                  claim_kinds: 0,
                  evidence_records: 0,
                  independent_sources: 0,
                  undecidable: 0,
                },
              },
              activity: null,
              could_not_check: [],
              still_exposed: [],
              holds_expire_at: null,
              findings: ["not-a-finding-id"],
              proposed: null,
              plan_request: null,
              agent: { investigated: false, turns: 0, dropped: {}, models: [] },
            },
            case_sha256: "b".repeat(64),
            status: {},
            phase: { phase: "live", dark: [] },
            plan_request: null,
            active_since: null,
          },
        ],
        notices: [],
      } as never,
      store: { events: new Map(), evidence: new Map(), findings: new Map(), coverage: { receipts: [] } } as never,
      handles: { expand: () => undefined },
      fold: null,
      plans: new Map(),
      agents: {
        on: false,
        models: [],
        day_usd: 5,
        attack_reserve_usd: 5,
        spent_today_usd: 0,
        logging: "unknown" as const,
      },
    };
    expect(buildLiveSnapshot(input).ok).toBe(false);
    expect(await writeLiveSnapshot(store, log, input)).toBe(false);
    expect(puts).toEqual([]);
    expect(logged).toEqual(["live.snapshot.refused:LIVE_SNAPSHOT_REFUSED"]);
    expect(estate.bucket.objects.get(stateKeys.liveSnapshot(LIVE_INSTANCE))).toBe(before);
  }, 60_000);
});

it("keeps baseline indexes, links, notices and pages byte-identical across five lead sets and later runs", async () => {
  const captures = [];
  for (const variant of ["none", "real", "conflicting", "duplicated", "saturating"] as const) {
    const estate = makeOfflineEstate();
    const first = await liveRun(estate, 1);
    estate.clock.advance(HOUR);
    estate.scenario.plants = true;
    const plantAt = new Date(estate.clock.now() - HOUR / 2).toISOString();
    estate.scenario.planted_at = plantAt;

    const around = (stages: RunStages): RunStages => ({
      ...stages,
      investigate(ctx, a) {
        const c = compositionOf(a);
        const eligible = a.events.filter((e) => e.time >= plantAt);
        expect(eligible.length).toBeGreaterThan(0);
        const original = LeadRecord.parse({
          key: sha256Hex("existing lead"),
          kind: "persistence",
          lineage_keys: [],
          principals: [],
          refs: eligible.slice(0, 2).map((e) => e.tid),
          claim_kinds: ["minted", "same_source"],
          statements: 2,
          linked: [],
          last_at: ctx.run.started,
        });
        const conflict = LeadRecord.parse({
          ...original,
          kind: "enumeration",
          refs: eligible.slice(-2).map((e) => e.tid),
          linked: [sha256Hex("unrelated case")],
        });
        const leads = {
          none: [],
          real: [original],
          conflicting: [conflict],
          duplicated: Array.from({ length: LEADS_KEPT_MAX }, () => original),
          saturating: Array.from({ length: LEADS_KEPT_MAX }, (_, i) => ({
            ...conflict,
            key: sha256Hex(`saturating-${i}`),
          })),
        }[variant];
        setPriorAgents(c, {
          kind: "ok",
          result: sealResult(
            {
              v: 1,
              run_id: first.run_id,
              block: {
                jobs: [],
                roles: [],
                drops: {},
                stops: {},
                decoy_outcome: "not_planted",
                followups: {},
                transcripts: [],
                transcripts_elided: 0,
              },
              spend: { usd: 0, gb: 0 },
              canary_hits: [],
              self_codes: [],
              memory: null,
              narratives: [],
              plans_extended: [],
              lane_watch: null,
              leads,
              harden: [],
            },
            c.keyed,
          ),
        });
        return stages.investigate(ctx, a);
      },
    });

    const ticks = [];
    for (const index of [2, 3, 4]) {
      // A publish without acknowledgement leaves the original baseline and advisory deliveries due for retry.
      estate.scenario.noticeWithoutMessageId = index === 2 ? true : undefined;
      const run = await liveRun(estate, index, { again: true, around });
      expect(run.state).toBe("COMPLETE");
      const cached = snapshotOf(estate.bucket);
      const { cases } = cached;
      const advisory = cached.advisory_cases ?? [];
      if (index === 2 && variant !== "none") {
        expect(advisory.length).toBeGreaterThan(0);
        expect(
          advisory.every((c) => c.origin === "model-found" && sentenceText(c.headline) === MODEL_FOUND_CASE_WORDS),
        ).toBe(true);
        expect(cached.plans.some((p) => advisory.some((c) => c.case_id === p.case_id))).toBe(false);
        expect(projectLive(cached)).toHaveProperty("advisory_cases");
        expect(casesParts(cached)).toContain(MODEL_FOUND_CASE_WORDS);
        for (const view of advisory) expect(caseParts(cached, view)).toContain(MODEL_FOUND_CASE_WORDS);
        const record = CaseIndex.parse(estate.bucket.getJson(stateKeys.runAdvisoryCases(LIVE_INSTANCE, run.run_id)));
        for (const c of record.cases) {
          expect(c.origin).toBe("model-found");
          expect(estate.bucket.objects.has(`wardensec/${LIVE_INSTANCE}/proposals/cases/${c.case_sha256}.json`)).toBe(
            false,
          );
        }
      }
      const delivered = [...NOTICE_PUBLISHED];
      const advisoryNotices = delivered.filter((m) => m.subject.includes("Model-found case"));
      const advisoryNotice = advisoryNotices[0];
      if (advisoryNotice !== undefined) {
        expect(
          delivered.slice(delivered.indexOf(advisoryNotice) + 1).some((m) => m.message.includes("Notice ID:")),
        ).toBe(false);
      }
      expect(advisoryNotices.length).toBeLessThanOrEqual(1);
      if (index === 2 && variant !== "none") {
        expect(
          advisoryNotices,
          JSON.stringify({
            status: advisory.map((c) => c.status),
            subjects: delivered.map((m) => m.subject),
            outbox: estate.bucket.getJson(stateKeys.advisoryNoticeOutbox(LIVE_INSTANCE)),
          }),
        ).toHaveLength(1);
      }
      const outbox = CaseNoticeOutbox.parse(estate.bucket.getJson(stateKeys.caseNoticeOutbox(LIVE_INSTANCE)));
      const caseIndex = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(LIVE_INSTANCE, run.run_id)));
      const intent = CaseNoticeIntent.parse(
        estate.bucket.getJson(stateKeys.caseNoticeIntent(LIVE_INSTANCE, run.run_id)),
      );
      ticks.push(
        JSON.stringify({
          ids: caseIndex.cases.map((c) => c.case_id),
          links: cases.flatMap((c) => [
            `/c/${c.case_id}`,
            ...c.merged_from.map((id) => [`/c/${id}`, `/c/${c.case_id}`]),
          ]),
          notices: intent.candidates.map(({ case_id, kind, since, severity, continues, draft }) => ({
            case_id,
            kind,
            since,
            severity,
            continues,
            draft,
          })),
          pages: outbox.rows.map(({ case_id, kind, notice_id, state }) => ({ case_id, kind, notice_id, state })),
          delivered: delivered.filter((m) => m.message.includes("Notice ID:")),
        }),
      );
      estate.clock.advance(HOUR);
    }
    captures.push(ticks);
  }
  for (const [variant, capture] of captures.slice(1).entries()) {
    expect(capture.map(sha256Hex), `lead set ${variant + 1}`).toEqual(captures[0]?.map(sha256Hex));
  }
}, 240_000);
