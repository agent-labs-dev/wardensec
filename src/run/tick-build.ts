import { join } from "node:path";
import { DescribeInstancesCommand, DescribeSecurityGroupsCommand } from "@aws-sdk/client-ec2";
import { DescribeClusterCommand } from "@aws-sdk/client-eks";
import { DescribeDBInstancesCommand } from "@aws-sdk/client-rds";
import { GetBucketPolicyCommand } from "@aws-sdk/client-s3";
import type { S3ControlClient } from "@aws-sdk/client-s3-control";
import { DescribeSecretCommand } from "@aws-sdk/client-secrets-manager";
import { ListSubscriptionsByTopicCommand } from "@aws-sdk/client-sns";
import { BOUNDS } from "../advisories/format.js";
import { OBJECTS, s3Objects } from "../advisories/store.js";
import { ClientFactory } from "../aws/clients.js";
import { CredentialBroker } from "../aws/identity.js";
import type { Clock } from "../aws/ratelimit.js";
import type { Credentials } from "../awslite/sigv4.js";
import { cloudWatchClient } from "../awslite/svc/cloudwatch.js";
import { laneEventContext } from "../cli/lane.js";
import type { ConfigPaths } from "../config/index.js";
import { readTextIfExists } from "../config/load.js";
import { withFindingHasher } from "../fieldpolicy/finding-value.js";
import { FieldPolicy } from "../fieldpolicy/policy.js";
import type { LoadedConfig } from "../model/config.js";
import type { AccountId, Region, RegionOrGlobal, RunId } from "../model/index.js";
import type { ProxyEnv } from "../net/http.js";
import { AssetClassifier } from "../normalise/assets.js";
import { HandleTable } from "../normalise/handles.js";
import { recordNotice } from "../notify/alert-publishes.js";
import { firstNoticeStore, replayFirstNotices } from "../notify/first-notices.js";
import { firstNoticeEndpoints } from "../notify/notice-subscriptions.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { rulesForPacks } from "../rules/index.js";
import { ORG_MEMBERSHIP_KINDS } from "../rules/shared/org.js";
import { readHeldState } from "../state/held.js";
import { Ledger } from "../state/ledger.js";
import { DetailReadError } from "../state/optional-details.js";
import { saveQuickLook } from "../state/quick-looks.js";
import { StateStore } from "../state/s3.js";
import { deployGenerationOf, hubStackIn } from "./agents/ports.js";
import { authorityBucket, readAndFold, sdkSources } from "./authority.js";
import { awsliteCredentialsFor } from "./awslite-creds.js";
import { eventFamilies } from "./collect.js";
import { VULN_VIEW_KINDS } from "./first-match.js";
import { awsliteRecon, firstCycleAt } from "./lane-checks.js";
import { readLaneHealth } from "./lane-health.js";
import { laneReader } from "./lane-store.js";
import { advanceLastEvent, type FullSnapshotStore } from "./live-snapshot.js";
import { collectAlerts } from "./native-alerts.js";
import { pagerPublishCommand } from "./pager-publish.js";
import { noticeTopicArn } from "./push.js";
import { scanRequestHandler } from "./scan-http.js";
import { scanReadPass, scanReadTrust } from "./scan-read.js";
import { STATIC_REGIONS } from "./scope.js";
import { installHostingOf } from "./self.js";
import { heldKinds, stateKinds } from "./steps/rules.js";
import { type CadenceStore, parseCadenceState, serialiseCadenceState, type TickCall, type TickRecord } from "./tick.js";
import { customWake, publishedCustomIds } from "./tick-custom.js";
import { awsliteDescriber } from "./tick-describe.js";
import { readAccountBlock, readBucket, readInstanceProfile, readRole, readUser } from "./tick-reads.js";
import { type ComposedAnswer, serialiseTickRecords, type TickNormaliser, tickRecordsKey } from "./tick-records.js";
import { listHeadOf, memoRematch } from "./tick-vulns.js";
import { hourlyRules, runTickWork, type TickScope, type TickWorkResult } from "./tick-work.js";
import { probeVerdict } from "./verdict-probe.js";
import { type AdvisorySources, advisoriesBucketOf, advisorySourcesOf } from "./vuln-chain.js";

// The deployed tick's wiring (open item): the hub session, the lane's objects as the state bucket holds them, the
// estate the last full sweep saw, the describer over each account's own session, the hourly rule families, and the
// cadence state in the bucket.

export interface TickBuildInput {
  config: LoadedConfig;
  env: ProxyEnv;
  log: ObsLog;
  clock: Clock;
  home_region: Region;
  paths: ConfigPaths;
  readonly customWakeOn?: boolean;
  run_id: RunId;
  readonly signal?: AbortSignal;
}

export interface ProductionTick {
  run(call: TickCall): Promise<TickWorkResult>;
  record(tick: TickRecord, work: TickWorkResult | null, signal?: AbortSignal): Promise<void>;
  cadence: CadenceStore;
  close(): void;
}

interface Built {
  work: (call: TickCall) => Promise<TickWorkResult>;
  cadence: StateStore;
  clients: ClientFactory;
}

export { laneReader } from "./lane-store.js";

export function tickClock(
  full: FullSnapshotStore,
  log: ObsLog,
): NonNullable<Parameters<typeof runTickWork>[0]["lastEvent"]> {
  return (at, now) => advanceLastEvent(full, log, at, now);
}

const RECON_CONCURRENCY = 8;

/** The tick's account-block read: S3 Control at the home region, over config's listed hosts. */
export function accountBlockReader(
  config: Pick<LoadedConfig, "config">,
  home: Region,
  control: (account: string, region: Region) => S3ControlClient,
): (account: string, signal: AbortSignal) => Promise<ComposedAnswer> {
  const routes = { hosts: config.config.network.proxied_home_hosts, home };
  return (account, signal) => readAccountBlock(routes, account, () => control(account, home), signal);
}

/**
 * Whether any member stack in the estate asks for the recon rule, from its `ReconEnabled` parameter, one read per
 * account-region in scope.
 */
export function estateRecon(
  read: (account: AccountId, region: Region) => Promise<boolean | null>,
  generation: () => string,
): (scope: TickScope) => Promise<boolean | null> {
  let kept: { readonly generation: string; readonly answer: boolean } | null = null;
  return async (scope) => {
    const at = generation();
    if (kept !== null && kept.generation === at) return kept.answer;
    const places = (Object.entries(scope.regions_by_account) as [AccountId, Region[]][]).flatMap(([account, regions]) =>
      regions.map((region) => ({ account, region })),
    );
    const answers: (boolean | null)[] = [];
    for (let i = 0; i < places.length; i += RECON_CONCURRENCY) {
      answers.push(
        ...(await Promise.all(
          places.slice(i, i + RECON_CONCURRENCY).map((p) => read(p.account, p.region).catch(() => null)),
        )),
      );
    }
    const answer = answers.includes(true) ? true : answers.includes(null) ? null : false;
    if (answer !== null) kept = { generation: at, answer };
    return answer;
  };
}

function combineSignals(a: AbortSignal | undefined, b: AbortSignal | undefined): AbortSignal | undefined {
  if (a === undefined) return b;
  if (b === undefined || a === b) return a;
  return AbortSignal.any([a, b]);
}

function awaitAbort<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return work;
  if (signal.aborted) {
    work.catch(() => undefined);
    return Promise.reject(signal.reason ?? new DOMException("The operation was aborted", "AbortError"));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new DOMException("The operation was aborted", "AbortError"));
    signal.addEventListener("abort", onAbort, { once: true });
    work.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

async function build(i: TickBuildInput, callSignal?: AbortSignal): Promise<Built> {
  const signal = combineSignals(i.signal, callSignal);
  signal?.throwIfAborted();
  const { config, env, log } = i;
  const clients = new ClientFactory({
    runId: i.run_id,
    env,
    requestHandler: scanRequestHandler(env),
    log,
  });
  let hub: Awaited<ReturnType<CredentialBroker["hub"]>>;
  let broker: CredentialBroker;
  try {
    const accountList = Array.isArray(config.config.accounts) ? config.config.accounts : [];
    broker = new CredentialBroker({
      runId: i.run_id,
      partition: config.config.partition,
      stsRegion: i.home_region,
      spokeRoleName: config.config.spoke_role_name,
      externalId: config.secrets?.external_id,
      externalIdFor: (account) => {
        const ref = accountList.find((a) => a.id === account)?.external_id_ref;
        return ref === undefined
          ? undefined
          : readTextIfExists(join(i.paths.secretsDir, ref))?.replace(/[\r\n]+$/u, "");
      },
      clients,
      log,
      clock: i.clock,
      env,
    });
    hub = await awaitAbort(
      scanReadTrust("hub_session", () => broker.hub(signal)),
      signal,
    );
    signal?.throwIfAborted();
  } catch (error) {
    clients.destroy();
    throw error;
  }
  const s3 = clients.client("s3", { account: hub.account, region: i.home_region });
  const state = new StateStore({ s3, bucket: config.config.state.bucket, instance_id: config.config.instance_id, log });
  const packs = config.policy.rules.packs;
  // The log-mode checks' snapshot needs, and the kinds the state rules read: the tick's state-mode pass judges the
  // records it refreshed over the whole of what the held sweep saw.
  const kinds = new Set([
    ...heldKinds(rulesForPacks(packs)),
    ...stateKinds(rulesForPacks(packs)),
    ...ORG_MEMBERSHIP_KINDS,
  ]);
  const configured: Region[] = config.config.regions === "all" ? [...STATIC_REGIONS] : [...config.config.regions];

  // The estate as the newest chained full sweep saw it. Its snapshot is read once per sweep, not once per tick.
  let heldFor: string | null = null;
  let scope: TickScope | null = null;
  const readScope = async (): Promise<TickScope> => {
    const head = await scanReadPass("tick_runtime", () => state.getLedgerHead());
    const key = head?.run_id ?? "none";
    if (scope !== null && heldFor === key) return scope;
    const held = await readHeldState(state, head, new Date(i.clock.now()), kinds);
    const known = held.status === "read" ? held.regions_by_account : {};
    const regions_by_account =
      Object.keys(known).length > 0 ? known : ({ [hub.account]: configured } as Record<AccountId, Region[]>);
    scope = {
      regions_by_account,
      clusters: held.clusters,
      held: held.status === "read" ? held : null,
      ...(head === null ? { firstFullPending: true } : {}),
    };
    heldFor = key;
    return scope;
  };

  // The spoke sessions of the accounts in scope, assumed on the first describe that needs one.
  let spokes: Promise<unknown> | null = null;
  const sessions = awsliteCredentialsFor({ broker, clients, hub_account: hub.account, home_region: i.home_region });
  const credentialsFor = async (account: string): Promise<Credentials | null> => {
    if (account !== hub.account) {
      spokes ??= scanReadPass("tick_runtime", async () =>
        broker.spokes(Object.keys((await readScope()).regions_by_account) as AccountId[]),
      );
      await spokes;
    }
    return await sessions(account);
  };
  const sdkScope = (account: string, region: string) => {
    const s = broker.scope(account as AccountId, region as Region);
    if (s === null) throw new Error("no session");
    return s;
  };
  // The sweep's own boundary, under the install's keyring: a record the tick makes joins the held snapshot's by
  // identity, and its keyed ids are the ones the sweep's rules compare.
  const fieldPolicy = FieldPolicy.fromLoaded(config);
  const assets = new AssetClassifier(config.policy.assets.classes);
  const normalise: TickNormaliser = (p) => ({
    run_id: i.run_id,
    account: p.account as AccountId,
    region: p.region as RegionOrGlobal,
    observed_at: p.observed_at,
    source: { api: p.api, page: 1, response_sha256: p.response_sha256 as never, request: {} },
    keyed: (v) => fieldPolicy.keyring.hash(v),
    handles: new HandleTable(),
    assets,
    scanContent: (field, value) => fieldPolicy.scan(field, value),
    configmapValues: config.policy.kubernetes.configmap_values,
    weakImdsTags: config.allowlists.weak_imds_asgs.map((w) => w.asg_or_lt_tag),
    clusters: (scope?.clusters ?? [])
      .filter((c) => c.account === p.account && c.region === p.region)
      .map((c) => c.name),
  });
  const accountBlock = accountBlockReader(config, i.home_region, (account, region) =>
    clients.client("s3control", sdkScope(account, region)),
  );
  const describe = awsliteDescriber({
    credentialsFor,
    home_region: i.home_region,
    records: { normalise, now: () => i.clock.now() },
    sdk: {
      async answer(t, region, signal) {
        const at = sdkScope(t.account, region);
        switch (t.api) {
          case "ec2:DescribeSecurityGroups":
            return await scanReadPass("tick_runtime", () =>
              clients
                .client("ec2", at)
                .send(new DescribeSecurityGroupsCommand({ GroupIds: [t.id] }), { abortSignal: signal }),
            );
          case "ec2:DescribeInstances":
            return await scanReadPass("tick_runtime", () =>
              clients
                .client("ec2", at)
                .send(new DescribeInstancesCommand({ InstanceIds: [t.id] }), { abortSignal: signal }),
            );
          case "eks:DescribeCluster":
            return await scanReadPass("tick_runtime", () =>
              clients.client("eks", at).send(new DescribeClusterCommand({ name: t.id }), { abortSignal: signal }),
            );
          case "rds:DescribeDBInstances":
            return await scanReadPass("tick_runtime", () =>
              clients
                .client("rds", at)
                .send(new DescribeDBInstancesCommand({ DBInstanceIdentifier: t.id }), { abortSignal: signal }),
            );
          default:
            return null;
        }
      },
      async composed(t, region, signal) {
        const at = sdkScope(t.account, region);
        switch (t.api) {
          case "iam:GetRole":
            return await readRole(clients.client("iam", at), t.id, signal);
          case "iam:GetUser":
            return await readUser(clients.client("iam", at), t.id, signal);
          case "iam:GetInstanceProfile":
            return await readInstanceProfile(clients.client("iam", at), t.id, signal);
          case "s3:GetBucketPolicy":
            return await readBucket(clients.client("s3", at), t.id, signal);
          case "s3:GetAccountPublicAccessBlock":
            return await accountBlock(t.account, signal);
          default:
            throw new Error("not composed");
        }
      },
      async bucketPolicy(account, region, bucket, signal) {
        await scanReadPass("tick_runtime", () =>
          clients
            .client("s3", sdkScope(account, region))
            .send(new GetBucketPolicyCommand({ Bucket: bucket }), { abortSignal: signal }),
        );
      },
      async secret(account, region, id, signal) {
        await scanReadPass("tick_runtime", () =>
          clients
            .client("secretsmanager", sdkScope(account, region))
            .send(new DescribeSecretCommand({ SecretId: id }), { abortSignal: signal }),
        );
      },
      async dbInstance(account, region, id, signal) {
        await scanReadPass("tick_runtime", () =>
          clients
            .client("rds", sdkScope(account, region))
            .send(new DescribeDBInstancesCommand({ DBInstanceIdentifier: id }), { abortSignal: signal }),
        );
      },
    },
  });
  // Whether the member stacks ask for the recon rule, read once per sweep for the estate in scope.
  const readRecon = awsliteRecon(credentialsFor, undefined, { account: hub.account, region: i.home_region });
  const recon = estateRecon(readRecon, () => heldFor ?? "none");
  const generation = config.config.authority.generation;
  const bucket = authorityBucket(hub.account, config.config.instance_id, generation);
  const iam = clients.client("iam", { account: hub.account, region: i.home_region });
  const foldNow = async () =>
    (
      await readAndFold({
        account: hub.account,
        instance_id: config.config.instance_id,
        generation,
        sources: (signal) => sdkSources(s3, iam, bucket, signal),
        deadlineMs: 8_000,
      })
    ).state;
  const custom: Parameters<typeof runTickWork>[0]["custom"] = (input) =>
    customWake(
      {
        store: state,
        authority: foldNow,
        watchingSince: async () => {
          const head = await scanReadPass("tick_runtime", () => state.getLedgerHead());
          if (head === null) return null;
          const manifest = await scanReadPass("tick_runtime", () => state.getManifest(head.run_id));
          return manifest?.chain_hash === head.chain_hash ? (manifest.watching_since ?? null) : null;
        },
        recon: readRecon,
      },
      input,
    );
  // The lane's queue ages and last receipt, read in the hub's home region with the hub's own session.
  const health = async (now: number) => {
    const creds = await credentialsFor(hub.account);
    if (creds === null) throw new Error("no hub credentials");
    const lane = laneReader(state);
    return await readLaneHealth(
      { cloudwatch: cloudWatchClient({ region: i.home_region, credentials: () => creds }), lane },
      now,
      await firstCycleAt(lane),
    );
  };
  // the re-match of the last full run's inventory, over the hub session's S3 client and the stocked release's root.
  const advisories = (() => {
    let kept: { release: string | null; sources: Promise<AdvisorySources | null> } | null = null;
    return (release: string | null) => {
      if (kept === null || kept.release !== release) {
        const sources = advisorySourcesOf({
          s3,
          stateBucket: config.config.state.bucket,
          release_sha256: release,
          account: hub.account,
        });
        kept = { release, sources };
        sources.catch(() => {
          if (kept?.sources === sources) kept = null;
        });
      }
      return kept.sources;
    };
  })();
  const vulns =
    config.config.scan.profile === "full"
      ? memoRematch({
          store: state,
          advisories,
          hub: hub.account,
          mode: config.policy.intel.advisories.fetch,
          now: () => new Date(i.clock.now()),
          // a fold that did not verify in full adopts nothing, as in the full run.
          adopted: async () => {
            const fold = await foldNow();
            return fold.status === "folded" && fold.degraded === null
              ? (fold.trust.adopted?.release_sha256 ?? null)
              : null;
          },
          first: {
            held: async () =>
              await readHeldState(
                state,
                await scanReadPass("tick_runtime", () => state.getLedgerHead()),
                new Date(i.clock.now()),
                VULN_VIEW_KINDS,
              ),
            store: state,
            keyed: (v) => fieldPolicy.keyring.hash(v),
          },
          // a cycle's new matches, keyed, written once for the next full run to date and file.
          recorder: {
            prefix: state.prefix,
            putBytesOnce: (key, bytes, type) => state.putBytesOnce(key, bytes, type),
            keyed: (v) => fieldPolicy.keyring.hash(v),
          },
          listHead: async () => {
            const bucket = advisoriesBucketOf(config.config.state.bucket);
            const bytes = bucket === null ? null : await s3Objects(s3, bucket).bytes(OBJECTS.head, BOUNDS.head);
            return bytes === null ? null : listHeadOf(bytes);
          },
        })
      : undefined;
  // The ids open on the held full board and the newest change check's board, each read once per head it names.
  const boards = new Map<string, Promise<ReadonlySet<string>>>();
  const openOn = async (store: StateStore): Promise<ReadonlySet<string>> => {
    const head = await scanReadPass("tick_runtime", () => store.getLedgerHead());
    if (head === null) return new Set();
    const key = `${store.prefix}/${head.run_id}`;
    let ids = boards.get(key);
    if (ids === undefined) {
      ids = scanReadPass("tick_runtime", () => store.getFindings(head.run_id)).then((b) => {
        if (b === null) throw new Error("board absent");
        return new Set(b.findings.filter((f) => f.state !== "RESOLVED").map((f) => f.finding_id));
      });
      if (boards.size > 4) boards.clear();
      boards.set(key, ids);
      ids.catch(() => boards.delete(key));
    }
    return await ids;
  };
  const open = async (): Promise<ReadonlySet<string>> => {
    const [full, log] = await Promise.all([openOn(state), openOn(state.withProfile("log"))]);
    return new Set([...full, ...log]);
  };
  const logs = clients.client("logs", { account: hub.account, region: i.home_region });
  const ledger = new Ledger({
    logs,
    store: state,
    instance_id: state.instance_id,
    log_group: config.config.ledger.log_group,
    log,
    clock: () => new Date(i.clock.now()),
  });
  const work = async (call: TickCall): Promise<TickWorkResult> => {
    const hubStack = hubStackIn({ broker, clients, hub_account: hub.account, home_region: i.home_region });
    const generation = hubStack.then(deployGenerationOf).catch(() => null);
    const verdict = probeVerdict({
      state,
      logs,
      ledger,
      now: () => i.clock.now(),
      signal: call.signal,
    }).catch((e) => {
      log.warn("obs.read.failed", { read: "verdict_probe", error: errorInfo(e) });
    });
    const topic = noticeTopicArn(config.config.partition, i.home_region, hub.account);
    const sns = () => clients.client("sns", { account: hub.account, region: i.home_region }, { singleAttempt: true });
    // Confirmation can arrive between full scans. The existing tick uses the same hub identity and topic in
    // the meantime. A replay failure leaves its cursor for the next tick and keeps the Watch read running.
    const secrets = config.secrets;
    const history =
      secrets === undefined
        ? Promise.resolve()
        : collectAlerts({
            store: state,
            hosting: installHostingOf(config),
            bucket: state.bucket,
            region: i.home_region,
            egressRegions:
              config.config.network.egress_regions ??
              (config.config.regions === "all" ? undefined : config.config.regions),
            now: i.clock.now(),
            topic,
            sns,
            cloud: (region) => clients.client("cloudwatch", { account: hub.account, region }),
            gate: { packs: config.policy.detectors.packs, canaries: [] },
            signal: AbortSignal.any([call.signal, AbortSignal.timeout(15000)]),
          }).catch((e) => log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) }));
    const replay =
      secrets === undefined
        ? Promise.resolve()
        : replayFirstNotices({
            store: firstNoticeStore(s3, hub.account, config.config.instance_id, secrets),
            now: () => i.clock.now(),
            eligible: async ({ audience }) => {
              let owner: string | undefined;
              if (audience === "owner") {
                const stack = await hubStack;
                owner = stack?.parameters.OwnerEmail;
                if (!owner) return [];
              }
              return firstNoticeEndpoints(
                (next, signal) =>
                  scanReadPass("tick_runtime", () =>
                    sns().send(new ListSubscriptionsByTopicCommand({ TopicArn: topic, NextToken: next }), {
                      abortSignal: AbortSignal.any([call.signal, signal]),
                    }),
                  ),
                topic,
                owner,
              );
            },
            gate: { packs: config.policy.detectors.packs, canaries: [] },
            publish: async ({ subject, message, audience }) => {
              const ack = await sns().send(
                pagerPublishCommand({
                  TopicArn: topic,
                  Subject: subject,
                  Message: message,
                  ...(audience === undefined
                    ? {}
                    : { MessageAttributes: { audience: { DataType: "String", StringValue: audience } } }),
                }),
                { abortSignal: AbortSignal.any([call.signal, AbortSignal.timeout(5_000)]) },
              );
              if (!ack.MessageId) throw new Error("FIRST_NOTICE_PUBLISH_UNVERIFIED");
              await recordNotice(state, i.clock.now(), "first-notice", ack.MessageId).catch((e) =>
                log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) }),
              );
              return "accepted";
            },
          }).catch((e) => log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) }));
    try {
      return await workTick(call, generation);
    } finally {
      await Promise.all([verdict, replay, history]);
    }
  };
  const workTick = async (
    call: TickCall,
    generation: Promise<ReturnType<typeof deployGenerationOf>>,
  ): Promise<TickWorkResult> => {
    const [known, deployRoleGeneration] = await Promise.all([readScope(), generation]);
    const ectx = laneEventContext(config, hub.account, Object.keys(known.regions_by_account), deployRoleGeneration);
    return await runTickWork(
      {
        clock: i.clock,
        log,
        run_id: i.run_id,
        hub: { account: hub.account, region: i.home_region },
        lane: laneReader(state),
        scope: readScope,
        publish: async (rec) => {
          // Once per cycle (If-None-Match): the same bytes again are the put that already landed.
          await state.putBytesOnce(
            `${state.prefix}/${tickRecordsKey(rec.cycle)}`,
            Buffer.from(serialiseTickRecords(rec), "utf8"),
            "application/json",
          );
          return true;
        },
        families: eventFamilies(packs),
        recon,
        ...(i.customWakeOn === true ? { custom, openCustom: () => publishedCustomIds(state) } : {}),
        eventContext: ectx,
        describe,
        rules: hourlyRules(config, deployRoleGeneration, ectx.keyed),
        health,
        open,
        lastEvent: tickClock(state, log),
        ...(vulns === undefined ? {} : { vulns }),
      },
      call,
    );
  };
  return {
    work: (call) =>
      withFindingHasher(
        (v) => fieldPolicy.keyring.hash(v),
        () => work(call),
      ),
    cadence: state,
    clients,
  };
}

/** The cadence state at `cadence/state.json` under the instance's prefix; writes use the ETag carried from the last read or write. */
export function cadenceStoreOf(get: (signal?: AbortSignal) => Promise<StateStore>): CadenceStore {
  let etag: string | null | undefined;
  return {
    async read(signal) {
      signal?.throwIfAborted();
      etag = undefined;
      const store = await awaitAbort(get(signal), signal);
      signal?.throwIfAborted();
      const base = await awaitAbort(
        scanReadPass("tick_runtime", () =>
          store.getCadenceForMerge((text) => {
            const cadence = parseCadenceState(text);
            if (cadence === null) throw new DetailReadError("invalid fields");
            return cadence;
          }, signal),
        ),
        signal,
      );
      signal?.throwIfAborted();
      etag = base.etag;
      if (base.reason) throw new DetailReadError(base.reason);
      return base.value ?? null;
    },
    async write(s, signal) {
      signal?.throwIfAborted();
      if (etag === undefined) throw new DetailReadError("read failed");
      const store = await awaitAbort(get(signal), signal);
      signal?.throwIfAborted();
      etag = await awaitAbort(store.putCadenceText(serialiseCadenceState(s), etag, signal), signal);
    },
  };
}

export function productionTick(i: TickBuildInput): ProductionTick {
  let built: Promise<Built> | null = null;
  const get = (signal?: AbortSignal): Promise<Built> => {
    const combined = combineSignals(i.signal, signal);
    combined?.throwIfAborted();
    if (built === null) {
      built = build(i, combined).catch((error) => {
        if (combined?.aborted) built = null;
        throw error;
      });
    }
    return awaitAbort(built, combined);
  };
  return {
    async run(call) {
      try {
        return await (await get(call.signal)).work(call);
      } catch {
        return {
          outcome: "failed",
          reasons: ["tick_unavailable"],
          lane: null,
          refresh: null,
          records: null,
          rules: null,
          receipt: null,
          signals: [],
        };
      }
    },
    async record(tick, work, signal) {
      const combined = combineSignals(i.signal, signal);
      if (combined?.aborted) return;
      try {
        // Ends only when the write has: the caller stops waiting on a stop, and must know what is still under way.
        await saveQuickLook((await get(combined)).cadence, {
          schema_version: 1,
          mark: new Date(tick.mark).toISOString(),
          started: new Date(tick.started).toISOString(),
          ended: new Date(tick.ended).toISOString(),
          late_seconds: Math.round(tick.late_ms / 1000),
          outcome: tick.outcome,
          reasons: work?.reasons ?? ["tick_unavailable"],
          rules: work?.rules?.summary?.slice() ?? [],
        });
      } catch (e) {
        if (!combined?.aborted) i.log.warn("obs.push.failed", { read: "quick_look", error: errorInfo(e) });
      }
    },
    cadence: cadenceStoreOf(async (signal) => (await get(signal)).cadence),
    close() {
      void built?.then((b) => b.clients.destroy()).catch(() => undefined);
    },
  };
}
