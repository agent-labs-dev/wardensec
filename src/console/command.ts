import { createHash } from "node:crypto";
import type { Server } from "node:http";
import { Readable } from "node:stream";
import { CloudWatchClient, DescribeAlarmsCommand } from "@aws-sdk/client-cloudwatch";
import { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import { IAMClient } from "@aws-sdk/client-iam";
import { GetObjectCommand, ListObjectsV2Command, PutObjectCommand, type S3Client } from "@aws-sdk/client-s3";
import { GetSecretValueCommand, SecretsManagerClient } from "@aws-sdk/client-secrets-manager";
import { GetTopicAttributesCommand, SNSClient } from "@aws-sdk/client-sns";
import { readBootstrapCloseRefusal } from "../applier/bootstrap-close-refusal.js";
import { unsentBytes, unsentKey } from "../applier/outcome.js";
import { commitmentPrints } from "../authority/commitment-prints.js";
import { canon } from "../authority/kernel/canon.js";
import type { Now } from "../authority/kernel/clock.js";
import { type FoldInput, fold } from "../authority/kernel/fold.js";
import { type InstallParam, MAX_GAPS, MAX_PARAMS } from "../authority/kernel/genesis.js";
import { readDefendDeployment as readRetainedApproval } from "../authority/kernel/kinds/defend-deployment.js";
import type { ParamsManifest } from "../authority/kernel/kinds/install-params.js";
import { POLICY_KEY_TABLE } from "../authority/kernel/policykeys.js";
import { OWN_FOLD_RULES } from "../authority/kernel/trust.js";
import { releaseFromEnv } from "../authority/trust-facts.js";
import { s3ClientOf } from "../aws/s3-client.js";
import { readBounded } from "../awslite/http.js";
import { cloudFormationClient } from "../awslite/svc/cloudformation.js";
import { schedulerClient } from "../awslite/svc/scheduler.js";
import { awsCredentials, type Folded, type LedgerAccess, notaryInvoker, readLedger } from "../cli/authority.js";
import { readOnlyDefendS3 } from "../cli/defend-store.js";
import type { CommandContext, CommandHandler, CommandResult } from "../cli/types.js";
import { ECS_ALB_KEY_PROXY_ENV, ecsAlbKeyProxyHost } from "../egress/alb-key-route.js";
import { EGRESS_LISTEN_PORT } from "../egress/config.js";
import { defendHeldCount } from "../footprint/plan-holds.js";
import { newestInventory } from "../footprint/read.js";
import { RETIRE_PREVIEW_MAX_BYTES, readRetirePreview, retirePreviewKey } from "../footprint/retire-preview.js";
import { newestProgress } from "../footprint/uninstall-progress.js";
import { bootstrapCloseObservationKey } from "../gate/bootstrap-close-observation.js";
import {
  type JournalSource,
  readDefendCreateFailure,
  readDefendDeployment,
  readJournalAdoption,
  readJournalAdoptions,
  readJournalConfirm,
  readJournalDoors,
  readJournalDrift,
  readJournalEntries,
  readJournalMemberFences,
  readJournalSignInCallbacks,
  readJournalSteps,
  readStackObservation,
} from "../gate/journal.js";
import { verifyStocked } from "../gate/release-load.js";
import { effectiveAdoptions } from "../gate/release-return.js";
import { retainedPlanAnchor, retainedPlanKey } from "../install/defend-plan-request.js";
import { loadDeploymentReview, memberReviewKey } from "../install/deployment-review.js";
import { hubWatchOrganization } from "../install/hub-names.js";
import { REGIONAL_AUDIT_RECEIPTS, readRegionalAuditReceipt } from "../install/regional-audit.js";
import { globalReconTarget } from "../install/stack-policy-deployment.js";
import { setupLicenseKey } from "../license/setup-carry.js";
import { licenseViewOf } from "../license/source.js";
import { type LoadedConfig, NO_OPERATORS, STATE_BUCKET_PATTERN } from "../model/config.js";
import { ConfigInvalidError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { PLACEHOLDER_EMAIL, PLACEHOLDER_SHA256, PLACEHOLDER_VERSION } from "../model/genesis-placeholders.js";
import { isEcsHosting } from "../model/hosting-words.js";
import type { Region } from "../model/primitives.js";
import { RunId } from "../model/primitives.js";
import type { MeasureRequest } from "../model/run-request.js";
import type { RoutingHttpHandler } from "../net/http.js";
import { createAgents, createRequestHandler, HttpError, type ProxyEnv, request } from "../net/http.js";
import { alertPublicationReport } from "../notify/alert-publishes.js";
import { daysLeft } from "../notify/license.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { topicArn } from "../obs/plane.js";
import { quietAsk } from "../policy/measure.js";
import { storedLivePosture } from "../posture/store.js";
import { previewGuards } from "../preview/guards.js";
import { builtInRootBytes } from "../release/builtin-root.js";
import type { ReleaseTrust } from "../release/posture.js";
import { safeEvidenceText } from "../rules/evidence-view.js";
import { authorityBucket, sdkReleaseObjects, sdkSources } from "../run/authority.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import { scheduleOf } from "../run/schedule.js";
import { type AwsTimeProbe, OWN_ALARMS, RUN_TIME_PROBE_MS, stsTimeProbe } from "../run/self.js";
import type { StockedPacks } from "../run/vendor-pack.js";
import { advisoriesBucketOf } from "../run/vuln-chain.js";
import { getDashboardProposals } from "../state/dashboard-proposals.js";
import { awsErrorName } from "../state/errors.js";
import { currentReadCalls } from "../state/read-calls.js";
import type { StateStore } from "../state/s3.js";
import { TrustedClock, type TrustedTime } from "../time/trusted.js";
import { DefendStore } from "../verifier/store.js";
import { reviewChannelDeployment } from "./authority/channel-deployment.js";
import { type NotaryInvoke, SignOutcomes } from "./authority/decide.js";
import {
  planGlobalRecon,
  reviewDefendStandDown,
  reviewFlowLogPolicy,
  reviewRegionPolicy,
  reviewStackSetting,
} from "./authority/deployment-setting.js";
import { basisScanOf, newestFinishedScan } from "./authority/effect-draft.js";
import { type LastUsedRead, lastUsedOf } from "./authority/last-used.js";
import { prepareMemberScopeReview } from "./authority/member-deployment.js";
import { consolePairing } from "./authority/pairing.js";
import { type ChecksCall, checksCaller } from "./checks.js";
import { recordsChat } from "./code-chat.js";
import { observedDefend, readDefendHeartbeat } from "./defend-deployment.js";
import { consoleDeploymentEvidence, verifyConsoleDelivery } from "./deployment-evidence.js";
import { noteDisplayReadCause } from "./display-reads.js";
import { type DoorSealer, doorSealer } from "./door-seal.js";
import { type IdentityFetch, verifierFor } from "./identity.js";
import { loadIntentKey } from "./intentkey.js";
import { InClusterKubeReads } from "./kube.js";
import { codeOnlyChat, liveSourceOf } from "./live-source.js";
import { acceptedFullBoard } from "./model/account-reads.js";
import { topicCount } from "./model/alert-delivery.js";
import type { AlarmRead, ObservedAlarm } from "./model/own-health.js";
import { type ReadCause, readCauseOf } from "./model/read-model.js";
import { readOptionalObject } from "./optional-object.js";
import { runbooksFromFile } from "./pages/runbook.js";
import { paramsManifestReader } from "./params-manifest.js";
import { consoleReaders, defendOnOf, shortCache, signedChangesSince } from "./readers.js";
import { releaseTrustReader } from "./release-trust.js";
import { cachedPeople, DOOR_FOLD_TTL_MS, emailHmac, keeperOfWith } from "./roles.js";
import { hubParameterReader } from "./routes/footprint.js";
import { nextFullScanAt } from "./routes/read.js";
import { ruleWizardReads } from "./rule-reads.js";
import { createConsoleServer } from "./server.js";
import { ConsoleStateStore } from "./state-writes.js";
import { type StockedReader, stockedReader } from "./stocked-releases.js";
import { ConsoleStore } from "./store.js";
import type { AuthorityConsoleDeps, ConsoleDeps, ConsoleGenesis, ConsoleLicenseRead, PeopleSource } from "./types.js";
import { packReaders, vendorPacksReader } from "./vendor-packs.js";
import {
  advisoriesCaller,
  advisoryStatusReader,
  selfVulnsReader,
  vulnDetailReader,
  vulnReaders,
} from "./vulns-readers.js";

// `warden console`: serves the console until SIGTERM.

function installObservation(
  region: string,
  account: string,
  env: NodeJS.ProcessEnv,
  clock: () => Date,
): Pick<ConsoleDeps, "installAlarms" | "installTopics"> {
  const client = { region, requestHandler: createRequestHandler(env), maxAttempts: 1 };
  const cloudwatch = new CloudWatchClient(client);
  const sns = new SNSClient(client);
  const partition = region.startsWith("us-gov-") ? "aws-us-gov" : region.startsWith("cn-") ? "aws-cn" : "aws";
  const topics = {
    pager: topicArn("pager", partition, region, account),
    notice: topicArn("notice", partition, region, account),
  };
  const readTopic = async (arn: string) => {
    try {
      const answer = await sns.send(new GetTopicAttributesCommand({ TopicArn: arn }), {
        abortSignal: AbortSignal.timeout(3000),
      });
      return answer.Attributes?.TopicArn === arn ? topicCount(answer.Attributes) : null;
    } catch {
      return null;
    }
  };
  const nowMs = () => clock().getTime();
  return {
    installAlarms: shortCache(async (): Promise<AlarmRead> => {
      const at = clock().toISOString();
      try {
        const rows: ObservedAlarm[] = [];
        for (let i = 0; i < OWN_ALARMS.length; i += 100) {
          const names: string[] = OWN_ALARMS.slice(i, i + 100);
          const answer = await cloudwatch.send(
            new DescribeAlarmsCommand({ AlarmNames: names, AlarmTypes: ["MetricAlarm"], MaxRecords: 100 }),
            { abortSignal: AbortSignal.timeout(3000) },
          );
          if (answer.NextToken !== undefined) return { at, alarms: null };
          for (const a of answer.MetricAlarms ?? []) {
            if (
              a.AlarmName === undefined ||
              !names.includes(a.AlarmName) ||
              !/^wardensec-[a-z0-9-]+$/.test(a.AlarmName) ||
              a.AlarmArn !== `arn:${partition}:cloudwatch:${region}:${account}:alarm:${a.AlarmName}` ||
              a.StateValue === undefined
            )
              return { at, alarms: null };
            rows.push({
              name: a.AlarmName,
              state: a.StateValue,
              since: a.StateTransitionedTimestamp?.toISOString() ?? a.StateUpdatedTimestamp?.toISOString() ?? null,
              pages: a.ActionsEnabled === true && a.AlarmActions?.includes(topics.pager) === true,
              condition:
                a.AlarmDescription === undefined
                  ? null
                  : safeEvidenceText(a.AlarmDescription).trim().slice(0, 512) || null,
            });
          }
        }
        return { at, alarms: rows };
      } catch {
        return { at, alarms: null };
      }
    }, nowMs),
    installTopics: shortCache(async () => {
      const at = clock().toISOString();
      const [pager, notice] = await Promise.all([readTopic(topics.pager), readTopic(topics.notice)]);
      return { at, pager, notice };
    }, nowMs),
  };
}

const DEFAULT_LISTEN = "0.0.0.0:8080";
const KEY_FETCH_TIMEOUT_MS = 10_000;
// Above either provider's key document; each verifier applies its own, tighter cap.
const KEY_FETCH_MAX_BYTES = 64 * 1024;
const NULL_BODY_STATUS = new Set([101, 103, 204, 205, 304]);

// A busy egress proxy is asked once more after this wait, inside the same deadline.
const BUSY_BACKOFF_MS = 250;
// Below this much time left after the wait, a second try could not finish: the busy answer stands.
const MIN_RETRY_MS = 1_000;

/** What proxiedFetch calls; tests replace them. */
export interface ProxiedFetchDeps {
  readonly request?: typeof request;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly now?: () => number;
}

const isBusy = (e: unknown): boolean =>
  e instanceof HttpError && e.code === "ProxyDenied" && e.refusal === "EGRESS_BUSY";

// The verifier's key fetch, through the pod's proxy variables. One busy answer from the proxy is retried after a short
// wait when the request's own deadline leaves room; any other answer, or a second busy one, is returned as it came.
export function proxiedFetch(env: ProxyEnv, deps: ProxiedFetchDeps = {}): IdentityFetch {
  const agents = createAgents(env);
  const send = deps.request ?? request;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const now = deps.now ?? Date.now;
  return async (url, init) => {
    const signal = init.signal ?? undefined;
    const deadline = now() + KEY_FETCH_TIMEOUT_MS;
    const once = (timeoutMs: number) =>
      send(
        url,
        {
          method: init.method ?? "GET",
          timeoutMs,
          maxBytes: KEY_FETCH_MAX_BYTES,
          rejectUnauthorized: true,
          agents,
          ...(signal === undefined ? {} : { signal }),
        },
        env,
      );
    let res: Awaited<ReturnType<typeof request>>;
    try {
      res = await once(KEY_FETCH_TIMEOUT_MS);
    } catch (e) {
      const left = deadline - now() - BUSY_BACKOFF_MS;
      if (!isBusy(e) || left < MIN_RETRY_MS || signal?.aborted === true) throw e;
      await sleep(BUSY_BACKOFF_MS);
      res = await once(Math.min(left, deadline - now()));
    }
    return new Response(NULL_BODY_STATUS.has(res.status) ? null : new Uint8Array(res.body), {
      status: res.status,
      headers: res.headers,
    });
  };
}

function albKeyProxyEnv(env: ProxyEnv, stateBucket: string): ProxyEnv {
  const generation = env.WARDEN_INSTALL_GENERATION;
  const binding = env[ECS_ALB_KEY_PROXY_ENV];
  if (generation === undefined && binding === undefined) return env;
  const installId = STATE_BUCKET_PATTERN.exec(stateBucket)?.[2];
  if (
    installId === undefined ||
    installId !== env.WARDEN_INSTALL_ID ||
    generation === undefined ||
    binding !== ecsAlbKeyProxyHost(installId, generation)
  ) {
    throw new ConfigInvalidError("CONFIG_INVALID", "env", [
      { path: ECS_ALB_KEY_PROXY_ENV, message: "expected this installation generation's ALB key proxy name" },
    ]);
  }
  // Only identity fetches use this environment. In particular, NO_PROXY cannot send a key lookup directly.
  return { HTTPS_PROXY: `http://${binding}:${EGRESS_LISTEN_PORT}` };
}

export interface ConsoleIo {
  // Binds the server; resolves once it listens.
  listen(server: Server, port: number, host: string): Promise<void>;
  // Resolves once the process is asked to stop and the server has closed.
  stopped(server: Server): Promise<void>;
}

export const PROCESS_IO: ConsoleIo = {
  listen: (server, port, host) =>
    new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, host, () => resolve());
    }),
  stopped: (server) =>
    new Promise<void>((resolve) => {
      const stop = () => server.close(() => resolve());
      process.once("SIGTERM", stop);
      process.once("SIGINT", stop);
    }),
};

// ---------------------------------------------------------------------------------------------------------------
//
// The console's authority.

/** How long one read of the ledger serves every page: the door's own window (roles.ts DOOR_FOLD_TTL_MS). */
export const CONSOLE_FOLD_TTL_MS = DOOR_FOLD_TTL_MS;
/** One console read of the ledger: a person is waiting on the page. */
export const CONSOLE_READ_DEADLINE_MS = 8_000;
/** After the people key could not be read, how long the console waits before it asks again. */
export const PEOPLE_KEY_RETRY_MS = 30_000;

const SHA256_HEX = /^[0-9a-f]{64}$/;

/** One read of the ledger, as the kernel folds it. */
export interface LedgerRead
  extends Partial<Pick<Folded, "report" | "refusal" | "hubUnfetchedCode" | "mailboxUnfetchedCode">> {
  readonly input: FoldInput;
  readonly now: Now;
  readonly state?: ReturnType<typeof fold>;
}

/** What the console's authority is built from. Every read is the source's; nothing here talks to AWS. */
export interface ConsoleAuthoritySource {
  read(): Promise<LedgerRead>;
  /** The install's people key, 32 bytes. Read once and kept: it never changes under a running install. */
  peopleKey(): Promise<Uint8Array>;
  readonly invoke: NotaryInvoke;
  /** The one person who may come in before genesis, to found the install; absent, nobody does. */
  readonly founderEmail?: string;
  /** The install facts the browser genesis signs (flow G); absent, the console offers no browser path. */
  readonly genesis?: ConsoleGenesis;
  readonly genesisLicense?: (commitment: string) => Promise<Uint8Array | null>;
  /** a stocked release's trust posture, verified from the image's built-in root; absent, Version says so. */
  readonly releaseTrust?: (release_sha256: string) => Promise<ReleaseTrust | null>;
  /** a stocked release's vendor packs, verified from the image's built-in root; absent, no pack is listed. */
  readonly vendorPacks?: (release_sha256: string) => Promise<StockedPacks | null>;
  /** a release's params.json by content address from its release.txt; absent, Install › Parameters cannot list. */
  readonly paramsManifest?: (release_sha256: string) => Promise<ParamsManifest | null>;
  readonly reviewMemberDeployment?: AuthorityConsoleDeps["reviewMemberDeployment"];
  readonly reviewDefendStandDown?: AuthorityConsoleDeps["reviewDefendStandDown"];
  readonly reviewChannelDeployment?: (
    ...args: [...Parameters<NonNullable<AuthorityConsoleDeps["reviewChannelDeployment"]>>, DoorSealer]
  ) => ReturnType<NonNullable<AuthorityConsoleDeps["reviewChannelDeployment"]>>;
  readonly reviewStackPolicy?: AuthorityConsoleDeps["reviewStackPolicy"];
  readonly reviewDeploymentSetting?: AuthorityConsoleDeps["reviewDeploymentSetting"];
  readonly reviewReleaseDeployment?: AuthorityConsoleDeps["reviewReleaseDeployment"];
  /** the stocked releases, each verified as the install service verifies it; absent, Version offers none. */
  readonly stocked?: StockedReader;
}

export interface ConsoleAuthority {
  readonly authority: AuthorityConsoleDeps;
  readonly people: PeopleSource;
  /** the licence as the CLI boot judges it, from the same kept read (license/source.ts). */
  readonly license: () => Promise<ConsoleLicenseRead>;
}

// Each record body the read holds, by the sha256 of its canonical text. Built once per read, on first use.
function bodiesIn(input: FoldInput): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  for (const v of [...(input.hub ?? []), ...(input.mailbox ?? [])]) {
    if (v.bytes === null) continue;
    try {
      const env = JSON.parse(Buffer.from(v.bytes).toString("utf8")) as { body_c14n?: unknown } | null;
      const body = env?.body_c14n;
      if (typeof body === "string") out.set(createHash("sha256").update(body, "utf8").digest("hex"), body);
    } catch {
      // Not a record: the fold says so; a body lookup simply does not find it.
    }
  }
  return out;
}

/** The console's authority deps and its door, from one source. */
export function wireAuthority(
  source: ConsoleAuthoritySource,
  nowMs: () => number,
  log: ObsLog,
  ttlMs = CONSOLE_FOLD_TTL_MS,
): ConsoleAuthority {
  type Kept = {
    readonly input: FoldInput;
    readonly now: Now;
    readonly state: ReturnType<typeof fold>;
    readonly failure: ReadCause | undefined;
    bodies?: ReadonlyMap<string, string>;
    lastUsed?: LastUsedRead;
  };
  let kept: { readonly at: number; readonly read: Promise<Kept> } | null = null;
  // the rule pack bodies the trust facts held at the newest read (the release's `rulepack.json`, stocked into
  // trust.manifests by its hash), for classing an Adopt of `rules.vendor_pack` from the two bodies.
  let manifests: ReadonlyMap<string, Uint8Array> | undefined;
  const current = (): Promise<Kept> => {
    const now = nowMs();
    if (kept !== null && now >= kept.at && now - kept.at < ttlMs) return kept.read;
    const read = source.read().then((r): Kept => {
      manifests = r.input.trust.manifests;
      const state = r.state ?? fold(r.input, r.now);
      const code = r.report?.unread_codes?.[0]?.code ?? r.hubUnfetchedCode ?? r.mailboxUnfetchedCode;
      // A failed listing still resolves to a fold. Keep the closed error code,
      // never a provider message, and replay the observation even on cache hits.
      const error = code && code !== "other" ? { name: code } : r.refusal;
      const failure = state.degraded === null || error === undefined ? undefined : readCauseOf(error);
      return { input: r.input, now: r.now, state, failure };
    });
    const entry = { at: now, read };
    kept = entry;
    read.catch(() => {
      if (kept === entry) kept = null;
    });
    return read;
  };

  let key: Uint8Array | null = null;
  let failedAt: number | null = null;
  let reading: Promise<Uint8Array> | null = null;
  const peopleKey = (): Promise<Uint8Array> => {
    if (key !== null) return Promise.resolve(key);
    const now = nowMs();
    if (failedAt !== null && now >= failedAt && now - failedAt < PEOPLE_KEY_RETRY_MS) {
      return Promise.reject(new Error("the people key is unread"));
    }
    reading ??= source
      .peopleKey()
      .then((k) => {
        if (k.length !== 32) throw new RangeError("the people key is 32 bytes");
        key = k;
        failedAt = null;
        return k;
      })
      .catch((e: unknown) => {
        failedAt = nowMs();
        log.warn("console.read.failed", { read: "people_key", error: errorInfo(e) });
        throw e;
      })
      .finally(() => {
        reading = null;
      });
    return reading;
  };
  const hmacOf = (email: string): string => {
    if (key === null) throw new Error("the people key is unread");
    return emailHmac(key, email);
  };
  // the door seal under the same key (door-seal.ts), made once per key read.
  let sealer: { readonly key: Uint8Array; readonly s: DoorSealer } | null = null;
  const sealerOf = (): DoorSealer | null => {
    if (key === null) return null;
    if (sealer?.key !== key) sealer = { key, s: doorSealer(key) };
    return sealer.s;
  };

  const authority: AuthorityConsoleDeps = {
    fold: async () => {
      const read = await current();
      if (read.failure !== undefined) noteDisplayReadCause("ledger", read.failure);
      return read.state;
    },
    genesisCommitment: async () => (await current()).input.commitments.genesis,
    invoke: async (payload) => {
      try {
        return await source.invoke(payload);
      } finally {
        kept = null;
      }
    },
    keeperOf: (identity, state) => (key === null ? null : keeperOfWith(key, nowMs)(identity, state)),
    outcomes: new SignOutcomes(),
    body: async (sha) => {
      if (!SHA256_HEX.test(sha)) return null;
      const k = await current();
      k.bodies ??= bodiesIn(k.input);
      return k.bodies.get(sha) ?? null;
    },
    lastUsed: async () => {
      const k = await current();
      k.lastUsed ??= lastUsedOf(k.input, k.state);
      return k.lastUsed;
    },
    emailHmac: hmacOf,
    sealDoor: (address, sha) => {
      const s = sealerOf();
      if (s === null) throw new Error("the people key is unread");
      return s.seal(address, sha);
    },
    openDoor: (token, sha) => sealerOf()?.open(token, sha) ?? null,
    packBodies: (sha) => (SHA256_HEX.test(sha) ? (manifests?.get(sha) ?? null) : null),
    ...(source.genesis === undefined
      ? {}
      : {
          genesis: {
            ...source.genesis,
            ...(source.genesis.pairing === undefined
              ? {}
              : {
                  pairing: {
                    offer: (commitment, now) =>
                      source.genesis?.pairing?.offer(commitment, now) ?? Promise.resolve(null),
                    prepare: (commitment, input) =>
                      source.genesis?.pairing?.prepare(commitment, input) ?? Promise.resolve(null),
                    async stage(commitment, record) {
                      try {
                        return (await source.genesis?.pairing?.stage(commitment, record)) ?? false;
                      } finally {
                        kept = null;
                      }
                    },
                  },
                }),
          },
          release: source.genesis.release,
        }),
    ...(source.genesisLicense === undefined ? {} : { genesisLicense: source.genesisLicense }),
  };
  // the trust behind the release the ledger adopted, never behind a release a file in the pod names.
  const trustOf = source.releaseTrust;
  if (trustOf !== undefined) {
    authority.releaseTrust = async () => {
      const adopted = (await current()).state.trust.adopted;
      return adopted === null ? null : trustOf(adopted.release_sha256);
    };
  }
  if (source.paramsManifest !== undefined) authority.paramsManifest = source.paramsManifest;
  if (source.reviewMemberDeployment !== undefined) authority.reviewMemberDeployment = source.reviewMemberDeployment;
  if (source.reviewDefendStandDown !== undefined) authority.reviewDefendStandDown = source.reviewDefendStandDown;
  const reviewChannel = source.reviewChannelDeployment;
  if (reviewChannel !== undefined)
    authority.reviewChannelDeployment = async (...args) =>
      reviewChannel(...args, doorSealer(await peopleKey(), "alert-review"));
  if (source.reviewStackPolicy !== undefined) authority.reviewStackPolicy = source.reviewStackPolicy;
  if (source.reviewDeploymentSetting !== undefined) authority.reviewDeploymentSetting = source.reviewDeploymentSetting;
  if (source.reviewReleaseDeployment !== undefined) authority.reviewReleaseDeployment = source.reviewReleaseDeployment;
  if (source.stocked !== undefined) authority.stocked = source.stocked;
  const founderEmail = source.genesis?.founderEmail ?? source.founderEmail;
  const people = cachedPeople(
    {
      fold: async () => {
        await peopleKey();
        return authority.fold();
      },
      emailHmac: hmacOf,
      ...(founderEmail === undefined ? {} : { founderEmail: founderEmail.toLowerCase() }),
      prints: async () => commitmentPrints((await current()).input),
    },
    nowMs,
    ttlMs,
  );
  const license = async (): Promise<ConsoleLicenseRead> => licenseViewOf(await current());
  return { authority, people, license };
}

/**
 * what a quieting change is judged against, from the newest finished run's report-hash-checked board in the state
 * bucket. A run that stopped at a limit is a finished run: the review names what it did not read. A change on an
 * allowlist or asset row names what it quiets there, so it has a basis only when that run measured this exact change
 * against the value it changes now (policy/measure.ts); otherwise none, never a guess.
 */
export function newestRunBasis(
  store: Pick<ConsoleStore, "dashboard" | "state">,
): NonNullable<AuthorityConsoleDeps["quietBasis"]> {
  return async (change, state) => {
    const dash = await newestFinishedScan(store);
    if (dash === null) return null;
    const runId = RunId.safeParse(dash.run.run_id);
    if (!runId.success) return null;
    const board = await store.state.getFindings(runId.data);
    if (board === null) return null;
    const run = { run_id: board.run_id, report_hash: board.report_hash, scan: basisScanOf(dash) };
    if (POLICY_KEY_TABLE[change.key]?.ceiling !== true) return { ...run, quiets: [], quiets_total: 0 };
    const ask = quietAsk(state, change);
    const m =
      ask === null
        ? undefined
        : board.measured?.find((x) => x.change_sha256 === ask.change_sha256 && x.before_sha256 === ask.before_sha256);
    return m === undefined ? null : { ...run, quiets: [...m.quiets], quiets_total: m.quiets_total };
  };
}

/** Writes an ask for the next run to measure a quieting allowlist or asset change; false when it could not. */
export function askMeasure(
  state: Pick<StateStore, "putMeasureRequest">,
  instanceId: string,
  nowMs: () => number,
): NonNullable<AuthorityConsoleDeps["measureLater"]> {
  return async (change, actor) => {
    if (actor === null || !MEASURE_ACTOR.test(actor)) return false;
    const now = nowMs();
    try {
      await state.putMeasureRequest(ulid(now), {
        v: 1,
        kind: "measure",
        instance_id: instanceId,
        created: new Date(now).toISOString(),
        actor,
        change: change as unknown as MeasureRequest["change"],
      });
      return true;
    } catch {
      return false;
    }
  };
}
const MEASURE_ACTOR = /^[A-Za-z0-9._:@+-]{1,128}$/;

// The launcher sets these on the console from the stack it installed (OwnerEmail, the release it adopted and the keeper
// parameters genesis signs).
const GENESIS_ENV = [
  "WARDEN_RELEASE_VERSION",
  "WARDEN_RELEASE_SHA256",
  "WARDEN_KERNEL_SHA256",
  "WARDEN_RELEASE_SEQ",
  "WARDEN_INSTALL_PARAMS",
] as const;
const FOUNDER_ENV = "WARDEN_FOUNDER_EMAIL";
const EMAIL = /^[^\s@<>"]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$/;
const VERSION = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]{1,32})?$/;
const GAP = /^[A-Z][A-Z0-9_]{1,63}$/;

function genesisEnvError(path: string, message: string): ConfigInvalidError {
  return new ConfigInvalidError("CONFIG_INVALID", "env", [{ path, message }]);
}

function readParams(text: string): readonly InstallParam[] {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw genesisEnvError("WARDEN_INSTALL_PARAMS", "expected a JSON array of install parameters");
  }
  if (!Array.isArray(raw) || raw.length > MAX_PARAMS) {
    throw genesisEnvError("WARDEN_INSTALL_PARAMS", `expected a JSON array of at most ${MAX_PARAMS} parameters`);
  }
  return Object.freeze(
    raw.map((p: unknown) => {
      const o = p as Record<string, unknown> | null;
      const keys = o !== null && typeof o === "object" ? Object.keys(o).sort().join(",") : "";
      if (
        keys !== "name,shown,stack,value_sha256" ||
        typeof o?.stack !== "string" ||
        typeof o.name !== "string" ||
        typeof o.shown !== "string" ||
        typeof o.value_sha256 !== "string" ||
        !SHA256_HEX.test(o.value_sha256)
      ) {
        throw genesisEnvError("WARDEN_INSTALL_PARAMS", "each parameter is {stack, name, value_sha256, shown}");
      }
      return Object.freeze({ stack: o.stack, name: o.name, value_sha256: o.value_sha256, shown: o.shown });
    }),
  );
}

/** Who may found this install, and the facts its browser genesis signs, from what the launcher set on the console. */
export function consoleGenesisFrom(
  env: NodeJS.ProcessEnv,
  loaded: LoadedConfig,
  account: string,
): { readonly founderEmail?: string; readonly genesis?: ConsoleGenesis } {
  const email = env[FOUNDER_ENV];
  const set = GENESIS_ENV.filter((k) => env[k] !== undefined && env[k] !== "");
  if (email === undefined || email === "") {
    if (set.length > 0)
      throw genesisEnvError(FOUNDER_ENV, "the install facts for the first signature need the founder's email");
    return {};
  }
  if (!EMAIL.test(email)) throw genesisEnvError(FOUNDER_ENV, "expected an email address");
  // the chart's placeholder facts are never founded over (model/genesis-placeholders.ts).
  if (PLACEHOLDER_EMAIL.test(email))
    throw genesisEnvError(FOUNDER_ENV, "the chart's placeholder address, not a render's");
  const founderEmail = email.toLowerCase();
  if (set.length === 0) return { founderEmail };
  if (set.length !== GENESIS_ENV.length) {
    throw genesisEnvError(
      GENESIS_ENV.find((k) => !set.includes(k)) ?? "",
      "the install facts for the first signature go together",
    );
  }
  const version = env.WARDEN_RELEASE_VERSION ?? "";
  const release_sha256 = env.WARDEN_RELEASE_SHA256 ?? "";
  const kernel_sha256 = env.WARDEN_KERNEL_SHA256 ?? "";
  const seqText = env.WARDEN_RELEASE_SEQ ?? "";
  if (!VERSION.test(version)) throw genesisEnvError("WARDEN_RELEASE_VERSION", "expected a release version");
  if (!SHA256_HEX.test(release_sha256)) throw genesisEnvError("WARDEN_RELEASE_SHA256", "expected 64 hex");
  if (!SHA256_HEX.test(kernel_sha256)) throw genesisEnvError("WARDEN_KERNEL_SHA256", "expected 64 hex");
  if (!/^[1-9][0-9]{0,8}$/.test(seqText)) throw genesisEnvError("WARDEN_RELEASE_SEQ", "expected a positive count");
  if (PLACEHOLDER_VERSION.test(version)) throw genesisEnvError("WARDEN_RELEASE_VERSION", "the chart's placeholder");
  if (PLACEHOLDER_SHA256.test(release_sha256))
    throw genesisEnvError("WARDEN_RELEASE_SHA256", "the chart's placeholder");
  if (PLACEHOLDER_SHA256.test(kernel_sha256)) throw genesisEnvError("WARDEN_KERNEL_SHA256", "the chart's placeholder");
  const gaps = (env.WARDEN_ACCEPTED_GAPS ?? "").split(",").filter((g) => g !== "");
  if (gaps.length > MAX_GAPS || new Set(gaps).size !== gaps.length || !gaps.every((g) => GAP.test(g))) {
    throw genesisEnvError("WARDEN_ACCEPTED_GAPS", "expected a comma-separated list of gap ids");
  }
  const generation = loaded.config.authority.generation;
  const resident = loaded.config.kubernetes.clusters.find((c) => c.mode === "resident" && c.account === account);
  const hub =
    loaded.hosting === "ecs"
      ? {
          account_id: account,
          home_region: resolveHomeRegion(env),
          cluster_arn: null,
          install_id: loaded.config.instance_id,
        }
      : resident !== undefined
        ? {
            account_id: account,
            home_region: resident.region,
            cluster_arn: `arn:aws:eks:${resident.region}:${account}:cluster/${resident.name}`,
            install_id: loaded.config.instance_id,
          }
        : undefined;
  return {
    founderEmail,
    genesis: Object.freeze({
      founderEmail,
      hubAccountId: account,
      ...(hub === undefined ? {} : { hub: Object.freeze(hub) }),
      authorityBucket: authorityBucket(account, loaded.config.instance_id, generation),
      generation,
      // The founding release is the one this console runs: its kernel's declared fold rules are signed at genesis.
      release: Object.freeze({
        version,
        release_sha256,
        kernel_sha256,
        seq: Number(seqText),
        fold_rules: OWN_FOLD_RULES,
      }),
      params: readParams(env.WARDEN_INSTALL_PARAMS ?? ""),
      acceptedGaps: Object.freeze(gaps),
    }),
  };
}

/**
 * AWS time for Health: one STS answer's Date header, read through the console's own request handler, within the boot
 * probe's deadline.
 */
export async function consoleAwsTime(
  region: Region,
  handler: RoutingHttpHandler,
  probe: AwsTimeProbe = stsTimeProbe(region, handler),
): Promise<TrustedTime | null> {
  const trusted = new TrustedClock();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), RUN_TIME_PROBE_MS);
  try {
    await probe(trusted, controller.signal);
  } catch {
    // No answer is no AWS time.
  } finally {
    clearTimeout(timer);
  }
  const reading = trusted.reading();
  return reading.aws_ms === null ? null : reading;
}

/** What a test or a local console hands prepareConsole in place of the AWS it would reach. */
export interface ConsoleOverrides {
  readonly invoke?: NotaryInvoke;
  readonly checks?: ChecksCall;
  /** "Check now" on the advisory fetch function, in place of the Lambda invoke (a suite has no AWS). */
  readonly checkAdvisories?: () => Promise<boolean>;
  /** AWS time for Health, in place of the STS answer the console reads (a suite has no AWS to ask). */
  readonly awsTime?: () => Promise<TrustedTime | null>;
  /** The root release trust is verified from, in place of the image's own (a suite's test root). */
  readonly releaseRoot?: { readonly builtInRoot: Uint8Array; readonly allowTestRoots: boolean };
}

/**
 * This install's authority as the console role reads it: the authority bucket and the hub role's commitment tags
 * through the reader the CLI uses (cli/authority.ts readLedger), the people key from Secrets Manager, and the notary's
 * live alias.
 */
export function awsAuthoritySource(
  ctx: CommandContext,
  loaded: LoadedConfig,
  region: string,
  env: NodeJS.ProcessEnv,
  over: ConsoleOverrides = {},
  watchStore?: StateStore,
): ConsoleAuthoritySource {
  const m = STATE_BUCKET_PATTERN.exec(loaded.config.state.bucket);
  if (m?.[1] === undefined || m[2] === undefined) {
    throw new ConfigInvalidError("CONFIG_INVALID", "console", [
      { path: "state.bucket", message: "expected wardensec-state-<12 digits>-<install id>" },
    ]);
  }
  const account = m[1];
  const installId = m[2];
  const peopleSecret = `wardensec/${m[2]}/people-key`;
  const founding = consoleGenesisFrom(env, loaded, account);
  const s3 = s3ClientOf({ region, requestHandler: createRequestHandler(env) });
  const iam = new IAMClient({ region, requestHandler: createRequestHandler(env) });
  const sm = new SecretsManagerClient({ region, requestHandler: createRequestHandler(env) });
  // the release this console runs and the release bucket, from what the chart set on it; objects read from the bucket
  // never change, so one cache serves every read for the life of the pod.
  const runLedger = {
    logs: new CloudWatchLogsClient({ region, requestHandler: createRequestHandler(env) }),
    group: loaded.config.ledger.log_group,
  };
  // The chart names no release bucket: it is this install's own, as gateJournalSource names it.
  const running = releaseFromEnv({ WARDEN_RELEASE_BUCKET: `wardensec-release-${account}-${m[2]}`, ...env });
  const releaseBucket = running.bucket;
  const settingScope = (adopted: string) => ({
    account,
    region,
    installId,
    upgraded: running.release?.release_sha256 === adopted,
  });
  const access: LedgerAccess = {
    account,
    sources: (bucket: string, signal: AbortSignal) => sdkSources(s3, iam, bucket, signal, runLedger),
    ...(running.release === undefined ? {} : { release: running.release }),
    ...(releaseBucket === null
      ? {}
      : { releaseObjects: (signal: AbortSignal) => sdkReleaseObjects(s3, releaseBucket, account, signal) }),
    releaseCache: new Map(),
    ...(watchStore ? { watchStore } : {}),
    close: () => undefined,
  };
  return {
    read: async () => {
      const r = await readLedger(
        { ...ctx, config: loaded },
        { open: () => Promise.resolve(access), deadlineMs: CONSOLE_READ_DEADLINE_MS },
      );
      return r;
    },
    peopleKey: async () => {
      const out = await sm.send(new GetSecretValueCommand({ SecretId: peopleSecret }));
      const text = out.SecretString ?? "";
      if (!SHA256_HEX.test(text)) throw new RangeError("the people key is not 64 hex characters");
      return new Uint8Array(Buffer.from(text, "hex"));
    },
    // A fresh invoker per signature: it takes the pod's credentials as they are now, and Pod Identity's expire.
    invoke: over.invoke ?? (async (payload) => (await notaryInvoker(env, ctx.log))(payload)),
    ...founding,
    ...(founding.genesis === undefined
      ? {}
      : {
          genesis: {
            ...founding.genesis,
            pairing: consolePairing(s3, loaded.config.state.bucket, founding.genesis.authorityBucket, account, m[2]),
          },
        }),
    ...(releaseBucket === null
      ? {}
      : {
          genesisLicense: (commitment: string) =>
            SHA256_HEX.test(commitment)
              ? sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS)).get(
                  setupLicenseKey(commitment),
                )
              : Promise.resolve(null),
        }),
    releaseTrust: releaseTrustReader({
      objects:
        releaseBucket === null
          ? null
          : () => sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS)),
      builtInRoot: over.releaseRoot?.builtInRoot ?? builtInRootBytes(),
      allowTestRoots: over.releaseRoot?.allowTestRoots === true,
    }),
    // a release's params.json, by the hashes the ledger and release.txt give, for Install › Parameters.
    paramsManifest: paramsManifestReader({
      objects:
        releaseBucket === null
          ? null
          : () => sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS)),
    }),
    async reviewMemberDeployment(state, change) {
      const hash = state.trust.adopted?.release_sha256;
      const root = over.releaseRoot?.builtInRoot ?? builtInRootBytes();
      if (!hash || root === null || releaseBucket === null)
        throw new Error("The adopted release could not be read. The release record request failed. Check Version.");
      const verify = await verifyStocked(
        sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS)),
        hash,
        root,
        over.releaseRoot?.allowTestRoots === true,
      );
      if (!verify.ok) throw new Error("The adopted release could not be verified");
      if (verify.release.manifest.files["wardensec-applier.zip"] === undefined) return null;
      const credentials = await awsCredentials(env, ctx.log);
      const cfn = cloudFormationClient({
        region,
        credentials: () => credentials,
        deadlineMs: CONSOLE_READ_DEADLINE_MS,
      });
      const Bucket = loaded.config.state.bucket;
      return prepareMemberScopeReview(
        cfn,
        { account, region, installId },
        verify.release,
        state,
        change,
        async (review) => {
          const Key = memberReviewKey(installId, review.commitment);
          const Body = Buffer.from(canon(review.intents));
          try {
            await s3.send(new PutObjectCommand({ Bucket, Key, Body, IfNoneMatch: "*", ExpectedBucketOwner: account }), {
              abortSignal: AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS),
            });
          } catch (error) {
            if (!(error instanceof Error) || error.name !== "PreconditionFailed") throw error;
            const existing = await s3.send(new GetObjectCommand({ Bucket, Key, ExpectedBucketOwner: account }), {
              abortSignal: AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS),
            });
            if (!existing.Body || !Body.equals(await existing.Body.transformToByteArray())) throw error;
          }
        },
      );
    },
    async reviewDefendStandDown(state) {
      const digest = state.trust.adopted?.release_sha256;
      const root = over.releaseRoot?.builtInRoot ?? builtInRootBytes();
      if (!digest || root === null || releaseBucket === null) return null;
      const source = sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS));
      const verified = await verifyStocked(source, digest, root, over.releaseRoot?.allowTestRoots === true);
      if (!verified.ok) return null;
      if (verified.release.manifest.files["wardensec-applier.zip"] === undefined) return "legacy";
      const templates = new Map<string, Uint8Array>();
      for (const name of ["wardensec-cluster.yaml", "wardensec-member-defend.yaml"]) {
        const file = verified.release.text.files.find((row) => row.name === name);
        const bytes = file === undefined ? null : await source.get(`sha256/${file.sha256}`);
        if (bytes === null) return null;
        templates.set(name, bytes);
      }
      const credentials = await awsCredentials(env, ctx.log);
      const cfn = cloudFormationClient({ region, credentials: () => credentials, deadlineMs: 4000 });
      return reviewDefendStandDown(cfn, settingScope(digest), verified.release, templates);
    },
    async reviewChannelDeployment(state, fields, openings, previous, sealer) {
      const digest = state.trust.adopted?.release_sha256;
      const root = over.releaseRoot?.builtInRoot ?? builtInRootBytes();
      if (!digest || root === null || releaseBucket === null) return null;
      const source = sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS));
      const verified = await verifyStocked(source, digest, root, over.releaseRoot?.allowTestRoots === true);
      if (!verified.ok) return null;
      if (verified.release.manifest.files["wardensec-applier.zip"] === undefined) return "legacy";
      const file = verified.release.text.files.find(({ name }) => name === "wardensec-hub.yaml");
      const template = file === undefined ? null : await source.get(`sha256/${file.sha256}`);
      if (template === null) return null;
      const credentials = await awsCredentials(env, ctx.log);
      const cfn = cloudFormationClient({ region, credentials: () => credentials, deadlineMs: 4000 });
      return reviewChannelDeployment(
        cfn,
        { account, region, installId },
        state,
        verified.release,
        template,
        fields,
        openings,
        previous,
        sealer,
        source.get,
      );
    },
    async reviewStackPolicy(state, effect) {
      const hash = state.trust.adopted?.release_sha256;
      const root = over.releaseRoot?.builtInRoot ?? builtInRootBytes();
      if (!hash || root === null || releaseBucket === null) return null;
      const source = sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS));
      const verified = await verifyStocked(source, hash, root, over.releaseRoot?.allowTestRoots === true);
      if (!verified.ok) return null;
      if (verified.release.manifest.files["wardensec-applier.zip"] === undefined) return "legacy";
      const file = verified.release.text.files.find(({ name }) => name === "wardensec-hub.yaml");
      const template = file === undefined ? null : await source.get(`sha256/${file.sha256}`);
      if (template === null) return null;
      const credentials = await awsCredentials(env, ctx.log);
      const cfn = cloudFormationClient({ region, credentials: () => credentials, deadlineMs: 4000 });
      const scope = settingScope(hash);
      if (effect.key === "sensors.flowlogs") return reviewFlowLogPolicy(cfn, scope, verified.release, template, effect);
      if (effect.key !== "scope.regions") return null;
      const facts = await readStackObservation(gateJournalSource(s3, account, installId), Date.now());
      if (facts?.enabled_regions === undefined) return null;
      const worldwide = verified.release.text.files.find(({ name }) => name === "wardensec-hub-global.yaml");
      const global = worldwide === undefined ? null : await source.get(`sha256/${worldwide.sha256}`);
      return reviewRegionPolicy(
        cfn,
        scope,
        verified.release,
        template,
        effect,
        facts.enabled_regions,
        global === null || facts.hub_global === undefined
          ? undefined
          : {
              stack: facts.hub_global,
              template: global,
            },
      );
    },
    async reviewDeploymentSetting(setting, state) {
      const root = over.releaseRoot?.builtInRoot ?? builtInRootBytes();
      if (root === null || releaseBucket === null) return null;
      const source = sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS));
      const verified = await verifyStocked(
        source,
        setting.release_sha256,
        root,
        over.releaseRoot?.allowTestRoots === true,
      );
      if (!verified.ok) return null;
      if (verified.release.manifest.files["wardensec-applier.zip"] === undefined) return "legacy";
      const credentials = await awsCredentials(env, ctx.log);
      const cfn = cloudFormationClient({ region, credentials: () => credentials, deadlineMs: 4000 });
      const stack = setting.changes[0]?.stack;
      if (stack !== "hub" && stack !== "edge" && stack !== "gate") return null;
      const file = verified.release.text.files.find(({ name }) => name === `wardensec-${stack}.yaml`);
      const template = file === undefined ? null : await source.get(`sha256/${file.sha256}`);
      if (template === null) return null;
      const scope = settingScope(setting.release_sha256);
      const intent = await reviewStackSetting(cfn, scope, verified.release, setting, template);
      if (intent === null || stack !== "hub" || !setting.changes.some(({ name }) => name === "ReconEnabled"))
        return intent;
      if (globalReconTarget(state.policy["scope.regions"], region, true) === "") return intent;
      const facts = await readStackObservation(gateJournalSource(s3, account, installId), Date.now());
      const regionFile = verified.release.text.files.find(({ name }) => name === "wardensec-hub-global.yaml");
      const regional = regionFile === undefined ? null : await source.get(`sha256/${regionFile.sha256}`);
      if (facts?.hub_global === undefined || regional === null) return null;
      const pair = planGlobalRecon(
        scope,
        verified.release,
        regional,
        facts.hub_global,
        intent.parameters.ReconEnabled === "yes" ? region : "",
      );
      return pair === null ? null : [intent, pair];
    },
    async reviewReleaseDeployment(releaseSha256) {
      const root = over.releaseRoot?.builtInRoot ?? builtInRootBytes();
      if (root === null || releaseBucket === null) return null;
      const source = sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS));
      const verified = await verifyStocked(source, releaseSha256, root, over.releaseRoot?.allowTestRoots === true);
      if (!verified.ok) return null;
      if (verified.release.manifest.files["wardensec-applier.zip"] === undefined) return "legacy";
      const review = await loadDeploymentReview(
        {
          get: source.get,
          async list(prefix) {
            return ((await source.list?.(prefix)) ?? []).map(({ key }) => key);
          },
        },
        releaseSha256,
      );
      return review?.intents.every((row) => row.account === account && row.install_id === installId) ? review : null;
    },
    stocked: stockedReader({
      objects:
        releaseBucket === null
          ? null
          : () => sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS)),
      builtInRoot: over.releaseRoot?.builtInRoot ?? builtInRootBytes(),
      allowTestRoots: over.releaseRoot?.allowTestRoots === true,
      ...(running.release === undefined ? {} : { running: running.release }),
      nowMs: () => Date.now(),
      ttlMs: STOCKED_TTL_MS,
    }),
    // the adopted release's vendor packs, verified the same way, for Rules and Rules › Updates.
    vendorPacks: vendorPacksReader({
      objects:
        releaseBucket === null
          ? null
          : () => sdkReleaseObjects(s3, releaseBucket, account, AbortSignal.timeout(CONSOLE_READ_DEADLINE_MS)),
      builtInRoot: over.releaseRoot?.builtInRoot ?? builtInRootBytes(),
      allowTestRoots: over.releaseRoot?.allowTestRoots === true,
    }),
  };
}

const STOCKED_TTL_MS = 5 * 60_000;
/** How old a Region's forwarding receipt may be on the pages. */
const REGIONAL_AUDIT_TTL_MS = 30_000;

/** The most a journal object may be: the gate writes codes and hashes, a few kilobytes. */
const MAX_JOURNAL_BYTES = 1024 * 1024;

/**
 * The install gate's reconcile journal as the console role reads it: the release bucket's gate/reconcile/ prefix, a
 * listing of the newest keys and one object at a time, nothing else of the bucket.
 */
export function gateJournalSource(s3: S3Client, account: string, installId: string): JournalSource {
  const bucket = `wardensec-release-${account}-${installId}`;
  return {
    async list(prefix, max) {
      const out = await s3.send(
        new ListObjectsV2Command({ Bucket: bucket, ExpectedBucketOwner: account, Prefix: prefix, MaxKeys: max }),
      );
      return (out.Contents ?? []).flatMap((o) => (o.Key === undefined ? [] : [o.Key]));
    },
    async get(key) {
      try {
        // Include one extra byte so a partial object cannot be mistaken for a complete journal.
        const out = await s3.send(
          new GetObjectCommand({
            Bucket: bucket,
            ExpectedBucketOwner: account,
            Key: key,
            Range: `bytes=0-${MAX_JOURNAL_BYTES}`,
          }),
        );
        if (out.Body === undefined) return null;
        if (!(out.Body instanceof Readable)) throw new Error("The journal response has no readable stream.");
        const length = out.ContentLength;
        return await readBounded(out.Body, MAX_JOURNAL_BYTES, length === undefined ? undefined : String(length));
      } catch (e) {
        if (awsErrorName(e) === "NoSuchKey") return null;
        throw e;
      }
    },
  };
}

function retainedApproval(text: string) {
  try {
    return readRetainedApproval(JSON.parse(text)?.defend_deployment);
  } catch {
    return null;
  }
}

export interface PreparedConsole {
  deps: ConsoleDeps;
  host: string;
  port: number;
}

// Everything `warden console` checks and builds before it listens.
export async function prepareConsole(
  ctx: CommandContext,
  fetchFn?: IdentityFetch,
  over: ConsoleOverrides = {},
): Promise<PreparedConsole> {
  const loaded = ctx.config;
  if (loaded === undefined) {
    throw new ConfigInvalidError("CONFIG_INVALID", "console", [{ path: "", message: "config not loaded" }]);
  }
  const c = loaded.config.console;
  if (!c.enabled || c.hostname === undefined || c.hostname === null) {
    throw new ConfigInvalidError("CONFIG_INVALID", "console", [
      { path: "console", message: "the console serves only with console.enabled and console.hostname set" },
    ]);
  }
  const env = ctx.env ?? process.env;
  const listen = /^([0-9.]+):([0-9]{2,5})$/.exec(env.WARDEN_CONSOLE_LISTEN ?? DEFAULT_LISTEN);
  if (listen === null || listen[1] === undefined || listen[2] === undefined) {
    throw new ConfigInvalidError("CONFIG_INVALID", "env", [
      { path: "WARDEN_CONSOLE_LISTEN", message: "expected <ipv4>:<port>" },
    ]);
  }
  const region = resolveHomeRegion(env);
  // No provider, incomplete provider keys, or a load balancer outside this region: refused before anything is built.
  const identity = verifierFor(c, region, fetchFn ?? proxiedFetch(albKeyProxyEnv(env, loaded.config.state.bucket)));
  const clock = () => new Date();
  const state = new ConsoleStateStore(
    {
      s3: s3ClientOf({ region, requestHandler: createRequestHandler(env) }),
      bucket: loaded.config.state.bucket,
      instance_id: loaded.config.instance_id,
      log: ctx.log,
    },
    ctx.log,
  );
  const operators = loaded.operators ?? NO_OPERATORS;
  const source = awsAuthoritySource(ctx, loaded, region, env, over, state);
  const { signer } = await loadIntentKey(state, clock(), ctx.log);
  const { authority, people, license } = wireAuthority(source, () => clock().getTime(), ctx.log);
  const store = new ConsoleStore(state, loaded, clock, 60_000, identity.albKeys ?? null);
  authority.quietBasis = newestRunBasis(store);
  authority.measureLater = askMeasure(state, loaded.config.instance_id, () => clock().getTime());
  // Health, its lower blocks and the Contain panel, read from the state bucket through one short cache.
  const bucketParts = STATE_BUCKET_PATTERN.exec(loaded.config.state.bucket);
  const journal =
    bucketParts?.[1] === undefined || bucketParts[2] === undefined
      ? null
      : gateJournalSource(
          s3ClientOf({ region, requestHandler: createRequestHandler(env) }),
          bucketParts[1],
          bucketParts[2],
        );
  const readDeployment = () => (journal === null ? Promise.resolve(null) : readDefendDeployment(journal));
  const timeHandler = createRequestHandler(env);
  const readers = consoleReaders({
    state,
    defendOn: async () => defendOnOf(await deps.observedDefend?.().catch(() => null)),
    defendChosen: async () => {
      const read = await deps.observedDefend?.();
      if (read == null) throw new Error("Defend deployment not read. The stack check failed. Reload Defend.");
      return read.kind === "requested";
    },
    dashboard: () => store.dashboard(),
    nowMs: () => clock().getTime(),
    // the cadence the console's own fold signs, whether it binds a Witness, its policy changes by window, and AWS time
    // from an STS answer (the node's clock decides nothing).
    intervals: async () => {
      const st = await authority.fold();
      const now = clock().getTime();
      return {
        full: scheduleOf(st, now).interval_seconds,
        log: scheduleOf(st, now, { profile: "log" }).interval_seconds,
      };
    },
    witnessBound: async () => {
      const st = await authority.fold();
      return st.status !== "folded" || st.degraded !== null || st.witness !== null;
    },
    signedChanges: async (fromMs) => signedChangesSince(await authority.fold(), fromMs),
    // The licence and the first signature as the rail reads them: a fold that is not clean answers neither.
    ownFold: async () => {
      const st = await authority.fold();
      if (st.status !== "folded" || st.degraded !== null) return null;
      const lic = await license();
      return {
        genesis: st.install !== null,
        license: { state: lic.status.state, days_left: daysLeft(lic.status, lic.now) },
      };
    },
    awsTime: over.awsTime ?? (() => consoleAwsTime(region, timeHandler)),
  });

  const observation = bucketParts?.[1] === undefined ? {} : installObservation(region, bucketParts[1], env, clock);
  const deps: ConsoleDeps = {
    ...observation,
    homeRegion: region,
    config: loaded,
    ecsTask: env.WARDEN_RUNTIME === "ecs" || env.ECS_CONTAINER_METADATA_URI_V4 !== undefined,
    operators,
    store,
    identity,
    intents: signer,
    log: ctx.log,
    clock,
    newDecisionId: () => `D-${ulid(Date.now())}`,
    newEnrolmentId: () => `E-${ulid(Date.now())}`,
    // On ECS the console reads its own EventBridge Scheduler scan schedule (wardensec-ecs/wardensec-scanner).
    ...(isEcsHosting(loaded)
      ? {
          ecsSchedule: shortCache(
            async () => {
              const creds = await awsCredentials(env, ctx.log);
              const sched = schedulerClient({ region, credentials: () => creds });
              try {
                const got = await sched.getSchedule("wardensec-scanner", "wardensec-ecs");
                return { schedule: got.scheduleExpression, suspend: got.state !== "ENABLED" };
              } catch (e) {
                if (e instanceof Error && "code" in e && e.code === "ResourceNotFoundException") return null;
                throw e;
              }
            },
            () => clock().getTime(),
          ),
        }
      : {
          kube: new InClusterKubeReads(),
          installDaemonSets: shortCache(
            async () => (await storedLivePosture(state, state.scope, clock().getTime()))?.daemon_sets ?? null,
            () => clock().getTime(),
          ),
        }),
    // who may come in, and every authority page, read this install's ledger through one short-lived fold.
    authority,
    people,
    // Settings › Licence, the pill and the /defend strip, judged as every CLI entry's boot line judges it.
    license,
    health: readers.health,
    estateChange: readers.estateChange,
    healthDetail: readers.healthDetail,
    defend: readers.defend,
    containTimelines: readers.containTimelines,
    // the event lane's last hour and the assurance panel the run wrote, read from the state bucket.
    laneHealth: readers.laneHealth,
    laneReceipts: readers.laneReceipts,
    laneLastCycle: readers.laneLastCycle,
    caseNotices: readers.caseNotices,
    alertPublishes: () => alertPublicationReport(state, clock().getTime()),
    firstScanRead: async (scanId) => {
      const board = await store.dashboard();
      const generation = loaded.config.authority.generation;
      if (
        board?.run.run_id !== scanId ||
        board.run.state !== "COMPLETE" ||
        !(await acceptedFullBoard({ deps }, board, generation, true))
      )
        return null;
      const proposals = await getDashboardProposals(state, board, generation);
      return proposals === null ? null : { scanId, completedFull: true, proposals };
    },
    assurance: readers.assurance,
    // the runbooks the image build embedded beside the compiled code (tools/build-runbooks.ts writes
    // dist/runbooks.json); read from /app like everything else the console reads from disk.
    runbooks: runbooksFromFile(new URL("../runbooks.json", import.meta.url)),
    // the checks function's live alias (granted the console role exactly this invoke), on a keeper's ask.
    checks: over.checks ?? checksCaller(env, ctx.log),
    // the rule wizard's pickers, the preview files the preview job writes, and the ask for a preview, which is a
    // request under console/runs/ and nothing else.
    rules: ruleWizardReads({
      store: state,
      instanceId: loaded.config.instance_id,
      clock,
      guards: previewGuards(state, () => clock().getTime()),
      read_calls_on: () => currentReadCalls(state, loaded.config, clock().getTime()),
    }),
  };
  // Rules › Updates and the Rules page's packs, from the adopted release as stocked and verified.
  const packsOf = source.vendorPacks;
  if (packsOf !== undefined) {
    const packs = packReaders({
      fold: () => authority.fold(),
      packs: packsOf,
      bodies: (sha) => authority.packBodies?.(sha) ?? null,
      nowMs: () => clock().getTime(),
    });
    deps.rulePacks = packs.rulePacks;
    deps.rulePackUpdates = packs.rulePackUpdates;
  }
  // the newest install inventory the full sweep stored, the object the Footprint page and the CLI both read.
  deps.footprint = newestInventory(state, true);
  deps.hubParameterStack = hubParameterReader(
    {
      async describeStacks(name, token) {
        const credentials = await awsCredentials(env, ctx.log);
        return cloudFormationClient({ region, credentials: () => credentials, deadlineMs: 4000 }).describeStacks(
          name,
          token,
        );
      },
    },
    loaded.config.instance_id,
  );
  // the Uninstall section's progress (the newest uninstall/<id>/progress.json the run wrote) and Defend's live items,
  // from the Defend ledger in the same bucket, verified as a chain: a ledger that does not verify is "not read".
  const ledgerS3 = s3ClientOf({ region, requestHandler: createRequestHandler(env) });
  deps.uninstall = {
    async independentTargets(folded, now) {
      const facts = folded.install;
      const release = folded.trust.adopted?.release_sha256;
      if (!facts || release === undefined || facts.instance_id !== loaded.config.instance_id) return null;
      const scope = {
        install: facts.instance_id,
        account: facts.hub_account_id,
        region,
        partition: "aws",
      };
      if (loaded.config.state.bucket !== `wardensec-state-${scope.account}-${scope.install}`) return null;
      const bytes = await state.getBytes(retirePreviewKey(scope.install), RETIRE_PREVIEW_MAX_BYTES);
      return bytes === null ? null : readRetirePreview(bytes, scope, release, now);
    },
    progress: newestProgress(state),
    defendLive: () =>
      defendHeldCount(
        new DefendStore({
          s3: readOnlyDefendS3(ledgerS3),
          bucket: loaded.config.state.bucket,
          instance: loaded.config.instance_id,
        }),
      ),
  };
  // the live cases the scanner's runs write (live/snapshot.json), read through the strict seam at every page, and the
  // chat over them: responder code-only, so the console role needs no model grant.
  deps.live = liveSourceOf(state);
  deps.chat = codeOnlyChat();
  deps.recordsChat = recordsChat(deps);
  // the Vulnerabilities page and Install › Version from the newest run's persisted view, Settings › Advisory knowledge
  // from the fetch function's status object, and Check now through its live alias.
  // Both read through one state reader: a failed read is logged once at warn, and a scan that matched nothing carries
  // when the next full scan starts.
  const vulnRead = vulnReaders(
    state,
    () => loaded.policy.intel.advisories.fetch,
    () => clock().getTime(),
    ctx.log,
    () => nextFullScanAt({ deps, now: clock() }),
    () => authority.fold(),
  );
  deps.vulns = vulnRead.vulns;
  deps.vulnsState = vulnRead.vulnsState;
  deps.vulnDetail = vulnDetailReader(
    state,
    () => clock().getTime(),
    () => authority.fold(),
  );
  deps.selfVulns = selfVulnsReader(state);
  deps.checkAdvisories = over.checkAdvisories ?? advisoriesCaller(env, ctx.log);
  const advisories = advisoriesBucketOf(loaded.config.state.bucket);
  const owner = STATE_BUCKET_PATTERN.exec(loaded.config.state.bucket)?.[1];
  if (advisories !== null && owner !== undefined) {
    deps.advisoryStatus = advisoryStatusReader(
      s3ClientOf({ region, requestHandler: createRequestHandler(env) }),
      advisories,
      owner,
      state,
    );
  }
  // Gate observations are hints. Release and Defend delivery require the applier's protected evidence.
  let releaseEvidence:
    | ((approval: string) => Promise<import("./deployment-evidence.js").ConsoleDeploymentEvidence>)
    | undefined;
  if (bucketParts?.[1] !== undefined && bucketParts[2] !== undefined) {
    const account = bucketParts[1];
    const journalBucket = `wardensec-apply-${account}-${region}-${bucketParts[2]}`;
    const objects = s3ClientOf({ region, requestHandler: createRequestHandler(env) });
    const getProof = (key: string) => readOptionalObject(objects, journalBucket, account, key, 32 * 1024);
    authority.retainedDefendDraft = async (state) => {
      const anchor = retainedPlanAnchor(state);
      const release = state.trust.adopted?.release_sha256;
      if (
        !anchor ||
        !release ||
        !journal ||
        state.decisions.some(
          (row) => row.kind === "defend.enable" && (row.status === "locked" || row.status === "pending"),
        )
      )
        return null;
      const now = clock().getTime();
      for (const at of [now, now - 3600000]) {
        const key = retainedPlanKey(anchor, release, at);
        if (!(await journal.list(key, 1)).includes(key)) continue;
        const bytes = await journal.get(key);
        if (bytes) {
          const text = Buffer.from(bytes).toString("utf8");
          const stage = retainedApproval(text);
          if (
            stage?.retained_stack_id?.startsWith(
              `arn:aws:cloudformation:${region}:${bucketParts?.[1]}:stack/wardensec-defend/`,
            ) &&
            stage.release_sha256 === release &&
            stage.expires_ms > clock().getTime()
          ) {
            const previous = state.defend.on?.by;
            if (previous) {
              const body = await authority.body?.(previous);
              const prior = body ? retainedApproval(body) : null;
              if (prior?.stage !== "activate" || prior.expires_ms > clock().getTime()) return null;
              const proof = await getProof(unsentKey(previous));
              if (!proof?.equals(unsentBytes(previous, prior.deployment_intents_sha256, prior.preparation_sha256)))
                return null;
            }
            return text;
          }
        }
      }
      return null;
    };
    const verify = async (approval: string, staged: boolean) => {
      if (!authority.body) return "unverified" as const;
      const credentials = await awsCredentials(env, ctx.log);
      const cfn = cloudFormationClient({ region, credentials: () => credentials, deadlineMs: 4000 });
      return consoleDeploymentEvidence(approval, { account, region }, getProof, cfn, staged, {
        body: authority.body,
        now: clock().getTime(),
      });
    };
    deps.deploymentEvidence = (approval, staged = true) => verify(approval, staged);
    releaseEvidence = (approval) => verify(approval, false);
  }
  deps.defendDeployment = readDeployment;
  deps.observedDefend = async () =>
    observedDefend(
      await authority.fold(),
      await readDeployment(),
      (release) => readDefendHeartbeat(state, release),
      clock().getTime(),
      deps.deploymentEvidence,
    );
  if (journal !== null) {
    deps.installStackObservation = shortCache(
      () => readStackObservation(journal, clock().getTime()),
      () => clock().getTime(),
    );
    // Two readers ask on every live poll, and each read is a listing and one object per Region.
    deps.regionalAudit = shortCache(
      () => readRegionalAuditReceipts(journal),
      () => clock().getTime(),
      REGIONAL_AUDIT_TTL_MS,
    );
    deps.gateJournal = async () => {
      const rows = await readJournalEntries(journal);
      if (rows === null) return null;
      const folded = await authority.fold();
      const allowed = new Set(
        folded.status === "folded" && folded.degraded === null
          ? folded.decisions.filter(({ status }) => status === "applied").map(({ body_sha256 }) => body_sha256)
          : [],
      );
      const checked = [];
      for (const row of rows) {
        if (
          row.outcome !== "applied" ||
          (allowed.has(row.record_sha256) &&
            (await releaseEvidence?.(row.record_sha256).catch(() => "unverified")) === "settled")
        )
          checked.push(row);
      }
      return checked;
    };
    deps.gateDrift = () => readJournalDrift(journal);
    deps.gateSteps = () => readJournalSteps(journal);
    const currentAdoption = async () => {
      const folded = await authority.fold();
      return {
        organizationScoped: hubWatchOrganization(folded.genesis?.params ?? []),
        current:
          folded.status === "folded" && folded.degraded === null ? (effectiveAdoptions(folded).at(-1) ?? null) : null,
      };
    };
    deps.gateAdoption = async () => {
      const view = await readJournalAdoption(journal);
      const { current, organizationScoped } = await currentAdoption();
      return verifyConsoleDelivery(view, current, releaseEvidence, organizationScoped);
    };
    deps.gateAdoptions = async () => {
      const { current, organizationScoped } = await currentAdoption();
      const views = await readJournalAdoptions(journal);
      for (const [approval, view] of views) {
        const checked = await verifyConsoleDelivery(view, current, releaseEvidence, organizationScoped);
        if (checked !== null) views.set(approval, checked);
      }
      return views;
    };
    deps.bootstrapCloseRefusal = async () => readBootstrapCloseRefusal(await journal.get(bootstrapCloseObservationKey));
    deps.defendCreateFailure = () => readDefendCreateFailure(journal);
    deps.gateDoors = () => readJournalDoors(journal);
    deps.signInCallbacks = () => readJournalSignInCallbacks(journal);
    deps.gateConfirm = () => readJournalConfirm(journal);
    deps.gateMemberFences = async () =>
      (await readJournalMemberFences(journal))?.filter(({ policy }) => policy !== "available");
  }
  return { deps, host: listen[1], port: Number(listen[2]) };
}

export async function runConsole(
  ctx: CommandContext,
  io: ConsoleIo = PROCESS_IO,
  fetchFn?: IdentityFetch,
): Promise<CommandResult> {
  const { deps, host, port } = await prepareConsole(ctx, fetchFn);
  const server = createConsoleServer(deps);
  await io.listen(server, port, host);
  ctx.log.info("console.listening", {
    port,
    provider: deps.identity.provider,
    operators: deps.operators.operators.length,
    viewers: deps.operators.viewers.length,
  });
  await io.stopped(server);
  return { kind: "exit", code: ExitCode.OK };
}

export async function readRegionalAuditReceipts(source: {
  readonly list: (prefix: string, limit: number) => Promise<readonly string[]>;
  readonly get: (key: string) => Promise<Uint8Array | null>;
}): Promise<readonly NonNullable<ReturnType<typeof readRegionalAuditReceipt>>[]> {
  const keys = await source.list(REGIONAL_AUDIT_RECEIPTS, 1000);
  if (keys.length >= 1000) {
    throw new Error("Regional forwarding audit listing reached its 1,000-key bound");
  }
  const latest = new Map<string, string>();
  for (const key of [...keys].sort()) {
    const region = key.slice(REGIONAL_AUDIT_RECEIPTS.length).split("/")[0];
    if (region) latest.set(region, key);
  }
  return await Promise.all(
    [...latest].map(async ([region, key]) => {
      const bytes = await source.get(key);
      const receipt = bytes === null ? null : readRegionalAuditReceipt(bytes);
      if (receipt === null || receipt.region !== region) {
        throw new Error(`Regional forwarding receipt unreadable for ${region}`);
      }
      return receipt;
    }),
  );
}

export const consoleCommand: CommandHandler = (ctx) => runConsole(ctx);
