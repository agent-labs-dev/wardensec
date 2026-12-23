import { readFileSync } from "node:fs";
import { DescribeLogStreamsCommand, GetLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { DescribeClusterCommand } from "@aws-sdk/client-eks";
import { DescribeOrganizationCommand } from "@aws-sdk/client-organizations";
import { GetObjectCommand, ListObjectsV2Command, type S3Client } from "@aws-sdk/client-s3";
import { defendOn } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import type { ProofOrderView } from "../authority/kernel/kinds/proof.js";
import { chainedRunOf, readRunFacts, runStreamPrefix } from "../authority/run-facts.js";
import { releaseFromEnv } from "../authority/trust-facts.js";
import { ClientFactory } from "../aws/clients.js";
import { CredentialBroker } from "../aws/identity.js";
import { endpointOf, kubeTransport } from "../install/kube/address.js";
import { clusterOfArn, tokenSource } from "../install/kube/token.js";
import { MODEL_PRICES_FILE, ModelPrices, modelPricesCandidates } from "../llm/spend.js";
import { STATE_BUCKET_PATTERN } from "../model/config.js";
import { ledgerStreamPrefix } from "../model/ledger.js";
import { GLOBAL_REGION, type InstanceId } from "../model/primitives.js";
import { createRequestHandler } from "../net/http.js";
import type { SealRequest } from "../proof/attestor-fn.js";
import { attestorKeys } from "../proof/attestor-fn.js";
import { loadPack } from "../proof/catalog.js";
import { eventDataStoreName } from "../proof/lake.js";
import type { ListerInput } from "../proof/lister.js";
import { measureBasis } from "../proof/live/basis.js";
import { brokerEstate, type EstateAccess } from "../proof/live/estate.js";
import { orderInventory } from "../proof/live/inventory.js";
import { awsInventoryReads } from "../proof/live/inventory-aws.js";
import { lazyProofKube, ProofKube } from "../proof/live/kube.js";
import { measure } from "../proof/live/measure.js";
import { awsMeasurePorts, awsTrailReads, orgAccountCount } from "../proof/live/measure-aws.js";
import type { ClientPorts } from "../proof/live/runner-client.js";
import { composeSealRequest, type RunStore } from "../proof/live/seal-input.js";
import { recordsBucket } from "../proof/module/names.js";
import { ProofRenderError } from "../proof/names.js";
import { buildProofRecord, recordKeys } from "../proof/record.js";
import { s3RecordInput } from "../proof/record-s3.js";
import type { Measured, ProofPlan, ProofRequest } from "../proof/run-plan.js";
import { installImageRepositoryUri } from "../release/image-source.js";
import { parseStock, stockKey } from "../release/stock.js";
import { parseReleaseText } from "../release/text.js";
import { sdkRunLedger } from "../run/authority.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import { configOf, foldFor } from "./authority.js";
import type { ReadContext } from "./types.js";

// The keeper's terminal reads the estate the way the install does, through the credential broker's read sessions, for
// the three things a Proof asks of it that the hub's Proof module does not do: preflight's measurements (`measure`),
// the lister's reads after teardown (`inventory`) and the attestor's seal input (`score`). Everything here is a read,
// and each part is opened on first use. An account the broker cannot reach is named in the refusal; nothing is guessed.

const HEX64 = /^[0-9a-f]{64}$/;
const DAY_MS = 86_400_000;
const MAX_CALL_LOG_BYTES = 64 * 1024 * 1024;

/** Newest run streams first, so the last green run is found without reading the whole ledger. */
export interface LedgerStreams {
  newest(prefix: string, limit: number): Promise<readonly string[]>;
  first(stream: string): Promise<{ readonly message: string; readonly ingested_at: number } | null>;
}

/** The newest run of a profile whose ledger record says it completed (COMPLETE), as an ISO instant; null if none. */
export async function lastGreen(
  streams: LedgerStreams,
  instance: string,
  profile: "full" | "log",
  tries = 10,
): Promise<string | null> {
  const prefix = profile === "full" ? runStreamPrefix(instance) : ledgerStreamPrefix(instance as InstanceId, "log");
  for (const name of await streams.newest(prefix, tries)) {
    const ev = await streams.first(name);
    const r = ev === null ? null : chainedRunOf(ev.message, ev.ingested_at);
    if (r !== null && r.state === "COMPLETE") return new Date(r.ingested_at).toISOString().replace(/\.\d{3}Z$/, "Z");
  }
  return null;
}

/** What the release the install runs says of itself: its version, its commit, its image digest and a signature's hash. */
export interface ReleaseFacts {
  readonly version: string;
  readonly commit: string;
  readonly image_index: string;
  readonly release_sig: string;
}

/** The running release's facts from the release bucket, each object read by its own hash and checked on read. */
export async function releaseFacts(
  get: (key: string) => Promise<Uint8Array | null>,
  release_sha256: string,
): Promise<ReleaseFacts> {
  if (!HEX64.test(release_sha256)) throw new ProofRenderError("this session does not know which release it runs");
  const { createHash } = await import("node:crypto");
  const stockBytes = await get(stockKey(release_sha256));
  const stock = stockBytes === null ? null : parseStock(stockBytes);
  if (stock === null) throw new ProofRenderError(`release ${release_sha256} is not loaded in the release bucket`);
  const text = await get(`sha256/${release_sha256}`);
  if (text === null || createHash("sha256").update(text).digest("hex") !== release_sha256)
    throw new ProofRenderError("release.txt is not the running release's");
  const parsed = parseReleaseText(text);
  if (!parsed.ok) throw new ProofRenderError("release.txt is not one this build reads");
  const sig = [...stock.sigs["release.txt"]].sort()[0];
  if (sig === undefined || !HEX64.test(sig)) throw new ProofRenderError("the running release carries no signature");
  return {
    version: parsed.text.release,
    commit: parsed.text.commit,
    image_index: parsed.text.image.index,
    release_sig: sig,
  };
}

/** The hub's table and records bucket, as the runner client reads them. */
export type HubReads = Pick<ClientPorts, "table" | "records">;

export interface ProofEstate {
  measure(r: ProofRequest): Promise<Measured>;
  inventory(o: ProofOrderView): Promise<Omit<ListerInput, "run">>;
  sealInput(o: ProofOrderView, plan: ProofPlan): Promise<SealRequest>;
  close(): void;
}

/** What the seal's input reads of the install and the estate: each a read, so a test stands an estate behind them. */
export interface SealReads {
  readonly hub: HubReads;
  readonly folded: () => Promise<FoldState>;
  /** The hub's S3 client: the state bucket and the proof records bucket are read through it with GET and LIST only. */
  readonly s3: S3Client;
  readonly stateBucket: string;
  readonly instance: string;
  readonly recordsBucket: string;
  readonly hubAccount: string;
  readonly partition: string;
  readonly clustersWatched: number;
  readonly release: () => Promise<ReleaseFacts & { sha: string }>;
  /** The event data stores of one account and Region (the run's is the one named for it). */
  readonly stores: (
    account: string,
    region: string,
  ) => Promise<readonly { readonly arn: string; readonly name: string; readonly status: string }[]>;
  readonly org: () => Promise<string | null>;
  readonly accountsInOrg: () => Promise<number>;
  /** When the estate's first full Watch run completed; null when none has. */
  readonly firstGreenMs: () => Promise<number | null>;
  readonly trailValidation: (account: string) => Promise<boolean>;
}

/** The attestor's seal input for a finished run, composed from named reads (live/seal-input.ts). */
export async function sealInputOver(r: SealReads, o: ProofOrderView, plan: ProofPlan): Promise<SealRequest> {
  const run = o.order.run_id;
  const state = await r.folded();
  const { table, records } = r.hub;
  const row = await table.get(run);
  if (row === null) throw new ProofRenderError(`run ${run} has no state row`);
  const s3 = r.s3;
  const bucket = r.recordsBucket;
  const rel = await r.release();
  const record = await buildProofRecord(
    s3RecordInput({
      run,
      state: { s3, bucket: r.stateBucket, instance: r.instance },
      records: { s3, bucket },
      orders: state.proof_records,
      release_sha256: rel.sha,
      product_commit: rel.commit,
    }),
  );
  const licence = state.license.license;
  if (licence === undefined) throw new ProofRenderError("the ledger holds no valid licence to seal under");

  // The run's Lake stores, one per scope account, by the name the run gave them.
  const stores: RunStore[] = [];
  for (const account of o.order.scope.accounts)
    for (const region of o.order.scope.regions)
      for (const s of await r.stores(account, region))
        if (s.name === eventDataStoreName(run))
          stores.push({ account, eventDataStoreId: s.arn.slice(s.arn.lastIndexOf("/") + 1), status: s.status });

  const receiptBytes = await records.get(attestorKeys.startReceipt(run));
  const receipt =
    receiptBytes === null ? null : (JSON.parse(Buffer.from(receiptBytes).toString("utf8")) as { at?: unknown });
  const orgId = await r.org();
  const accounts_in_org = await r.accountsInOrg();
  const firstGreen = await r.firstGreenMs();

  let validation = true;
  for (const a of o.order.scope.accounts) validation = validation && (await r.trailValidation(a));

  const previous: { id: string; statement_sha256: string; start_commitment: string; window_from: string }[] = [];
  for (const p of state.proof_records.orders) {
    if (p.sealed === null || p.order.run_id === run || p.order.not_before_ms >= o.order.not_before_ms) continue;
    const startBytes = await records.get(attestorKeys.start(p.order.run_id));
    if (startBytes === null) throw new ProofRenderError(`run ${p.order.run_id} is sealed but has no start record`);
    const start = JSON.parse(Buffer.from(startBytes).toString("utf8")) as { commitment?: unknown };
    if (typeof start.commitment !== "string" || !HEX64.test(start.commitment))
      throw new ProofRenderError(`run ${p.order.run_id}'s start record has no commitment`);
    previous.push({
      id: `wdp-${p.order.run_id}`,
      statement_sha256: p.sealed,
      start_commitment: start.commitment,
      window_from: p.order.not_before,
    });
  }

  // Fields the executor redacted, summed over the call log's lines.
  let fields_redacted = 0;
  let token: string | undefined;
  let bytes = 0;
  do {
    const l = await s3.send(
      new ListObjectsV2Command({
        Bucket: bucket,
        Prefix: recordKeys.calls(run),
        ...(token === undefined ? {} : { ContinuationToken: token }),
      }),
    );
    for (const c of l.Contents ?? []) {
      if (c.Key === undefined) continue;
      const g = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: c.Key }));
      const body = Buffer.from(
        await (g.Body as { transformToByteArray(): Promise<Uint8Array> }).transformToByteArray(),
      );
      bytes += body.length;
      if (bytes > MAX_CALL_LOG_BYTES) throw new ProofRenderError("the call log is too large to total");
      for (const line of body.toString("utf8").split("\n")) {
        if (line === "") continue;
        const n = (JSON.parse(line) as { fields_redacted?: unknown }).fields_redacted;
        if (typeof n === "number" && Number.isSafeInteger(n) && n >= 0) fields_redacted += n;
      }
    }
    token = l.IsTruncated === true ? l.NextContinuationToken : undefined;
  } while (token !== undefined);

  return composeSealRequest({
    order: o,
    plan,
    pack: loadPack().pack,
    record,
    stores,
    state: row.state,
    start_logged_at: typeof receipt?.at === "string" ? receipt.at : null,
    licence: { id: licence.license_id, plan: licence.plan },
    hub_account: r.hubAccount,
    org_id: orgId ?? plan.request.org_id,
    domain: null,
    release: { version: rel.version, release_sig: rel.release_sig },
    accounts_in_org,
    clusters_watched: r.clustersWatched,
    defend_on: defendOn(state),
    keepers: state.roster.keepers.filter((k) => k.state === "confirmed").length,
    warm_days: firstGreen === null ? 0 : Math.max(0, Math.floor((o.order.not_before_ms - firstGreen) / DAY_MS)),
    cloudtrail_validation: validation,
    partition: r.partition,
    fields_redacted,
    previous,
  });
}

/** Opens the terminal's estate reads for one command. Nothing is called until a method is. */
export async function openProofEstate(ctx: ReadContext, hub: () => Promise<HubReads>): Promise<ProofEstate> {
  const config = configOf(ctx);
  const env = ctx.env ?? process.env;
  const home = resolveHomeRegion(env);
  const clients = new ClientFactory({
    runId: ulid(Date.now()),
    env,
    requestHandler: createRequestHandler(env),
    log: ctx.log,
  });
  const broker = new CredentialBroker({
    runId: ulid(Date.now()),
    partition: config.config.partition,
    stsRegion: home,
    spokeRoleName: config.config.spoke_role_name,
    clients,
    log: ctx.log,
    env,
  });
  const estate: EstateAccess = await brokerEstate({
    broker,
    clients,
    home_region: home,
    partition: config.config.partition,
  });
  const hubAccount = estate.hub_account;
  const folded = async () => (await foldFor(ctx, {})).state;

  const releaseGet = async (key: string): Promise<Uint8Array | null> => {
    const rel = releaseFromEnv(env);
    if (rel.bucket === null) throw new ProofRenderError("this session does not know the release bucket");
    const s3 = await estate.sdk("s3", hubAccount, home);
    try {
      const r = await s3.send(new GetObjectCommand({ Bucket: rel.bucket, Key: key }));
      return r.Body === undefined ? null : await r.Body.transformToByteArray();
    } catch (e) {
      if ((e as { name?: string }).name === "NoSuchKey") return null;
      throw e;
    }
  };
  const runningRelease = async (): Promise<ReleaseFacts & { sha: string }> => {
    const sha = releaseFromEnv(env).release?.release_sha256 ?? "";
    return { ...(await releaseFacts(releaseGet, sha)), sha };
  };

  const streams = async (): Promise<LedgerStreams> => {
    const logs = await estate.sdk("logs", hubAccount, home);
    const group = config.config.ledger.log_group;
    return {
      async newest(prefix, limit) {
        const r = await logs.send(
          new DescribeLogStreamsCommand({
            logGroupName: group,
            logStreamNamePrefix: prefix,
            orderBy: "LogStreamName",
            descending: true,
            limit,
          }),
        );
        return (r.logStreams ?? []).flatMap((x) => (x.logStreamName === undefined ? [] : [x.logStreamName]));
      },
      async first(stream) {
        const r = await logs.send(
          new GetLogEventsCommand({ logGroupName: group, logStreamName: stream, startFromHead: true, limit: 1 }),
        );
        const ev = r.events?.[0];
        return ev === undefined || typeof ev.message !== "string" || typeof ev.ingestionTime !== "number"
          ? null
          : { message: ev.message, ingested_at: ev.ingestionTime };
      },
    };
  };

  /** One cluster's API server on the read session of the account that owns it, opened on first use. */
  const kubeFor = (cluster: string) =>
    lazyProofKube(async () => {
      const c = clusterOfArn(cluster);
      const eks = await estate.sdk("eks", c.account, c.region);
      const d = await eks.send(new DescribeClusterCommand({ name: c.name }));
      const url = d.cluster?.endpoint;
      const ca = d.cluster?.certificateAuthority?.data;
      if (url === undefined || ca === undefined) throw new ProofRenderError(`${cluster} gives no API endpoint`);
      const ep = endpointOf(url, ca);
      return new ProofKube({
        transport: kubeTransport(ep, process.env),
        host: ep.host,
        token: tokenSource(async () => await estate.lite(c.account), c),
      });
    });

  return {
    async measure(r) {
      const pack = loadPack().pack;
      const priceFile = modelPricesCandidates(env).find((p) => {
        try {
          readFileSync(p);
          return true;
        } catch {
          return false;
        }
      });
      if (priceFile === undefined) throw new ProofRenderError(`${MODEL_PRICES_FILE} is not in this release`);
      const prices = ModelPrices.parse(JSON.parse(readFileSync(priceFile, "utf8")));
      if (config.models === undefined) throw new ProofRenderError("this install carries no models.lock");
      const rel = await runningRelease();
      const basis = measureBasis(r, {
        lock: config.models,
        prices,
        pack,
        canary_image: (cluster) => {
          const c = clusterOfArn(cluster);
          const install = STATE_BUCKET_PATTERN.exec(config.config.state.bucket)?.[2];
          if (install === undefined) throw new ProofRenderError("the state bucket names no install");
          return `${installImageRepositoryUri(c.account, c.region, install)}@${rel.image_index}`;
        },
      });
      const st = await streams();
      const state = await folded();
      const ports = awsMeasurePorts(estate, r.org_id, {
        lastGreen: (profile) => lastGreen(st, config.config.instance_id, profile),
        defendOn: () => Promise.resolve(defendOn(state)),
        kube: (cluster) => kubeFor(cluster).canary(),
      });
      return await measure(r, basis, ports);
    },

    async inventory(o) {
      const trail = awsTrailReads(estate, "");
      const reads = awsInventoryReads(estate, {
        anchor: o.order.anchor,
        accounts: o.order.scope.accounts,
        trail,
        kube: kubeFor,
      });
      return await orderInventory(reads)(o);
    },

    async sealInput(o, plan) {
      const hubReads = await hub();
      const s3 = await estate.sdk("s3", hubAccount, home);
      const orgs = await estate.sdk("organizations", hubAccount, GLOBAL_REGION);
      const logs = await estate.sdk("logs", hubAccount, home);
      const reads = awsInventoryReads(estate, {
        anchor: o.order.anchor,
        accounts: o.order.scope.accounts,
        kube: () => ({ labelled: async () => [] }),
      });
      const trails = awsTrailReads(estate, plan.request.org_id);
      return await sealInputOver(
        {
          hub: hubReads,
          folded,
          s3,
          stateBucket: config.config.state.bucket,
          instance: config.config.instance_id,
          recordsBucket: recordsBucket(hubAccount, home),
          hubAccount,
          partition: config.config.partition,
          clustersWatched: config.config.kubernetes.clusters.length,
          release: runningRelease,
          stores: (account, region) => reads.stores(account, region),
          org: async () => (await orgs.send(new DescribeOrganizationCommand({}))).Organization?.Id ?? null,
          accountsInOrg: () => orgAccountCount(estate),
          firstGreenMs: async () =>
            (await readRunFacts(sdkRunLedger(logs, config.config.ledger.log_group), config.config.instance_id))
              .first_complete_ms,
          trailValidation: async (account) => (await trails.trail(account))?.validation ?? false,
        },
        o,
        plan,
      );
    },

    close: () => clients.destroy(),
  };
}
