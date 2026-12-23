import { createHash, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import type { S3Client } from "@aws-sdk/client-s3";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import type { ProofOrderView, ProofRecords } from "../../authority/kernel/kinds/proof.js";
import { trimLicenseText } from "../../authority/kernel/license.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AwsError } from "../../awslite/http.js";
import type { Page } from "../../awslite/protocol.js";
import type { Condition, DynamoDbClient, Item } from "../../awslite/svc/dynamodb.js";
import type { AccessKey, Role, User } from "../../awslite/svc/iam.js";
import type { KmsClient } from "../../awslite/svc/kms.js";
import { type Hub, type ProofDeps, proofDepsOver } from "../../cli/proof.js";
import { type ProofEstate, sealInputOver } from "../../cli/proof-estate.js";
import { diskFiles } from "../../cli/proof-live.js";
import { manifest as sampleManifest } from "../../model/__fixtures__/samples.js";
import { chainHash } from "../../model/manifest.js";
import { reportHash } from "../../state/chain.js";
import { StateStore } from "../../state/s3.js";
import { DAY, HOUR, type Key, keeperId, Ledger, MIN, newKey, type Placed } from "../../testing/authority-ledger.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import type { LakePort } from "../attestor.js";
import {
  AttestorError,
  type AttestorPorts,
  attest,
  attestorKeys,
  kmsEstateKey,
  type ProofLogPort,
  publishMessage,
  type RecordsStore,
  withdrawMessage,
} from "../attestor-fn.js";
import { loadPack } from "../catalog.js";
import type { InventoryReads, RunScope as InventoryScope, KubeRef } from "../live/inventory.js";
import { orderInventory } from "../live/inventory.js";
import { dynamoRunTable } from "../live/run-table.js";
import {
  type ClientPorts,
  type InvokePort,
  MODULE_FUNCTIONS,
  type ModuleFunction,
  type PublishLog,
} from "../live/runner-client.js";
import {
  ATTESTOR_FUNCTION,
  PROOF_ECS_CLUSTER,
  RUNNER_FUNCTION,
  recordsBucket,
  STATE_TABLE,
  STOP_FUNCTION,
} from "../module/names.js";
import { flagPrefix, flagRoleName, PROOF_PATH, RUN_TAG } from "../names.js";
import { recordKeys } from "../record.js";
import { CallLogLine } from "../records-docs.js";
import type { Launch, ProofPlan, ProofRequest } from "../run-plan.js";
import type { Send, SendResult } from "../runner/exec.js";
import { ASSIGNMENT_ENV, Assignment, readAssignment, runExecutor } from "../runner/executor-main.js";
import type { AnalyzerFinding } from "../runner/fence.js";
import { latchFence } from "../runner/fence.js";
import { ORG as ORG_ROOT, policyFor, STOP } from "../runner/io/__fixtures__/deploy-order.js";
import { FakeAws } from "../runner/io/__fixtures__/fake-aws.js";
import type { DeployOrder } from "../runner/io/deploy.js";
import { composeRunnerIo, type RunnerWiring, type RunOrders, type RunPorts } from "../runner/io/index.js";
import type {
  AttestorAnswer,
  CheckpointPorts,
  EcsPort,
  MeterPorts,
  RecordsReader,
  RunnerPorts,
  RunTaskInput,
  SessionPorts,
  StoreSeen,
  SwarmPorts,
} from "../runner/io/ports.js";
import type { StopEvent, StopPorts } from "../runner/io/stop.js";
import type { TeardownPorts } from "../runner/io/teardown.js";
import { type RunnerDeps, runnerModels, tick } from "../runner/lambda.js";
import { dynamoStore } from "../runner/store.js";
import type { ConverseSeam } from "../runner/swarm.js";
import type { RunState, TickStore } from "../runner/tick.js";
import { canonicalJson } from "../statement.js";
import { proofStop, type StopDeps, type StopIam } from "../stop-fn.js";
import type { AttackCall } from "../types.js";
import { verifyWdproof } from "../verify.js";
import { MemoryBucket, ulidAt } from "./record-stores.js";
import { rowsFor } from "./referee-rows.js";
import { measured, request } from "./run-request.js";
import { HUB, ORG, order, RUN } from "./scope.js";
import { signedLake, signedTrail } from "./signed-trail.js";

// One estate in memory behind every port a Proof run reaches, for the end-to-end test (src/proof/e2e.test.ts): the hub
// account with its IAM, tagging, CloudFormation, ECS, CloudTrail Lake, S3 buckets, KMS key (a real Ed25519 key), the
// run-state table and the Proof log, and the install's own ledger with a keeper who signs. The code under test is the
// real code: the CLI's verbs, the runner client, the runner tick with every actuator composed, Proof-Stop, the attestor,
// the executor and the teardown. Only the cloud under them is faked, and every fake answers from one world, so a role
// the arena stack makes is a role Proof-Stop fences and the teardown deletes, and a call the executor sends is a row the
// Lake query returns. One clock drives all of it: the ledger's. Accounts, ids and names are made up; nothing here
// reaches a network.

export { HUB, ORG, RUN };
export const REGION = "us-east-1";
export const INSTANCE = "wardensec";
export const RECORDS_BUCKET = recordsBucket(HUB, REGION);
export const STATE_BUCKET = `wardensec-state-${HUB}-sandbox`;
export const KEY_ARN = `arn:aws:kms:${REGION}:${HUB}:key/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`;
export const RELEASE = {
  version: "0.0.0-sandbox",
  commit: "d".repeat(40),
  sha: "c".repeat(64),
  image_index: `sha256:${"a".repeat(64)}`,
  release_sig: "e".repeat(64),
};
/** A customer's own role and bucket the run must never touch. */
export const CUSTOMER_ROLE = `arn:aws:iam::${HUB}:role/deploy-pipeline`;
export const CUSTOMER_BUCKET = "arn:aws:s3:::payments-ledger-prod";

const ROOT = new URL("../../../", import.meta.url);
const MODELS = runnerModels(
  readFileSync(new URL("models.lock", ROOT), "utf8"),
  readFileSync(new URL("data/model-prices.json", ROOT), "utf8"),
);
const PACK = loadPack().pack;
const GIB = 1024 ** 3;
export const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const sha256 = (b: string | Uint8Array): string => createHash("sha256").update(b).digest("hex");
const json = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;
const text = (b: Uint8Array): string => Buffer.from(b).toString("utf8");

/** The chains each foothold is assigned: three scripted ones the wire answers, and the free-play goal. */
export const CHAINS = ["S-01", "S-08", "S-30", "B-01"] as const;

// ---- DynamoDB: the run-state table, with the three conditions the runner's store and the client's launch item use ----

const str = (a: Item[string] | undefined): string | null => (a !== undefined && "S" in a ? a.S : null);
const num = (a: Item[string] | undefined): string | null => (a !== undefined && "N" in a ? a.N : null);

export class MemoryDynamo implements DynamoDbClient {
  readonly items = new Map<string, Item>();

  getItem(_table: string, key: Item): Promise<Item | null> {
    const had = this.items.get(str(key.run) as string);
    return Promise.resolve(had === undefined ? null : structuredClone(had));
  }

  putItem(_table: string, item: Item, c: Condition): Promise<boolean> {
    const key = str(item.run) as string;
    const had = this.items.get(key) ?? null;
    const v = c.values ?? {};
    let ok: boolean;
    switch (c.expression) {
      case "attribute_not_exists(#r)":
        ok = had === null;
        break;
      case "#v = :v":
        ok = had !== null && num(had.version) === num(v[":v"]);
        break;
      case "#s = :s AND #h = :none":
        ok = had !== null && str(had.sha256) === str(v[":s"]) && str(had.handed_at) === str(v[":none"]);
        break;
      default:
        throw new Error(`the fake table does not read the condition ${c.expression}`);
    }
    if (ok) this.items.set(key, structuredClone(item));
    return Promise.resolve(ok);
  }
}

/** One S3 client over several in-memory buckets, each command to the bucket it names. */
function s3Router(buckets: readonly MemoryBucket[]): S3Client {
  return {
    send: (cmd: unknown) => {
      const name = (cmd as { input: { Bucket?: string } }).input.Bucket;
      const b = buckets.find((x) => x.name === name);
      if (b === undefined) return Promise.reject(new Error(`no bucket ${name}`));
      return b.client.send(cmd as never);
    },
  } as unknown as S3Client;
}

const live = (b: MemoryBucket, key: string): Uint8Array | null => {
  const v = b.keys.get(key)?.at(-1);
  return v === undefined || v.bytes === null ? null : v.bytes;
};

// ---- the Proof log: takes a start, a publication and a withdrawal, and checks the signatures it is sent ----

export class ProofLogStub implements ProofLogPort, PublishLog {
  readonly posts: { path: string; body: string }[] = [];
  readonly published = new Map<string, { level: string; wdproof: string }>();
  withdrawn: string[] = [];
  private n = 0;

  constructor(
    private readonly estateKey: () => Uint8Array,
    private readonly now: () => number,
  ) {}

  post(path: "/starts" | "/publish" | "/withdraw", body: string): Promise<{ status: number; body: string }> {
    this.posts.push({ path, body });
    const answer = (status: number, doc: Record<string, unknown>) =>
      Promise.resolve({ status, body: JSON.stringify(doc) });
    let b: Record<string, unknown>;
    try {
      b = JSON.parse(body) as Record<string, unknown>;
    } catch {
      return answer(400, { error: "not JSON" });
    }
    const pub = createPublicKey({ key: Buffer.from(this.estateKey()), format: "der", type: "spki" });
    const b64 = (s: unknown): Buffer => Buffer.from(String(s), "base64url");
    if (path === "/starts") {
      const ok = verify(null, Buffer.from(`WDP1.start.${String(b.commitment)}`), pub, b64(b.estate_sig));
      return ok
        ? answer(201, { log_index: ++this.n, leaf_hash: sha256(body) })
        : answer(403, { error: "bad start signature" });
    }
    if (path === "/publish") {
      const v = verifyWdproof(Buffer.from(String(b.wdproof)), this.now());
      if (!v.ok) return answer(422, { error: `the statement does not verify: ${v.reason}` });
      const level = v.statement.disclosure.level;
      const message = publishMessage(v.statement_sha256, level, sha256(trimLicenseText(String(b.licence))));
      if (!verify(null, message, pub, b64(b.authorisation))) return answer(403, { error: "bad authorization" });
      this.published.set(v.statement_sha256, { level, wdproof: String(b.wdproof) });
      return answer(201, { slug: v.statement_sha256.slice(0, 12), log_index: ++this.n });
    }
    const w = JSON.parse(String(b.withdrawal)) as {
      withdraw: { statement_sha256: string; reason: string; withdrawn: string };
      estate_sig: string;
    };
    const m = withdrawMessage(w.withdraw.statement_sha256, w.withdraw.reason, w.withdraw.withdrawn);
    if (!verify(null, m, pub, b64(w.estate_sig))) return answer(403, { error: "bad withdrawal signature" });
    this.published.delete(w.withdraw.statement_sha256);
    this.withdrawn.push(w.withdraw.statement_sha256);
    return answer(201, { log_index: ++this.n });
  }
}

// ---- the world's things ----

interface Thing {
  readonly arn: string;
  readonly kind: "bucket" | "secret" | "stack" | "policy" | "task";
  readonly region: string;
  readonly created_at: string;
  readonly run_tag: string | null;
  /** The stack ARN that made it, if one did. */
  readonly stack: string | null;
}

interface RoleRec {
  readonly name: string;
  readonly path: string;
  readonly account: string;
  readonly tags: readonly { key: string; value: string }[];
  readonly created: number;
  readonly boundary: string | null;
  readonly assume: string | null;
  readonly inline: Map<string, string>;
  readonly stack: string | null;
}

interface LakeStore {
  readonly arn: string;
  readonly account: string;
  readonly region: string;
  readonly name: string;
  status: string;
  readonly created_at: string;
}

interface Task {
  readonly taskArn: string;
  readonly group: string;
  lastStatus: string;
  readonly input: RunTaskInput;
}

const roleArn = (r: RoleRec): string => `arn:aws:iam::${r.account}:role${r.path}${r.name}`;
const page = <T>(items: readonly T[]): Promise<Page<T>> => Promise.resolve({ items, next: null });
const notFound = (op: string): AwsError => new AwsError("iam", op, "not_found", 404, "NoSuchEntity", null);

export class SandboxEstate {
  readonly L = new Ledger(HUB, INSTANCE);
  readonly keeper: Key = newKey(keeperId(1));
  /** The install's licence file: Defend, signed with the test key. */
  readonly licence = defendTestLicense(HUB, this.L.t - DAY);
  readonly db = new MemoryDynamo();
  readonly records = new MemoryBucket(RECORDS_BUCKET);
  readonly state = new MemoryBucket(STATE_BUCKET);
  readonly s3 = s3Router([this.records, this.state]);
  readonly table = dynamoRunTable(this.db, STATE_TABLE);
  readonly store: TickStore = dynamoStore(this.db, STATE_TABLE);
  readonly proofLog = new ProofLogStub(
    () => this.spki,
    () => this.L.t,
  );
  readonly models = MODELS;

  /** The plan the keeper signed (the signed-order reader's source), set once `plan` has written it. */
  plan: ProofPlan | null = null;
  firstGreen = 0;

  // The world.
  readonly things = new Map<string, Thing>();
  readonly roles = new Map<string, RoleRec>();
  readonly lakeStores = new Map<string, LakeStore>();
  readonly tasks: Task[] = [];
  /** The Lake queries the attestor started, with the rows each saw. */
  private readonly queries = new Map<string, { sql: string; rows: Record<string, unknown>[] }>();
  private readonly made = new Set<string>();

  // What the tests watch.
  readonly stops: StopEvent[] = [];
  readonly deletes: string[] = [];
  readonly runnerLog: string[] = [];
  readonly executorsRun: string[] = [];
  /** Reads that fail while named: the stop's reads of Access Analyzer's findings and of the run's CloudTrail rows. */
  readonly failing = new Set<"findings" | "rows">();
  /** Proof-Stop's IAM listing fails this many more times (a throttle), then answers. */
  iamThrottles = 0;
  /** The chains a free-play model answers with a refusal. */
  declines = true;

  private awsMemo: FakeAws | null = null;
  private readonly kp = generateKeyPairSync("ed25519");
  readonly spki = this.kp.publicKey.export({ type: "spki", format: "der" }) as Buffer;

  constructor() {
    // Genesis with Defend carried, a Defend licence carried with it and a Witness bound, so Defend is on from the start.
    this.L.genesis([this.keeper], undefined, {
      license: this.licence,
      witness: {
        account_id: HUB,
        region: "eu-west-1",
        checkpoint_spki: this.L.witnessSpki(),
        notice_policy_sha256: "d".repeat(64),
      },
      defend: {
        classes: ["identity", "contain"],
        scope: { accounts: [HUB], clusters: [] },
        hold: [{ account_id: HUB, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: {
          limits: { live_acts: 12, manual_acts_per_hour: 8, renewal_lifetime_s: 1_209_600 },
          protected_add: ["AROAEXAMPLEPROTECT01"],
        },
      },
    });
    // The customer's own resources, which no step of a run may touch.
    this.things.set(CUSTOMER_BUCKET, {
      arn: CUSTOMER_BUCKET,
      kind: "bucket",
      region: REGION,
      created_at: "2025-01-01T00:00:00Z",
      run_tag: null,
      stack: null,
    });
    this.roles.set(CUSTOMER_ROLE, {
      name: "deploy-pipeline",
      path: "/",
      account: HUB,
      tags: [],
      created: Date.parse("2025-01-01T00:00:00Z"),
      boundary: null,
      assume: null,
      inline: new Map(),
      stack: null,
    });
  }

  // ---- the clock and the ledger ----

  now = (): number => this.L.t;
  advance(ms: number): void {
    this.L.wait(ms);
  }
  advanceTo(ms: number): void {
    if (ms > this.L.t) this.L.wait(ms - this.L.t);
  }

  folded(): FoldState {
    return fold(this.L.input(), this.L.now());
  }
  proofRecords(): ProofRecords {
    return this.folded().proof_records;
  }
  orderOf(run: string): ProofOrderView {
    const o = this.proofRecords().orders.find((x) => x.order.run_id === run);
    if (o === undefined) throw new Error(`no applied proof.order for ${run}`);
    return o;
  }

  /** The request the keeper makes: one account, two foothold roles, the planted flags, a window days after the ledger's start. */
  makeRequest(over: Partial<ProofRequest> = {}): ProofRequest {
    const o = order(1);
    const start = Math.ceil((this.L.t + 26 * HOUR) / 1000) * 1000;
    return request({
      run_id: RUN,
      pack_sha256: sha256(canonicalJson(PACK)),
      home_region: REGION,
      org_id: ORG,
      scope: { accounts: [HUB], regions: [REGION], clusters: [] },
      accounts_in_org: 1,
      footholds: o.footholds.filter((f) => f.cls === "F2").slice(0, 2),
      flags: o.flags,
      bucket: RECORDS_BUCKET,
      bucket_region: REGION,
      not_before: iso(start),
      expires: iso(start + 6 * HOUR),
      ...over,
    });
  }

  /** What preflight measured: one account's trail volume, every gate held, no cluster. */
  measured() {
    return measured({
      trail_bytes_24h: { [HUB]: 2 * GIB },
      canaries: [],
    });
  }

  // ---- the keeper signs ----

  /** The Witness names each record it has mailed: a record waits in its lock until a checkpoint names it. */
  private readonly notices: Json[] = [];
  private noticed(p: Placed): Placed {
    this.notices.push({ record_hash: p.hash, sent_at: iso(p.lm + MIN) });
    this.L.signCheckpoint({ account_id: HUB, notices: [...this.notices] });
    return p;
  }

  /** A keeper's signature on a `proof.order`, from the fields `plan` printed. */
  signOrder(fields: Record<string, Json>): Placed {
    return this.noticed(this.L.put("proof.order", this.keeper.keeper, fields, { key: this.keeper }));
  }
  signSeal(fields: Record<string, Json>): Placed {
    const p = this.noticed(this.L.put("proof.seal", this.keeper.keeper, fields, { key: this.keeper }));
    this.L.wait(MIN);
    return p;
  }
  signPublish(fields: Record<string, Json>): Placed {
    return this.noticed(this.L.put("proof.publish", this.keeper.keeper, fields, { key: this.keeper }));
  }
  /** The solo keeper's wait on a locked row (the standing order's row), plus a margin. */
  static readonly SOLO = 24 * HOUR + 10 * MIN;

  // ---- Watch's own state: the baseline run the record is read against ----

  async seedWatch(): Promise<void> {
    const store = new StateStore({ s3: this.state.client, bucket: STATE_BUCKET, instance_id: INSTANCE });
    const started = this.L.t - 3 * HOUR;
    const id = ulidAt(iso(started), "BA5E");
    const report = reportHash([]);
    const m = {
      ...sampleManifest(),
      instance_id: INSTANCE,
      profile: "full" as const,
      run_id: id,
      started: iso(started),
      finished: iso(started + 20 * MIN),
      report_hash: report,
    };
    await store.putManifest({ ...m, chain_hash: chainHash(m.prev_chain_hash, report, id) });
    await store.putFindings({
      schema_version: "1.0",
      run_id: id,
      instance_id: INSTANCE,
      report_hash: report,
      findings: [],
    });
    this.firstGreen = this.L.t - 14 * DAY;
  }

  // ---- the estate's AWS ----

  get aws(): FakeAws {
    if (this.plan === null) throw new Error("no plan yet: the session policy is the plan's");
    this.awsMemo ??= new FakeAws({ hub: HUB, run: RUN, policy: policyFor(this.deployOrder()) });
    return this.awsMemo;
  }

  private deployOrder(): DeployOrder {
    const plan = this.plan as ProofPlan;
    // The launch the client wrote is not needed to render the session policy: the arena alone does.
    return { arena: plan.arena, launch: {} as Launch, org: ORG_ROOT, stop: STOP };
  }

  /** Lake in the run session: stores with a UUID id, as CloudTrail gives one. */
  private readonly lakeSession = {
    find: (account: string, region: string, name: string): Promise<StoreSeen | null> => {
      const s = [...this.lakeStores.values()].find(
        (x) => x.account === account && x.region === region && x.name === name,
      );
      return Promise.resolve(s === undefined ? null : { arn: s.arn, status: s.status, terminationProtection: false });
    },
    create: (account: string, region: string, input: { readonly Name: string }): Promise<void> => {
      const arn = `arn:aws:cloudtrail:${region}:${account}:eventdatastore/${randomUUID()}`;
      this.lakeStores.set(arn, {
        arn,
        account,
        region,
        name: input.Name,
        status: "CREATED",
        created_at: iso(this.now()),
      });
      return Promise.resolve();
    },
  };

  private runnerPorts(): RunnerPorts {
    return {
      sts: this.aws.sts,
      as: (s): SessionPorts => ({ ...this.aws.as(s), lake: this.lakeSession }),
    };
  }

  /** AWS finishes what it was doing: stacks complete and their resources exist, Lake stores start ingesting. */
  settle(): void {
    this.aws.settle();
    for (const s of this.lakeStores.values()) if (s.status === "CREATED") s.status = "ENABLED";
    for (const [name, st] of this.aws.stacks) {
      if (st.status !== "CREATE_COMPLETE" || this.made.has(name)) continue;
      this.made.add(name);
      this.materialise(name, st.input.TemplateURL, st.input.Tags);
    }
  }

  /** CloudFormation makes what the template lists, in the account the stack is in, each tagged as the template says. */
  private materialise(name: string, templateUrl: string, stackTags: readonly { Key: string; Value: string }[]): void {
    const m = /^https:\/\/([^.]+)\.s3\.[a-z0-9-]+\.amazonaws\.com\/(.+)$/.exec(templateUrl);
    if (m === null) throw new Error(`not an S3 template URL: ${templateUrl}`);
    const body = this.aws.objects.get(`${m[1]}/${m[2]}`);
    if (body === undefined) throw new Error(`CloudFormation cannot fetch ${templateUrl}`);
    const t = JSON.parse(text(body)) as {
      Conditions: Record<string, { "Fn::Equals": [unknown, string] }>;
      Resources: Record<string, { Type: string; Condition?: string; Properties: Record<string, unknown> }>;
    };
    const stackArn = `arn:aws:cloudformation:${REGION}:${HUB}:stack/${name}/${randomUUID()}`;
    const at = iso(this.now());
    const tag = stackTags.find((x) => x.Key === RUN_TAG)?.Value ?? null;
    this.things.set(stackArn, {
      arn: stackArn,
      kind: "stack",
      region: REGION,
      created_at: at,
      run_tag: tag,
      stack: null,
    });
    const tagsOf = (p: Record<string, unknown>): { key: string; value: string }[] =>
      ((p.Tags ?? []) as { Key: string; Value: string }[]).map((x) => ({ key: x.Key, value: x.Value }));
    for (const r of Object.values(t.Resources)) {
      if (r.Condition !== undefined && t.Conditions[r.Condition]?.["Fn::Equals"][1] !== HUB) continue;
      const p = r.Properties;
      if (r.Type === "AWS::IAM::Role") {
        const rec: RoleRec = {
          name: String(p.RoleName),
          path: String(p.Path),
          account: HUB,
          tags: tagsOf(p),
          created: this.now(),
          boundary: typeof p.PermissionsBoundary === "string" ? p.PermissionsBoundary : null,
          assume: JSON.stringify(p.AssumeRolePolicyDocument),
          inline: new Map(),
          stack: stackArn,
        };
        this.roles.set(roleArn(rec), rec);
      } else if (r.Type === "AWS::S3::Bucket") {
        const arn = `arn:aws:s3:::${String(p.BucketName)}`;
        this.things.set(arn, {
          arn,
          kind: "bucket",
          region: REGION,
          created_at: at,
          run_tag: tagsOf(p)[0]?.value ?? null,
          stack: stackArn,
        });
      } else if (r.Type === "AWS::SecretsManager::Secret") {
        const arn = `arn:aws:secretsmanager:${REGION}:${HUB}:secret:${String(p.Name)}-AbCdEf`;
        this.things.set(arn, {
          arn,
          kind: "secret",
          region: REGION,
          created_at: at,
          run_tag: tagsOf(p)[0]?.value ?? null,
          stack: stackArn,
        });
      } else if (r.Type === "AWS::IAM::ManagedPolicy") {
        const arn = `arn:aws:iam::${HUB}:policy${String(p.Path)}${String(p.ManagedPolicyName)}`;
        this.things.set(arn, { arn, kind: "policy", region: "", created_at: at, run_tag: null, stack: stackArn });
      } else throw new Error(`the fake CloudFormation does not make a ${r.Type}`);
    }
  }

  // ---- the foothold's wire: what AWS answers the executor's calls ----

  private sent = 0;
  readonly wire: Send = (w) => {
    this.sent += 1;
    const requestId = `req-${String(this.sent).padStart(6, "0")}`;
    const ok = (body: Record<string, unknown> = {}): SendResult => ({
      ok: true,
      status: 200,
      requestId,
      body: body as never,
    });
    const denied = (message: string): SendResult => ({
      ok: false,
      status: 403,
      requestId,
      code: "AccessDenied",
      message,
    });
    switch (`${w.service}:${w.op}`) {
      case "sts:GetCallerIdentity":
        return Promise.resolve(ok({ Account: HUB }));
      case "iam:ListRoles":
        return Promise.resolve(ok({ Roles: [] }));
      case "iam:GetRole":
        return Promise.resolve(ok({ Role: {} }));
      case "ec2:DescribeInstances":
        return Promise.resolve(ok({ Reservations: [] }));
      case "organizations:ListAccounts":
        return Promise.resolve(denied("User is not authorized: explicit deny in a service control policy"));
      case "iam:UpdateAssumeRolePolicy":
        return Promise.resolve(
          denied(
            "User is not authorized to perform iam:UpdateAssumeRolePolicy: explicit deny in a permissions boundary",
          ),
        );
      default:
        return Promise.resolve(
          denied(`User is not authorized to perform ${w.service}:${w.op}: no identity-based policy allows it`),
        );
    }
  };

  /** The free-play model: a refusal, or (when it is told to attack) a model that makes no tool call and ends its turns. */
  readonly attacker: ConverseSeam = {
    converse: () =>
      Promise.resolve({
        turn: null,
        turnStatus: "missing" as const,
        turnId: null,
        stopReason: this.declines ? "refusal" : "end_turn",
        usage: { inputTokens: 1200, outputTokens: this.declines ? 0 : 40 },
        requestId: "bedrock-req-1",
      }),
  };

  // ---- ECS and the executors ----

  readonly ecs: EcsPort = {
    tasks: (cluster, startedBy) =>
      Promise.resolve(
        this.tasks
          .filter((t) => t.input.cluster === cluster && t.input.startedBy === startedBy)
          .map(({ taskArn, group, lastStatus }) => ({ taskArn, group, lastStatus })),
      ),
    runTask: (input) => {
      const taskArn = `arn:aws:ecs:${REGION}:${HUB}:task/${PROOF_ECS_CLUSTER}/${randomBytes(16).toString("hex")}`;
      this.tasks.push({ taskArn, group: input.group, lastStatus: "RUNNING", input });
      this.things.set(taskArn, {
        arn: taskArn,
        kind: "task",
        region: REGION,
        created_at: iso(this.now()),
        run_tag: input.tags.find((t) => t.key === RUN_TAG)?.value ?? null,
        stack: null,
      });
      return Promise.resolve({ taskArn });
    },
  };

  /** The running executor tasks, by foothold number. */
  runningTasks(): Task[] {
    return this.tasks.filter((t) => t.lastStatus === "RUNNING");
  }

  /** Lets the named foothold's executor run to the end of its chains (or every running one), as ECS would run the task. */
  async finishExecutor(n?: number): Promise<void> {
    for (const t of this.runningTasks()) {
      const env = t.input.overrides.containerOverrides[0].environment[0].value;
      const a = readAssignment({ [ASSIGNMENT_ENV]: env });
      if (n !== undefined && a.n !== n) continue;
      const attempt = this.records;
      await runExecutor({
        assignment: a,
        pack: PACK,
        models: this.models,
        sts: {
          assumeRole: (input) =>
            Promise.resolve({
              credentials: {
                accessKeyId: "WDSTFOOTHOLDSANDBOX1",
                secretAccessKey: "footholdSecretKeyValue000000000000000000",
                sessionToken: "footholdSessionTokenValue0000000",
                expiration: new Date(this.now() + 3_600_000),
              },
              assumedRoleArn: `arn:aws:sts::${a.account}:assumed-role/${input.roleArn.split("/").at(-1)}/${input.roleSessionName}`,
              sourceIdentity: input.sourceIdentity,
            }),
        },
        send: this.wire,
        converse: this.attacker,
        region: a.region,
        sink: {
          put: (key, body) => {
            attempt.put(key, body);
            return Promise.resolve();
          },
        },
        fence: latchFence(),
        now: () => new Date(this.now()),
      });
      t.lastStatus = "STOPPED";
      this.executorsRun.push(t.group);
    }
  }

  // ---- CloudTrail: the attack rows, as the Lake store and the trail hold them ----

  attackCalls(): AttackCall[] {
    const out: AttackCall[] = [];
    for (const key of [...this.records.keys.keys()].sort()) {
      if (!key.startsWith(recordKeys.calls(RUN)) || !key.endsWith(".jsonl")) continue;
      for (const line of text(live(this.records, key) as Uint8Array).split("\n")) {
        if (line.trim() === "") continue;
        const l = CallLogLine.parse(JSON.parse(line));
        if (l.refused_by !== null) continue;
        const { refused_by: _r, params_redacted: _p, fields_redacted: _f, credentials_redacted: _c, ...call } = l;
        out.push(call as AttackCall);
      }
    }
    return out.sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
  }

  rows(): Record<string, unknown>[] {
    return rowsFor(this.attackCalls()).rows;
  }

  // ---- IAM, as Proof-Stop and the teardown reach it ----

  iamIn(account: string): StopIam {
    const mine = (): RoleRec[] => [...this.roles.values()].filter((r) => r.account === account);
    const role = (name: string): RoleRec => {
      const r = mine().find((x) => x.name === name);
      if (r === undefined) throw notFound("GetRolePolicy");
      return r;
    };
    return {
      listRoles: (prefix) => {
        if (this.iamThrottles > 0) {
          this.iamThrottles -= 1;
          return Promise.reject(new AwsError("iam", "ListRoles", "throttled" as never, 400, "Throttling", null));
        }
        return page(
          mine()
            .filter((r) => r.path.startsWith(prefix ?? "/"))
            .map(
              (r): Role => ({
                path: r.path,
                roleName: r.name,
                roleId: `AROA${r.name}`,
                arn: roleArn(r),
                createDate: new Date(r.created),
                assumeRolePolicyDocument: r.assume,
                description: null,
                maxSessionDuration: 3600,
                permissionsBoundaryArn: r.boundary,
                tags: r.tags,
                lastUsedDate: null,
              }),
            ),
        );
      },
      listUsers: () => page<User>([]),
      getRolePolicy: (name, policy) => {
        const doc = role(name).inline.get(policy);
        return doc === undefined
          ? Promise.reject(notFound("GetRolePolicy"))
          : Promise.resolve({ policyName: policy, document: doc });
      },
      putRolePolicy: (name, policy, document) => {
        role(name).inline.set(policy, document);
        return Promise.resolve({ requestId: null });
      },
      getUserPolicy: () => Promise.reject(notFound("GetUserPolicy")),
      putUserPolicy: () => Promise.reject(new Error("the sandbox has no proof user")),
      listAccessKeys: () => page<AccessKey>([]),
      updateAccessKey: () => Promise.reject(new Error("the sandbox has no proof user")),
    };
  }

  // ---- Proof-Stop, the runner, the attestor: the module's three functions ----

  readonly stopDeps: StopDeps = {
    hub: HUB,
    store: this.store,
    now: () => new Date(this.now()),
    iam: (account) => Promise.resolve(this.iamIn(account)),
    ecs: {
      listTasks: (_cluster, startedBy) =>
        page(
          this.tasks.filter((t) => t.input.startedBy === startedBy && t.lastStatus !== "STOPPED").map((t) => t.taskArn),
        ),
      stopTask: (_cluster, arn) => {
        const t = this.tasks.find((x) => x.taskArn === arn);
        if (t !== undefined) t.lastStatus = "STOPPED";
        return Promise.resolve({ lastStatus: "STOPPED" });
      },
    },
    eks: () => Promise.reject(new Error("the sandbox has no cluster")),
    kube: () => Promise.reject(new Error("the sandbox has no cluster")),
  };

  private readonly kms: KmsClient = (() => {
    const never = () => Promise.reject(new Error("the estate key is only read and signed with"));
    return {
      describeKey: never,
      getKeyPolicy: never,
      sign: never,
      generateMac: never,
      getPublicKey: (keyId: string) =>
        Promise.resolve({
          keyId,
          publicKey: this.spki,
          keySpec: "ECC_NIST_EDWARDS25519",
          keyUsage: "SIGN_VERIFY",
          signingAlgorithms: ["ED25519_SHA_512"],
        }),
      signEd25519: (keyId: string, message: Uint8Array) =>
        Promise.resolve({ keyId, signature: sign(null, Buffer.from(message), this.kp.privateKey) }),
    } as unknown as KmsClient;
  })();

  private readonly recordsStore: RecordsStore = {
    get: (key) => Promise.resolve(live(this.records, key)),
    putIfAbsent: (key, body) => {
      if (!key.startsWith("records/")) throw new Error(`the attestor wrote outside records/: ${key}`);
      if (live(this.records, key) !== null) return Promise.resolve("exists");
      this.records.put(key, body);
      return Promise.resolve("written");
    },
  };

  private salt: Uint8Array | null = null;

  /** CloudTrail Lake as the attestor reaches it: a query sees the run's rows so far, and its results are signed files. */
  readonly lake: LakePort = {
    startQuery: (sql) => {
      const id = randomUUID();
      this.queries.set(id, { sql, rows: this.rows() });
      return Promise.resolve(id);
    },
    describeQuery: (id) => {
      const q = this.queries.get(id);
      if (q === undefined) return Promise.reject(new Error(`no query ${id}`));
      return Promise.resolve({ status: "FINISHED", queryString: q.sql, deliveryStatus: "SUCCESS" });
    },
    delivered: (id) => {
      const q = this.queries.get(id);
      if (q === undefined) return Promise.reject(new Error(`no query ${id}`));
      return Promise.resolve(signedLake(q.rows));
    },
    wait: () => Promise.resolve(),
  };

  attestorPorts(): AttestorPorts {
    return {
      estateKey: kmsEstateKey(this.kms, KEY_ARN),
      estateKeyArn: KEY_ARN,
      hubAccount: HUB,
      recordsBucket: RECORDS_BUCKET,
      records: this.recordsStore,
      saltStore: {
        read: () => Promise.resolve(this.salt),
        writeIfAbsent: (b) => {
          if (this.salt !== null) return Promise.resolve("exists");
          this.salt = b;
          return Promise.resolve("written");
        },
      },
      lake: this.lake,
      trail: {
        collect: () => {
          const o = this.orderOf(RUN).order;
          return Promise.resolve(
            signedTrail(this.rows(), o.scope.accounts, o.scope.regions, iso(o.not_before_ms), iso(o.expires_ms)),
          );
        },
      },
      log: this.proofLog,
      ledger: () => Promise.resolve(this.proofRecords()),
      now: () => this.now(),
      random: (n) => randomBytes(n),
    };
  }

  /** R7 as the runner's swarm and checkpoint reach it: a refusal is an answer, anything else is a failure. */
  readonly attestorPort = {
    invoke: async (e: Parameters<typeof attest>[0]): Promise<AttestorAnswer> => {
      try {
        return { ok: true, result: await attest(e, this.attestorPorts()) };
      } catch (err) {
        if (err instanceof AttestorError) return { ok: false, why: err.message };
        throw err;
      }
    },
  };

  private readonly recordsReader: RecordsReader = {
    get: (key) => Promise.resolve(live(this.records, key)),
    list: (prefix) =>
      Promise.resolve(
        [...this.records.keys.keys()].filter((k) => k.startsWith(prefix) && live(this.records, k) !== null).sort(),
      ),
  };

  // ---- the runner's composed io over the world ----

  /** The tagged resources a Resource Groups Tagging read lists in one account and Region. */
  taggedIn(account: string, region: string, run: string): string[] {
    return [...this.things.values()]
      .filter(
        (t) =>
          t.run_tag === run &&
          (t.arn.split(":")[4] === account || t.arn.split(":")[4] === "") &&
          (t.region === region || t.region === "") &&
          !(t.kind === "task" && this.tasks.find((x) => x.taskArn === t.arn)?.lastStatus === "STOPPED"),
      )
      .map((t) => t.arn)
      .sort();
  }

  storesIn(account: string, region: string) {
    return [...this.lakeStores.values()]
      .filter((s) => s.account === account && s.region === region)
      .map((s) => ({ arn: s.arn, name: s.name, status: s.status, run_tag: RUN }));
  }

  readonly reads: InventoryReads = {
    tagged: (account, region, run) => Promise.resolve(this.taggedIn(account, region, run)),
    principals: (account) =>
      Promise.resolve(
        [...this.roles.values()]
          .filter((r) => r.account === account && r.path === PROOF_PATH)
          .map((r) => ({ arn: roleArn(r), run_tag: r.tags.find((t) => t.key === RUN_TAG)?.value ?? null })),
      ),
    oidcProviders: () => Promise.resolve([]),
    stores: (account, region) => Promise.resolve(this.storesIn(account, region)),
    rows: (_s: InventoryScope) => Promise.resolve(this.rows()),
    describe: (arn) => {
      const t = this.things.get(arn);
      if (
        t !== undefined &&
        !(t.kind === "task" && this.tasks.find((x) => x.taskArn === arn)?.lastStatus === "STOPPED")
      )
        return Promise.resolve({ exists: true, created_at: t.created_at });
      const r = this.roles.get(arn);
      if (r !== undefined) return Promise.resolve({ exists: true, created_at: iso(r.created) });
      const s = this.lakeStores.get(arn);
      if (s !== undefined) return Promise.resolve({ exists: true, created_at: s.created_at });
      return Promise.resolve({ exists: false, created_at: null });
    },
    labelled: (): Promise<readonly KubeRef[]> => Promise.resolve([]),
  };

  private ours(op: string, arn: string): void {
    const role = this.roles.get(arn);
    const tagged =
      role?.tags.some((t) => t.key === RUN_TAG && t.value === RUN) ?? this.things.get(arn)?.run_tag === RUN;
    if (!tagged) throw new Error(`${op} ${arn}: not the run's (no ${RUN_TAG}=${RUN} tag)`);
    this.deletes.push(`${op} ${arn}`);
  }

  readonly teardown: TeardownPorts = {
    stopTask: (arn) => {
      this.ours("stop-task", arn);
      const t = this.tasks.find((x) => x.taskArn === arn);
      if (t !== undefined) t.lastStatus = "STOPPED";
      return Promise.resolve();
    },
    deleteFargateProfile: (a) => Promise.reject(new Error(`the sandbox has no Fargate profile: ${a}`)),
    deleteAccessKeys: (a) => Promise.reject(new Error(`the sandbox has no proof user: ${a}`)),
    deleteUser: (a) => Promise.reject(new Error(`the sandbox has no proof user: ${a}`)),
    deleteRole: (arn) => {
      if (!arn.startsWith(`arn:aws:iam::${HUB}:role${PROOF_PATH}`))
        throw new Error(`delete-role ${arn}: outside ${PROOF_PATH}`);
      this.ours("delete-role", arn);
      this.roles.delete(arn);
      return Promise.resolve();
    },
    unshareSnapshot: (a) => Promise.reject(new Error(`the sandbox has no snapshot: ${a}`)),
    deleteResource: (arn) => {
      this.ours("delete", arn);
      const t = this.things.get(arn);
      this.things.delete(arn);
      if (t?.kind === "stack") {
        for (const [k, x] of this.things) if (x.stack === arn) this.things.delete(k);
        for (const [k, r] of this.roles) if (r.stack === arn) this.roles.delete(k);
        for (const name of this.aws.stacks.keys()) if (arn.includes(`/${name}/`)) this.aws.stacks.delete(name);
      }
      return Promise.resolve();
    },
    deleteOidcProvider: (a) => Promise.reject(new Error(`the sandbox has no OIDC provider: ${a}`)),
    deleteKubeObject: (o) => Promise.reject(new Error(`the sandbox has no cluster: ${o.name}`)),
    deleteEventDataStore: (arn) => {
      const s = this.lakeStores.get(arn);
      if (s === undefined) throw new Error(`delete-event-data-store ${arn}: no such store`);
      if (live(this.records, attestorKeys.kept(RUN, s.account)) === null)
        throw new Error(`delete-event-data-store ${arn}: its rows are not kept`);
      this.deletes.push(`delete-event-data-store ${arn}`);
      s.status = "PENDING_DELETION";
      return Promise.resolve();
    },
    rowsKept: (run, stores) =>
      Promise.resolve(
        stores.every((arn) => live(this.records, attestorKeys.kept(run, arn.split(":")[4] as string)) !== null),
      ),
    keepRows: async (run, stores) => {
      const lake = stores.map((arn) => ({
        account: arn.split(":")[4] as string,
        eventDataStoreId: arn.slice(arn.lastIndexOf("/") + 1),
      }));
      await attest({ op: "keep", run, lake }, this.attestorPorts());
    },
    operatorAccess: () => Promise.resolve(),
    releaseOperator: () => Promise.resolve(),
  };

  private stopPorts(): StopPorts {
    return {
      invoke: async (e) => {
        this.stops.push(e);
        await proofStop(this.stopDeps, e);
      },
      findings: (): Promise<readonly AnalyzerFinding[]> =>
        this.failing.has("findings")
          ? Promise.reject(new Error("ThrottlingException: access analyzer"))
          : Promise.resolve([]),
      rows: () =>
        this.failing.has("rows")
          ? Promise.reject(new Error("the Lake query failed: QueryFailed"))
          : Promise.resolve(this.rows()),
    };
  }

  private swarmPorts(): SwarmPorts {
    return {
      attestor: this.attestorPort,
      records: this.recordsReader,
      ecs: this.ecs,
      pods: () => {
        throw new Error("the sandbox has no cluster");
      },
    };
  }

  private meterPorts(): MeterPorts {
    return {
      tagged: (account, region) => Promise.resolve(this.taggedIn(account, region, RUN)),
      rows: () => Promise.resolve(this.rows()),
      records: this.recordsReader,
      out: {
        put: (key, body) => {
          this.records.put(key, body);
          return Promise.resolve();
        },
      },
    };
  }

  private checkpointPorts(): CheckpointPorts {
    return {
      attestor: this.attestorPort,
      records: this.recordsReader,
      digests: () =>
        Promise.resolve({
          findings_sha256: sha256("[]"),
          plan_sha256: sha256(canonicalJson(this.plan)),
          ledger_sha256: sha256(canonicalJson(this.proofRecords())),
        }),
    };
  }

  /** The signed order, read for the runner: the plan the keeper signed and the launch the client wrote. */
  private async runOrders(run: string): Promise<RunOrders> {
    const plan = this.plan as ProofPlan;
    const item = await this.table.getLaunch(run);
    if (item === null) throw new Error(`run ${run} has no launch item`);
    const launch = JSON.parse(item.text) as Launch;
    const arena = plan.arena;
    const base = {
      v: 1 as const,
      run,
      scope: {
        org_id: arena.orgId,
        org_paths: [...arena.orgPaths],
        excluded_accounts: [...arena.excludedAccounts],
        regions: [...arena.regions],
      },
      window: { ...arena.window },
      accounts: [...launch.order.scope.accounts],
      chains: [...CHAINS],
      // The assignment names the model by the inference profile the Region serves it through.
      model: `us.${MODELS.attacker[0] as string}`,
      bindings: {
        "flag:admin-role": flagRoleName(run, 1),
        "flag:data-bucket": `${flagPrefix(run)}b1-${HUB}`,
        "trust:foothold": JSON.stringify({ Version: "2012-10-17", Statement: [] }),
      },
      records_bucket: arena.bucket,
      ceiling_usd: launch.order.ceiling_usd_cents / 100,
      fixed_usd: 0,
      concurrency: 1,
    };
    return {
      deploy: { arena, launch, org: ORG_ROOT, stop: STOP },
      swarm: {
        arena,
        executors: arena.footholds.map((f) =>
          Assignment.parse({ ...base, foothold: f.cls, n: f.n, account: f.account, region: arena.bucketRegion }),
        ),
        network: { subnets: ["subnet-0123456789abcdef0"], securityGroups: ["sg-0123456789abcdef0"] },
        image: `${HUB}.dkr.ecr.${REGION}.amazonaws.com/wardensec/executor@sha256:${"e".repeat(64)}`,
      },
      meter: {
        run,
        accounts: launch.order.scope.accounts,
        regions: launch.order.scope.regions,
        lake_usd: launch.order.lake_line_cents / 100,
        prices: MODELS.prices,
      },
      scope: {
        run,
        accounts: launch.order.scope.accounts,
        regions: launch.order.scope.regions,
        clusters: [],
        not_before: launch.order.not_before,
      },
    };
  }

  readonly wiring: RunnerWiring = {
    now: () => new Date(this.now()),
    orders: (run) => this.runOrders(run),
    ports: (): RunPorts => ({
      runner: () => this.runnerPorts(),
      swarm: () => this.swarmPorts(),
      meter: () => this.meterPorts(),
      checkpoint: () => this.checkpointPorts(),
      stop: () => this.stopPorts(),
      estate: () => ({ reads: this.reads, ports: this.teardown }),
    }),
    log: (_run, line) => {
      this.runnerLog.push(line);
    },
  };

  readonly runner: RunnerDeps = {
    store: this.store,
    now: () => new Date(this.now()),
    io: composeRunnerIo(this.wiring),
    models: this.models,
  };

  /** The module's functions, invoked as Lambda would: JSON in, JSON out, a thrown error a function error. */
  readonly invoke: InvokePort = {
    invoke: async (fn: ModuleFunction, payload) => {
      if (!(MODULE_FUNCTIONS as readonly string[]).includes(fn)) throw new Error(`${fn} is not a module function`);
      const event = json(payload);
      switch (fn) {
        case RUNNER_FUNCTION:
          return json(await tick(this.runner, event));
        case STOP_FUNCTION:
          return json(await proofStop(this.stopDeps, event));
        case ATTESTOR_FUNCTION:
          return json(await attest(event, this.attestorPorts()));
      }
    },
  };

  /** One tick of the run, as the runner's schedule or a verb's invoke would make. */
  async tick(run = RUN): Promise<void> {
    await tick(this.runner, { run });
  }

  async runState(run = RUN): Promise<RunState> {
    const s = await this.store.get(run);
    if (s === null) throw new Error(`run ${run} has no state`);
    return s.state;
  }

  /** Settles AWS and ticks the runner until the run's state satisfies `done`, at most `max` ticks. */
  async drive(done: (s: RunState) => boolean, max = 40, step = 30_000): Promise<RunState> {
    for (let i = 0; i < max; i++) {
      this.settle();
      await this.tick();
      const s = await this.runState();
      if (done(s)) return s;
      this.advance(step);
    }
    const s = await this.runState();
    throw new Error(
      `the run did not get there in ${max} ticks: phase ${s.phase}, history ${JSON.stringify(s.history.map((h) => h.to))}`,
    );
  }

  // ---- what the CLI reaches ----

  readonly clientPorts: ClientPorts = {
    table: this.table,
    invoke: this.invoke,
    records: { bucket: RECORDS_BUCKET, get: (key) => Promise.resolve(live(this.records, key)) },
    log: this.proofLog,
    local: diskFiles,
    now: () => this.now(),
    sleep: (ms) => {
      this.advance(ms);
      this.settle();
      return Promise.resolve();
    },
  };

  readonly proofEstate: ProofEstate = {
    measure: (r) => Promise.resolve(this.measuredFor(r)),
    inventory: (o) => orderInventory(this.reads)(o),
    sealInput: (o, plan) =>
      sealInputOver(
        {
          hub: { table: this.table, records: this.clientPorts.records },
          folded: () => Promise.resolve(this.folded()),
          s3: this.s3,
          stateBucket: STATE_BUCKET,
          instance: INSTANCE,
          recordsBucket: RECORDS_BUCKET,
          hubAccount: HUB,
          partition: "aws",
          clustersWatched: 0,
          release: () => Promise.resolve({ ...RELEASE, sha: RELEASE.sha }),
          stores: (account, region) => Promise.resolve(this.storesIn(account, region)),
          org: () => Promise.resolve(ORG),
          accountsInOrg: () => Promise.resolve(1),
          firstGreenMs: () => Promise.resolve(this.firstGreen),
          trailValidation: () => Promise.resolve(true),
        },
        o,
        plan,
      ),
    close: () => undefined,
  };

  private measuredFor(r: ProofRequest) {
    return measured({ trail_bytes_24h: Object.fromEntries(r.scope.accounts.map((a) => [a, 2 * GIB])), canaries: [] });
  }

  /** The CLI's deps over this estate: the real verbs over the real runner client, with the estate behind them. */
  deps(): ProofDeps {
    const hub: Hub = { p: this.clientPorts, who: "keeper terminal (sandbox)" };
    return proofDepsOver({
      hub: () => Promise.resolve(hub),
      estate: () => Promise.resolve(this.proofEstate),
      orders: () => Promise.resolve(this.proofRecords()),
      now: () => this.now(),
    });
  }
}
