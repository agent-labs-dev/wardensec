import { listenerPolicyClient } from "../awslite/svc/listener-policy.js";
// A Defend verifier's world for the entry tests: the authority ledger of a Defend estate in one in-memory bucket, the
// state bucket in another, both behind the real awslite S3 client, and small fakes of the STS, IAM, Logs, SQS and SNS
// clients that record what they were asked.

import { createHash, createHmac } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import { setupCommitment } from "../authority/kernel/genesis.js";
import type { DefendClass, HoldMode } from "../authority/kernel/genesiscarry.js";
import { A17_READBACK_TAG, a17ReadbackRecord } from "../authority/kernel/genesiscarry.js";
import { GENESIS_TAG } from "../authority/kernel/read.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { HttpRequest, HttpResponse } from "../awslite/http.js";
import { s3Client } from "../awslite/s3.js";
import { autoScalingClient } from "../awslite/svc/autoscaling.js";
import { ec2Client, ecsIsolationClient } from "../awslite/svc/ec2.js";
import { type IamClient, iamClient } from "../awslite/svc/iam.js";
import type { AssumeRoleInput } from "../awslite/svc/sts.js";
import { wafv2Client } from "../awslite/svc/wafv2.js";
import { runFenceWriter } from "../fence-writer/index.js";
import { parseUnknown } from "../json/parse.js";
import { obsLine } from "../obs/line.js";
import { DENY_ALL_DOCUMENT } from "../verifier/actions/held-docs.js";
import type { SessionKeys, TrailRecord } from "../verifier/hands/transport.js";
import { queueUrlOf } from "../verifier/intake/index.js";
import { intakeRun, type VerifierWiring } from "../verifier/main.js";
import type { VerifierAws } from "../verifier/ports.js";
import { DENY_ALL } from "../verifier/session-policy.js";
import { newFoldMemo } from "../verifier/steps.js";
import { newActMemo } from "../verifier/steps-acts.js";
import { newHoldMemo } from "../verifier/steps-hold.js";
import type { Steps } from "../verifier/sweep.js";
import { FakeAws } from "../verifier/testing/fake-aws.js";
import { type Refused, sessionGate } from "../verifier/testing/session-gate.js";
import { newProbeMemo } from "../verifier/tick.js";
import { Bucket, s3Error } from "./__fixtures__/awslite-bucket.js";
import { ACCOUNT, type Key, type Ledger, SETUP_CODE } from "./authority-ledger.js";
import { estate } from "./defend-authority.js";

export const REGION = "eu-west-1";
export const STATE_BUCKET = "wardensec-state-111122223333";
/** The hub's InstallId: the verifier's instance and state prefix (wardensec/<id>/). */
export const INSTALL_ID = "a2b3c4d5";
const CREDS = {
  accessKeyId: "AKIDEXAMPLE",
  secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  sessionToken: "t",
};

/** The estate's Defend account, where the act's target lives (the act vector's). */
export const TARGET_ACCOUNT = "444455556666";
export const DENY_ALL_ARN = `arn:aws:iam::${TARGET_ACCOUNT}:policy/wardensec/Wardensec-Defend-DenyAll`;
export const ACT_ROLE_ARN = `arn:aws:iam::${TARGET_ACCOUNT}:role/Wardensec-Defend-Act`;

/** A role's unique id as IAM would answer it: AROA and sixteen characters, fixed by the ARN. */
export function uniqueIdOf(arn: string): string {
  return `AROA${createHash("sha256").update(arn).digest("hex").slice(0, 16).toUpperCase()}`;
}

/** A stand-in for KMS GenerateMac under the confirm key: an HMAC under a key only this harness holds. */
export function confirmMac(message: Uint8Array): Uint8Array {
  return new Uint8Array(createHmac("sha256", "wd-world-confirm-key").update(message).digest());
}

export interface Published {
  readonly topic: string;
  readonly subject: string;
  readonly message: string;
}

export interface Echoed {
  readonly group: string;
  readonly stream: string;
  readonly message: string;
}

/**
 * A call's request parameters as CloudTrail records them: IAM's scalars are the query's own, and its tag lists are
 * CloudTrail's `tags: [{ key, value }]` and `tagKeys: [..]`; EC2's lists and structures are CloudTrail's `items` shapes
 * (the tags and the snapshot share change the EC2 hands make).
 */
function trailParams(c: { readonly operation: string; readonly params: Readonly<Record<string, string>> }): unknown {
  const p = c.params;
  const indexed = (re: RegExp) =>
    Object.entries(p)
      .map(([k, v]) => [re.exec(k), v] as const)
      .filter((x): x is readonly [RegExpExecArray, string] => x[0] !== null);
  if (c.operation === "CreateTags" || c.operation === "DeleteTags") {
    const ids = indexed(/^ResourceId\.\d+$/).map(([, v]) => ({ resourceId: v }));
    const tags = new Map<string, { key: string; value?: string }>();
    for (const [m, v] of indexed(/^Tag\.(\d+)\.(Key|Value)$/)) {
      const t = tags.get(m[1] as string) ?? { key: "" };
      if (m[2] === "Key") t.key = v;
      else t.value = v;
      tags.set(m[1] as string, t);
    }
    return { resourcesSet: { items: ids }, tagSet: { items: [...tags.values()] } };
  }
  if (/^(Untag|Tag)(Role|User)$/.test(c.operation)) {
    const out: Record<string, unknown> = {};
    const tags = new Map<string, { key: string; value?: string }>();
    const keys: string[] = [];
    for (const [k, v] of Object.entries(p)) {
      const tag = /^Tags\.member\.(\d+)\.(Key|Value)$/.exec(k);
      if (tag !== null) {
        const t = tags.get(tag[1] as string) ?? { key: "" };
        if (tag[2] === "Key") t.key = v;
        else t.value = v;
        tags.set(tag[1] as string, t);
      } else if (/^TagKeys\.member\.\d+$/.test(k)) keys.push(v);
      else out[k] = v;
    }
    if (tags.size > 0) out.Tags = [...tags.values()];
    if (keys.length > 0) out.TagKeys = keys;
    return out;
  }
  if (c.operation === "ModifyNetworkInterfaceAttribute") {
    const groups = indexed(/^SecurityGroupId\.\d+$/).map(([, v]) => ({ groupId: v }));
    return { networkInterfaceId: p.NetworkInterfaceId, groupSet: { items: groups } };
  }
  if (c.operation === "EnterStandby" || c.operation === "ExitStandby") {
    const instanceIds = indexed(/^InstanceIds\.member\.\d+$/).map(([, v]) => v);
    return {
      autoScalingGroupName: p.AutoScalingGroupName,
      instanceIds,
      ...(p.ShouldDecrementDesiredCapacity === undefined
        ? {}
        : { shouldDecrementDesiredCapacity: p.ShouldDecrementDesiredCapacity === "true" }),
    };
  }
  if (c.operation === "ModifySnapshotAttribute") {
    const change: Record<string, { items: Record<string, string>[] }> = {};
    for (const [m, v] of indexed(/^CreateVolumePermission\.(Add|Remove)\.\d+\.(UserId|Group)$/)) {
      const side = (m[1] as string).toLowerCase();
      const list = change[side] ?? { items: [] };
      list.items.push(m[2] === "UserId" ? { userId: v } : { group: v });
      change[side] = list;
    }
    return { snapshotId: p.SnapshotId, attributeType: "CREATE_VOLUME_PERMISSION", createVolumePermission: change };
  }
  return p;
}

export class VerifierWorld {
  readonly L: Ledger;
  /** The founder's passkey: the one keeper of this estate. */
  readonly key: Key;
  /** the second keeper's key, when the estate was founded with two (`keepers: 2`). */
  readonly key2: Key | null;
  readonly authority: Bucket;
  readonly state: Bucket;
  readonly echoes: Echoed[] = [];
  readonly assumes: AssumeRoleInput[] = [];
  /** The hub role's tags as IAM answers them; a test may change them. */
  tags: Record<string, string>;
  /** Set false to make every STS assume fail. */
  stsWorks = true;
  /** The instant the wake runs at. */
  at: number;
  readonly lines: string[] = [];
  readonly #gate = sessionGate();
  /**
   * The target account: IAM over the real awslite client, every call recorded with the key that made it, and each
   * act-role session held to the inline session policy it was assumed with.
   */
  readonly fake: FakeAws;
  readonly targetAccount: string;
  /** The requests a session policy refused, in order. */
  get refused(): readonly Refused[] {
    return this.#gate.refused;
  }
  readonly published: Published[] = [];
  /** every fence writer invoke, by the session that made it, and its answer. */
  readonly invokes: { fn: string; qualifier: string; payload: unknown; caller: string; answer: unknown }[] = [];
  /** the fence writer's role on the target account, as its own function runs it. */
  readonly writerRole = "Wardensec-Defend-FenceWriter";
  /** The SourceIdentity each assumed session's access key carries, for the trail. */
  readonly sourceOf = new Map<string, string>();
  /** Set false to make every CloudTrail lookup fail (throttled). */
  trailWorks = true;
  /** The queues by URL: each message in order, and the receipts taken and not yet visible again. */
  readonly queued = new Map<string, { receiptHandle: string; body: string }[]>();
  readonly inflight = new Set<string>();
  #receipts = 0;

  /** Sends one message to the queue named by its ARN (an environment value). */
  send(queueArn: string, body: string): void {
    const url = queueUrlOf(queueArn);
    const q = this.queued.get(url) ?? [];
    q.push({ receiptHandle: `r${++this.#receipts}`, body });
    this.queued.set(url, q);
  }

  /** Messages still on the queue named by its ARN, received or not. */
  onQueue(queueArn: string): number {
    return this.queued.get(queueUrlOf(queueArn))?.length ?? 0;
  }

  /** The visibility timeout passes: every message received and not deleted can be received again. */
  redeliver(): void {
    this.inflight.clear();
  }

  /** `held`: the target account joins the Defend scope in that hold mode (re-assertion). */
  /**
   * `witness: false` founds the estate without a Witness: the verifier reads no checkpoint, so a solo record it must
   * see applied (one past its lock, such as a `defend.order`) can only mature in its fold where no Witness is bound.
   */
  /** `classes`: the Defend action classes the genesis carries, when not the identity and contain classes. */
  /** `stateBucket`: the state bucket's name, when a test needs the hub's own form of it (the signer reads only that). */
  constructor(
    o: {
      readonly held?: HoldMode["mode"];
      readonly witness?: boolean;
      readonly keepers?: 1 | 2;
      readonly classes?: readonly DefendClass[];
      readonly clusters?: readonly string[];
      readonly stateBucket?: string;
      readonly targetAccount?: string;
      readonly settings?: Readonly<Record<string, Json>>;
      readonly params?: readonly Json[];
    } = {},
  ) {
    this.targetAccount = o.targetAccount ?? TARGET_ACCOUNT;
    this.fake = new FakeAws({ account: this.targetAccount, region: "us-east-1", authorise: this.#gate.authorise });
    this.state = new Bucket(o.stateBucket ?? STATE_BUCKET);
    const held: HoldMode[] =
      o.held === "account"
        ? [{ account_id: this.targetAccount, mode: "account" }]
        : o.held === "organisation"
          ? [
              {
                account_id: this.targetAccount,
                mode: "organisation",
                policy_ids: { hold: "p-aaaaaaaa", hub: "p-bbbbbbbb", sts: "p-cccccccc" },
              },
            ]
          : [];
    const { L, a, b } = estate(o.keepers !== 2, o.settings, held, {
      ...(o.params === undefined ? {} : { params: o.params }),
      ...(o.witness === false ? { witness: false } : {}),
      ...(o.classes === undefined ? {} : { classes: o.classes }),
      clusters: o.clusters,
    });
    this.L = L;
    this.key = a;
    this.key2 = b;
    this.authority = new Bucket(L.bucket);
    for (const v of L.hub) {
      this.authority.clock = () => v.lm;
      this.authority.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
    }
    this.authority.clock = null;
    this.tags = {
      [GENESIS_TAG]: setupCommitment(SETUP_CODE) as string,
      [A17_READBACK_TAG]: a17ReadbackRecord(this.genesisSha256) as string,
    };
    this.at = L.t + 60_000;
    // DenyAll as the template writes it: re-assertion compares the live document before it attaches again.
    this.fake.addPolicy(DENY_ALL(this.targetAccount), canon(DENY_ALL_DOCUMENT));
    this.fake.addRole("ci-deployer");
  }

  /**
   * The trail the target account holds: every write the fake recorded, newest first as LookupEvents answers, under the
   * access key that made it and the identity CloudTrail would write for its caller (the act role's session with its
   * SourceIdentity, another role's session by its issuer and unique id, or the root user).
   */
  trail(attribute: { readonly key: string; readonly value: string }): TrailRecord[] {
    return this.fake.calls
      .map((c, i) => ({ c, i, key: this.fake.keyOf.get(c) ?? "" }))
      .filter(({ c }) => c.outcome === "ok" && !/^(Get|List)/.test(c.operation))
      .filter(({ c, key }) =>
        attribute.key === "AccessKeyId"
          ? key === attribute.value
          : c.params.RoleName === attribute.value ||
            c.params.UserName === attribute.value ||
            c.params.SnapshotId === attribute.value ||
            Object.entries(c.params).some(([k, v]) => /^ResourceId\.\d+$/.test(k) && v === attribute.value),
      )
      .reverse()
      .map(({ c, i, key }) => {
        const arn = this.fake.callerOfKey(key)?.principal ?? "";
        const root = /:root$/.test(arn);
        const userIdentity = root
          ? { type: "Root", arn, principalId: this.targetAccount, accessKeyId: key }
          : {
              type: "AssumedRole",
              accessKeyId: key,
              sessionContext: {
                sessionIssuer: { type: "Role", arn, principalId: uniqueIdOf(arn), userName: arn.split("/").pop() },
                ...(this.sourceOf.has(key) ? { sourceIdentity: this.sourceOf.get(key) } : {}),
              },
            };
        return {
          eventName: c.operation,
          eventSource: `${c.service}.amazonaws.com`,
          eventTime: new Date(i * 1000),
          readOnly: "false",
          accessKeyId: key,
          cloudTrailEvent: JSON.stringify({ eventName: c.operation, userIdentity, requestParameters: trailParams(c) }),
        };
      });
  }

  /** An IAM client acting as `principal` (a role ARN, or the account's root ARN) on the target account. */
  actor(principal: string): IamClient {
    return iamClient({
      region: "us-east-1",
      credentials: this.fake.credentialsFor({ name: principal.split("/").pop() ?? principal, principal }),
      transport: this.fake.transport,
    });
  }

  /** sha256 of position 0's stored bytes: WD_GENESIS_SHA256. */
  get genesisSha256(): string {
    return this.L.genesisHash as string;
  }

  get env(): Record<string, string> {
    return {
      WD_INSTALL_ID: INSTALL_ID,
      WD_STATE_BUCKET: this.state.name,
      WD_AUTHORITY_BUCKET: this.L.bucket,
      WD_HUB_ACCOUNT: ACCOUNT,
      WD_SIGNING_HOST: "sign.wd.example.test",
      WD_GENESIS_SHA256: this.genesisSha256,
      WD_RELEASE: "v1.0.0",
      WD_DEFEND_EIP: "203.0.113.7",
      WD_STS_VPCE_DNS: "vpce-0123456789abcdef0-abcdefgh.sts.eu-west-1.vpce.amazonaws.com",
      WD_TRAIL_QUEUE: `arn:aws:sqs:${REGION}:${ACCOUNT}:wardensec-defend-trail`,
      WD_INTAKE_QUEUE: `arn:aws:sqs:${REGION}:${ACCOUNT}:wardensec-defend-intake`,
      WD_ORDER_QUEUE: `arn:aws:sqs:${REGION}:${ACCOUNT}:wardensec-defend-orders`,
      WD_ORDER_WIDE_QUEUE: `arn:aws:sqs:${REGION}:${ACCOUNT}:wardensec-defend-orders-wide`,
      WD_PAGER_TOPIC: `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
      WD_CONFIRM_MAC_ARN: `arn:aws:kms:${REGION}:${ACCOUNT}:key/1234abcd-12ab-34cd-56ef-1234567890ab`,
      AWS_REGION: REGION,
      NODE_OPTIONS: "--disallow-code-generation-from-strings",
    };
  }

  /** One transport for both buckets, routed by host as S3 addresses them. */
  readonly transport = (req: HttpRequest): Promise<HttpResponse> => {
    if (req.host.startsWith(`${this.authority.name}.`)) return this.authority.transport(req);
    if (req.host.startsWith(`${this.state.name}.`)) return this.state.transport(req);
    return Promise.resolve(s3Error(404, "NoSuchBucket"));
  };

  async intake(): Promise<void> {
    // Model LookupEvents latency on the intake's clock, leaving the surrounding test timeline under its own control.
    let at = this.at;
    const afterLookup = () => {
      at += 1_000;
      return at;
    };
    await intakeRun(
      () => this.env,
      () => this.aws(afterLookup),
      () => at,
      obsLine({ component: "verifier", write: () => undefined }),
    );
  }

  aws(lookupTime: () => number = () => this.at): VerifierAws {
    const s3 = s3Client({ region: REGION, credentials: () => CREDS, transport: this.transport });
    const sts = {
      assumeRole: (input: AssumeRoleInput) => {
        this.assumes.push(input);
        if (!this.stsWorks) return Promise.reject(new Error("AccessDenied"));
        const tags = Object.fromEntries((input.tags ?? []).map((t) => [t.key, t.value]));
        const keys = this.fake.credentialsFor({
          name: input.roleSessionName,
          principal: `arn:aws:iam::${this.targetAccount}:role/Wardensec-Defend-Act`,
          principalTags: tags,
          ...(input.policy === undefined ? {} : { sessionPolicy: parseUnknown(input.policy) }),
        })();
        if (input.sourceIdentity !== undefined) this.sourceOf.set(keys.accessKeyId, input.sourceIdentity);
        return Promise.resolve({
          credentials: { ...CREDS, ...keys, sessionToken: "t", expiration: new Date(this.at + 900_000) },
          assumedRoleArn: `${input.roleArn}/${input.roleSessionName}`,
          assumedRoleId: "AROAEXAMPLE:x",
          sourceIdentity: input.sourceIdentity ?? null,
          packedPolicySize: 10,
          date: new Date(this.at),
        });
      },
    };
    return {
      region: REGION,
      s3,
      sts,
      historyS3: s3,
      historySts: sts,
      historyTrailAs: () => ({
        lookupEvents: () => Promise.resolve({ items: [], next: null, date: new Date(lookupTime()) }),
      }),
      iam: {
        listRoleTags: async () => ({
          items: Object.entries(this.tags).map(([key, value]) => ({ key, value })),
          next: null,
        }),
      },
      logs: {
        putLogEvents: (group, stream, events) => {
          for (const e of events) this.echoes.push({ group, stream, message: e.message });
          return Promise.resolve({ accepted: true as const });
        },
        createLogStream: async () => true,
      },
      sqs: {
        receiveMessage: (url, o) => {
          const got = (this.queued.get(url) ?? []).filter((m) => !this.inflight.has(m.receiptHandle));
          const out = got.slice(0, o?.maxNumberOfMessages ?? 1);
          for (const m of out) this.inflight.add(m.receiptHandle);
          return Promise.resolve(out.map((m) => ({ ...m, messageId: m.receiptHandle, md5OfBody: "", attributes: {} })));
        },
        deleteMessageBatch: (url, entries) => {
          const handles = new Set(entries.map((e) => e.receiptHandle));
          this.queued.set(
            url,
            (this.queued.get(url) ?? []).filter((m) => !handles.has(m.receiptHandle)),
          );
          return Promise.resolve({ deleted: entries.map((e) => e.id), failed: [] });
        },
      },
      sns: {
        publish: (topic, message, o) => {
          this.published.push({ topic, subject: o?.subject ?? "", message });
          return Promise.resolve({ messageId: `m${this.published.length}` });
        },
      },
      kms: {
        generateMac: (keyId, message) => Promise.resolve({ keyId, mac: Buffer.from(confirmMac(message)) }),
      },
      iamAs: (keys: SessionKeys) =>
        iamClient({ region: "us-east-1", credentials: () => keys, transport: this.fake.transport }),
      ec2As: (keys: SessionKeys, region: string) =>
        ec2Client({ region, credentials: () => keys, transport: this.fake.transport }),
      asgAs: (keys: SessionKeys, region: string) =>
        autoScalingClient({ region, credentials: () => keys, transport: this.fake.transport }),
      ecsAs: (keys: SessionKeys, region: string) =>
        ecsIsolationClient({ region, credentials: () => keys, transport: this.fake.transport }),
      listenerAs: (keys: SessionKeys, region: string) =>
        listenerPolicyClient({ region, credentials: () => keys, transport: this.fake.transport }),
      wafAs: (keys: SessionKeys, region: string) =>
        wafv2Client({ region, credentials: () => keys, transport: this.fake.transport }),
      invokeAs: (keys: SessionKeys) => ({
        invoke: (fn: string, qualifier: string, payload: Readonly<Record<string, unknown>>) =>
          this.invokeWriter(keys, fn, qualifier, payload),
      }),
      lastUseAs: (keys: SessionKeys) =>
        iamClient({ region: "us-east-1", credentials: () => keys, transport: this.fake.transport }),
      iamReadAs: (keys: SessionKeys) =>
        iamClient({ region: "us-east-1", credentials: () => keys, transport: this.fake.transport }),
      trailAs: () => ({
        lookupAll: (input) =>
          Promise.resolve(
            this.trailWorks && input.attribute !== undefined
              ? { outcome: "read" as const, events: this.trail(input.attribute) as never }
              : { outcome: "throttled" as const },
          ),
      }),
    };
  }

  /** The target account's fence writer (src/fence-writer/index.ts), run as its own role over the fake estate. */
  fenceRecoveryReady = true;

  async invokeWriter(keys: SessionKeys, fn: string, qualifier: string, payload: unknown): Promise<string> {
    const caller = this.fake.callerOfKey(keys.accessKeyId);
    const tags = caller?.principalTags ?? {};
    const allowed =
      caller?.principal === `arn:aws:iam::${this.targetAccount}:role/Wardensec-Defend-Act` &&
      fn === "wardensec-fence-writer" &&
      (qualifier === "live" ||
        (this.fenceRecoveryReady &&
          ((qualifier === "ready" && tags["wd-mode"] === "act") ||
            (qualifier === "recovery" && tags["wd-mode"] === "revert")))) &&
      ["aws.iam.role.fence", "aws.iam.user.fence"].includes(tags["wd-action"] ?? "") &&
      ["act", "revert"].includes(tags["wd-mode"] ?? "");
    if (!allowed) throw Object.assign(new Error("AccessDeniedException"), { code: "AccessDeniedException" });
    if (
      qualifier === "ready" ||
      (this.fenceRecoveryReady &&
        (qualifier === "recovery" || qualifier === "live") &&
        typeof payload === "object" &&
        payload !== null &&
        Object.keys(payload).length === 0)
    )
      return JSON.stringify({ protocol: "managed-fence-v1" });
    const iam = iamClient({
      region: "us-east-1",
      credentials: this.fake.credentialsFor({
        name: this.writerRole,
        principal: `arn:aws:iam::${this.targetAccount}:role/${this.writerRole}`,
      }),
      transport: this.fake.transport,
    });
    const answer = await runFenceWriter(
      JSON.parse(JSON.stringify(payload)),
      {
        iam,
        account: this.targetAccount,
        install: INSTALL_ID,
        protected: [],
        now: () => this.at,
        // The world's clock moves only when a test moves it: a settle wait reads again at once.
        sleep: () => Promise.resolve(),
      },
      qualifier === "recovery",
    );
    this.invokes.push({ fn, qualifier, payload, caller: caller?.name ?? "", answer });
    return JSON.stringify(answer);
  }

  /** The ticks the echo received, parsed. */
  ticks(): Record<string, unknown>[] {
    return this.echoes.map((e) => JSON.parse(e.message) as Record<string, unknown>).filter((t) => t.kind === "tick");
  }

  /** Fresh warm-process memos, kept across sweeps by a test that runs several. */
  memos() {
    return { memo: newProbeMemo(), foldMemo: newFoldMemo(), actMemo: newActMemo(), holdMemo: newHoldMemo() };
  }

  wiring(parts: Partial<Steps> = {}, memos = this.memos()): VerifierWiring {
    return {
      env: () => this.env,
      aws: () => this.aws(),
      now: () => this.at,
      log: obsLine({ component: "verifier", write: (line: string) => void this.lines.push(line) }),
      // A plan step's retry pause moves the world's clock instead of waiting.
      sleep: (ms: number) => {
        this.at += ms;
        return Promise.resolve();
      },
      ...memos,
      parts,
    };
  }
}
