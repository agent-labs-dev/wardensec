import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  FIXTURE_OUTCOME,
  FIXTURE_PARAMS_SHA,
  fixtureLedger,
  fixtureObjects,
  type MemoryReleaseObjects,
  trustOutcome,
} from "../authority/__fixtures__/trust-release.js";
import { canon } from "../authority/kernel/canon.js";
import { FOLD_DEGRADED_CAUSES } from "../authority/kernel/fold.js";
import { foundingTranscript } from "../authority/kernel/founding-transcript.js";
import { ownerCommitment, ownerFingerprint, setupCommitment } from "../authority/kernel/genesis.js";
import { valueSha256 } from "../authority/kernel/policykeys.js";
import { recordKey } from "../authority/kernel/record.js";
import { recoveryCommitment } from "../authority/kernel/regenesis.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import { NO_RUN_FACTS } from "../authority/run-facts.js";
import type { HubSession } from "../aws/identity.js";
import { AwsError, type HttpRequest, type Transport, TransportError } from "../awslite/http.js";
import { s3Client } from "../awslite/s3.js";
import { retirementS3 } from "../awslite/s3-retirement.js";
import { emfLine } from "../obs/emf.js";
import { isLogEvent } from "../obs/events.js";
import { authorityPhase } from "../run/authority.js";
import type { StepContext } from "../run/lifecycle.js";
import { Bucket, s3Error } from "../testing/__fixtures__/awslite-bucket.js";
import {
  ACCOUNT,
  BUCKET,
  DAY,
  iso,
  type Key,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
  SETUP_CODE,
} from "../testing/authority-ledger.js";
import { memoryStore } from "../testing/authority-run.js";
import { authorityHub } from "../verifier/ports.js";
import { Clock, capture, envelopeOf, notaryConfig, notaryDeps, stage } from "./__fixtures__/notary.js";
import { NOTARY_REFUSALS } from "./admit.js";
import { GENESIS_CLAIM_KEY } from "./genesis-claim.js";
import {
  accountOf,
  awsliteReleaseObjects,
  configFromEnvironment,
  createNotary,
  handler,
  MAX_AHEAD_MS,
  NOTARY_FUNCTION,
  NOTARY_NAMESPACE,
  NOTARY_REFUSED,
  NOTARY_ROLE,
  NOTARY_WRITTEN,
  type NotaryAnswer,
  NotaryConfigError,
  readAndFold,
} from "./handler.js";
import { genesisOpening } from "./opening.js";
import { awsStore, GENESIS_COMMITMENT_TAG, READ_MISSES } from "./store.js";

// The notary's handler against an in-memory versioned S3 (the awslite fake), through the real awslite client: junk,
// oversize, foreign and refused-for-license records are not written; the one write carries exactly the headers of and
// no others; every line it logs is a catalogue event holding the position, kind, class and refusal word only; every
// refusal is a NotaryRefusal; each outcome is one embedded count.

const K1 = keeperId(1);
const CREDS = {
  accessKeyId: "ASIAEXAMPLEEXAMPLE01",
  secretAccessKey: "secretsecretsecretsecretsecretsecretsecr",
  sessionToken: "sessiontokensessiontoken",
};
const ARN = `arn:aws:lambda:eu-west-1:${ACCOUNT}:function:wardensec-authority-notary:live`;
const person = (keeper: string) => ({ keeper_id: keeper, email_hmac: "b".repeat(64), display: "CD" });

// `install` runs the notary as the hub stack configures it: the install id in WARDEN_INSTALL_ID and in the bucket name.
// `o.empty` leaves the bucket empty (the genesis built, not stored); `o.iam` reads the hub role's tags in place of the
// one that answers this ledger's commitment.
// `o.after` runs once a request has been answered, so a test can make one take time.
function setup(
  install?: string,
  o: {
    empty?: boolean;
    iam?: Parameters<typeof awsStore>[1];
    extraKeys?: Key[];
    after?: (req: HttpRequest, clock: Clock) => void;
  } = {},
) {
  const L = install === undefined ? new Ledger() : new Ledger(ACCOUNT, install);
  const a = newKey(K1);
  const genesis = L.genesis([a, ...(o.extraKeys ?? [])]);
  if (o.empty === true) L.hub.length = 0;
  const clock = new Clock(L.t);
  const name = install === undefined ? BUCKET : `wardensec-authority-${ACCOUNT}-${install}-g01`;
  const bucket = new Bucket(name);
  bucket.clock = clock.now;
  for (const v of L.hub) {
    clock.t = v.lm;
    bucket.put(v.key, Buffer.from(v.bytes as Uint8Array).toString("utf8"));
  }
  const transport: Transport = async (req: HttpRequest) => {
    const res = await bucket.transport(req);
    o.after?.(req, clock);
    return res;
  };
  const opts = { region: "eu-west-1", credentials: () => CREDS, transport, now: () => new Date(clock.t) };
  const s3 = s3Client(opts);
  const iam = o.iam ?? {
    listRoleTags: () =>
      Promise.resolve({
        items: [{ key: GENESIS_COMMITMENT_TAG, value: setupCommitment(SETUP_CODE) ?? "" }],
        next: null,
      }),
  };
  const config =
    install === undefined
      ? notaryConfig()
      : configFromEnvironment({ WARDEN_AUTHORITY_BUCKET: name, WARDEN_INSTALL_ID: install }, ACCOUNT);
  const out = capture(clock);
  const ports = {
    config,
    store: awsStore(s3, iam, config, undefined, retirementS3(opts)),
    now: clock.now,
    log: out.log,
    metric: out.metric,
  };
  const notary = createNotary(ports);
  const foundingNotary = createNotary(ports, true);
  let head = L.head as Placed;
  const invite = (o: Parameters<Ledger["put"]>[3] = {}): Placed =>
    L.put(
      "keeper.invite",
      K1,
      { person: person(keeperId(2)), expires: iso(L.t + 6 * DAY) },
      { key: a, link: { prev: head }, ...o },
    );
  // Submits a record the ledger built, at its LastModified, and keeps the head in step with what landed.
  const submit = async (p: Placed | string, extra: Record<string, unknown> = {}): Promise<NotaryAnswer> => {
    if (typeof p !== "string") clock.t = p.lm;
    const answer = await notary({ op: "submit", record: typeof p === "string" ? p : envelopeOf(p), ...extra });
    if (answer.outcome === "landed" && typeof p !== "string")
      head = { ...p, seq: answer.seq, hash: answer.record_hash };
    return answer;
  };
  const puts = () => bucket.requests.filter((r) => r.method === "PUT");
  return {
    L,
    a,
    genesis,
    clock,
    bucket,
    s3,
    notary,
    foundingNotary,
    submit,
    invite,
    puts,
    out,
    ports,
    head: () => head,
  };
}

it("fetches the fold's first version on a timestamp tie, even after a warm read", async () => {
  const { bucket, ports } = setup();
  const original = bucket.objects[0];
  if (!original) throw new Error("missing genesis");
  await ports.store.read();
  const copy = bucket.put(recordKey(0), original.body.toString("utf8"));
  expect(copy.lastModified).toBe(original.lastModified);
  bucket.objects[1] = { ...copy, versionId: "a" };
  const { hub } = await ports.store.read();
  expect(hub?.filter((v) => v.bytes !== null).map((v) => v.version_id)).toEqual(["a"]);
  expect(hub?.find((v) => v.version_id === original.versionId)?.bytes).toBeNull();
  bucket.clock = () => Date.parse(original.lastModified) + 1000;
  bucket.objects[2] = { ...bucket.put(recordKey(0), "later"), versionId: "0" };
  expect((await ports.store.read()).hub?.filter((v) => v.bytes !== null).map((v) => v.version_id)).toEqual(["a"]);
});

it.each(["oversized", "missing", "malformed"] as const)(
  "refuses an invite without a listed checkpoint that is %s",
  async (failure) => {
    const f = setup();
    const invite = f.invite();
    f.clock.t = invite.lm;
    const key = "witness/2026-11-30T18:00:00Z";
    const config = { ...f.ports.config, checkpoint: { bucket: "checkpoint-fixture", prefix: "witness/" } };
    const iam = {
      listRoleTags: () =>
        Promise.resolve({
          items: [{ key: GENESIS_COMMITMENT_TAG, value: setupCommitment(SETUP_CODE) ?? "" }],
          next: null,
        }),
    };
    let gets = 0;
    const s3 = {
      ...f.s3,
      listObjects: () =>
        Promise.resolve({
          entries: [
            {
              key,
              lastModified: new Date(f.clock.t),
              etag: '"checkpoint"',
              storageClass: "STANDARD",
              size: failure === "oversized" ? 65_537 : 1,
            },
          ],
          truncated: false,
          nextContinuationToken: null,
          date: null,
        }),
      getObject: (bucket: string, name: string, options: Parameters<typeof f.s3.getObject>[2]) => {
        if (bucket !== config.checkpoint.bucket) return f.s3.getObject(bucket, name, options);
        gets++;
        if (failure === "missing")
          return Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
        return Promise.resolve({
          body: Buffer.from("{"),
          versionId: null,
          etag: null,
          lastModified: null,
          storageClass: "STANDARD",
          contentType: null,
          checksumSha256: null,
          objectLockMode: null,
          objectLockRetainUntil: null,
          date: null,
        });
      },
    };
    const store = awsStore(s3, iam, config);
    const notary = createNotary({ ...f.ports, store, config });
    const result = await notary({ op: "submit", record: envelopeOf(invite) });
    expect(result).toEqual({
      status: 503,
      outcome: "refused",
      reason: "unavailable",
      evidence: [{ kind: "checkpoint", key }],
    });
    expect(f.puts()).toHaveLength(0);
    expect(gets).toBe(failure === "oversized" ? 0 : 2);
    expect(JSON.parse(f.out.lines.at(-1) ?? "{}").evidence).toEqual([{ kind: "checkpoint", evidence_ref: key }]);
    await expect(f.submit(invite)).resolves.toMatchObject({ outcome: "landed", seq: 1 });
  },
);

it("keeps the existing operations and capped run facts identical with publication enabled", async () => {
  const fixture = setup();
  const input = fixture.invite();
  const at = input.lm;
  const events = [
    { alias: false, event: { op: "submit", record: envelopeOf(input) } },
    { alias: false, event: { op: "submit", record: envelopeOf(input), door: "invalid" } },
    { alias: false, event: { op: "drain" } },
    { alias: true, event: { op: "submit", record: envelopeOf(input), door: null, confirmed: "1".repeat(64) } },
  ];
  const cfg = { ...fixture.ports.config, ledger_group: "logs", instance_id: fixture.L.instance };
  const iam = {
    listRoleTags: () =>
      Promise.resolve({
        items: [{ key: GENESIS_COMMITMENT_TAG, value: setupCommitment(SETUP_CODE) ?? "" }],
        next: null,
      }),
  };
  for (const spec of events) {
    const run = async (enabled: boolean) => {
      const bucket = new Bucket(cfg.bucket);
      bucket.clock = () => at;
      bucket.put(recordKey(0), fixture.genesis.raw.toString("utf8"));
      const s3 = s3Client({
        region: "eu-west-1",
        credentials: () => CREDS,
        transport: (req) => bucket.transport(req),
        now: () => new Date(at),
      });
      let pages = 0;
      const logs = {
        describeLogStreams: () => Promise.resolve({ items: [], next: String(++pages) }),
        getLogEvents: () => Promise.reject(new Error("fixture has no streams")),
      };
      const store = awsStore(s3, iam, cfg, logs);
      const snapshot = await store.read();
      expect(snapshot.evidence_gaps).toBeUndefined();
      expect(snapshot.run_facts).toEqual(NO_RUN_FACTS);
      expect(pages).toBe(4);
      const deps = { ...fixture.ports, config: cfg, now: () => at, store };
      const read = createNotary(deps, spec.alias);
      if (enabled) {
        await createNotary(deps)({ op: "read_publication", ref: { seq: 0, body_sha256: "a".repeat(64) } });
        pages = 4;
      }
      const reply = await read(spec.event);
      return {
        reply: JSON.stringify(reply),
        input: JSON.stringify(snapshot),
        pages,
        writes: bucket.requests.filter((r) => r.method === "PUT").length,
      };
    };
    expect(await run(true)).toEqual(await run(false));
  }
});

// Every line a catalogue event, holding only the fixed fields; every metric one count in the notary's namespace.
function checkLines(out: { lines: string[]; metrics: string[] }) {
  for (const line of out.lines) {
    const rec = JSON.parse(line) as Record<string, unknown>;
    expect(isLogEvent(rec.msg), line).toBe(true);
    expect(["authority.record.landed", "authority.record.refused"]).toContain(rec.msg);
    expect(rec.component).toBe("notary");
    const fields = Object.keys(rec).filter((k) => !["level", "time", "service", "component", "msg"].includes(k));
    for (const f of fields)
      expect(["seq", "kind", "class", "run_facts", "reason", "cause", "reads"], line).toContain(f);
    if ("run_facts" in rec) expect([rec.msg, rec.run_facts]).toEqual(["authority.record.landed", "unread"]);
    if (rec.msg === "authority.record.refused") expect(NOTARY_REFUSALS).toContain(rec.reason);
    // The refusal's detail: the fold's closed cause, and each failed read by name with its AWS error code.
    if ("cause" in rec) expect([...FOLD_DEGRADED_CAUSES, null]).toContain(rec.cause);
    for (const r of (rec.reads ?? []) as { read: unknown; code: unknown }[]) {
      expect(READ_MISSES).toContain(r.read);
      expect(r.code === null || /^[A-Za-z][A-Za-z0-9.]{0,63}$/.test(String(r.code)), line).toBe(true);
    }
  }
  for (const m of out.metrics) {
    const rec = JSON.parse(m) as { _aws: { CloudWatchMetrics: { Namespace: string; Dimensions: unknown }[] } };
    expect(rec._aws.CloudWatchMetrics[0]?.Namespace).toBe(NOTARY_NAMESPACE);
    expect(rec._aws.CloudWatchMetrics[0]?.Dimensions).toEqual([[]]);
  }
}

const counted = (metrics: string[], name: string) => metrics.filter((m) => name in (JSON.parse(m) as object)).length;

describe("the notary's handler", () => {
  it("writes an exact-link record at the next key with exactly the headers of 3.4, then logs and counts it", async () => {
    const t = setup();
    const p = t.invite();
    const answer = await t.submit(p);
    expect(answer).toEqual({ status: 200, outcome: "landed", seq: 1, record_hash: p.hash });
    const [put, ...more] = t.puts();
    expect(more).toEqual([]);
    const req = put as HttpRequest;
    expect(req.path).toBe(`/${recordKey(1)}`);
    expect(req.body.equals(p.raw)).toBe(true);
    expect(Object.keys(req.headers).sort()).toEqual([
      "authorization",
      "content-type",
      "host",
      "if-none-match",
      "x-amz-checksum-sha256",
      "x-amz-content-sha256",
      "x-amz-date",
      "x-amz-security-token",
    ]);
    expect(req.headers["if-none-match"]).toBe("*");
    expect(req.headers["content-type"]).toBe("application/json");
    expect(req.headers["x-amz-checksum-sha256"]).toBe(createHash("sha256").update(p.raw).digest("base64"));
    // The stored object is the record: a reader's fold accepts it at that position.
    expect(t.bucket.latest(recordKey(1))?.body.equals(p.raw)).toBe(true);
    expect(t.out.lines.map((l) => JSON.parse(l) as unknown)).toEqual([
      expect.objectContaining({ msg: "authority.record.landed", seq: 1, kind: "keeper.invite", class: "root" }),
    ]);
    expect(counted(t.out.metrics, NOTARY_WRITTEN)).toBe(1);
    expect(counted(t.out.metrics, NOTARY_REFUSED)).toBe(0);
    checkLines(t.out);

    // The next one links to what landed.
    t.L.wait(MIN);
    expect(await t.submit(t.invite())).toMatchObject({ status: 200, outcome: "landed", seq: 2 });
  });

  it("admits a record signed for this install's id and refuses one naming another install", async () => {
    const t = setup("a2b3c4d5");
    expect(await t.submit(t.invite())).toMatchObject({ status: 200, outcome: "landed" });
    for (const other of ["wardensec", "b2c3d4e5"]) {
      const answer = await t.submit(t.invite({ header: { instance_id: other } }));
      expect(answer, other).toEqual({ status: 422, outcome: "refused", reason: "foreign_instance" });
    }
  });

  it("writes nothing, and reads nothing, for junk, oversize, foreign or positioned envelopes", async () => {
    const t = setup();
    const p = t.invite();
    const env = JSON.parse(envelopeOf(p)) as Record<string, unknown>;
    const big = JSON.stringify({ ...env, body_c14n: `${String(env.body_c14n)}${" ".repeat(70 * 1024)}` });
    const foreign = (field: string, value: string | number) => t.invite({ header: { [field]: value } });
    const cases: [string | Placed, string][] = [
      ["not json", "not_json"],
      ['{"v":2,"v":2,"body_c14n":"x"}', "not_json"],
      ["[]", "not_envelope"],
      [JSON.stringify({ ...env, v: 1 }), "wrong_version"],
      [JSON.stringify({ ...env, extra: true }), "not_envelope"],
      [JSON.stringify({ v: 2, seq: 1, ...env }), "seq_present"],
      [" ".repeat(300 * 1024), "too_large"],
      [big, "too_large"],
      [JSON.stringify({ ...env, body_c14n: '{"ctx":"wardensec.run.v1"}' }), "wrong_ctx"],
      [JSON.stringify({ ...env, body_c14n: "{ }" }), "bad_body"],
      [foreign("instance_id", "other-1"), "foreign_instance"],
      [foreign("hub_account_id", "999988887777"), "foreign_account"],
      [foreign("generation", 2), "wrong_generation"],
    ];
    for (const [record, reason] of cases) {
      const answer = await t.submit(record);
      expect(answer, reason).toEqual({ status: 422, outcome: "refused", reason });
    }
    expect(t.bucket.requests).toEqual([]);
    expect(counted(t.out.metrics, NOTARY_REFUSED)).toBe(cases.length);
    checkLines(t.out);
  });

  it("refuses an all-keys-lost claim even when the prior keeper signed its recovery commitment", async () => {
    const code = SETUP_CODE;
    const commitment = recoveryCommitment(code);
    if (commitment === null) throw new Error("invalid test recovery commitment");
    const ledger = new Ledger();
    ledger.genesis([newKey(K1)], undefined, { recovery: { lock_days: 7, commitment } });
    ledger.recovery = commitment;
    const claim = ledger.regenesis(code, [newKey(keeperId(2))], "policy", { refused: true });
    const clock = new Clock(ledger.t);
    const request = stage(ledger, claim, clock);
    const { deps, store } = notaryDeps(ledger, clock);
    const result = await createNotary(deps)({ op: "submit", record: request });
    expect(result).toEqual({ status: 422, outcome: "refused", reason: "not_accepted" });
    expect(store.writes).toHaveLength(0);
  });

  it("writes nothing for a record the fold would refuse, including one refused only for license", async () => {
    const t = setup();
    const change = { key: "rules.packs", op: "add", value: "cognito" };
    const effect = {
      class: "loud",
      before_sha256: valueSha256(["core"]),
      after_sha256: valueSha256(["core", "cognito"]),
    };
    const unlicensed = t.L.put(
      "policy.change",
      K1,
      { change, effect, reason: "More." },
      { key: t.a, link: { prev: t.head() } },
    );
    expect(await t.submit(unlicensed)).toEqual({ status: 422, outcome: "refused", reason: "unlicensed" });
    const stranger: Key = newKey(keeperId(9));
    const forged = t.L.put(
      "keeper.invite",
      keeperId(9),
      { person: person(keeperId(3)), expires: iso(t.L.t + DAY) },
      { key: stranger, link: { prev: t.head() } },
    );
    expect(await t.submit(forged)).toMatchObject({ status: 422, outcome: "refused" });
    const stale = t.invite({ created: t.L.t - 30 * MIN });
    expect(await t.submit(stale)).toEqual({ status: 422, outcome: "refused", reason: "outside_window" });
    expect(t.puts()).toEqual([]);
    expect(counted(t.out.metrics, NOTARY_REFUSED)).toBe(3);
    const lines = t.out.lines.map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(lines[0]).toMatchObject({ msg: "authority.record.refused", kind: "policy.change", reason: "unlicensed" });
    checkLines(t.out);
  });

  it("answers 409 re-sign for an exact link that is no longer the head, and writes nothing", async () => {
    const t = setup();
    const first = t.invite();
    const second = t.invite();
    expect(await t.submit(first)).toMatchObject({ outcome: "landed", seq: 1 });
    // `second` was signed against genesis, which is not the head now.
    expect(await t.submit(second)).toEqual({ status: 409, outcome: "refused", reason: "re_sign" });
    expect(t.puts()).toHaveLength(1);
    checkLines(t.out);
  });

  it("refolds after a lost race: a floating record is retried once, an exact one gets 409", async () => {
    const t = setup();
    const inv = t.invite();
    await t.submit(inv);
    const landedInvite = { ...inv, seq: 1, hash: t.head().hash };
    // Another writer takes the key between the notary's read and its write.
    let raced = 0;
    t.bucket.override = (req) => {
      if (req.method !== "PUT" || raced > 0) return null;
      raced += 1;
      t.bucket.put(req.path.slice(1), "junk");
      return s3Error(412, "PreconditionFailed");
    };
    t.L.wait(MIN);
    const withdraw = t.L.put("withdraw", K1, Ledger.ref(landedInvite), { key: t.a, link: { anchor: landedInvite } });
    expect(await t.submit(withdraw)).toMatchObject({ status: 200, outcome: "landed", seq: 3 });

    raced = 0;
    t.L.wait(MIN);
    const exact = t.invite();
    expect(await t.submit(exact)).toEqual({ status: 409, outcome: "refused", reason: "re_sign" });
    checkLines(t.out);
  });

  it("answers unavailable when storage cannot be read or written, writes nothing, and does not count a refusal", async () => {
    const t = setup();
    t.bucket.override = (req) => (req.method === "GET" ? s3Error(500, "InternalError") : null);
    expect(await t.submit(t.invite())).toEqual({ status: 503, outcome: "refused", reason: "unavailable" });
    t.bucket.override = (req) => (req.method === "PUT" ? s3Error(403, "AccessDenied") : null);
    // a refused write names S3's code to the caller, which has no other way to learn it, and in the log.
    expect(await t.submit(t.invite())).toEqual({
      status: 503,
      outcome: "refused",
      reason: "unavailable",
      store_put: "AccessDenied",
    });
    expect(JSON.parse(t.out.lines[1] as string)).toEqual(
      expect.objectContaining({
        msg: "authority.record.refused",
        reason: "unavailable",
        reads: [{ read: "store_put", code: "AccessDenied" }],
        seq: 1,
      }),
    );
    expect(t.out.lines[1]).not.toMatch(/r\/0|body|record_hash/);
    // A write lost in transport is not S3 refusing it: the caller gets the plain answer, the log still names it.
    t.bucket.override = (req) => {
      if (req.method === "PUT") throw new TransportError("network", "reset");
      return null;
    };
    expect(await t.submit(t.invite())).toEqual({ status: 503, outcome: "refused", reason: "unavailable" });
    expect(t.bucket.latest(recordKey(1))).toBeUndefined();
    expect(counted(t.out.metrics, NOTARY_REFUSED)).toBe(0);
    expect(t.out.lines.map((l) => (JSON.parse(l) as { level: string }).level)).toEqual(["error", "error", "error"]);
    // The listing that failed is named with its AWS code; the caller is told only `unavailable`.
    expect(JSON.parse(t.out.lines[0] as string)).toMatchObject({
      reads: [{ read: "hub_list", code: "InternalError" }],
    });
    checkLines(t.out);
  });

  it("names why it is degraded: the fold's cause and the read that failed", async () => {
    // A fresh install: an empty ledger, and the hub role's tags refused to the notary.
    const denied = new AwsError("iam", "ListRoleTags", "denied", 403, "AccessDenied", null);
    const t = setup(undefined, { empty: true, iam: { listRoleTags: () => Promise.reject(denied) } });
    expect(await t.submit(t.genesis)).toEqual({ status: 422, outcome: "refused", reason: "degraded" });
    expect(JSON.parse(t.out.lines.at(-1) as string)).toMatchObject({
      msg: "authority.record.refused",
      kind: "genesis",
      reason: "degraded",
      cause: "commitment_unread",
      reads: [{ read: "tags", code: "AccessDenied" }],
    });
    expect(t.puts()).toEqual([]);
    checkLines(t.out);
  });

  it("admits the first signature over an empty ledger when the tag is read", async () => {
    const t = setup(undefined, { empty: true });
    expect(await t.submit(t.genesis)).toMatchObject({ status: 200, outcome: "landed", seq: 0 });
    expect(t.bucket.latest(recordKey(0))).toBeDefined();
    checkLines(t.out);
  });

  it("requires the installer alias and its exact single-use transcript confirmation", async () => {
    const owner = "founder@example.test";
    const owner_fp = ownerFingerprint(SETUP_CODE, owner);
    const commitment = ownerCommitment(SETUP_CODE, owner_fp);
    if (!owner_fp || !commitment) throw new Error("missing fixture commitment");
    const t = setup(undefined, {
      empty: true,
      iam: {
        listRoleTags: async () => ({
          items: [{ key: GENESIS_COMMITMENT_TAG, value: commitment }],
          next: null,
        }),
      },
    });
    const p = t.L.genesis([t.a], undefined, { setup: { commitment } });
    const envelope = JSON.parse(envelopeOf(p));
    const digest = foundingTranscript(envelope)?.digest;
    if (!digest) throw new Error("missing transcript");
    const body = JSON.parse(envelope.body_c14n);
    const opened = (confirmed: string) =>
      canon({ ...body, setup: { code: SETUP_CODE, owner_fp, commitment, confirmed } });
    const payload = (confirmed: string) => ({
      op: "submit",
      record: canon({ ...envelope, body_c14n: opened(confirmed) }),
      door: genesisOpening(opened(confirmed), owner),
      confirmed,
    });
    const good = payload(digest);
    expect(await t.notary(good)).toMatchObject({ outcome: "refused" });
    expect(await t.notary({ op: "submit", record: good.record, door: good.door })).toMatchObject({
      outcome: "refused",
    });
    expect(await t.foundingNotary({ ...good, confirmed: "1".repeat(64) })).toMatchObject({ outcome: "refused" });
    expect(await t.foundingNotary(payload("1".repeat(64)))).toMatchObject({ outcome: "refused" });
    expect(t.puts()).toHaveLength(0);
    expect(await t.foundingNotary(good)).toMatchObject({ outcome: "landed", seq: 0 });
    expect(await t.foundingNotary(good)).toMatchObject({ outcome: "refused" });
  });

  it("the first scan accepts the notary's first signature and its one write-once claim", async () => {
    const t = setup(undefined, { empty: true });
    expect(await t.submit(t.genesis)).toMatchObject({ outcome: "landed", seq: 0 });
    const store = memoryStore(t.L.instance);
    const scan = () =>
      authorityPhase({
        ctx: {
          run: { config: { config: { instance_id: t.L.instance, authority: { generation: 1 } } } },
          log: t.out.log,
        } as unknown as StepContext,
        hub: { kind: "hub", account: t.L.account } as HubSession,
        store,
        seen: null,
        sources: () => ({
          hub: authorityHub(t.s3, t.bucket.name),
          tags: { roleTags: async () => ({ [GENESIS_COMMITMENT_TAG]: setupCommitment(SETUP_CODE) as string }) },
          mailbox: null,
          checkpoint: null,
        }),
      });
    const first = await scan();
    expect(first.state.head?.seq).toBe(0);
    expect(first.state.strays).toEqual([]);
    expect(first.state.tampered).toEqual([]);
    expect(first.alarm).toBe(false);
    t.bucket.put(GENESIS_CLAIM_KEY, '"genesis"');
    const second = await scan();
    expect(second.alarm).toBe(true);
    expect(second.signals.map((s) => s.code)).toContain("AUTHORITY_TAMPERED");
    expect(second.state.tampered).toMatchObject([{ key: GENESIS_CLAIM_KEY, reason: "extra_version" }]);
  });

  it("does not land genesis when the approved stopped removal claimed the first position", async () => {
    const t = setup(undefined, { empty: true });
    t.bucket.put(GENESIS_CLAIM_KEY, '"stopped"');
    expect(await t.submit(t.genesis)).toMatchObject({ outcome: "refused" });
    expect(t.bucket.latest(recordKey(0))).toBeUndefined();
  });

  it("takes only its two invocations", async () => {
    const t = setup();
    for (const event of [null, "submit", [], {}, { op: "submit" }, { op: "submit", record: 1 }, { op: "x" }]) {
      expect(await t.notary(event), JSON.stringify(event)).toEqual({
        status: 400,
        outcome: "refused",
        reason: "bad_request",
      });
    }
    expect(await t.submit(envelopeOf(t.invite()), { more: 1 })).toMatchObject({ reason: "bad_request" });
    expect(await t.notary({ op: "drain", extra: 1 })).toMatchObject({ reason: "bad_request" });
    expect(await t.notary({ op: "drain" })).toEqual({ status: 200, outcome: "drained", landed: 0, refused: 0 });
    expect(t.puts()).toEqual([]);
    checkLines(t.out);
  });
});

const IID = "a2b3c4d5";

describe("the notary's configuration", () => {
  const env = {
    WARDEN_AUTHORITY_BUCKET: `wardensec-authority-${ACCOUNT}-${IID}-g03`,
    WARDEN_INSTALL_ID: IID,
    WARDEN_MAILBOX_BUCKET: "wardensec-mailbox-444455556666-a1b2c3",
  };

  it("has the fixed names of C19", () => {
    expect(NOTARY_FUNCTION).toBe("wardensec-authority-notary");
    expect(NOTARY_ROLE).toBe("Wardensec-Authority-Notary");
  });

  it("takes the account from the ARN Lambda invoked it by, and only the notary's", () => {
    expect(accountOf({ invokedFunctionArn: ARN })).toBe(ACCOUNT);
    expect(accountOf({ invokedFunctionArn: ARN.replace(":live", "") })).toBe(ACCOUNT);
    for (const bad of [
      undefined,
      {},
      { invokedFunctionArn: ARN.replace("authority-notary", "other") },
      { invokedFunctionArn: `${ARN}\n` },
    ]) {
      expect(() => accountOf(bad)).toThrow(NotaryConfigError);
    }
  });

  it("reads the bucket, generation, mailbox and hub role from its environment, each by shape", () => {
    expect(configFromEnvironment(env, ACCOUNT)).toEqual({
      bucket: env.WARDEN_AUTHORITY_BUCKET,
      mailbox: env.WARDEN_MAILBOX_BUCKET,
      hub_role: "Wardensec-Hub-ReadOnly",
      checkpoint: null,
      ledger_group: null,
      instance_id: IID,
      hub_account_id: ACCOUNT,
      generation: 3,
      trust: { models: [] },
    });
    const full = configFromEnvironment(
      {
        ...env,
        WARDEN_CHECKPOINT_BUCKET: "wardensec-witness-444455556666-a1b2c3",
        WARDEN_CHECKPOINT_PREFIX: "checkpoints/",
        WARDEN_RELEASE_SHA256: "a".repeat(64),
        WARDEN_KERNEL_SHA256: "b".repeat(64),
        WARDEN_LEDGER_LOG_GROUP: "/wardensec/ledger/a1b2c3",
      },
      ACCOUNT,
    );
    // The run ledger the run facts are read from.
    expect(full.ledger_group).toBe("/wardensec/ledger/a1b2c3");
    expect(full.checkpoint).toEqual({ bucket: "wardensec-witness-444455556666-a1b2c3", prefix: "checkpoints/" });
    expect(full.trust.release).toEqual({ release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) });
    for (const bad of [
      { WARDEN_AUTHORITY_BUCKET: undefined },
      { WARDEN_AUTHORITY_BUCKET: `wardensec-authority-999988887777-${IID}-g01` },
      { WARDEN_AUTHORITY_BUCKET: `wardensec-authority-${ACCOUNT}-${IID}-g00` },
      // instance_id is the install id: required, by shape, and the one the ledger bucket names.
      { WARDEN_INSTALL_ID: undefined },
      { WARDEN_INSTALL_ID: "" },
      { WARDEN_INSTALL_ID: "wardensec" },
      { WARDEN_INSTALL_ID: "A2B3C4D5" },
      { WARDEN_INSTALL_ID: "zzzzzzzz" },
      { WARDEN_MAILBOX_BUCKET: "someone-else" },
      { WARDEN_HUB_ROLE: "Admin" },
      { WARDEN_CHECKPOINT_BUCKET: "wardensec-witness-1" },
      { WARDEN_CHECKPOINT_BUCKET: "b-1", WARDEN_CHECKPOINT_PREFIX: "../x" },
      { WARDEN_RELEASE_SHA256: "a".repeat(64) },
      { WARDEN_LEDGER_LOG_GROUP: "/aws/eks/x/cluster" },
    ]) {
      expect(() => configFromEnvironment({ ...env, ...bad }, ACCOUNT), JSON.stringify(bad)).toThrow(NotaryConfigError);
    }
  });

  it("answers unavailable, and touches nothing, when its own configuration is wrong", async () => {
    const before = process.stdout.write;
    const out: string[] = [];
    process.stdout.write = ((s: string) => {
      out.push(s);
      return true;
    }) as typeof process.stdout.write;
    try {
      const answer = await handler({ op: "drain" }, { invokedFunctionArn: "arn:aws:lambda:eu-west-1:1:function:x" });
      expect(answer).toEqual({ status: 503, outcome: "refused", reason: "unavailable" });
    } finally {
      process.stdout.write = before;
    }
    expect(out.map((l) => (JSON.parse(l) as { msg: string; reason: string }).reason)).toEqual(["unavailable"]);
  });
});

describe("emfLine", () => {
  it("writes one embedded-metric line: a fixed namespace, one name, a count, no dimension", () => {
    const out: string[] = [];
    const m = emfLine({ namespace: NOTARY_NAMESPACE, write: (s) => out.push(s), now: () => 1_700_000_000_000 });
    m(NOTARY_REFUSED, 1);
    expect(out).toEqual([
      '{"_aws":{"Timestamp":1700000000000,"CloudWatchMetrics":[{"Namespace":"Wardensec/Notary","Dimensions":[[]],"Metrics":[{"Name":"NotaryRefused","Unit":"Count"}]}]},"NotaryRefused":1}\n',
    ]);
  });

  it("writes nothing for a name or namespace outside its pattern, or a count that is not one", () => {
    const out: string[] = [];
    emfLine({ namespace: "Wardensec/Notary", write: (s) => out.push(s) })("notary refused", 1);
    emfLine({ namespace: "Other", write: (s) => out.push(s) })(NOTARY_REFUSED, 1);
    for (const n of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
      emfLine({ namespace: "Wardensec/Notary", write: (s) => out.push(s) })(NOTARY_REFUSED, n);
    }
    expect(out).toEqual([]);
  });
});

// The notary reads its release's trust facts from the release bucket with its own S3 client.
describe("the notary's fold with the release trust facts", () => {
  function releaseBucket(store: MemoryReleaseObjects) {
    const bucket = new Bucket("wardensec-releases-111122223333");
    for (const [key, o] of store.objects) bucket.put(key, Buffer.from(o.bytes).toString("latin1"));
    const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: bucket.transport });
    return awsliteReleaseObjects(s3, bucket.name);
  }

  it("folds the fixture release as every folder does; without the bucket it refuses an authority conclusion", async () => {
    const { L, params } = fixtureLedger();
    const { store, running } = fixtureObjects();
    const clock = new Clock(L.t);
    const config = { trust: { models: [], release: running } };
    const withFacts = notaryDeps(L, clock, config).deps;
    const folded = await readAndFold({ ...withFacts, releaseObjects: releaseBucket(store), releaseCache: new Map() });
    if ("unread" in folded) throw new Error("unread");
    expect(trustOutcome(folded.state, params)).toEqual(FIXTURE_OUTCOME);
    expect(folded.facts.trust.release?.params_sha256).toBe(FIXTURE_PARAMS_SHA);
    const blind = await readAndFold(notaryDeps(L, clock, config).deps);
    expect(blind).toMatchObject({ evidence: [{ kind: "parameters", key: running.release_sha256 }] });
  });

  it("names a store or release-facts read that throws, with its code", async () => {
    const { L } = fixtureLedger();
    const { store, running } = fixtureObjects();
    const clock = new Clock(L.t);
    const base = notaryDeps(L, clock).deps;
    const denied = new AwsError("s3", "GetObject", "denied", 403, "AccessDenied", null);
    const thrownStore = Object.assign(Object.create(base.store), { read: () => Promise.reject(denied) });
    expect(await readAndFold({ ...base, store: thrownStore })).toEqual({
      unread: [{ read: "store", code: "AccessDenied" }],
    });
    const config = { trust: { models: [], release: running } };
    // The release-facts read swallows a failed GET, so the throw comes from its cache.
    const broken = new Map<string, Uint8Array>();
    broken.get = () => {
      throw new Error("cache");
    };
    const withFacts = notaryDeps(L, clock, config).deps;
    expect(await readAndFold({ ...withFacts, releaseObjects: releaseBucket(store), releaseCache: broken })).toEqual({
      unread: [{ read: "release_facts", code: "other" }],
    });
  });

  it("reads WARDEN_RELEASE_BUCKET only beside the release it names", () => {
    const env = {
      WARDEN_AUTHORITY_BUCKET: `wardensec-authority-${ACCOUNT}-${IID}-g03`,
      WARDEN_INSTALL_ID: IID,
      WARDEN_RELEASE_SHA256: "a".repeat(64),
      WARDEN_KERNEL_SHA256: "b".repeat(64),
    };
    expect(configFromEnvironment(env, ACCOUNT).release_bucket).toBeUndefined();
    expect(
      configFromEnvironment({ ...env, WARDEN_RELEASE_BUCKET: "wardensec-releases-111122223333" }, ACCOUNT)
        .release_bucket,
    ).toBe("wardensec-releases-111122223333");
    const { WARDEN_RELEASE_SHA256: _r, WARDEN_KERNEL_SHA256: _k, ...bare } = env;
    for (const bad of [
      { ...env, WARDEN_RELEASE_BUCKET: "Not_A_Bucket" },
      { ...bare, WARDEN_RELEASE_BUCKET: "wardensec-releases-111122223333" },
    ]) {
      expect(() => configFromEnvironment(bad, ACCOUNT), JSON.stringify(bad)).toThrow(NotaryConfigError);
    }
  });
});

describe("the notary's clone-evidence persistence", () => {
  it("persists key_cloned evidence write-once, returns 422, distrusts the key on subsequent folds, and lets honest keepers continue", async () => {
    const a2 = newKey(K1);
    const f = setup(undefined, { extraKeys: [a2] });
    // Advance f.a's counter mark to 5 with a clean invite at seq 1.
    f.a.counter = 5;
    const first = await f.submit(f.invite());
    expect(first).toMatchObject({ status: 200, outcome: "landed", seq: 1 });
    // Now submit a cloned assertion signed by f.a with counter = 3 (< 5).
    f.L.wait(10 * MIN);
    const cloned = f.invite({ counter: 3, refused: true });
    const putsBefore = f.puts().length;
    const res = await f.submit(cloned);
    expect(res).toMatchObject({ status: 422, outcome: "refused", reason: "key_cloned" });
    // The clone evidence landed write-once at seq 2 so future folds distrust f.a permanently.
    expect(f.puts().length).toBe(putsBefore + 1);
    expect(f.bucket.objects.some((o) => o.key === recordKey(2))).toBe(true);
    // Re-folding now sees f.a as distrusted with KEEPER_KEY_CLONED raised.
    const folded = await readAndFold(f.ports);
    if ("unread" in folded) throw new Error("unread");
    const credA = folded.state.roster.keepers[0]?.credentials.find((c) => c.credential_id === f.a.credential_id);
    expect(credA?.state).toBe("distrusted");
    expect(folded.state.alarms.map((a) => a.code)).toContain("KEEPER_KEY_CLONED");

    // Subsequent submissions by the already-distrusted key (even with counter = 10 or 2) are refused as
    // credential_distrusted and perform ZERO S3 puts (no bucket spam).
    const putsAfterEvidence = f.puts().length;
    f.L.wait(2 * MIN);
    const retryHigh = await f.submit(f.invite({ counter: 10, refused: true }));
    expect(retryHigh).toMatchObject({ status: 422, outcome: "refused", reason: "credential_distrusted" });
    f.L.wait(2 * MIN);
    const retryLow = await f.submit(f.invite({ counter: 2, refused: true }));
    expect(retryLow).toMatchObject({ status: 422, outcome: "refused", reason: "credential_distrusted" });
    expect(f.puts().length).toBe(putsAfterEvidence);

    // An honest remaining key (a2) still lands cleanly at seq 3 linked to the last accepted head (seq 1).
    f.L.wait(2 * MIN);
    a2.counter = 1;
    const honest = f.L.put(
      "keeper.invite",
      K1,
      { person: person(keeperId(3)), expires: iso(f.L.t + 6 * DAY) },
      { key: a2, link: { prev: f.head() } },
    );
    const landed = await f.submit(honest);
    expect(landed).toMatchObject({ status: 200, outcome: "landed", seq: 3 });
  });

  // The counter's mark is when a record landed, and a record may be dated up to five minutes before that. Inside that
  // window a lower counter can be an honest signature handed in out of order, so it is refused and never written.
  it("refuses a lower counter inside the skew window without writing it, so an honest key is never marked cloned", async () => {
    const f = setup();
    f.a.counter = 5;
    await expect(f.submit(f.invite())).resolves.toMatchObject({ outcome: "landed", seq: 1 });
    const puts = f.puts().length;
    f.L.wait(2 * MIN);
    const res = await f.submit(f.invite({ counter: 3, refused: true }));
    expect(res).toMatchObject({ status: 422, outcome: "refused", reason: "key_cloned" });
    expect(f.puts()).toHaveLength(puts);
    const folded = await readAndFold(f.ports);
    if ("unread" in folded) throw new Error("unread");
    expect(folded.state.roster.keepers[0]?.credentials[0]?.state).toBe("live");
    expect(folded.state.alarms.map((x) => x.code)).not.toContain("KEEPER_KEY_CLONED");
    // The same key goes on signing.
    f.a.counter = 6;
    f.L.wait(2 * MIN);
    await expect(f.submit(f.invite())).resolves.toMatchObject({ outcome: "landed", seq: 2 });
  });

  it("refuses a record dated ahead of its clock before reading or writing anything", async () => {
    const f = setup();
    const p = f.invite({ refused: true });
    const created = Date.parse(p.body.created as string);
    for (const [ahead, refused] of [
      [4 * MIN, true],
      [MAX_AHEAD_MS + 1, true],
      [MAX_AHEAD_MS, false],
    ] as const) {
      f.clock.t = created - ahead;
      const before = f.bucket.requests.length;
      const res = await f.notary({ op: "submit", record: envelopeOf(p) });
      const early = res.outcome === "refused" && res.reason === "outside_window";
      if (refused) {
        expect(early, String(ahead)).toBe(true);
        expect(f.bucket.requests).toHaveLength(before);
      } else expect(f.bucket.requests.length).toBeGreaterThan(before);
    }
  });

  // S3 dates the object when the write lands. A record answered "landed" must still be inside its signing window then.
  it("refuses a record too close to its sign-by time before reading or writing anything", async () => {
    const f = setup();
    const p = f.invite({ refused: true });
    const signBy = Date.parse(p.body.sign_by as string);
    for (const left of [14_999, 0, -1]) {
      f.clock.t = signBy - left;
      const before = f.bucket.requests.length;
      expect(await f.notary({ op: "submit", record: envelopeOf(p) }), String(left)).toEqual({
        status: 422,
        outcome: "refused",
        reason: "outside_window",
      });
      expect(f.bucket.requests).toHaveLength(before);
    }
    f.clock.t = signBy - 15_000;
    expect(await f.notary({ op: "submit", record: envelopeOf(p) })).toMatchObject({ outcome: "landed", seq: 1 });
  });
});

// The notary checks the time left again before each write: a slow read, or a slow claim, uses it up after the first
// check has passed. Every submission here arrives with 20 seconds left and may be written with 15.
describe("the time left when the write begins", () => {
  const LATE = { status: 422, outcome: "refused", reason: "outside_window" };
  const isList = (req: HttpRequest) => req.method === "GET" && req.path === "/";
  const isClaim = (req: HttpRequest) => req.method === "PUT" && req.path === `/${GENESIS_CLAIM_KEY}`;
  // Each delay is spent once, on the first request of its kind.
  const slow = (o: { read?: number; claim?: number }) => {
    const left = { read: o.read ?? 0, claim: o.claim ?? 0 };
    return (req: HttpRequest, clock: Clock) => {
      const kind = isClaim(req) ? "claim" : isList(req) ? "read" : null;
      if (kind === null) return;
      clock.t += left[kind];
      left[kind] = 0;
    };
  };
  const arrive = (f: ReturnType<typeof setup>, p: Placed) => {
    f.clock.t = Date.parse(p.body.sign_by as string) - 20_000;
    return f.notary({ op: "submit", record: envelopeOf(p) });
  };

  it("refuses a record whose ledger read used the time up, and writes nothing", async () => {
    const f = setup(undefined, { after: slow({ read: 5_001 }) });
    expect(await arrive(f, f.invite({ refused: true }))).toEqual(LATE);
    expect(f.puts()).toHaveLength(0);
    checkLines(f.out);
    expect(counted(f.out.metrics, NOTARY_REFUSED)).toBe(1);
    const exact = setup(undefined, { after: slow({ read: 5_000 }) });
    expect(await arrive(exact, exact.invite())).toMatchObject({ outcome: "landed", seq: 1 });
  });

  it("writes no clone evidence once the time is used up: no reader would count it", async () => {
    const delay = { read: 0 };
    const f = setup(undefined, {
      after: (req, clock) => {
        if (isList(req)) clock.t += delay.read;
      },
    });
    f.a.counter = 5;
    await expect(f.submit(f.invite())).resolves.toMatchObject({ outcome: "landed", seq: 1 });
    f.L.wait(10 * MIN);
    const cloned = f.invite({ counter: 3, refused: true });
    const before = f.puts().length;
    delay.read = 5_001;
    expect(await arrive(f, cloned)).toEqual(LATE);
    expect(f.puts()).toHaveLength(before);
    delay.read = 0;
    expect(await arrive(f, cloned)).toMatchObject({ outcome: "refused", reason: "key_cloned" });
    expect(f.puts()).toHaveLength(before + 1);
  });

  it("refuses a first signature whose ledger read used the time up, before taking the claim", async () => {
    const f = setup(undefined, { empty: true, after: slow({ read: 5_001 }) });
    expect(await arrive(f, f.genesis)).toEqual(LATE);
    expect(f.puts()).toHaveLength(0);
  });

  it.each([
    ["the claim alone", { claim: 5_001 }],
    ["the read and the claim together", { read: 2_501, claim: 2_500 }],
  ])("refuses a first signature when %s used the time up, and a fresh one still lands", async (_what, delays) => {
    const f = setup(undefined, { empty: true, after: slow(delays) });
    expect(await arrive(f, f.genesis)).toEqual(LATE);
    expect(f.bucket.latest(recordKey(0))).toBeUndefined();
    expect(f.puts().map((q) => q.path)).toEqual([`/${GENESIS_CLAIM_KEY}`]);
    // The claim names the choice, not the record, so signing again finishes the install.
    f.L.t = f.clock.t + MIN;
    const again = f.L.genesis([f.a]);
    f.L.hub.length = 0;
    expect(await f.submit(again)).toMatchObject({ outcome: "landed", seq: 0 });
    const folded = await readAndFold(f.ports);
    if ("unread" in folded) throw new Error("unread");
    expect(folded.state.status).toBe("folded");
  });

  it("lands a first signature that still has exactly the least time after its claim", async () => {
    const f = setup(undefined, { empty: true, after: slow({ read: 2_500, claim: 2_500 }) });
    expect(await arrive(f, f.genesis)).toMatchObject({ outcome: "landed", seq: 0 });
  });
});

describe("what the notary refuses at the door though a fold would take it", () => {
  const letIn = (L: Ledger, a: Key, b: Key): void => {
    const inv = L.put("keeper.invite", K1, { person: person(keeperId(2)), expires: iso(L.t + 6 * DAY) }, { key: a });
    L.wait(DAY + 10 * MIN);
    const acc = L.enrolling("keeper.accept", keeperId(2), Ledger.ref(inv), [b]);
    const spki = createHash("sha256").update(Buffer.from(b.spki, "base64url")).digest("hex");
    L.put("keeper.confirm", K1, { ...Ledger.ref(acc), spki_sha256: [spki] }, { key: a });
    L.wait(3 * DAY + 10 * MIN);
  };

  it.each([
    ["the approver being removed", "keeper.remove", false],
    ["any approver, of another change", "keeper.invite", true],
  ] as const)("a cancel by %s", async (_name, kind, lands) => {
    const L = new Ledger();
    const [a, b] = [newKey(K1), newKey(keeperId(2))];
    L.genesis([a]);
    letIn(L, a, b);
    const target = L.put(
      kind,
      K1,
      kind === "keeper.remove"
        ? { keeper_id: keeperId(2), reason: "compromised" }
        : { person: person(keeperId(3)), expires: iso(L.t + 6 * DAY) },
      { key: a },
    );
    const veto = L.put("veto", keeperId(2), { ...Ledger.ref(target), reason: "No." }, { key: b, link: "anchor" });
    const clock = new Clock(L.t);
    const { deps, store } = notaryDeps(L, clock);
    const res = await createNotary(deps)({ op: "submit", record: stage(L, veto, clock) });
    if (lands) expect(res).toMatchObject({ outcome: "landed" });
    else expect(res).toMatchObject({ status: 422, outcome: "refused", reason: "not_vetoable" });
    expect(store.writes).toHaveLength(lands ? 1 : 0);
  });

  it("an adoption whose version is not the one its release.txt names", async () => {
    const submit = async (version: string, sha?: string) => {
      const { L, key } = fixtureLedger();
      const { store: objects, release, running } = fixtureObjects();
      const adopt = L.put(
        "release.adopt",
        K1,
        {
          version,
          release_sha256: sha ?? release.release_sha256,
          kernel_sha256: running.kernel_sha256,
          trust: trustHashes(ownTrust([])) as Record<string, Json>,
        },
        { key },
      );
      const clock = new Clock(L.t);
      const { deps, store } = notaryDeps(L, clock, { trust: { models: [], release: running } });
      const record = stage(L, adopt, clock);
      const res = await createNotary({ ...deps, releaseObjects: objects, releaseCache: new Map() })({
        op: "submit",
        record,
      });
      return { res, writes: store.writes.length };
    };
    const named = await submit("99.0.0");
    expect(named.res).toMatchObject({ outcome: "refused", reason: "bad_body" });
    expect(named.writes).toBe(0);
    const own = fixtureObjects().release.manifest.release;
    expect((await submit(own.replace(/^v/, ""))).res).toMatchObject({ outcome: "landed" });
    // A release this bucket does not hold is the fold's to judge.
    expect((await submit("99.0.0", "e".repeat(64))).res).toMatchObject({ outcome: "landed" });
  });
});
