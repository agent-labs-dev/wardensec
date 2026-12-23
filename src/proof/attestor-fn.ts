import { createHash, randomBytes } from "node:crypto";
import { z } from "zod";
import type { ProofLevel, ProofOrderView, ProofRecords } from "../authority/kernel/kinds/proof.js";
import { PROOF_LEVELS, PROOF_RUN_ID } from "../authority/kernel/kinds/proof.js";
import { trimLicenseText } from "../authority/kernel/license.js";
import { AwsError, httpsTransport, type Transport } from "../awslite/http.js";
import { type Environment, lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { type S3Client, s3Client } from "../awslite/s3.js";
import { type CloudTrailClient, cloudTrailClient } from "../awslite/svc/cloudtrail.js";
import { type KmsClient, kmsClient } from "../awslite/svc/kms.js";
import { requireProofBuild } from "../release/build-kind.js";
import { type EstateKeyPort, type LakePort, rawEd25519, runAnchorQuery, signWithEstateKey } from "./attestor.js";
import type { KeySource } from "./digest.js";
import { ESTATE_SALT_KEY, type SaltStore } from "./estate-salt.js";
import { checkCanonicalQuery, checkResultFiles, type QueryScope } from "./lake.js";
import { ATTESTOR_ENV } from "./module/attestor.js";
import { LAKE_RESULTS_PREFIX, RECORDS_PREFIX } from "./module/names.js";
import { type ProducerInput, produceStatement, type TrailPort } from "./producer.js";
import {
  canonicalJson,
  type Envelope,
  estateKeySha256,
  hexOf,
  type Instant,
  publicView,
  type StartValue,
  startCommitment,
  statementSha256,
  WDP1,
} from "./statement.js";
import type { Pack, ProofRecord } from "./types.js";

// The attestor function (R7 `Proof-Attestor`): the one principal that signs with the estate Proof key. It reaches AWS
// and the Proof log only through the ports it is handed, so the same code runs in the Lambda and in tests. Each signed
// thing is a fixed line under the WDP1 domain tag, the lines the website's estate-signature module reads:
//
//   start              a salted commitment to (estate key, run, start time), only for a run whose applied, unended
//                      proof.order is in its window now; POSTed to the Proof log before the first attack call.
//   checkpoint         every five minutes, chained to the one before (the first to the start commitment).
//   seal               the statement producer over the run's own start, the ledger's order and the attestor's clock.
//   authorise-publish  only when the folded ledger holds an applied, keeper-signed, unwithdrawn proof.publish of that
//                      very statement at that level for this run's order, and the statement was sealed at that level.
//   withdraw           only when the ledger holds an applied proof.withdraw; reason and time are the ledger's.
//   keep               (signs nothing) the seal's own canonical query over each store, once the window is fixed, so
//                      teardown can delete the stores whether or not the run is sealed; a later seal anchors on it.
//
// Every record is written once under records/<run>/, the one prefix R7 may write: nothing signed is ever replaced. The
// ledger is the authority: no caller's word stands in for a keeper's signature, and no model is in this path.

export class AttestorError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AttestorError";
  }
}

/** Where the Proof log takes starts (and, from the CLI, publications and withdrawals). Renamed with the product. */
export const PROOF_LOG_BASE = "https://wardensec.ai/proof/log/v1";
/** How often a checkpoint is signed while a run is live. */
export const CHECKPOINT_INTERVAL_S = 300;
/** A licence file is a few kilobytes; nothing past this is one. */
const MAX_LICENCE_BYTES = 64 * 1024;
const MAX_RECEIPT_BYTES = 64 * 1024;
const HEX64 = /^[0-9a-f]{64}$/;

const sha256Hex = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
const utf8 = (s: string): Uint8Array => Buffer.from(s, "utf8");
const text = (b: Uint8Array): string => Buffer.from(b).toString("utf8");
const instantOf = (ms: number): Instant => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.000Z$/, "Z");

// ---- the signed lines ----

export const startMessage = (commitment: string): Uint8Array => utf8(`${WDP1}.start.${commitment}`);
export const checkpointMessage = (id: string): Uint8Array => utf8(`${WDP1}.checkpoint.${id}`);
export const publishMessage = (statementSha: string, level: string, licenceSha: string): Uint8Array =>
  utf8(`${WDP1}.publish.${statementSha}.${level}.${licenceSha}`);
export const withdrawMessage = (statementSha: string, reason: string, withdrawn: string): Uint8Array =>
  utf8(`${WDP1}.withdraw.${statementSha}.${reason}.${withdrawn}`);

export interface CheckpointBody {
  readonly format: typeof WDP1;
  readonly run: string;
  readonly seq: number;
  readonly at: Instant;
  /** The start commitment for the first checkpoint; the id of the one before for every other. */
  readonly prev: string;
  readonly call_log: { readonly sha256: string; readonly lines: number };
  readonly findings_sha256: string;
  readonly plan_sha256: string;
  readonly ledger_sha256: string;
}

/** A checkpoint's id: the SHA-256 of its canonical body. The next checkpoint names it as `prev`. */
export const checkpointId = (body: CheckpointBody): string => sha256Hex(canonicalJson(body));

// ---- where it writes ----

const run$ = (run: string): string => {
  if (!PROOF_RUN_ID.test(run)) throw new AttestorError("the run id is not 6 to 12 lower-case letters and digits");
  return run;
};
const account$ = (account: string): string => {
  if (!/^\d{12}$/.test(account)) throw new AttestorError("the account is not a 12-digit account id");
  return account;
};
/** A Lake query id (a UUID), as a folder name. */
const STORE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const queryId$ = (id: string): string => {
  if (!STORE_ID.test(id)) throw new AttestorError("the query id is not a UUID");
  return id;
};

export const attestorKeys = Object.freeze({
  start: (run: string): string => `${RECORDS_PREFIX}${run$(run)}/start.json`,
  startReceipt: (run: string): string => `${RECORDS_PREFIX}${run$(run)}/start-receipt.json`,
  checkpoint: (run: string, seq: number): string =>
    `${RECORDS_PREFIX}${run$(run)}/checkpoints/${String(seq).padStart(6, "0")}.json`,
  /** Each seal attempt writes under its statement's hash; `sealed.json`, written last and once, names the one. */
  sealPrefix: (run: string, statementSha: string): string => `${RECORDS_PREFIX}${run$(run)}/${statementSha}/`,
  sealed: (run: string): string => `${RECORDS_PREFIX}${run$(run)}/sealed.json`,
  /** The manifest of one account's kept Lake rows, written last; the files it names sit under keptFiles. */
  kept: (run: string, account: string): string => `${RECORDS_PREFIX}${run$(run)}/kept/${account$(account)}.json`,
  keptFiles: (run: string, account: string, queryId: string): string =>
    `${RECORDS_PREFIX}${run$(run)}/kept/${account$(account)}/${queryId$(queryId)}/`,
  publish: (run: string, level: string, licenceSha: string): string =>
    `${RECORDS_PREFIX}${run$(run)}/publish/${level}-${licenceSha}.json`,
  withdraw: (run: string): string => `${RECORDS_PREFIX}${run$(run)}/${run$(run)}.wdwithdraw`,
});

/** Where CloudTrail Lake delivers one account's anchor query: under lake/ in the records bucket, which R7 reads. */
export const lakeDelivery = (bucket: string, run: string, account: string): string =>
  `s3://${bucket}/${LAKE_RESULTS_PREFIX}${run$(run)}/${account}`;

// ---- the ports ----

/** The proof records bucket, as R7 uses it: read an object or learn it is absent; write one only if absent. */
export interface RecordsStore {
  get(key: string): Promise<Uint8Array | null>;
  putIfAbsent(key: string, body: Uint8Array): Promise<"written" | "exists">;
}

/** The Proof log: one POST under PROOF_LOG_BASE, answered with a status and a JSON body. */
export interface ProofLogPort {
  post(path: "/starts", body: string): Promise<{ readonly status: number; readonly body: string }>;
}

export interface AttestorPorts {
  readonly estateKey: EstateKeyPort;
  readonly estateKeyArn: string;
  readonly hubAccount: string;
  readonly partition?: string;
  readonly recordsBucket: string;
  readonly records: RecordsStore;
  /** The estate salt in the state bucket: R7 reads it, and never makes one (the install does). */
  readonly saltStore: SaltStore;
  readonly lake: LakePort;
  readonly trail: TrailPort;
  readonly log: ProofLogPort;
  /** The folded authority ledger's Proof records (`fold(...).proof_records`), read by R7 itself. */
  readonly ledger: () => Promise<ProofRecords>;
  readonly now: () => number;
  readonly random: (n: number) => Uint8Array;
  /** AWS's public keys for CloudTrail digests and Lake sign files: when given, the seal deep-verifies its own pack. */
  readonly awsKeys?: KeySource;
}

// ---- the events ----

const Hex64 = z.string().regex(HEX64);
const Run = z.string().regex(PROOF_RUN_ID);
const Account = z.string().regex(/^\d{12}$/);

/** What the caller supplies to a seal. The start, the order, the key and the issue time are the attestor's own. */
export interface SealRequest
  extends Omit<ProducerInput, "record" | "pack" | "start" | "order" | "estate_key_arn" | "issued" | "audit"> {
  readonly pack: Pack;
  readonly record: ProofRecord;
  /** The run's Lake event data store in each account in scope. */
  readonly lake: readonly { readonly account: string; readonly eventDataStoreId: string }[];
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

const EVENT = z.discriminatedUnion("op", [
  z.strictObject({ op: z.literal("start"), run: Run }),
  z.strictObject({
    op: z.literal("checkpoint"),
    run: Run,
    seq: z.number().int().min(1).max(999_999),
    call_log: z.strictObject({ sha256: Hex64, lines: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER) }),
    findings_sha256: Hex64,
    plan_sha256: Hex64,
    ledger_sha256: Hex64,
  }),
  z.strictObject({
    op: z.literal("seal"),
    run: Run,
    input: z.custom<SealRequest>(
      (v) =>
        isObject(v) &&
        isObject(v.pack) &&
        isObject(v.record) &&
        isObject(v.scope) &&
        Array.isArray(v.lake) &&
        v.lake.every(
          (s) =>
            isObject(s) &&
            Account.safeParse(s.account).success &&
            typeof s.eventDataStoreId === "string" &&
            Object.keys(s).length === 2,
        ),
    ),
  }),
  z.strictObject({
    op: z.literal("authorise-publish"),
    run: Run,
    level: z.enum(PROOF_LEVELS),
    licence: z.string().min(1).max(MAX_LICENCE_BYTES),
  }),
  z.strictObject({ op: z.literal("withdraw"), run: Run }),
  z.strictObject({
    op: z.literal("keep"),
    run: Run,
    lake: z
      .array(z.strictObject({ account: Account, eventDataStoreId: z.string().regex(STORE_ID) }))
      .min(1)
      .max(200),
  }),
]);

export type AttestorEvent = z.infer<typeof EVENT>;

export type AttestorResult =
  | { readonly op: "start"; readonly run: string; readonly commitment: string; readonly estate_sig: string }
  | { readonly op: "checkpoint"; readonly run: string; readonly seq: number; readonly id: string }
  | { readonly op: "seal"; readonly run: string; readonly statement_sha256: string; readonly wdproof: string }
  | {
      readonly op: "authorise-publish";
      readonly run: string;
      readonly statement_sha256: string;
      readonly level: ProofLevel;
      readonly licence_sha256: string;
      readonly authorisation: string;
    }
  | { readonly op: "withdraw"; readonly run: string; readonly statement_sha256: string; readonly notice: string }
  | { readonly op: "keep"; readonly run: string; readonly kept: readonly string[] };

// ---- the records it keeps ----

interface StartRecord {
  readonly format: typeof WDP1;
  readonly salt: string;
  readonly value: StartValue;
  readonly commitment: string;
  readonly estate_sig: string;
}

interface SealedRecord {
  readonly statement_sha256: string;
  readonly prefix: string;
  readonly wdproof: string;
  /** Each evidence file's name and SHA-256, as written under `<prefix>evidence/`. */
  readonly evidence: Readonly<Record<string, string>>;
}

async function readJson<T>(records: RecordsStore, key: string): Promise<T | null> {
  const b = await records.get(key);
  if (b === null) return null;
  try {
    return JSON.parse(text(b)) as T;
  } catch {
    throw new AttestorError(`${key} is not the attestor's JSON`);
  }
}

async function writeOnce(records: RecordsStore, key: string, body: Uint8Array, what: string): Promise<void> {
  if ((await records.putIfAbsent(key, body)) !== "written") throw new AttestorError(`${what} is already written`);
}

const json = (v: unknown): Uint8Array => utf8(`${JSON.stringify(v)}\n`);

async function sign(ports: AttestorPorts, message: Uint8Array): Promise<{ sig: string; keySha: string }> {
  const s = await signWithEstateKey(message, ports.estateKey);
  return { sig: Buffer.from(s.signature).toString("base64url"), keySha: s.keySha256 };
}

/** The run's applied order from the folded ledger, or a refusal. */
function orderFor(ledger: ProofRecords, run: string): ProofOrderView {
  const mine = ledger.orders.filter((o) => o.order.run_id === run);
  if (mine.length !== 1) throw new AttestorError(`the ledger holds no applied proof.order for run ${run}`);
  return mine[0] as ProofOrderView;
}

async function sealedOf(ports: AttestorPorts, run: string): Promise<SealedRecord> {
  const s = await readJson<SealedRecord>(ports.records, attestorKeys.sealed(run));
  if (s === null || typeof s.statement_sha256 !== "string" || !HEX64.test(s.statement_sha256))
    throw new AttestorError(`run ${run} is not sealed`);
  return s;
}

// ---- the operations ----

async function start(run: string, ports: AttestorPorts): Promise<AttestorResult> {
  const now = ports.now();
  const o = orderFor(await ports.ledger(), run);
  if (o.ended_at !== null && o.ended_at <= now) throw new AttestorError(`run ${run}'s order was ended`);
  if (now < o.order.not_before_ms || now >= o.order.expires_ms || now < o.effective_at)
    throw new AttestorError(`run ${run} is outside its order's signed window`);

  // A retry finds the commitment it made and re-sends it: one run has one start.
  let rec = await readJson<StartRecord>(ports.records, attestorKeys.start(run));
  if (rec === null) {
    const raw = rawEd25519(await ports.estateKey.publicKey());
    const salt = ports.random(32);
    if (salt.length !== 32 || salt.every((b) => b === salt[0])) throw new AttestorError("the random source is broken");
    const value: StartValue = { estate_key_sha256: estateKeySha256(raw), run_id: run, start: instantOf(now) };
    const commitment = startCommitment(salt, value);
    const s = await sign(ports, startMessage(commitment));
    if (s.keySha !== value.estate_key_sha256)
      throw new AttestorError("the environment key changed while the start was signed");
    const fresh: StartRecord = { format: WDP1, salt: hexOf(salt), value, commitment, estate_sig: s.sig };
    if ((await ports.records.putIfAbsent(attestorKeys.start(run), json(fresh))) === "written") rec = fresh;
    else rec = await readJson<StartRecord>(ports.records, attestorKeys.start(run));
    if (rec === null) throw new AttestorError(`run ${run}'s start was neither written nor found`);
  }
  const raw = rawEd25519(await ports.estateKey.publicKey());
  const body = JSON.stringify({
    commitment: rec.commitment,
    estate_key: Buffer.from(raw).toString("base64url"),
    estate_sig: rec.estate_sig,
  });
  const answer = await ports.log.post("/starts", body);
  if (answer.status !== 200 && answer.status !== 201)
    throw new AttestorError(`the Proof log answered ${answer.status} to run ${run}'s start`);
  let receipt: unknown;
  try {
    receipt = answer.body.length <= MAX_RECEIPT_BYTES ? JSON.parse(answer.body) : null;
  } catch {
    receipt = null;
  }
  if (!isObject(receipt)) throw new AttestorError("the Proof log's start receipt is not a JSON object");
  await ports.records.putIfAbsent(
    attestorKeys.startReceipt(run),
    json({ status: answer.status, at: instantOf(ports.now()), ...receipt }),
  );
  return { op: "start", run, commitment: rec.commitment, estate_sig: rec.estate_sig };
}

async function checkpoint(e: Extract<AttestorEvent, { op: "checkpoint" }>, ports: AttestorPorts) {
  const { run, seq } = e;
  const st = await readJson<StartRecord>(ports.records, attestorKeys.start(run));
  if (st === null) throw new AttestorError(`run ${run} has no start`);
  if ((await ports.records.get(attestorKeys.sealed(run))) !== null) throw new AttestorError(`run ${run} is sealed`);
  let prev = st.commitment;
  let prevAt = st.value.start;
  if (seq > 1) {
    const p = await readJson<{ body: CheckpointBody }>(ports.records, attestorKeys.checkpoint(run, seq - 1));
    if (p === null) throw new AttestorError(`run ${run} has no checkpoint ${seq - 1}`);
    prev = checkpointId(p.body);
    prevAt = p.body.at;
  }
  const at = instantOf(ports.now());
  if (Date.parse(at) < Date.parse(prevAt)) throw new AttestorError("the clock is behind the previous checkpoint");
  const body: CheckpointBody = {
    format: WDP1,
    run,
    seq,
    at,
    prev,
    call_log: { sha256: e.call_log.sha256, lines: e.call_log.lines },
    findings_sha256: e.findings_sha256,
    plan_sha256: e.plan_sha256,
    ledger_sha256: e.ledger_sha256,
  };
  if ((await ports.records.get(attestorKeys.checkpoint(run, seq))) !== null)
    throw new AttestorError(`checkpoint ${seq} of run ${run} is already written`);
  const id = checkpointId(body);
  const s = await sign(ports, checkpointMessage(id));
  await writeOnce(
    ports.records,
    attestorKeys.checkpoint(run, seq),
    json({ body, estate_sig: s.sig }),
    `checkpoint ${seq}`,
  );
  return { op: "checkpoint" as const, run, seq, id };
}

/** A relative path of plain segments (no ".", "..", or empty segment), as S3 keys under the seal's prefix. */
const plainPath = (p: string): boolean => {
  const parts = p.split("/");
  return (
    p.length <= 900 && parts.length <= 24 && parts.every((x) => /^[A-Za-z0-9._=+-]{1,255}$/.test(x) && !/^\.+$/.test(x))
  );
};

const sameSet = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && [...a].sort().join(" ") === [...b].sort().join(" ");

/** One account's kept Lake rows: the query the seal would have run, and the signed files it delivered. */
export interface KeptManifest {
  readonly query: QueryScope;
  readonly query_id: string;
  readonly query_string: string;
  readonly prefix: string;
  readonly sign_sha256: string;
  /** Each result file's name and SHA-256, copied under `prefix`. */
  readonly results: Readonly<Record<string, string>>;
}

/** The window the run's record will carry (record.ts): the order's start to its end, or to proof.end when sooner. */
function fixedWindow(o: ProofOrderView, now: number): { start: string; end: string } {
  if (o.ended_at === null && now < o.order.expires_ms)
    throw new AttestorError(
      `run ${o.order.run_id}'s window is still open (no proof.end, not expired): its rows are kept once it is fixed`,
    );
  const end = o.ended_at !== null && o.ended_at < o.order.expires_ms ? o.ended_at : o.order.expires_ms;
  return { start: instantOf(o.order.not_before_ms), end: instantOf(end) };
}

async function keepRows(
  run: string,
  lake: readonly { readonly account: string; readonly eventDataStoreId: string }[],
  ports: AttestorPorts,
): Promise<AttestorResult> {
  const o = orderFor(await ports.ledger(), run);
  if (!lake.every((s) => o.order.scope.accounts.includes(s.account)))
    throw new AttestorError("a Lake store is outside the order's scope");
  const window = fixedWindow(o, ports.now());
  const kept: string[] = [];
  for (const s of lake) {
    if ((await ports.records.get(attestorKeys.kept(run, s.account))) !== null) {
      kept.push(s.account);
      continue;
    }
    const query: QueryScope = {
      run,
      eventDataStoreId: s.eventDataStoreId,
      ...window,
      ...(ports.partition === undefined ? {} : { partition: ports.partition }),
    };
    const anchor = await runAnchorQuery(ports.lake, query, lakeDelivery(ports.recordsBucket, run, s.account));
    const state = await ports.lake.describeQuery(anchor.queryId);
    const got = await ports.lake.delivered(anchor.queryId);
    const files = checkResultFiles(got.sign, got.results);
    if (!files.ok || files.signFileSha256 !== anchor.signFileSha256)
      throw new AttestorError(`Lake ${s.account}: the delivered results changed after the query`);
    const prefix = attestorKeys.keptFiles(run, s.account, anchor.queryId);
    await ports.records.putIfAbsent(`${prefix}result_sign.json`, got.sign);
    const results: Record<string, string> = {};
    for (const [name, body] of [...got.results].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (!/^result_\d{1,6}\.csv\.gz$/.test(name)) throw new AttestorError(`a result file is named ${name}`);
      await ports.records.putIfAbsent(`${prefix}${name}`, body);
      results[name] = sha256Hex(body);
    }
    const manifest: KeptManifest = {
      query,
      query_id: anchor.queryId,
      query_string: state.queryString,
      prefix,
      sign_sha256: files.signFileSha256,
      results,
    };
    await ports.records.putIfAbsent(attestorKeys.kept(run, s.account), json(manifest));
    kept.push(s.account);
  }
  return { op: "keep", run, kept };
}

/** One account's kept rows read back and checked against their manifest, or null when none were kept. */
export async function keptRows(
  records: RecordsStore,
  run: string,
  account: string,
): Promise<(KeptManifest & { readonly sign: Uint8Array; readonly files: Map<string, Uint8Array> }) | null> {
  const m = await readJson<KeptManifest>(records, attestorKeys.kept(run, account));
  if (m === null) return null;
  if (!isObject(m.query) || typeof m.prefix !== "string" || !isObject(m.results))
    throw new AttestorError(`run ${run}'s kept rows for ${account} are not a manifest`);
  const prefix = attestorKeys.keptFiles(run, account, m.query_id);
  if (m.prefix !== prefix) throw new AttestorError(`run ${run}'s kept rows for ${account} name another folder`);
  const read = async (name: string): Promise<Uint8Array> => {
    const b = await records.get(`${prefix}${name}`);
    if (b === null) throw new AttestorError(`run ${run}'s kept ${name} for ${account} is missing`);
    return b;
  };
  const sign = await read("result_sign.json");
  if (sha256Hex(sign) !== m.sign_sha256) throw new AttestorError(`run ${run}'s kept sign file for ${account} changed`);
  const files = new Map<string, Uint8Array>();
  for (const [name, sha] of Object.entries(m.results)) {
    const b = await read(name);
    if (sha256Hex(b) !== sha) throw new AttestorError(`run ${run}'s kept ${name} for ${account} changed`);
    files.set(name, b);
  }
  const same = checkCanonicalQuery(m.query_string, m.query);
  if (!same.ok) throw new AttestorError(`run ${run}'s kept query for ${account}: ${same.reason}`);
  return { ...m, sign, files };
}

async function sealRun(run: string, req: SealRequest, ports: AttestorPorts): Promise<AttestorResult> {
  if (req.record.run !== run) throw new AttestorError(`the record is not run ${run}'s`);
  const st = await readJson<StartRecord>(ports.records, attestorKeys.start(run));
  if (st === null) throw new AttestorError(`run ${run} has no start`);
  if ((await ports.records.get(attestorKeys.sealed(run))) !== null)
    throw new AttestorError(`run ${run} is already sealed`);
  const o = orderFor(await ports.ledger(), run);
  // The statement's scope and Lake stores are the order's, never wider.
  if (!sameSet(req.scope.accounts, o.order.scope.accounts) || !sameSet(req.scope.regions, o.order.scope.regions))
    throw new AttestorError("the seal's scope is not the scope the order signed");
  if (!req.lake.every((s) => o.order.scope.accounts.includes(s.account)))
    throw new AttestorError("a Lake store is outside the order's scope");

  const { lake, ...rest } = req;
  // A store teardown deleted is anchored on the rows it kept first (keep); any other is queried now.
  const kept = new Map<string, NonNullable<Awaited<ReturnType<typeof keptRows>>>>();
  for (const s of lake) {
    const k = await keptRows(ports.records, run, s.account);
    if (k === null) continue;
    if (k.query.eventDataStoreId !== s.eventDataStoreId)
      throw new AttestorError(`the rows kept for ${s.account} are another store's`);
    kept.set(s.account, k);
  }
  const input: ProducerInput = {
    ...rest,
    order: {
      seal_of: o.body_sha256,
      not_before: o.order.not_before,
      expires: o.order.expires,
      ceiling_usd_cents: o.order.ceiling_usd_cents,
      scan_interval_s: o.order.scan_interval_s,
    },
    estate_key_arn: ports.estateKeyArn,
    start: { salt: Buffer.from(st.salt, "hex"), at: st.value.start },
    issued: instantOf(ports.now()),
  };
  let produced: Awaited<ReturnType<typeof produceStatement>>;
  try {
    produced = await produceStatement(input, {
      saltStore: ports.saltStore,
      estateKey: ports.estateKey,
      lake: lake.map((s) => {
        const k = kept.get(s.account);
        return {
          account: s.account,
          eventDataStoreId: s.eventDataStoreId,
          deliveryS3Uri: lakeDelivery(ports.recordsBucket, run, s.account),
          port: ports.lake,
          ...(k === undefined
            ? {}
            : {
                kept: {
                  query: k.query,
                  query_id: k.query_id,
                  query_string: k.query_string,
                  sign: k.sign,
                  results: k.files,
                },
              }),
        };
      }),
      trail: ports.trail,
      random: ports.random,
      ...(ports.awsKeys === undefined ? {} : { awsKeys: ports.awsKeys }),
    });
  } catch (e) {
    throw new AttestorError(`run ${run} was not sealed: ${(e as Error).message}`);
  }
  const sha = produced.statement_sha256;
  const prefix = attestorKeys.sealPrefix(run, sha);
  const evidence: Record<string, string> = {};
  for (const [name, body] of [...produced.evidence].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    if (!plainPath(name)) throw new AttestorError("an evidence file name is not a plain path");
    await writeOnce(ports.records, `${prefix}evidence/${name}`, body, `evidence ${name}`);
    evidence[name] = sha256Hex(body);
  }
  await writeOnce(ports.records, `${prefix}openings.json`, json(produced.openings), "the openings");
  const wdproof = `${prefix}${run}.wdproof`;
  await writeOnce(ports.records, wdproof, utf8(JSON.stringify(publicView(produced.envelope))), "the statement");
  const sealed: SealedRecord = { statement_sha256: sha, prefix, wdproof, evidence };
  await writeOnce(ports.records, attestorKeys.sealed(run), json(sealed), `run ${run}'s seal`);
  return { op: "seal", run, statement_sha256: sha, wdproof };
}

async function authorisePublish(e: Extract<AttestorEvent, { op: "authorise-publish" }>, ports: AttestorPorts) {
  const { run, level } = e;
  const sealed = await sealedOf(ports, run);
  const sha = sealed.statement_sha256;
  const env = await readJson<Envelope>(ports.records, sealed.wdproof);
  if (env === null || statementSha256(env.statement) !== sha)
    throw new AttestorError(`run ${run}'s sealed statement is missing or altered`);
  const ledger = await ports.ledger();
  const o = orderFor(ledger, run);
  if (o.sealed !== sha) throw new AttestorError(`no applied proof.seal binds run ${run}'s order to its statement`);
  const pub = ledger.publishes.find(
    (p) => p.order === o.body_sha256 && p.statement_sha256 === sha && p.level === level && p.withdrawn_at === null,
  );
  if (pub === undefined)
    throw new AttestorError(`the ledger holds no applied proof.publish of run ${run}'s statement at ${level}`);
  if (env.statement.disclosure.level !== level)
    throw new AttestorError(`the statement was sealed at ${env.statement.disclosure.level}, not ${level}`);
  const licenceSha = sha256Hex(utf8(trimLicenseText(e.licence)));
  const s = await sign(ports, publishMessage(sha, level, licenceSha));
  if (s.keySha !== env.statement.subject.domain_key_sha256)
    throw new AttestorError("the environment key is not the key that signed the statement");
  const out = {
    op: "authorise-publish" as const,
    run,
    statement_sha256: sha,
    level,
    licence_sha256: licenceSha,
    authorisation: s.sig,
  };
  // Ed25519 is deterministic: a second authorisation of the same line is the same bytes.
  await ports.records.putIfAbsent(attestorKeys.publish(run, level, licenceSha), json(out));
  return out;
}

async function withdraw(run: string, ports: AttestorPorts) {
  const sealed = await sealedOf(ports, run);
  const sha = sealed.statement_sha256;
  const ledger = await ports.ledger();
  const o = orderFor(ledger, run);
  const taken = ledger.publishes
    .filter((p) => p.order === o.body_sha256 && p.statement_sha256 === sha && p.withdrawn_at !== null)
    .sort((a, b) => (a.withdrawn_at as number) - (b.withdrawn_at as number))[0];
  if (taken?.withdrawn_at == null || taken.withdraw_reason === null)
    throw new AttestorError(`the ledger holds no applied proof.withdraw of run ${run}'s statement`);
  const withdrawn = instantOf(taken.withdrawn_at);
  const reason = taken.withdraw_reason;
  const s = await sign(ports, withdrawMessage(sha, reason, withdrawn));
  // The notice's own key order is frozen (the website's withdrawal reader takes it strictly).
  const notice = JSON.stringify({
    format: WDP1,
    withdraw: { statement_sha256: sha, reason, withdrawn },
    estate_sig: s.sig,
  });
  if ((await ports.records.putIfAbsent(attestorKeys.withdraw(run), utf8(notice))) === "exists") {
    const held = await ports.records.get(attestorKeys.withdraw(run));
    if (held === null || text(held) !== notice) throw new AttestorError(`run ${run} already holds another notice`);
  }
  return { op: "withdraw" as const, run, statement_sha256: sha, notice };
}

/** Reads one event strictly and runs it. Throws an AttestorError (or the attestor's own refusals) on any refusal. */
export async function attest(event: unknown, ports: AttestorPorts): Promise<AttestorResult> {
  requireProofBuild();
  const parsed = EVENT.safeParse(event);
  if (!parsed.success) throw new AttestorError("the attestor does not read this event");
  const e = parsed.data;
  switch (e.op) {
    case "start":
      return await start(e.run, ports);
    case "checkpoint":
      return await checkpoint(e, ports);
    case "seal":
      return await sealRun(e.run, e.input, ports);
    case "authorise-publish":
      return await authorisePublish(e, ports);
    case "withdraw":
      return await withdraw(e.run, ports);
    case "keep":
      return await keepRows(e.run, e.lake, ports);
  }
}

// ---- the ports over awslite ----

/** The estate key in KMS: pure Ed25519 over the raw message, and its public half. */
export function kmsEstateKey(kms: KmsClient, keyArn: string): EstateKeyPort {
  return {
    sign: async (m) => Uint8Array.from((await kms.signEd25519(keyArn, m)).signature),
    publicKey: async () => Uint8Array.from((await kms.getPublicKey(keyArn)).publicKey),
  };
}

const notFound = (e: unknown): boolean => e instanceof AwsError && e.kind === "not_found";
const MAX_RESULT_BYTES = 64 * 1024 * 1024;

/**
 * The run's Lake stores and their delivered results. CloudTrail names the folder it delivered to in DescribeQuery;
 * it must lie under lake/ in the records bucket and end in the query id. The sign file there lists every result file,
 * each read by name (R7 has no ListBucket).
 */
export function awsliteLake(ct: CloudTrailClient, s3: S3Client, recordsBucket: string): LakePort {
  const prefix = `s3://${recordsBucket}/${LAKE_RESULTS_PREFIX}`;
  return {
    startQuery: (sql, uri) => ct.startQuery(sql, uri),
    describeQuery: async (id) => {
      const q = await ct.describeQuery(id);
      return { status: q.status, queryString: q.queryString, deliveryStatus: q.deliveryStatus };
    },
    delivered: async (id) => {
      const q = await ct.describeQuery(id);
      const uri = q.deliveryS3Uri?.replace(/\/+$/, "") ?? "";
      if (!uri.startsWith(prefix) || !uri.endsWith(`/${id}`) || uri.includes("/../"))
        throw new AttestorError(`query ${id} was not delivered under lake/ in the records bucket`);
      const folder = uri.slice(`s3://${recordsBucket}/`.length);
      const get = async (name: string): Promise<Uint8Array> =>
        Uint8Array.from((await s3.getObject(recordsBucket, `${folder}/${name}`, { maxBytes: MAX_RESULT_BYTES })).body);
      const sign = await get("result_sign.json");
      let names: string[];
      try {
        const files = (JSON.parse(text(sign)) as { files?: { fileName?: unknown }[] }).files ?? [];
        names = files.map((f) => String(f.fileName));
      } catch {
        throw new AttestorError(`query ${id}'s sign file is not JSON`);
      }
      if (!names.every((n) => /^result_\d{1,6}\.csv\.gz$/.test(n)))
        throw new AttestorError(`query ${id}'s sign file names a file that is not a result`);
      const results = new Map<string, Uint8Array>();
      for (const n of names) results.set(n, await get(n));
      return { sign, results };
    },
    wait: (ms) => new Promise((r) => setTimeout(r, ms)),
  };
}

/** The records bucket under records/ only. */
export function awsliteRecords(s3: S3Client, bucket: string): RecordsStore {
  const mine = (key: string): string => {
    if (!key.startsWith(RECORDS_PREFIX) || key.includes("..")) throw new AttestorError("not one of R7's records");
    return key;
  };
  return {
    get: async (key) => {
      try {
        return Uint8Array.from((await s3.getObject(bucket, mine(key), { maxBytes: MAX_RESULT_BYTES })).body);
      } catch (e) {
        if (notFound(e)) return null;
        throw e;
      }
    },
    putIfAbsent: async (key, body) => {
      const r = await s3.putObjectIfAbsent(bucket, mine(key), body, { contentType: "application/octet-stream" });
      if (r.ok) return "written";
      if (r.reason === "exists") return "exists";
      throw new AttestorError(`the records bucket refused ${key}: ${r.reason}`);
    },
  };
}

/** The estate salt, read-only: R7 never makes one. */
export function awsliteSalt(s3: S3Client, stateBucket: string, key: string): SaltStore {
  return {
    read: async () => {
      try {
        return Uint8Array.from((await s3.getObject(stateBucket, key)).body);
      } catch (e) {
        if (notFound(e)) return null;
        throw e;
      }
    },
    writeIfAbsent: () => Promise.reject(new AttestorError("the environment salt is made by the install, never by R7")),
  };
}

/** The Proof log over HTTPS: one POST, bounded, no redirects. */
export function httpsProofLog(transport: Transport = httpsTransport(), base = PROOF_LOG_BASE): ProofLogPort {
  const u = new URL(base);
  if (u.protocol !== "https:") throw new AttestorError("the Proof log is reached over HTTPS only");
  return {
    post: async (path, body) => {
      const r = await transport({
        method: "POST",
        host: u.host,
        path: `${u.pathname.replace(/\/$/, "")}${path}`,
        queryString: "",
        headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(body)) },
        body: Buffer.from(body, "utf8"),
        maxResponseBytes: MAX_RECEIPT_BYTES,
        deadlineMs: 20_000,
      });
      return { status: r.status, body: r.body.toString("utf8") };
    },
  };
}

export interface LambdaDeps {
  /** The folded authority ledger's Proof records, read by R7 itself. */
  readonly ledger: () => Promise<ProofRecords>;
  /** The validated trail the seal's evidence pack carries. */
  readonly trail: TrailPort;
  readonly awsKeys?: KeySource;
}

/** The ports a Lambda runs on, from its environment (module/attestor.ts ATTESTOR_ENV) and the two readers given. */
export function lambdaPorts(env: Environment, deps: LambdaDeps, saltKey: string): AttestorPorts {
  const need = (k: string): string => {
    const v = env[k];
    if (v === undefined || v === "") throw new AttestorError(`the attestor's environment has no ${k}`);
    return v;
  };
  const keyArn = need(ATTESTOR_ENV.key);
  const recordsBucket = need(ATTESTOR_ENV.records);
  const stateBucket = need(ATTESTOR_ENV.state);
  const account = /^arn:aws[a-z-]*:kms:[a-z0-9-]+:(\d{12}):key\//.exec(keyArn)?.[1];
  if (account === undefined) throw new AttestorError("the environment key ARN is not a KMS key ARN");
  const opts = { region: lambdaRegion(env), credentials: lambdaCredentialSource(env), transport: httpsTransport() };
  const s3 = s3Client(opts);
  return {
    estateKey: kmsEstateKey(kmsClient(opts), keyArn),
    estateKeyArn: keyArn,
    hubAccount: account,
    recordsBucket,
    records: awsliteRecords(s3, recordsBucket),
    saltStore: awsliteSalt(s3, stateBucket, saltKey),
    lake: awsliteLake(cloudTrailClient(opts), s3, recordsBucket),
    trail: deps.trail,
    log: httpsProofLog(),
    ledger: deps.ledger,
    now: () => Date.now(),
    random: (n) => Uint8Array.from(randomBytes(n)),
    ...(deps.awsKeys === undefined ? {} : { awsKeys: deps.awsKeys }),
  };
}

/**
 * What the Lambda entry still lacks before it can attest a live run: R7 reading and folding the authority ledger
 * itself (its policy holds no read of the authority bucket yet), and the validated trail the evidence pack carries.
 * Until both are wired the handler refuses every event before it signs anything, and the release gate
 * (tools/release/proof.ts proofGaps) lists each, so no release carries the Proof's files.
 */
export const ATTESTOR_OWED: readonly string[] = Object.freeze([
  "R7's own read of the ledger, folded to its Proof records",
  "R7's read of the validated trail the evidence pack carries",
]);

const owedDeps: LambdaDeps = {
  ledger: () => Promise.reject(new AttestorError(`the attestor is not wired: ${ATTESTOR_OWED[0]}`)),
  trail: { collect: () => Promise.reject(new AttestorError(`the attestor is not wired: ${ATTESTOR_OWED[1]}`)) },
};

/** The R7 Lambda entry (`index.handler` in the attestor zip). */
export async function handler(event: unknown): Promise<AttestorResult> {
  requireProofBuild();
  return await attest(event, lambdaPorts(process.env, owedDeps, ESTATE_SALT_KEY));
}
