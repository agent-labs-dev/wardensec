import {
  type EvidenceGap,
  evidenceLine,
  evidenceOf,
  foldEvidence,
  readEvidenceGaps,
  unreadEvidence,
} from "../authority/evidence.js";
import { invokeNotary, type NotaryInvoke } from "../notary/invoke.js";
import { invokeNotaryPublication, observeNotaryCall } from "../notary/publication-invoke.js";
import { watchScope, watchScopeOf, watchScopeWords, watchWithState } from "../run/watch-scope.js";
import { StateStore } from "../state/s3.js";
import { publicationHintLines, terminalWidth } from "./terminal.js";
import { PUBLICATION_WORDS, SHARE_WORDS } from "./words.js";

// `warden authority verify | show | export | sign-offline | submit` (3.9 "Audit"): the offline auditor, and a
// keeper's way round a console that will not take a record.

import { createHash } from "node:crypto";
import { closeSync, openSync, readSync, writeFileSync } from "node:fs";
import { GetCallerIdentityCommand } from "@aws-sdk/client-sts";
import { type BodyHeader, readBody } from "../authority/kernel/body.js";
import { canon, hasHiddenChar, parseCanonical } from "../authority/kernel/canon.js";
import { checkRunFacts } from "../authority/kernel/caps.js";
import type { Now } from "../authority/kernel/clock.js";
import type { FoldInput, FoldState } from "../authority/kernel/fold.js";
import type { KeeperCredential } from "../authority/kernel/keepers.js";
import { type KeeperSig, MAX_GENESIS_RECORD_BYTES, parseEnvelope } from "../authority/kernel/record.js";
import { seal, sealText } from "../authority/kernel/seal.js";
import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import type { HubVersion, MailboxObject } from "../authority/kernel/walk.js";
import { bodyChallenge, verifyKeeperAssertion } from "../authority/kernel/webauthn.js";
import { isClean, stateSha256 } from "../authority/lkg.js";
import { operatorsView, policyView } from "../authority/project.js";
import { type ReadReport, readAuthority, readErrorCode } from "../authority/read.js";
import { type ObservationScope, readBeforeDeadline, readRunFactsJoined } from "../authority/read-deadline.js";
import {
  type Folded,
  foldSnapshot,
  type LedgerSnapshot,
  snapshotAt,
  type UnfetchedObject,
} from "../authority/snapshot.js";
import { FoldClock, foldTime } from "../authority/time.js";
import {
  baseTrust,
  type ReleaseObjects,
  type RunningRelease,
  readTrustFacts,
  releaseFromEnv,
  type TrustFactsCache,
} from "../authority/trust-facts.js";
import { FIRST_SIGNATURE_WORDS } from "../authority/words/first-signature.js";
import { ClientFactory } from "../aws/clients.js";
import { differsFromTestRun } from "../console/authority/proof-forms.js";
import { notInReleaseWords } from "../console/words/not-in-release.js";
import { PROOF_FORM_WORDS } from "../console/words/proof.js";
import { licenseStateWords } from "../license/boot.js";
import type { LoadedConfig } from "../model/config.js";
import { UsageError, WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { AccountId } from "../model/primitives.js";
import { createRequestHandler } from "../net/http.js";
import { isNotaryRefusal, isStoreCode, type NotaryRefusal } from "../notary/admit.js";
import type { ObsLog } from "../obs/log.js";
import { ownStdout, ownTerminalStdout } from "../obs/stdio-guard.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import {
  type AuthoritySources,
  authorityBucket,
  readWatchLkg,
  runsReader,
  sdkReleaseObjects,
  sdkSources,
} from "../run/authority.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import type { AuthorityCommand } from "./args.js";
import { SEP } from "./bundle.js";
import { publicationSdkReleaseObjects, publicationSdkRuns, publicationSdkSources } from "./publication-reader.js";
import { readRefusalOf } from "./read-refusal.js";
import type { CommandContext, CommandHandler, CommandResult, ReadContext } from "./types.js";
import { exportUnfetchedLine, HUB_DENIED, type LedgerRefusalCall, ledgerRefusalNote } from "./words.js";

// The snapshot a fold is reproduced from lives in a package-free module, so the setup tree's Defend undo can judge
// anchors the way this CLI does; re-exported here for every importer of this module.
export { type Folded, foldSnapshot, type LedgerSnapshot, snapshotAt } from "../authority/snapshot.js";
export { HUB_DENIED } from "./words.js";

/** The CLI's own deadline for one read of the ledger: a terminal can wait longer than a scan step. */
export const AUTHORITY_CLI_DEADLINE_MS = 30_000;
/** What an export file names itself. */
export const EXPORT_KIND = "wardensec.authority.export.v1";
/** 128 MiB of record bytes, base64, and the listing around them. */
export const MAX_EXPORT_BYTES = 192 * 1024 * 1024;
export { NOTARY_ALIAS, NOTARY_DEADLINE_MS, NOTARY_FUNCTION, type NotaryInvoke } from "../notary/invoke.js";

/** An assertion file holds three base64url fields; anything past this is not one. */
const MAX_ASSERTION_BYTES = 16 * 1024;

const SHA256_HEX = /^[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]{1,4096}$/;

// ---------------------------------------------------------------------------------------------------------------
//
// What the command is given

/** The caller's own read of this install's ledger: its account, and the sources for a bucket. */
export interface LedgerAccess {
  readonly account: string;
  readonly caller?: string;
  readonly sources: (bucket: string, signal: AbortSignal, observation?: ObservationScope) => AuthoritySources;
  readonly publicationRuns?: (signal: AbortSignal) => ReturnType<typeof publicationSdkRuns>;
  /** The release this caller runs, when it was told; unknown otherwise. */
  readonly release?: RunningRelease;
  /** The release bucket with this caller's session: the trust facts the fold judges releases by. */
  readonly releaseObjects?: (signal: AbortSignal, observation?: ObservationScope) => ReleaseObjects;
  /** Objects already read from the release bucket, kept by a caller that reads the ledger again and again. */
  readonly releaseCache?: TrustFactsCache;
  readonly watchStore?: StateStore;
  close(): void;
}

export interface AuthorityCliDeps {
  readonly open?: (
    config: LoadedConfig,
    env: NodeJS.ProcessEnv,
    log: ObsLog,
    signal?: AbortSignal,
  ) => Promise<LedgerAccess>;
  readonly invoke?: (env: NodeJS.ProcessEnv, log: ObsLog) => Promise<NotaryInvoke>;
  readonly clock?: () => FoldClock;
  readonly deadlineMs?: number;
}

// ---------------------------------------------------------------------------------------------------------------
//
// Printing attacker-controlled text

/** Printable ASCII only: every other code unit as \uXXXX, so no record can move a cursor or turn text around. */
export function asciiEscape(text: string): string {
  return text.replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/** Text from a record, fenced, as the console shows it. */
export function fence(text: string): string {
  return `‹${asciiEscape(text)}›`;
}

const short = (hash: string, n = 12): string => (hash.length > n ? `${hash.slice(0, n)}…` : hash);
const iso = (ms: number): string => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
const sha256Hex = (data: Uint8Array | string): string => createHash("sha256").update(data).digest("hex");
const sealOf = (hex: string): string => {
  const s = seal(hex);
  return s === null ? "?" : sealText(s);
};

// ---------------------------------------------------------------------------------------------------------------
//
// Files

type ReadFile = { readonly ok: true; readonly bytes: Buffer } | { readonly ok: false; readonly why: string };

/** Reads at most `max` bytes; more is `too large`, never a truncated read. */
export function readBounded(path: string, max: number): ReadFile {
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const buf = Buffer.alloc(Math.min(max + 1, 1 << 20));
    const parts: Buffer[] = [];
    let total = 0;
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > max) return { ok: false, why: "too large" };
      parts.push(Buffer.from(buf.subarray(0, n)));
    }
    return { ok: true, bytes: Buffer.concat(parts, total) };
  } catch {
    return { ok: false, why: "unreadable" };
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // gone either way
      }
    }
  }
}

function readOrFail(path: string, max: number, what: string): Buffer {
  const r = readBounded(path, max);
  if (!r.ok) throw new WardenError("FILE_UNREADABLE", ExitCode.USAGE, `${what}: the file is ${r.why}`);
  return r.bytes;
}

// A new file only, readable by its owner only: a signed record or an export is not overwritten by accident.
function writeNew(path: string, data: Uint8Array | string, what: string): void {
  try {
    writeFileSync(path, data, { flag: "wx", mode: 0o600 });
  } catch {
    throw new WardenError(
      "FILE_UNWRITABLE",
      ExitCode.FAILED,
      `${what}: could not create the file (it may already exist)`,
    );
  }
}

// ---------------------------------------------------------------------------------------------------------------
//
// The export file

interface ExportObject {
  readonly key: string;
  readonly version_id: string;
  readonly lm: number;
  readonly size: number;
  readonly etag: string;
  readonly storage_class: string;
  readonly delete_marker: boolean;
  /** base64, or null when it was not fetched. */
  readonly bytes: string | null;
}

function objectOut(o: HubVersion | MailboxObject, deleteMarker: boolean): ExportObject {
  return {
    key: o.key,
    version_id: o.version_id,
    lm: o.lm,
    size: o.size,
    etag: o.etag,
    storage_class: o.storage_class,
    delete_marker: deleteMarker,
    bytes: o.bytes === null ? null : Buffer.from(o.bytes).toString("base64"),
  };
}

function exportBody(s: LedgerSnapshot): Record<string, Json> {
  const i = s.input;
  return {
    kind: EXPORT_KIND,
    bucket: { name: i.bucket.name, generation: i.bucket.generation },
    sts_account_id: i.sts_account_id,
    // the A17 readback record is a fold input (it makes a genesis Defend choice effective); dropping it would refold
    // Defend off.
    commitments: {
      genesis: i.commitments.genesis,
      recovery: i.commitments.recovery,
      a17_readback: i.commitments.a17_readback ?? null,
    },
    capped: i.capped === true,
    read_at: { early: s.now.early, late: s.now.late },
    aws_answers: s.aws_answers,
    hub: i.hub === null ? null : i.hub.map((o) => objectOut(o, o.delete_marker) as unknown as Json),
    mailbox: i.mailbox === null ? null : i.mailbox.map((o) => objectOut(o, false) as unknown as Json),
    // the run facts are a fold input (a solo quiet's first-week lock); an export without them would refold stricter.
    // Present only when the read had them, so an export without facts is the bytes it always was.
    ...(i.run_facts === undefined || i.run_facts === null ? {} : { run_facts: i.run_facts as unknown as Json }),
  };
}

/** Canonical JSON with a sha256 over everything else, so a damaged or edited file is refused, not folded. */
export function encodeExport(s: LedgerSnapshot): string {
  const body = exportBody(s);
  return `${canon({ ...body, sha256: sha256Hex(canon(body)) })}\n`;
}

type Obj = { readonly [key: string]: Json };
const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isCount = (v: Json | undefined): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isStr = (v: Json | undefined): v is string => typeof v === "string";
const keysAre = (o: Obj, keys: readonly string[]): boolean =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
const OBJECT_KEYS = ["key", "version_id", "lm", "size", "etag", "storage_class", "delete_marker", "bytes"] as const;
const EXPORT_KEYS = [
  "kind",
  "bucket",
  "sts_account_id",
  "commitments",
  "capped",
  "read_at",
  "aws_answers",
  "hub",
  "mailbox",
  "sha256",
] as const;

function objectIn(v: Json | undefined, hub: boolean): HubVersion | null {
  if (!isObj(v) || !keysAre(v, OBJECT_KEYS)) return null;
  const { key, version_id, lm, size, etag, storage_class, delete_marker, bytes } = v;
  if (!isStr(key) || !isStr(version_id) || !isCount(lm) || !isCount(size) || !isStr(etag) || !isStr(storage_class)) {
    return null;
  }
  if (typeof delete_marker !== "boolean" || (!hub && delete_marker)) return null;
  if (bytes !== null && (!isStr(bytes) || bytes.length % 4 !== 0 || !BASE64.test(bytes))) return null;
  return {
    key,
    version_id,
    lm,
    size,
    etag,
    storage_class,
    delete_marker,
    bytes: bytes === null ? null : new Uint8Array(Buffer.from(bytes, "base64")),
  };
}

function objectsIn(v: Json | undefined, hub: boolean): HubVersion[] | null | "bad" {
  if (v === null) return null;
  if (!Array.isArray(v)) return "bad";
  const out: HubVersion[] = [];
  for (const o of v as readonly Json[]) {
    const r = objectIn(o, hub);
    if (r === null) return "bad";
    out.push(r);
  }
  return out;
}

const commitmentIn = (v: Json | undefined): v is string | null => v === null || isStr(v);

const AUTHORITY_BUCKET = /^wardensec-authority-\d{12}-[a-z0-9-]{1,32}-g(\d{2})$/;

/** An export file back to what its fold read, or null for anything that is not exactly one. */
export function decodeExport(bytes: Uint8Array): LedgerSnapshot | null {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  const parsed = parseStrict(text.endsWith("\n") ? text.slice(0, -1) : text);
  if (!parsed.ok || !isObj(parsed.value)) return null;
  if (!keysAre(parsed.value, EXPORT_KEYS) && !keysAre(parsed.value, [...EXPORT_KEYS, "run_facts"])) return null;
  const v = parsed.value;
  const { sha256, ...rest } = v;
  if (!isStr(sha256) || !SHA256_HEX.test(sha256) || sha256Hex(canon(rest)) !== sha256) return null;
  if (v.kind !== EXPORT_KIND || typeof v.capped !== "boolean" || !isCount(v.aws_answers)) return null;
  const b = v.bucket;
  if (!isObj(b) || !keysAre(b, ["name", "generation"]) || !isStr(b.name) || !isCount(b.generation)) return null;
  // The name is printed and names the fold's bucket: only an authority bucket, of the generation it claims.
  const bm = AUTHORITY_BUCKET.exec(b.name);
  if (bm === null || Number(bm[1]) !== b.generation || b.generation < 1 || b.generation > 99) return null;
  if (v.sts_account_id !== null && !(isStr(v.sts_account_id) && /^\d{12}$/.test(v.sts_account_id))) return null;
  const c = v.commitments;
  if (!isObj(c) || !keysAre(c, ["genesis", "recovery", "a17_readback"])) return null;
  if (!commitmentIn(c.genesis) || !commitmentIn(c.recovery) || !commitmentIn(c.a17_readback)) return null;
  const t = v.read_at;
  if (!isObj(t) || !keysAre(t, ["early", "late"]) || !isCount(t.early) || !isCount(t.late) || t.early > t.late) {
    return null;
  }
  const hub = objectsIn(v.hub, true);
  const mailbox = objectsIn(v.mailbox, false);
  if (hub === "bad" || mailbox === "bad") return null;
  const runFacts = v.run_facts === undefined ? null : checkRunFacts(v.run_facts);
  if (v.run_facts !== undefined && runFacts === null) return null;
  const input: FoldInput = {
    hub,
    mailbox: mailbox === null ? null : mailbox.map(({ delete_marker: _, ...m }) => m),
    trust: { models: [] },
    sts_account_id: v.sts_account_id,
    commitments: { genesis: c.genesis, recovery: c.recovery, a17_readback: c.a17_readback },
    bucket: { name: b.name, generation: b.generation },
    checkpoint: null,
    ...(v.capped ? { capped: true } : {}),
    ...(runFacts === null ? {} : { run_facts: runFacts }),
  };
  return { input, now: { early: t.early, late: t.late }, aws_answers: v.aws_answers };
}

// ---------------------------------------------------------------------------------------------------------------
//
// Reading the ledger

export function configOf(ctx: ReadContext): LoadedConfig {
  if (ctx.config === undefined) throw new UsageError("authority needs this install's config (instance_id)");
  return ctx.config;
}

function withDeadline<T>(work: Promise<T>, ms: number, controller: AbortController): Promise<T | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<null>((resolve) => {
    timer = setTimeout(() => {
      controller.abort();
      resolve(null);
    }, ms);
  });
  return Promise.race([work, late]).finally(() => clearTimeout(timer));
}

/** The caller's own session: STS names the account, the bucket follows from it and the config. */
export async function openLedger(
  config: LoadedConfig,
  env: NodeJS.ProcessEnv,
  log: ObsLog,
  signal?: AbortSignal,
  scope?: ObservationScope,
): Promise<LedgerAccess> {
  const region = resolveHomeRegion(env);
  const makeClients = () =>
    new ClientFactory({ runId: ulid(Date.now()), env, requestHandler: createRequestHandler(env), log });
  const credentials = scope ? await publicationCredentials(env, log, scope) : undefined;
  const clients = scope ? await scope.step("client construction", makeClients) : makeClients();
  try {
    const callerScope = credentials ? { region, credentials: () => Promise.resolve(credentials) } : { region };
    const askIdentity = () =>
      clients
        .client("sts", callerScope)
        .send(new GetCallerIdentityCommand({}), signal ? { abortSignal: signal } : undefined);
    const who = scope ? await scope.step("identity request", askIdentity) : await askIdentity();
    const account = AccountId.parse(who.Account);
    const createReaders = () => ({
      s3: clients.client("s3", { ...callerScope, account }),
      iam: clients.client("iam", { ...callerScope, account }),
      logs: clients.client("logs", { ...callerScope, account }),
    });
    const { s3, iam, logs } = scope ? await scope.step("client construction", createReaders) : createReaders();
    const runLedger = { logs, group: config.config.ledger.log_group };
    const running = releaseFromEnv(env);
    const releaseBucket = running.bucket;
    return {
      account,
      ...(who.Arn === undefined ? {} : { caller: who.Arn }),
      sources: (bucket, signal, observation) =>
        observation
          ? publicationSdkSources(s3, iam, bucket, signal, runLedger, observation)
          : sdkSources(s3, iam, bucket, signal, runLedger),
      publicationRuns: (signal) => publicationSdkRuns(runLedger.logs, runLedger.group, signal),
      watchStore: new StateStore({
        s3,
        bucket: config.config.state.bucket,
        instance_id: config.config.instance_id,
        log,
      }),
      ...(running.release === undefined ? {} : { release: running.release }),
      ...(releaseBucket === null
        ? {}
        : {
            releaseObjects: (readSignal, observation) =>
              observation
                ? publicationSdkReleaseObjects(s3, releaseBucket, account, readSignal, observation)
                : sdkReleaseObjects(s3, releaseBucket, account, readSignal),
          }),
      close: () => clients.destroy(),
    };
  } catch (cause) {
    clients.destroy();
    throw new WardenError("AUTHORITY_UNREAD", ExitCode.FAILED, "could not ask STS which account this session is in", {
      cause,
    });
  }
}

function isKmsDecryptRefusal(e: unknown): boolean {
  let cur: unknown = e;
  for (let depth = 0; cur !== undefined && cur !== null && depth < 5; depth += 1) {
    if (typeof cur !== "object") break;
    const o = cur as { name?: unknown; code?: unknown; Code?: unknown; message?: unknown; cause?: unknown };
    for (const k of [o.name, o.code, o.Code]) {
      if (typeof k === "string" && /^KMS.*AccessDenied/i.test(k)) return true;
    }
    if (
      typeof o.message === "string" &&
      (/\bkms:Decrypt\b/i.test(o.message) || /\barn:aws[a-z-]*:kms:/i.test(o.message))
    ) {
      return true;
    }
    cur = o.cause;
  }
  return false;
}

function unfetchedCodeFor(items: readonly UnfetchedObject[], part: "hub" | "mailbox"): string | undefined {
  let fallback: string | undefined;
  for (const item of items) {
    if (item.part !== part || item.code === undefined) continue;
    if (item.code === "AccessDenied") return "AccessDenied";
    if (fallback === undefined || fallback === "other") fallback = item.code;
  }
  return fallback;
}

function callStillFailed(
  call: LedgerRefusalCall,
  report: ReadReport | null,
  unfetched: readonly UnfetchedObject[],
): boolean {
  if (report === null) return true;
  switch (call.action) {
    case "s3:ListBucketVersions":
      return report.unread.includes("hub");
    case "s3:GetObjectVersion":
      return unfetched.some((u) => u.part === "hub") || report.unfetched > 0;
    case "iam:ListRoleTags":
      return report.unread.includes("tags");
    case "logs:DescribeLogStreams":
    case "logs:GetLogEvents":
    case "kms:Decrypt":
      return report.run_facts === "unread";
  }
}

/** Reads this install's ledger with the caller's session and the CLI's deadline. */
export function readLedger(
  ctx: ReadContext,
  deps: AuthorityCliDeps,
  complete = false,
): Promise<LedgerSnapshot & Folded & { caller?: string }> {
  return complete
    ? readBeforeDeadline(deps.deadlineMs ?? AUTHORITY_CLI_DEADLINE_MS, (scope) => readLedgerWith(ctx, deps, scope))
    : readLedgerWith(ctx, deps);
}

async function readLedgerWith(
  ctx: ReadContext,
  deps: AuthorityCliDeps,
  scope?: ObservationScope,
): Promise<LedgerSnapshot & Folded & { caller?: string }> {
  const config = configOf(ctx);
  const env = ctx.env ?? process.env;
  const open = deps.open;
  const access = await (open
    ? scope
      ? scope.step("client construction", (signal) => open(config, env, ctx.log, signal))
      : open(config, env, ctx.log)
    : openLedger(config, env, ctx.log, scope?.signal, scope));
  try {
    scope?.check();
    const generation = config.config.authority.generation;
    const bucket = authorityBucket(access.account, config.config.instance_id, generation);
    const clock = deps.clock?.() ?? new FoldClock();
    const controller = new AbortController();
    const signal = scope?.signal ?? controller.signal;
    const makeSources = () => access.sources(bucket, signal, scope);
    const sources = scope ? await scope.step("client construction", makeSources) : makeSources();
    let sessionRefusal: unknown;
    const deniedCalls: { readonly call: LedgerRefusalCall; readonly error: unknown }[] = [];
    const requested = new Map<string, UnfetchedObject>();
    const note = <T>(work: Promise<T>, callOf: (e: unknown) => LedgerRefusalCall): Promise<T> =>
      work.catch((e: unknown) => {
        const kind = readRefusalOf(e);
        if (kind === "session") sessionRefusal ??= e;
        else if (kind === "denied") {
          const call = callOf(e);
          if (!deniedCalls.some((d) => d.call.service === call.service && d.call.action === call.action)) {
            deniedCalls.push({ call, error: e });
          }
        }
        throw e;
      });
    const noteFetch = <T>(
      part: "hub" | "mailbox",
      key: string,
      versionId: string,
      work: Promise<T>,
      callOf?: (e: unknown) => LedgerRefusalCall,
    ): Promise<T> => {
      const id = `${part}\n${key}\n${versionId}`;
      if (!requested.has(id)) requested.set(id, { part, key, version_id: versionId });
      const tracked = callOf ? note(work, callOf) : work;
      return tracked.catch((e: unknown) => {
        const code = readErrorCode(e);
        const prev = requested.get(id);
        if (prev !== undefined && (prev.code === undefined || prev.code === "other" || code === "AccessDenied")) {
          requested.set(id, { ...prev, code });
        }
        throw e;
      });
    };
    const hub = {
      listVersions: (after: string | null) =>
        note(sources.hub.listVersions(after), () => ({ service: "s3", action: "s3:ListBucketVersions" })),
      getObject: (key: string, versionId: string, maxBytes: number) =>
        noteFetch("hub", key, versionId, sources.hub.getObject(key, versionId, maxBytes), () => ({
          service: "s3",
          action: "s3:GetObjectVersion",
        })),
    };
    const mailboxSource = sources.mailbox;
    const mailbox =
      mailboxSource === null
        ? null
        : {
            list: (after: string | null) => mailboxSource.list(after),
            getObject: (key: string, versionId: string, maxBytes: number) =>
              noteFetch("mailbox", key, versionId, mailboxSource.getObject(key, versionId, maxBytes)),
          };
    const tags = {
      roleTags: () => note(sources.tags.roleTags(), () => ({ service: "iam", action: "iam:ListRoleTags" })),
    };
    const runsPort = sources.runs;
    const notedRuns =
      runsPort === undefined
        ? undefined
        : {
            logGroup: runsPort.logGroup,
            streams: (prefix: string, token: string | null) =>
              note(runsPort.streams(prefix, token), (e) =>
                isKmsDecryptRefusal(e)
                  ? { service: "kms", action: "kms:Decrypt" }
                  : { service: "logs", action: "logs:DescribeLogStreams" },
              ),
            first: (stream: string) =>
              note(runsPort.first(stream), (e) =>
                isKmsDecryptRefusal(e)
                  ? { service: "kms", action: "kms:Decrypt" }
                  : { service: "logs", action: "logs:GetLogEvents" },
              ),
          };
    const detach = sources.watch?.(clock) ?? (() => undefined);
    const work = async () => {
      const makeRelease = () => access.releaseObjects?.(signal, scope) ?? null;
      const objects = scope ? await scope.step("client construction", makeRelease) : makeRelease();
      const list = objects?.list?.bind(objects);
      const scopedObjects: ReleaseObjects | null =
        scope && objects
          ? {
              get(key) {
                return scope.step("object request", () => objects.get(key));
              },
              ...(list
                ? {
                    list(prefix: string) {
                      return scope.step("release page", () => list(prefix));
                    },
                  }
                : {}),
            }
          : objects;
      const release = readTrustFacts(scopedObjects, access.release, scope ? undefined : access.releaseCache);
      const authority = readAuthority({
        hub: scope
          ? {
              listVersions: (token) => scope.step("ledger page", () => sources.hub.listVersions(token)),
              getObject: (key, version, maxBytes) =>
                scope.step("object request", () => sources.hub.getObject(key, version, maxBytes)),
            }
          : hub,
        mailbox: scope ? sources.mailbox : mailbox,
        tags: scope ? { roleTags: () => scope.step("ledger page", () => sources.tags.roleTags()) } : tags,
        checkpoint: sources.checkpoint,
        bucket: { name: bucket, generation },
        sts_account_id: access.account,
        trust: baseTrust(access.release),
        runs: scope || notedRuns === undefined ? null : runsReader({ runs: notedRuns }, config.config.instance_id),
        ...(scope || notedRuns === undefined ? {} : { runLogGroup: notedRuns.logGroup }),
      });
      if (!scope) {
        const [t, r] = await Promise.all([release, authority]);
        gaps = [...(t.report.gaps ?? []), ...(r.report.evidence_gaps ?? [])];
        return { ...r, input: { ...r.input, trust: t.trust } };
      }
      const runs = access.publicationRuns;
      const [t, r, facts] = await Promise.allSettled([
        release,
        authority,
        runs ? readRunFactsJoined(runs, config.config.instance_id, scope) : Promise.resolve(null),
      ]);
      scope.check();
      if (
        t.status !== "fulfilled" ||
        t.value.report.capped ||
        t.value.report.unread > 0 ||
        (t.value.report.gaps?.length ?? 0) > 0
      )
        throw new Error(PUBLICATION_WORDS.releaseEvidenceUnread);
      if (r.status !== "fulfilled") throw new Error(PUBLICATION_WORDS.signedRecordsUnread);
      if (facts.status !== "fulfilled") throw new Error(PUBLICATION_WORDS.historyUnread);
      gaps = [...(t.value.report.gaps ?? []), ...(r.value.report.evidence_gaps ?? [])];
      return {
        ...r.value,
        input: { ...r.value.input, trust: t.value.trust, ...(facts.value ? { run_facts: facts.value } : {}) },
      };
    };
    let read: Awaited<ReturnType<typeof readAuthority>> | null;
    let gaps: readonly EvidenceGap[] = [];
    try {
      read = scope
        ? await work()
        : await withDeadline(work(), deps.deadlineMs ?? AUTHORITY_CLI_DEADLINE_MS, controller);
    } finally {
      detach();
    }
    const report = read?.report ?? null;
    const allSucceeded =
      report !== null && report.unread.length === 0 && report.unfetched === 0 && report.run_facts !== "unread";
    if (sessionRefusal !== undefined && !allSucceeded) throw sessionRefusal;
    const t = foldTime(clock);
    const input: FoldInput = read?.input ?? {
      hub: null,
      mailbox: null,
      trust: baseTrust(access.release),
      sts_account_id: access.account,
      commitments: { genesis: "unread", recovery: "unread", a17_readback: "unread" },
      bucket: { name: bucket, generation },
      checkpoint: null,
    };
    const state = foldEvidence(input, t.now, gaps, undefined, undefined, scope ? { check: scope.check } : undefined);
    const evidence = evidenceOf(state);
    const saved = !scope && evidence.length && access.watchStore ? await readWatchLkg(access.watchStore, input) : null;
    const hubObserved = read?.observedHub ?? read?.input.hub ?? null;
    const mailboxObserved = read?.input.mailbox ?? null;
    const unfetched: UnfetchedObject[] = [];
    if (read !== null) {
      for (const item of requested.values()) {
        const list = item.part === "hub" ? hubObserved : mailboxObserved;
        const match = list?.find((o) => o.key === item.key && o.version_id === item.version_id);
        if (!(match?.bytes instanceof Uint8Array)) unfetched.push(item);
      }
    }
    const effectiveDenied = deniedCalls.filter((d) => callStillFailed(d.call, report, unfetched));
    const refusedCalls = effectiveDenied.map((d) => d.call);
    const refusal = effectiveDenied[0]?.error;
    const hubUnfetchedCode = unfetchedCodeFor(unfetched, "hub");
    const mailboxUnfetchedCode = unfetchedCodeFor(unfetched, "mailbox");
    const watch = scope ? null : watchScope(state, input, t.now.early, saved, evidence, hubObserved);
    return {
      input: unreadEvidence(input, evidence),
      ...(access.caller === undefined ? {} : { caller: access.caller }),
      ...(refusal === undefined ? {} : { refusal }),
      ...(refusedCalls.length === 0 ? {} : { refusedCalls }),
      ...(hubUnfetchedCode === undefined ? {} : { hubUnfetchedCode }),
      ...(mailboxUnfetchedCode === undefined ? {} : { mailboxUnfetchedCode }),
      ...(unfetched.length === 0 ? {} : { unfetched }),
      now: t.now,
      aws_answers: t.aws_answers,
      state: watch ? watchWithState(state, watch) : state,
      from: "aws",
      skewed: t.skewed,
      report,
    };
  } finally {
    access.close();
  }
}

/** The fold a command works on: an export file's, or a fresh read's. */
export async function foldFor(ctx: ReadContext, deps: AuthorityCliDeps, from?: string): Promise<Folded> {
  if (from === undefined) return await readLedger(ctx, deps);
  const snap = decodeExport(readOrFail(from, MAX_EXPORT_BYTES, "--from"));
  if (snap === null) {
    throw new WardenError("EXPORT_INVALID", ExitCode.FAILED, "--from: not an authority export, or it was altered");
  }
  return foldSnapshot(snap);
}

// ---------------------------------------------------------------------------------------------------------------
//
// verify and show

const LOUD: ReadonlySet<string> = new Set(["critical", "high"]);
// About the folder, not the ledger: this CLI's own trust files differ from the release the ledger adopted. Printed,
// never part of the ledger's verdict, since an auditor's newer or older CLI says nothing about the records.
const FOLDER_ALARMS: ReadonlySet<string> = new Set(["RELEASE_NOT_ADOPTED"]);

/** A fold an auditor can call clean: folded, not degraded, no stray, no tampering, no critical or high alarm. */
export function verdictOf(state: FoldState): { readonly clean: boolean; readonly why: readonly string[] } {
  const why: string[] = [];
  if (state.status === "awaiting_genesis" && state.degraded === null) why.push("awaiting the first signature");
  if (state.degraded !== null) {
    // The fold's closed cause beside its kind, when it says more (`unread: hub_unread`, `genesis_mismatch: commitment_mismatch`).
    const cause = state.degraded_cause ?? null;
    why.push(
      `degraded (${cause === null || cause === state.degraded ? state.degraded : `${state.degraded}: ${cause}`})`,
    );
  }
  if (state.strays.length > 0) why.push(`${state.strays.length} stray`);
  if (state.tampered.length > 0) why.push(`${state.tampered.length} tampered`);
  const loud = state.alarms.filter((a) => LOUD.has(a.severity) && !FOLDER_ALARMS.has(a.code)).length;
  if (loud > 0) why.push(`${loud} critical or high alarm${loud === 1 ? "" : "s"}`);
  return { clean: why.length === 0 && isClean(state), why };
}

/** Why a part of the ledger was not read: the AWS error code, a fixed word, or `no answer` past the deadline. */
export function unreadWhy(f: Folded, part: "hub" | "mailbox"): string {
  if (f.report === null) return f.from === "aws" ? "no answer" : "not in the export";
  const listed = f.report.unread_codes?.find((c) => c.part === part)?.code;
  if (listed !== undefined) return listed;
  const unfetchedCode = part === "hub" ? f.hubUnfetchedCode : f.mailboxUnfetchedCode;
  if (f.report.unfetched > 0 && unfetchedCode !== undefined) return unfetchedCode;
  return "other";
}

export function renderVerify(f: Folded): string[] {
  const s = f.state;
  const watch = watchScopeOf(s);
  const lines: string[] = watch ? watchScopeWords(watch) : evidenceOf(s).map(evidenceLine);
  const time = `folded at ${iso(f.now.early)}${f.now.late !== f.now.early ? ` to ${iso(f.now.late)}` : ""}`;
  const source = f.from === "aws" ? `${f.aws_answers} AWS answer${f.aws_answers === 1 ? "" : "s"}` : "from an export";
  lines.push(
    `ledger: ${asciiEscape(f.input.bucket.name)}${SEP}${time}${SEP}${source}${f.skewed ? `${SEP}clock skewed` : ""}`,
  );
  if (s.install !== null) {
    lines.push(
      `install: ${s.install.instance_id}${SEP}account ${s.install.hub_account_id}${SEP}generation ${s.install.generation}${SEP}fingerprint ${sealOf(s.install.genesis_hash)}`,
    );
  }
  const head = s.head === null ? "none" : `${s.head.seq} ${short(s.head.hash)}`;
  lines.push(
    s.degraded !== null && s.head === null
      ? "head: unread"
      : `${s.degraded === null ? "head" : "last verified head"}: ${head}${SEP}epoch ${s.epoch}${SEP}state ${stateSha256(s)}`,
  );
  const hubWhy = unreadWhy(f, "hub");
  const hub = f.input.hub === null ? `unread (${hubWhy})` : String(f.input.hub.length);
  const mailbox = f.input.mailbox === null ? `unread (${unreadWhy(f, "mailbox")})` : String(f.input.mailbox.length);
  lines.push(
    `records: hub ${hub}${SEP}mailbox ${mailbox}${SEP}${s.degraded === null ? "" : "observed "}decisions ${s.decisions.length}${SEP}refused ${s.refused.length}${SEP}strays ${s.strays.length}${SEP}tampered ${s.tampered.length}`,
  );
  const refusedCalls = f.refusedCalls ?? [];
  if (refusedCalls.length > 0) {
    for (const call of refusedCalls) lines.push(`note: ${ledgerRefusalNote(call)}`);
  } else if (f.input.hub === null && hubWhy === "AccessDenied") {
    lines.push(`note: ${HUB_DENIED}`);
  }
  for (const a of s.alarms) {
    const at = a.seq === undefined ? "" : ` at ${a.seq}`;
    const folder = FOLDER_ALARMS.has(a.code) ? " (this CLI's release, not the ledger)" : "";
    lines.push(`alarm: ${a.code} (${a.severity})${at}${folder}`);
  }
  for (const r of s.refused) {
    lines.push(`refused: ${r.seq ?? "mailbox"} ${r.kind ?? "unknown kind"} ${r.reason}`);
  }
  for (const t of s.tampered) lines.push(`tampered: ${t.reason} at ${iso(t.lm)}`);
  lines.push(`license: ${s.degraded === null ? licenseStateWords(s.license, f.now) : "unread"}`);
  const v = verdictOf(s);
  lines.push(v.clean ? "verdict: clean" : `verdict: not clean: ${v.why.join(", ")}`);
  return lines;
}

const SAFE_DISPLAY = /^[\p{L}\p{N} .,'()-]{1,64}$/u;

export function renderShow(f: Folded): string[] {
  const s = f.state;
  const lines = renderVerify(f);
  for (const k of operatorsView(s)) {
    const display = SAFE_DISPLAY.test(k.display) ? fence(k.display) : "‹›";
    lines.push(`approver: ${k.keeper_id} ${display}${SEP}${k.state}${SEP}${k.can_sign ? "can sign" : "cannot sign"}`);
    for (const c of k.credentials) {
      lines.push(
        `  key: ${short(c.credential_id, 16)}${SEP}${c.state}${SEP}${c.key_class}${SEP}spki ${short(c.spki_sha256, 16)}`,
      );
    }
  }
  for (const d of s.decisions) {
    const where = d.seq === null ? "mailbox" : String(d.seq);
    lines.push(`decision: ${where} ${d.kind}${SEP}${d.cls}${SEP}${d.status}${SEP}by ${d.author}`);
  }
  for (const fr of s.freezes) {
    lines.push(`freeze: ${short(fr.credential_id, 16)}${SEP}${fr.in_force ? "in force" : "lifted"}`);
  }
  const p = policyView(s);
  lines.push(`policy: from ${p.source}${p.degraded === undefined ? "" : ` (${p.degraded})`}`);
  for (const key of Object.keys(p.values).sort()) {
    lines.push(`  ${asciiEscape(key)} = ${fence(canon(p.values[key] ?? null))}`);
  }
  return lines;
}

// ---------------------------------------------------------------------------------------------------------------
//
// sign-offline

/** The closed words sign-offline refuses a body with. */
export const SIGN_OFFLINE_REFUSALS = Object.freeze([
  "not_canonical",
  "hidden_character",
  "bad_body",
  "enrolment_kind",
  "not_in_release",
  "proof_not_test_run",
  "ledger_not_folded",
  "foreign_instance",
  "foreign_account",
  "wrong_generation",
  "wrong_epoch",
  "re_sign",
  "anchor_ahead",
  "past_sign_by",
  "not_a_keeper",
  "no_live_key",
  "bad_assertion",
  "unknown_key",
] as const);
export type SignOfflineRefusal = (typeof SIGN_OFFLINE_REFUSALS)[number];

const NO_SIGNATURE: ReadonlySet<string> = new Set(["genesis", "regenesis", "keeper.accept"]);

/**
 * The console's sentence for a body of a kind nothing in this release acts on, or for an approve of one; null
 * otherwise. sign-offline and submit refuse the same set as the console's draft route, in the same words.
 */
export function notInReleaseOf(kind: string, bodyText: string): string | null {
  const own = notInReleaseWords(kind);
  if (own !== null || kind !== "approve") return own;
  const body = parseStrict(bodyText);
  if (!body.ok || !isObj(body.value) || !isStr(body.value.ref_body_c14n)) return null;
  const target = parseStrict(body.value.ref_body_c14n);
  return target.ok && isObj(target.value) && isStr(target.value.kind) ? notInReleaseWords(target.value.kind) : null;
}

function refuse(reason: SignOfflineRefusal | string, words: string): never {
  throw new WardenError("SIGN_OFFLINE_REFUSED", ExitCode.FAILED, `sign-offline: ${reason}: ${words}`);
}

/** A drafted body, checked against the fold: the header, and the actor's keys that can sign it now. */
export interface CheckedBody {
  readonly text: string;
  readonly header: BodyHeader;
  readonly keys: readonly KeeperCredential[];
  readonly install: NonNullable<FoldState["install"]>;
}

export function checkBody(state: FoldState, now: Now, raw: Buffer): CheckedBody {
  let text = raw.toString("utf8");
  if (text.endsWith("\n")) text = text.slice(0, -1);
  if (!parseCanonical(text).ok) refuse("not_canonical", "the body is not the exact canonical text a key signs");
  if (hasHiddenChar(text)) refuse("hidden_character", "the body holds a character a person cannot see");
  const body = readBody(text);
  if (!body.ok) refuse("bad_body", `the kernel cannot read it (${body.reason})`);
  const h = body.header;
  if (NO_SIGNATURE.has(h.kind)) {
    refuse("enrolment_kind", "this kind is made by an enrolment ceremony: use the bench or the signer's /register");
  }
  const later = notInReleaseOf(h.kind, text);
  if (later !== null) refuse("not_in_release", later);
  // A test run record signs only the shape the console drafts (console/authority/proof-forms.ts).
  if (differsFromTestRun(h.kind, text)) refuse("proof_not_test_run", PROOF_FORM_WORDS.proof_not_test_run);
  const install = state.install;
  if (state.status !== "folded" || install === null || state.head === null) {
    refuse("ledger_not_folded", "the ledger has no first signature this fold could read");
  }
  if (h.instance_id !== install.instance_id) refuse("foreign_instance", "the body names another install");
  if (h.hub_account_id !== install.hub_account_id) refuse("foreign_account", "the body names another account");
  if (h.generation !== install.generation) refuse("wrong_generation", "the body names another generation");
  if (h.epoch !== state.epoch) refuse("wrong_epoch", "the body was drafted in another epoch");
  const head = state.head;
  if (h.link !== null && "prev" in h.link) {
    if (h.link.prev.seq !== head.seq || h.link.prev.hash !== head.hash) {
      refuse("re_sign", `the head has moved to ${head.seq}: draft it again`);
    }
  } else if (h.link !== null && "anchor" in h.link && h.link.anchor.seq > head.seq) {
    refuse("anchor_ahead", "the body anchors on a position this ledger does not have");
  }
  const signBy = Date.parse(h.sign_by);
  if (!Number.isFinite(signBy) || signBy < now.early) refuse("past_sign_by", "the body's sign-by time has passed");
  const keeper = state.roster.keepers.find((k) => k.keeper_id === h.actor);
  if (keeper === undefined || keeper.state !== "confirmed")
    refuse("not_a_keeper", "the actor is not a confirmed approver");
  const frozen = new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
  const keys = keeper.credentials.filter((c) => c.state === "live" && !frozen.has(c.credential_id));
  if (keys.length === 0) refuse("no_live_key", "the actor has no live key");
  return { text, header: h, keys, install };
}

/** The client data a key signs over for this body, byte for byte what the record will carry. */
export function clientDataOf(text: string, origin: string): Buffer {
  return Buffer.from(JSON.stringify({ type: "webauthn.get", challenge: bodyChallenge(text), origin }), "utf8");
}

export function renderPrepare(c: CheckedBody): string[] {
  const h = c.header;
  const bodySha = sha256Hex(c.text);
  const client = clientDataOf(c.text, c.install.signing_origin);
  const link =
    h.link === null
      ? "none"
      : "prev" in h.link
        ? `prev ${h.link.prev.seq} ${short(h.link.prev.hash)}`
        : `anchor ${h.link.anchor.seq} ${short(h.link.anchor.hash)}`;
  const lines = [
    `body: ${h.kind}${SEP}by ${h.actor}${SEP}created ${h.created}${SEP}sign by ${h.sign_by}${SEP}link ${link}`,
    `body sha256: ${bodySha}`,
    `decision check words: ${sealOf(bodySha)}`,
    `install fingerprint: ${sealOf(c.install.genesis_hash)}`,
    `text: ${fence(c.text)}`,
    `relying party: ${c.install.signing_rp_id}`,
    `origin: ${c.install.signing_origin}`,
    `challenge: ${bodyChallenge(c.text)}`,
    `client data: ${client.toString("base64url")}`,
    `client data hash: ${createHash("sha256").update(client).digest("base64")}`,
  ];
  for (const k of c.keys)
    lines.push(`key: ${k.credential_id}${SEP}${k.key_class}${SEP}spki ${short(k.spki_sha256, 16)}`);
  lines.push(
    "Sign the client data hash with one of these keys, user verification on. Save {credential_id, authenticator_data, signature}, base64url, as JSON, and run sign-offline again with --assertion and --out.",
  );
  return lines;
}

/** The key's answer, verified with the kernel, assembled into the record a notary or mailbox takes. */
export function assemble(c: CheckedBody, raw: Buffer, now: Now): string {
  const parsed = parseStrict(raw.toString("utf8").trim());
  const a = parsed.ok ? parsed.value : null;
  if (!isObj(a) || !keysAre(a, ["credential_id", "authenticator_data", "signature"])) {
    refuse("bad_assertion", "the assertion file holds exactly credential_id, authenticator_data and signature");
  }
  const { credential_id, authenticator_data, signature } = a;
  if (![credential_id, authenticator_data, signature].every((x) => isStr(x) && B64URL.test(x))) {
    refuse("bad_assertion", "each field is base64url");
  }
  const key = c.keys.find((k) => k.credential_id === credential_id);
  if (key === undefined) refuse("unknown_key", "the key that answered is not one of the actor's live keys");
  const sig: KeeperSig = {
    credential_id: credential_id as string,
    authenticator_data: authenticator_data as string,
    client_data_json: clientDataOf(c.text, c.install.signing_origin).toString("base64url"),
    signature: signature as string,
  };
  const r = verifyKeeperAssertion({
    sig,
    body_c14n: c.text,
    last_modified_ms: now.early,
    credential: {
      credential_id: key.credential_id,
      alg: key.alg,
      spki: key.spki,
      backup_eligible: key.backup_eligible,
      key_class: key.key_class,
    },
    mark: key.mark,
    party: { rp_id: c.install.signing_rp_id, origin: c.install.signing_origin },
  });
  if (!r.ok) refuse("bad_assertion", `the kernel refuses the signature (${r.reason})`);
  const record = canon({ v: 2, body_c14n: c.text, sig: sig as unknown as Json });
  if (!parseEnvelope(Buffer.from(record, "utf8"), { source: "mailbox" }).ok) {
    refuse("bad_assertion", "the assembled record is not an envelope the kernel reads");
  }
  return record;
}

// ---------------------------------------------------------------------------------------------------------------
//
// submit

/** This process's AWS credentials as they are now, from the SDK's default chain (a role, Pod Identity). */
export async function awsCredentials(
  env: NodeJS.ProcessEnv,
  log: ObsLog,
): Promise<{ accessKeyId: string; secretAccessKey: string; sessionToken: string | undefined }> {
  const region = resolveHomeRegion(env);
  const clients = new ClientFactory({ runId: ulid(Date.now()), env, requestHandler: createRequestHandler(env), log });
  let creds: { accessKeyId: string; secretAccessKey: string; sessionToken?: string | undefined };
  try {
    const sts = clients.client("sts", { region });
    const provider = sts.config.credentials as unknown as () => Promise<typeof creds>;
    creds = await provider();
  } catch (cause) {
    // The SDK's own error rides as the cause (never its text on a line): the console names its class from a closed list.
    throw new WardenError("AWS_CREDENTIALS_MISSING", ExitCode.FAILED, "submit: this session has no AWS credentials", {
      cause,
    });
  } finally {
    clients.destroy();
  }
  return { accessKeyId: creds.accessKeyId, secretAccessKey: creds.secretAccessKey, sessionToken: creds.sessionToken };
}

async function publicationCredentials(env: NodeJS.ProcessEnv, log: ObsLog, scope: ObservationScope) {
  const region = resolveHomeRegion(env);
  const clients = await scope.step(
    "client construction",
    () => new ClientFactory({ runId: ulid(Date.now()), env, requestHandler: createRequestHandler(env), log }),
  );
  try {
    const sts = await scope.step("client construction", () => clients.client("sts", { region }));
    // Track the actual SDK promise through cleanup even when its chosen provider ignores this signal.
    const provider = sts.config.credentials as (options: {
      abortSignal: AbortSignal;
    }) => ReturnType<typeof awsCredentials>;
    return await scope.step("credentials", (abortSignal) => provider({ abortSignal }));
  } finally {
    clients.destroy();
  }
}

/** The operator's existing route to the live notary. */
export async function notaryInvoker(env: NodeJS.ProcessEnv, log: ObsLog): Promise<NotaryInvoke> {
  const region = resolveHomeRegion(env);
  const creds = await awsCredentials(env, log);
  const submitRecord = invokeNotary(region, creds);
  const readPublication = invokeNotaryPublication(region, creds);
  return (payload) => (payload.op === "read_publication" ? readPublication(payload.ref) : submitRecord(payload));
}

export type SubmitAnswer =
  | { readonly outcome: "landed"; readonly seq: number; readonly record_hash: string }
  | {
      readonly outcome: "refused";
      readonly reason: NotaryRefusal;
      readonly store_put?: string;
      readonly evidence?: readonly EvidenceGap[];
    }
  | { readonly outcome: "unrecognised" };

/** The notary's answer as closed data: a position and a hash, or one of its own refusal words. */
export function readAnswer(a: unknown): SubmitAnswer {
  if (typeof a !== "object" || a === null) return { outcome: "unrecognised" };
  const o = a as Record<string, unknown>;
  if (o.outcome === "landed" && Number.isSafeInteger(o.seq) && (o.seq as number) >= 0) {
    if (typeof o.record_hash === "string" && SHA256_HEX.test(o.record_hash)) {
      return { outcome: "landed", seq: o.seq as number, record_hash: o.record_hash };
    }
  }
  if (o.outcome === "refused" && isNotaryRefusal(o.reason)) {
    const put = o.reason === "unavailable" && isStoreCode(o.store_put) ? { store_put: o.store_put } : {};
    const evidence = readEvidenceGaps(o.evidence);
    return { outcome: "refused", reason: o.reason, ...put, ...(evidence.length ? { evidence } : {}) };
  }
  return { outcome: "unrecognised" };
}

async function submit(bytes: Buffer, ctx: CommandContext, deps: AuthorityCliDeps, out: (l: string[]) => void) {
  const file = bytes.toString("utf8");
  // One trailing newline, as sign-offline and an editor write it, is not part of the record.
  const text = file.endsWith("\n") ? file.slice(0, -1) : file;
  const raw = Buffer.from(text, "utf8");
  const env = parseEnvelope(raw, { source: "mailbox" });
  if (!env.ok) {
    throw new WardenError(
      "RECORD_INVALID",
      ExitCode.FAILED,
      `submit: not a record the ledger writer takes (${env.stray})`,
    );
  }
  const body = readBody(env.record.body_c14n);
  if (!body.ok)
    throw new WardenError("RECORD_INVALID", ExitCode.FAILED, `submit: the body is unreadable (${body.reason})`);
  const later = notInReleaseOf(body.header.kind, env.record.body_c14n);
  if (later !== null) {
    throw new WardenError("SUBMIT_REFUSED", ExitCode.FAILED, `submit: not_in_release: ${later}`);
  }
  if (differsFromTestRun(body.header.kind, env.record.body_c14n)) {
    throw new WardenError(
      "SUBMIT_REFUSED",
      ExitCode.FAILED,
      `submit: proof_not_test_run: ${PROOF_FORM_WORDS.proof_not_test_run}`,
    );
  }
  const first = body.header.kind === "genesis";
  if (!first) {
    const bodySha = sha256Hex(env.record.body_c14n);
    out([`record: ${body.header.kind}${SEP}by ${body.header.actor}${SEP}decision check words ${sealOf(bodySha)}`]);
  }
  let answer: SubmitAnswer;
  try {
    const invoke = await (deps.invoke ?? notaryInvoker)(ctx.env ?? process.env, ctx.log);
    answer = readAnswer(await invoke({ op: "submit", record: text }));
  } catch (e) {
    if (e instanceof WardenError) throw e;
    answer = { outcome: "unrecognised" };
  }
  switch (answer.outcome) {
    case "landed":
      out([
        first
          ? `${FIRST_SIGNATURE_WORDS.recorded(answer.seq)} ${FIRST_SIGNATURE_WORDS.install} ${sealOf(answer.record_hash)}.`
          : `landed: position ${answer.seq}${SEP}record ${short(answer.record_hash)}${SEP}check words ${sealOf(answer.record_hash)}`,
        "The ledger now holds it: warden verify --ledger checks the whole chain.",
      ]);
      return ExitCode.OK;
    case "refused":
      out([
        ...(answer.evidence ?? []).map(evidenceLine),
        answer.store_put === undefined
          ? `refused: ${answer.reason}`
          : `refused: ${answer.reason} (the ledger's storage refused the write: ${answer.store_put})`,
      ]);
      return ExitCode.FAILED;
    case "unrecognised":
      out([
        "refused: no answer the ledger writer gives (the call failed, or this role may not invoke it); nothing is known to have landed",
      ]);
      return ExitCode.FAILED;
  }
}

// ---------------------------------------------------------------------------------------------------------------
//
// The command

const SHARE_KIND = "wardensec.authority.share.v1";

// The release root identifies the reader. Only an independently received digest authenticates this
// receipt. A recipient with the private export can repeat the fold and compare the exact same bytes.
async function proofCommand(
  command: Extract<AuthorityCommand, { action: "share" | "check-share" }>,
  ctx: ReadContext,
  deps: AuthorityCliDeps,
  out: (lines: readonly string[]) => void,
): Promise<CommandResult> {
  if (command.action === "share") {
    const f = await foldFor(ctx, deps, command.from);
    const incomplete =
      f.from === "aws" &&
      (!f.report ||
        f.report.unread.length > 0 ||
        f.report.unfetched > 0 ||
        f.report.capped !== null ||
        f.report.run_facts === "unread" ||
        f.refusal !== undefined ||
        (f.unfetched?.length ?? 0) > 0);
    if (
      incomplete ||
      !verdictOf(f.state).clean ||
      !f.state.head ||
      !f.input.hub ||
      !f.input.mailbox ||
      f.input.capped ||
      f.skewed
    )
      throw new WardenError("EXPORT_INVALID", ExitCode.FAILED, SHARE_WORDS.incomplete);
    const text = canon({
      kind: SHARE_KIND,
      root: BUILT_IN_ROOT_SHA256,
      head: f.state.head.hash,
      state: stateSha256(f.state),
    });
    writeNew(command.out, text, "--share");
    out([SHARE_WORDS.redacted, SHARE_WORDS.send(sha256Hex(text))]);
  } else {
    const bytes = readOrFail(command.from, 1024, "--from");
    const parsed = parseStrict(bytes.toString("utf8"));
    const doc = parsed.ok ? parsed.value : null;
    if (
      !isObj(doc) ||
      !keysAre(doc, ["kind", "root", "head", "state"]) ||
      doc.kind !== SHARE_KIND ||
      doc.root !== BUILT_IN_ROOT_SHA256 ||
      !isStr(doc.head) ||
      !SHA256_HEX.test(doc.head) ||
      !isStr(doc.state) ||
      !SHA256_HEX.test(doc.state) ||
      !bytes.equals(Buffer.from(canon(doc))) ||
      sha256Hex(bytes) !== command.digest
    )
      throw new WardenError("EXPORT_INVALID", ExitCode.FAILED, SHARE_WORDS.mismatch);
    out([SHARE_WORDS.matched]);
  }
  return { kind: "exit", code: ExitCode.OK };
}

export function authorityCommandWith(deps: AuthorityCliDeps = {}): CommandHandler {
  return async (ctx): Promise<CommandResult> => {
    const command = ctx.command as AuthorityCommand;
    if (command.name !== "authority") throw new UsageError("not a ledger command");
    const write = ctx.stdout ?? ownStdout;
    const out = (lines: readonly string[]): void => {
      if (lines.length > 0) write(`${lines.join("\n")}\n`);
    };
    switch (command.action) {
      case "share":
      case "check-share":
        return proofCommand(command, ctx, deps, out);
      case "verify": {
        const f = await foldFor(ctx, deps, command.from);
        out(renderVerify(f));
        return { kind: "exit", code: verdictOf(f.state).clean ? ExitCode.OK : ExitCode.FAILED };
      }
      case "show": {
        const read = await foldFor(ctx, deps, command.from);
        const f =
          command.at_ms === undefined
            ? read
            : {
                ...foldSnapshot(snapshotAt(read, command.at_ms)),
                ...(read.refusal === undefined ? {} : { refusal: read.refusal }),
                ...(read.refusedCalls === undefined ? {} : { refusedCalls: read.refusedCalls }),
              };
        out(renderShow(f));
        const failed =
          !verdictOf(f.state).clean ||
          read.state.degraded !== null ||
          read.refusal !== undefined ||
          (command.from === undefined &&
            (read.report === null ||
              read.report.unread.length > 0 ||
              read.report.unfetched > 0 ||
              read.report.capped !== null ||
              read.report.run_facts === "unread" ||
              read.input.hub === null));
        return { kind: "exit", code: failed ? ExitCode.FAILED : ExitCode.OK };
      }
      case "export": {
        const f = await readLedger(ctx, deps);
        const unfetched = f.unfetched ?? [];
        if (unfetched.length > 0 || (f.report?.unfetched ?? 0) > 0 || f.state.degraded === "unfetchable") {
          const shown = unfetched
            .slice(0, 8)
            .map(
              (u) =>
                `${asciiEscape(u.key)} (${asciiEscape(u.version_id)}${u.code === undefined || u.code === "other" ? "" : `: ${u.code}`})`,
            );
          const count = Math.max(unfetched.length, f.report?.unfetched ?? 1);
          out([
            exportUnfetchedLine(count, shown, Math.max(0, unfetched.length - 8)),
            ...(f.refusedCalls ?? []).map((call) => `note: ${ledgerRefusalNote(call)}`),
          ]);
          return { kind: "exit", code: ExitCode.FAILED };
        }
        const text = encodeExport(f);
        if (command.out === undefined) write(text);
        else {
          writeNew(command.out, text, "--out");
          out([`exported: ${f.input.hub?.length ?? 0} hub objects${SEP}sha256 ${sha256Hex(text)}`]);
        }
        const failed =
          f.state.degraded !== null ||
          f.refusal !== undefined ||
          f.report === null ||
          f.report.unread.length > 0 ||
          f.report.run_facts === "unread";
        return { kind: "exit", code: failed ? ExitCode.FAILED : ExitCode.OK };
      }
      case "sign-offline": {
        const raw = readOrFail(command.body, MAX_GENESIS_RECORD_BYTES, "sign-offline");
        const f = await foldFor(ctx, deps, command.from);
        const gaps = evidenceOf(f.state);
        if (gaps.length) {
          out(gaps.map(evidenceLine));
          return { kind: "exit", code: ExitCode.FAILED };
        }
        const checked = checkBody(f.state, f.now, raw);
        if (command.assemble === undefined) {
          out(renderPrepare(checked));
          return { kind: "exit", code: ExitCode.OK };
        }
        const record = assemble(
          checked,
          readOrFail(command.assemble.assertion, MAX_ASSERTION_BYTES, "--assertion"),
          f.now,
        );
        writeNew(command.assemble.out, `${record}\n`, "--out");
        out([
          `signed: ${checked.header.kind}${SEP}decision check words ${sealOf(sha256Hex(checked.text))}`,
          "Give the file to warden authority submit, or drop it in the mailbox.",
        ]);
        return { kind: "exit", code: ExitCode.OK };
      }
      case "submit":
        return {
          kind: "exit",
          code: await submit(readOrFail(command.record, MAX_GENESIS_RECORD_BYTES + 1, "submit"), ctx, deps, out),
        };
      case "publication": {
        const { runPublication } = await import("./publication.js");
        const clock = deps.clock;
        return {
          kind: "exit",
          code: await runPublication(command.step, command.file, {
            read: readOrFail,
            ledger: () => readLedger(ctx, deps, true),
            observe: (ref) =>
              observeNotaryCall(async () => {
                const invoke = await (deps.invoke ?? notaryInvoker)(ctx.env ?? process.env, ctx.log);
                return await invoke({ op: "read_publication", ref });
              }),
            submit: (bytes) => submit(bytes, ctx, deps, out),
            out: (lines) => {
              const terminal = ownTerminalStdout();
              const width = terminalWidth(terminal.isTTY ? terminal.columns : undefined);
              out(lines.flatMap((line) => publicationHintLines(line, width) ?? [line]));
            },
            ...(clock ? { clock: () => foldTime(clock()).now.early } : {}),
          }),
        };
      }
    }
  };
}

export const authorityCommand: CommandHandler = authorityCommandWith();
