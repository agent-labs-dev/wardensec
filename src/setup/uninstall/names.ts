import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { isAwsPlace } from "../../footprint/record.js";
import { KIND_WORDS, type SurvivorReason } from "../../footprint/survivors.js";
import type { UninstallPlan } from "../../footprint/uninstall-plan.js";
import { AwsCallError } from "../../install/aws-call.js";
import { taskFamilyOf } from "../../install/ecs-teardown.js";
import { FENCE_POLICY_KIND, fenceArn } from "../../install/fence-policy.js";
import { INSTALL_ID_PATTERN } from "../../model/install-id.js";
import type { NamesIo } from "../names-io.js";

// The exact names of what `warden uninstall` keeps and of what it removes after its stacks, read while they stood, so a
// run that stops after the hub leaves the next able to finish. The file is the person's own, in the journal
// (`<journal>/<install>/uninstall-names`, mode 0600). The reader is strict: anything off-grammar is ignored and said.

const REMOVAL_BACKOFF_MS = [4_000, 8_000, 16_000, 32_000];

const TRANSIENT_JOURNAL = {
  codes: new Set([
    "EAGAIN",
    "EBUSY",
    "EINTR",
    "ETIMEDOUT",
    "ECONNRESET",
    "TimeoutError",
    "RequestTimeout",
    "RequestTimeoutException",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "ServiceUnavailable",
    "InternalError",
  ]),
  statuses: new Set([408, 429]),
  server: /^5[0-9]{2}$/,
};

function journalCode(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" && /^[A-Za-z][A-Za-z0-9]{0,63}$/.test(code) ? code : "unknown I/O error";
}

export function transientJournalIo(error: unknown): boolean {
  return (
    TRANSIENT_JOURNAL.codes.has(journalCode(error)) ||
    (error instanceof AwsCallError &&
      error.httpStatus !== null &&
      (TRANSIENT_JOURNAL.statuses.has(error.httpStatus) || TRANSIENT_JOURNAL.server.test(String(error.httpStatus))))
  );
}

export const journalReadFault = (cause: unknown): string =>
  `the retained-resource journal ${transientJournalIo(cause) ? "is unavailable" : "read failed"} (${journalCode(cause)})`;

export async function retryRemovalIo<T>(
  sleep: (ms: number) => Promise<void>,
  read: () => T | Promise<T>,
  retryable: (error: unknown) => boolean = transientJournalIo,
): Promise<T> {
  for (const delay of REMOVAL_BACKOFF_MS) {
    try {
      return await read();
    } catch (error) {
      if (!retryable(error)) throw error;
      await sleep(delay);
    }
  }
  return read();
}

export const NAMES_FILE = "uninstall-names";
export const NAMES_HEADER = "wardensec-uninstall-names 1";
const SOURCED_HEADER = "wardensec-uninstall-names 2";

export type NameReason =
  | Extract<
      SurvivorReason,
      "object_lock" | "ledger_key" | "keeper_decides" | "access_logs" | "canceled_signing_profile"
    >
  | "unread";
const REASONS: readonly string[] = [
  "object_lock",
  "ledger_key",
  "access_logs",
  "keeper_decides",
  "canceled_signing_profile",
  "unread",
];

export interface NameSource {
  readonly stackId: string;
  readonly logical: string;
}

export type NameRow = (
  | { readonly verb: "keep"; readonly reason: NameReason; readonly kind: string; readonly name: string }
  | { readonly verb: "remove"; readonly kind: string; readonly name: string }
) & { readonly source?: NameSource };

export function nameIdentity(r: { kind: string; name: string; source?: NameSource }): string {
  return JSON.stringify([r.kind, r.name, r.source?.stackId, r.source?.logical]);
}

/** A legacy row has no recorded source. A sourced row needs the exact approved stack and logical ID. */
export function matchesJournalReference(
  row: Pick<NameRow, "kind" | "name" | "source">,
  reference: Pick<NameRow, "kind" | "name" | "source">,
): boolean {
  return nameIdentity(row) === nameIdentity(row.source ? reference : { kind: reference.kind, name: reference.name });
}

export interface NamesRecord {
  readonly install: string;
  readonly account: string;
  readonly region: string;
  readonly read: string;
  readonly rows: readonly NameRow[];
}

export { type NamesIo, nodeNamesIo } from "../names-io.js";

const OWN_NAME = /^[A-Za-z0-9/][A-Za-z0-9._:/@+=-]{0,252}$/;
const ADDON = /^(?:PodIdentityAgent|(?:[A-Za-z0-9][A-Za-z0-9_-]{0,99}\|)?eks-pod-identity-agent)$/;
const ACCOUNT = /^[0-9]{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const ISO = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

/** The kinds a name is checked against in full. A `remove` row is held to what is removed after a stack; ledger resources are only `keep` rows. */
function nameFault(
  verb: "keep" | "remove",
  kind: string,
  name: string,
  account: string,
  install: string,
  region: string,
  stopped = false,
): string | null {
  const re = (source: string) => new RegExp(`^(?:${source})$`);
  if (verb === "remove") {
    switch (kind) {
      case FENCE_POLICY_KIND:
        break;
      case "AWS::S3::Bucket":
        if (stopped && re(`wardensec-(apply|templates)-${account}-${region}-${install}`).test(name)) return null;
        return re(
          `wardensec-(spool|advisories|signed)-${account}-${install}|wardensec-advisories-${account}-${install}-n`,
        ).test(name)
          ? null
          : "is not a bucket this removes (only the spool, advisories, signed-code and first-Notice buckets of this account and install)";
      case "AWS::KMS::Alias":
        return name === `alias/wardensec-secrets-${install}` ||
          (stopped && name === `alias/wardensec-ledger-${install}`)
          ? null
          : "is not this install's removable key alias";
      case "AWS::Logs::LogGroup":
      case "AWS::KMS::Key":
      case "AWS::Cognito::UserPool":
      case "AWS::Route53::HostedZone":
      case "AWS::ECS::TaskDefinition":
        break;
      default:
        return "is of a kind this removes after a stack, which this is not";
    }
  }
  switch (kind) {
    case FENCE_POLICY_KIND:
      return name === fenceArn({ account, install }) ? null : "is not this account’s Warden deny policy";
    case "AWS::S3::Bucket":
      if (stopped && re(`wardensec-(apply|templates)-${account}-${region}-${install}`).test(name)) return null;
      return re(
        `wardensec-athena-${account}-${region}-${install}|wardensec-(state|spool|advisories|signed|edge-logs)-${account}-${install}|wardensec-advisories-${account}-${install}-n|wardensec-authority-${account}-${install}-g[0-9]{1,3}`,
      ).test(name)
        ? null
        : "is not a bucket of this account and install";
    case "AWS::Logs::LogGroup":
      return name === `/wardensec/ledger/${install}` ? null : "is not this install's log group";
    case "AWS::KMS::Alias":
      return re(`alias/wardensec-(ledger|secrets)-${install}`).test(name) ? null : "is not this install's key alias";
    case "AWS::KMS::Key":
      return re(`${UUID}|arn:aws[a-z-]*:kms:[a-z0-9-]+:${account}:key/${UUID}`).test(name)
        ? null
        : "is not a key of this account";
    case "AWS::Cognito::UserPool":
      return re(`${region}_[A-Za-z0-9]{6,32}`).test(name) ? null : "is not a user pool of this Region";
    case "AWS::Route53::HostedZone":
      return re("(/hostedzone/)?Z[A-Z0-9]{5,32}").test(name) ? null : "is not a hosted zone id";
    case "AWS::IAM::OIDCProvider":
      return re(`arn:aws[a-z-]*:iam::${account}:oidc-provider/[A-Za-z0-9._/-]{1,240}`).test(name)
        ? null
        : "is not an OIDC provider of this account";
    case "AWS::EKS::Addon":
      return ADDON.test(name) ? null : "is not a Pod Identity Agent add-on name";
    case "AWS::Signer::SigningProfile":
      return re(`(arn:aws[a-z-]*:signer:${region}:${account}:/signing-profiles/)?[a-zA-Z0-9_]{2,64}`).test(name)
        ? null
        : "is not a signing profile in this account and Region";
    case "AWS::ECS::TaskDefinition":
      // Removed only: a revision of one of Warden's five families, in this account and Region.
      return verb === "remove" && taskFamilyOf(name, account, region) !== null
        ? null
        : "is not a task definition of Warden's in this account and Region";
    default:
      return "is of a kind this file does not hold";
  }
}

export type NamesParse =
  | { readonly ok: true; readonly record: NamesRecord }
  | { readonly ok: false; readonly why: string };

/** The record in `text`, or why it is not one. `expect` is the account and Region of the session reading it. */
export function parseNames(
  text: string,
  install: string,
  expect: { account: string; region: string; stopped?: boolean },
): NamesParse {
  const no = (why: string): NamesParse => ({ ok: false, why });
  const lines = text.split("\n");
  if (lines.pop() !== "") return no("it does not end with a newline");
  const sourced = lines[0] === SOURCED_HEADER;
  if (lines.length < 6 || (lines[0] !== NAMES_HEADER && !sourced)) return no("its first line is not the names header");
  if (lines[lines.length - 1] !== "end") return no("it has no end line");
  const field = (i: number, key: string): string | null => {
    const l = lines[i] ?? "";
    return l.startsWith(`${key} `) ? l.slice(key.length + 1) : null;
  };
  const id = field(1, "install");
  const account = field(2, "account");
  const region = field(3, "region");
  const read = field(4, "read");
  if (id === null || !INSTALL_ID_PATTERN.test(id)) return no("it names no install id");
  if (id !== install) return no(`it is for install ${id}, not ${install}`);
  if (account === null || !ACCOUNT.test(account)) return no("it names no account");
  if (account !== expect.account) return no(`it is for account ${account}, not ${expect.account}`);
  if (region === null || !REGION.test(region)) return no("it names no Region");
  if (region !== expect.region) return no(`it is for ${region}, not ${expect.region}`);
  if (read === null || !ISO.test(read)) return no("it has no read time");
  const rows: NameRow[] = [];
  const seen = new Set<string>();
  for (const line of lines.slice(5, -1)) {
    const parts = line.split(" ");
    const verb = parts[0];
    const size = verb === "keep" ? 4 : 3;
    let source: NameSource | undefined;
    if (sourced && parts.length === size + 2) {
      const [stackId, logical] = parts.splice(size);
      if (stackId === undefined || logical === undefined) return no("a row has no resource identity");
      source = { stackId, logical };
    }
    let row: NameRow;
    if (verb === "keep" && parts.length === 4 && REASONS.includes(parts[1] ?? "")) {
      row = { verb, reason: parts[1] as NameReason, kind: parts[2] ?? "", name: parts[3] ?? "" };
    } else if (verb === "remove" && parts.length === 3) {
      row = { verb, kind: parts[1] ?? "", name: parts[2] ?? "" };
    } else return no("a line is not a keep or remove row");
    if (source) row = { ...row, source };
    const fault = rowFault(row, { account, install: id, region, stopped: expect.stopped });
    if (fault !== null) return no(fault);
    const key = nameIdentity(row);
    if (seen.has(key)) return no(`${row.name} is named twice`);
    seen.add(key);
    rows.push(row);
  }
  if (sourced && !rows.some((row) => row.source)) return no("the sourced header has no resource identities");
  return { ok: true, record: { install: id, account, region, read, rows } };
}

const fileOf = (dir: string, install: string) => join(dir, install, NAMES_FILE);

export const namesText = (r: NamesRecord): string =>
  [
    r.rows.some((row) => row.source !== undefined) ? SOURCED_HEADER : NAMES_HEADER,
    `install ${r.install}`,
    `account ${r.account}`,
    `region ${r.region}`,
    `read ${r.read}`,
    ...r.rows.map((x) => {
      const row = x.verb === "keep" ? `keep ${x.reason} ${x.kind} ${x.name}` : `remove ${x.kind} ${x.name}`;
      return x.source ? `${row} ${x.source.stackId} ${x.source.logical}` : row;
    }),
    "end",
    "",
  ].join("\n");

export type NamesRead =
  | { readonly state: "absent" }
  | { readonly state: "ignored"; readonly why: string }
  | { readonly state: "read"; readonly record: NamesRecord };

export function readNames(
  io: NamesIo,
  journal: string,
  install: string,
  expect: { account: string; region: string; stopped?: boolean },
): NamesRead {
  const text = io.read(fileOf(journal, install));
  if (text === null) return { state: "absent" };
  const p = parseNames(text, install, expect);
  return p.ok ? { state: "read", record: p.record } : { state: "ignored", why: p.why };
}

export function installsWithNames(io: NamesIo, journal: string): string[] {
  return io
    .dirs(journal)
    .filter((d) => INSTALL_ID_PATTERN.test(d) && io.read(fileOf(journal, d)) !== null)
    .sort();
}

type WriteOptions = { readonly replace?: boolean; readonly stopped?: boolean; readonly prior?: NamesRead };

export type NamesWrite =
  | { readonly state: "written" }
  | { readonly state: "refused"; readonly row: NameRow | null; readonly why: string }
  | { readonly state: "failed"; readonly phase: "read" | "write"; readonly cause: unknown };

export function namesWriteFault(result: Exclude<NamesWrite, { state: "written" }>): string {
  if (result.state === "refused") {
    const kind = result.row?.kind;
    const subject = kind && /^(?:[A-Za-z0-9]+::){2}[A-Za-z0-9]+$/.test(kind) ? `the ${kind} row` : "the record";
    return `the retained-resource journal refused ${subject} (${result.why})`;
  }
  return result.phase === "read"
    ? journalReadFault(result.cause)
    : `the retained-resource journal ${transientJournalIo(result.cause) ? "is unavailable" : "write failed"} (${journalCode(result.cause)})`;
}

function priorNames(io: NamesIo, journal: string, rec: NamesRecord, opts: WriteOptions): NamesRead {
  return opts.replace
    ? { state: "absent" }
    : (opts.prior ??
        readNames(io, journal, rec.install, {
          account: rec.account,
          region: rec.region,
          stopped: opts.stopped,
        }));
}

function prepareNames(
  rec: NamesRecord,
  now_ms: number,
  prior: NamesRead,
  opts: WriteOptions,
): string | Extract<NamesWrite, { state: "refused" }> {
  const expect = { account: rec.account, region: rec.region, stopped: opts.stopped };
  const merged = new Map<string, NameRow>();
  if (prior.state === "read") for (const row of prior.record.rows) merged.set(nameIdentity(row), row);
  for (const row of rec.rows) {
    const fault = rowFault(row, { ...expect, install: rec.install });
    if (fault !== null) return { state: "refused", row, why: fault };
    merged.set(nameIdentity(row), row);
  }
  const now = new Date(now_ms);
  if (!Number.isFinite(now.getTime())) return { state: "refused", row: null, why: "invalid journal time" };
  const read = now.toISOString().replace(/\.\d{3}Z$/, "Z");
  const text = namesText({ ...rec, read, rows: [...merged.values()] });
  const parsed = parseNames(text, rec.install, expect);
  return parsed.ok ? text : { state: "refused", row: null, why: parsed.why };
}

function persistNames(io: NamesIo, dir: string, temporary: string, text: string): void {
  io.mkdir(dir);
  io.write(temporary, text);
  io.rename(temporary, join(dir, NAMES_FILE));
}

export function writeNames(
  io: NamesIo,
  journal: string,
  rec: NamesRecord,
  now_ms: number,
  opts: WriteOptions = {},
): NamesWrite {
  let prior: NamesRead;
  try {
    prior = priorNames(io, journal, rec, opts);
  } catch (cause) {
    return { state: "failed", phase: "read", cause };
  }
  const text = prepareNames(rec, now_ms, prior, opts);
  if (typeof text !== "string") return text;
  const dir = join(journal, rec.install);
  try {
    persistNames(io, dir, join(dir, `${NAMES_FILE}.${randomUUID()}.tmp`), text);
    return { state: "written" };
  } catch (cause) {
    return { state: "failed", phase: "write", cause };
  }
}

export async function writeNamesWithRetry(
  io: NamesIo,
  journal: string,
  rec: NamesRecord,
  now_ms: number,
  sleep: (ms: number) => Promise<void>,
  opts: WriteOptions = {},
): Promise<NamesWrite> {
  let prior: NamesRead;
  try {
    prior = await retryRemovalIo(sleep, () => priorNames(io, journal, rec, opts));
  } catch (cause) {
    return { state: "failed", phase: "read", cause };
  }
  const text = prepareNames(rec, now_ms, prior, opts);
  if (typeof text !== "string") return text;
  const dir = join(journal, rec.install);
  const temporary = join(dir, `${NAMES_FILE}.${randomUUID()}.tmp`);
  try {
    await retryRemovalIo(sleep, () => persistNames(io, dir, temporary, text));
    return { state: "written" };
  } catch (cause) {
    return { state: "failed", phase: "write", cause };
  }
}

type NameScope = {
  readonly install: string;
  readonly account: string;
  readonly region: string;
  readonly stopped?: boolean;
};

function rowFault(row: NameRow, who: NameScope): string | null {
  if (row.source) {
    const shape = new RegExp(
      `^arn:aws[a-z-]*:cloudformation:${who.region}:${who.account}:stack/[A-Za-z][A-Za-z0-9-]{0,127}/${UUID}$`,
    );
    if (!shape.test(row.source.stackId) || !/^[A-Za-z][A-Za-z0-9]{0,254}$/.test(row.source.logical))
      return "a row has no resource identity in this account and Region";
  }
  const shape = row.kind === "AWS::EKS::Addon" ? ADDON : OWN_NAME;
  if (!Object.hasOwn(KIND_WORDS, row.kind) || row.name !== row.name.trim() || !shape.test(row.name))
    return "a row names a kind or a name this does not accept";
  const fault = nameFault(row.verb, row.kind, row.name, who.account, who.install, who.region, who.stopped);
  return fault === null ? null : `${row.name} ${fault}`;
}

/** Whether a row is one this file holds for this installation. */
export function nameAccepted(row: NameRow, who: NameScope): boolean {
  return rowFault(row, who) === null;
}

/** Drops completed identities, leaving unfinished entries in the original snapshot. */
export async function pruneNamesWithRetry(
  io: NamesIo,
  journal: string,
  who: { readonly install: string; readonly account: string; readonly region: string },
  done: readonly Pick<NameRow, "kind" | "name" | "source">[],
  now_ms: number,
  sleep: (ms: number) => Promise<void>,
  stopped = false,
): Promise<NamesWrite> {
  let before: NamesRead;
  try {
    before = await retryRemovalIo(sleep, () => readNames(io, journal, who.install, { ...who, stopped }));
  } catch (cause) {
    return { state: "failed", phase: "read", cause };
  }
  if (before.state === "absent") return { state: "written" };
  if (before.state === "ignored") return { state: "refused", row: null, why: before.why };
  const completed = new Set(done.map(nameIdentity));
  const rows = before.record.rows.filter((r) => r.verb === "keep" || !completed.has(nameIdentity(r)));
  return writeNamesWithRetry(io, journal, { ...before.record, rows }, now_ms, sleep, { replace: true, stopped });
}

/** What the signed plan keeps and removes after its stacks, by exact name, as the names file holds them. */
export function namesOfPlan(plan: UninstallPlan, region: string): NameRow[] {
  const keep = plan.survivors.flatMap((s): NameRow[] =>
    !s.quarantined &&
    (s.reason === "object_lock" ||
      s.reason === "ledger_key" ||
      s.reason === "access_logs" ||
      s.reason === "keeper_decides" ||
      s.reason === "canceled_signing_profile")
      ? [{ verb: "keep", reason: s.reason, kind: s.kind, name: s.id }]
      : [],
  );
  const remove = plan.steps.flatMap((s): NameRow[] =>
    !s.quarantined &&
    (s.action === "delete_retained" || s.action === "schedule_key_deletion") &&
    s.kind !== null &&
    s.id !== null &&
    s.place !== null &&
    isAwsPlace(s.place) &&
    (s.place.region === region || s.place.region === "global")
      ? [{ verb: "remove", kind: s.kind, name: s.id }]
      : [],
  );
  return [...keep, ...remove];
}
