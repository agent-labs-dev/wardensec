import type { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import { seal } from "../authority/kernel/seal.js";
import { ClientFactory } from "../aws/clients.js";
import { watchAwsTime } from "../collectors/aws/clock.js";
import type { LoadedConfig } from "../model/config.js";
import { UsageError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { type StateScope, stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import type { RunProfile } from "../model/profile.js";
import { createRequestHandler } from "../net/http.js";
import type { ObsLog } from "../obs/log.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import { type ChainWalk, chainWalkSentence, isStateError, Ledger, walkChain } from "../state/index.js";
import {
  OBJECTS_LIST_MAX_BYTES,
  type ObjectVersionCount,
  type RunListing,
  type StateStore,
  VERSION_LIST_PAGES,
} from "../state/s3.js";
import {
  LEDGER_RETENTION_DAYS,
  type LedgerProfileSource,
  type LedgerProfileWalk,
  type LedgerVerification,
  type SealWords,
  SPOOL_RETENTION_DEFAULT_DAYS,
  type SpoolArea,
  type StoredObjectStat,
  verifyLedger,
  type WalkNow,
} from "../state/verify.js";
import { TrustedClock } from "../time/trusted.js";
import { type BundleDeps, bundleUri, openStore, SEP, short } from "./bundle.js";
import { noticeRefusals, readRefusalOf } from "./read-refusal.js";
import type { CommandHandler } from "./types.js";
import { type VerifyDefendDeps, verifyDefendCommand } from "./verify-defend.js";

// `warden verify`: the answer to an auditor's question — prove this history is what it was.

export interface VerifyDeps extends BundleDeps {
  /** `--defend`: the Defend ledger's store and the keeper sets, in tests. */
  defend?: VerifyDefendDeps;
  // Overridden in tests; production reads every manifest the bucket lists.
  max?: number;
  // The ledger group's client (`--ledger`). Production: the caller's own session in the home region.
  logs?: (config: LoadedConfig, env: NodeJS.ProcessEnv, log: ObsLog) => CloudWatchLogsClient;
  // How a spool object is read.
  spool?: (key: string) => Promise<StoredObjectStat | null>;
  spool_retention_days?: Readonly<Record<SpoolArea, number>>;
  // The authority kernel's seal words, which `--expect-seal` reads a letter's head with. Production passes the kernel's
  // list; a handler built without it refuses `--expect-seal` rather than skip the check.
  seal?: SealWords;
  // Bounds on now. Production: the local clock bounded by every AWS answer's Date header (src/time/trusted.ts).
  now?: () => WalkNow;
}

// The profiles a ledger walk covers, each its own chain.
const PROFILES: readonly RunProfile[] = ["full", "log"];

export function renderVerify(walk: ChainWalk, uri: string, scope: StateScope): string {
  const lines = [chainWalkSentence(walk), `chain ${uri}`];
  const first = walk.links[0];
  const last = walk.links.at(-1);
  if (first !== undefined && last !== undefined) {
    lines.push(
      `oldest ${first.run_id}${SEP}prev ${short(first.prev_chain_hash)}`,
      `newest ${last.run_id}${SEP}chain ${short(last.chain_hash)}${SEP}report ${short(last.report_hash)}`,
    );
  }
  lines.push(
    `read ${walk.links.length} of ${walk.listed} listed manifests${SEP}first signature ${walk.from_genesis ? "asserted" : "not reached"}`,
  );
  for (const id of walk.set_aside) {
    lines.push(
      `set aside: ${stateKeys.manifest(scope, id)} — the run stopped before the ledger recorded it; the run after it chained past it and says so in its manifest`,
    );
  }
  for (const id of walk.unreadable) {
    lines.push(
      `unreadable: ${stateKeys.manifest(scope, id)} — list-object-versions and restore it before trusting this walk`,
    );
  }
  for (const id of walk.missing) {
    lines.push(
      `not listed: runs/${id}.* — the ledger records this run and the bucket lists none of its objects`,
      "A delete marker hides every object of a run from a listing. list-object-versions the runs/ prefix and",
      "restore it: what is above this run was never read, so the check below says nothing about it.",
    );
  }
  if (!walk.verdict.ok) {
    lines.push(
      walk.verdict.reason === "key_identity"
        ? `BREAK at ${walk.verdict.run_id}: key_identity — the manifest under that key names a different run`
        : `BREAK at ${walk.verdict.run_id}: ${walk.verdict.reason}`,
      "A break is not proof of tampering by itself — a restored object or a partial write looks the same. Read",
      "runbooks/R-01.md, then the ledger record for that run id before acting.",
    );
  }
  return `${lines.join("\n")}\n`;
}

const ISSUE_TEXT: Record<string, string> = {
  rewritten: "the stream holds a later record with other bytes (LEDGER_REWRITE)",
  flooded: "the stream holds more events than any run writes (LEDGER_STREAM_FLOODED)",
  future_run_id: "the run id is ahead of the time AWS ingested its record (RUN_RECORD_INVALID)",
  future_finished: "the record finishes after the time AWS ingested it (RUN_RECORD_INVALID)",
};

const OBJECT_TEXT: Record<string, string> = {
  missing: "no object under the listed key",
  hidden: "a delete marker hides the listed object",
  versions: "the key holds more than one version: something wrote it twice",
  checksum: "the stored SHA-256 is not the listed one",
  size: "the stored size is not the listed one",
  unread: "the check could not be made",
  list_missing: "the record is sealed over an objects list the bucket does not hold",
  list_invalid: "the objects list hashes to the seal and does not parse",
  list_unread: "the objects list could not be read",
};

// How many listed runs with no ledger record are named one by one; the count is always whole.
const MAX_UNRECORDED_NAMED = 8;

const BREAK_STATES: ReadonlySet<string> = new Set(["versions", "checksum", "size", "list_invalid"]);

function profileLines(walk: LedgerProfileWalk, retentionDays: number): string[] {
  const n = walk.records.length;
  if (n === 0 && walk.issues.length === 0 && walk.listing_complete && walk.unrecorded.length === 0) {
    return [`${walk.profile}: no records (${walk.streams} streams listed)${SEP}${walk.outcome}`];
  }
  const from =
    walk.start === "genesis"
      ? "from the first signature"
      : walk.start === "trimmed"
        ? "from inside the retention"
        : "not from the first signature";
  const lines = [
    `${walk.profile}: ${n} records in ingestion order, ${walk.sealed} sealed, ${from} (${walk.streams} streams listed)${SEP}${walk.outcome}`,
  ];
  const first = walk.records[0];
  if (walk.start === "trimmed" && first !== undefined) {
    lines.push(
      `  start: the oldest record held, ${first.run_id}, is old enough that the records before it left with the group's ${retentionDays}-day retention`,
    );
  }
  if (walk.start === "cut" && first !== undefined) {
    lines.push(
      `  HOLE: the oldest record held, ${first.run_id}, does not chain from the first signature and is younger than the group's ${retentionDays}-day retention: records before it are gone`,
    );
  }
  if (!walk.listing_complete)
    lines.push("  HOLE: the stream listing stopped at its page cap; the streams after it were not read");
  for (const id of walk.unrecorded.slice(0, MAX_UNRECORDED_NAMED)) {
    lines.push(`  HOLE at ${id}: the bucket lists this run and the ledger holds no record of it`);
  }
  if (walk.unrecorded.length > MAX_UNRECORDED_NAMED) {
    lines.push(`  and ${walk.unrecorded.length - MAX_UNRECORDED_NAMED} more listed runs the ledger holds no record of`);
  }
  for (const issue of walk.issues)
    lines.push(`  BREAK at ${issue.run_id}: ${ISSUE_TEXT[issue.reason] ?? issue.reason}`);
  if (!walk.chain.ok) lines.push(`  BREAK at ${walk.chain.run_id}: chain_hash ${walk.chain.reason}`);
  if (!walk.rc.ok) lines.push(`  BREAK at ${walk.rc.run_id}: rc ${walk.rc.reason}`);
  const o = walk.objects;
  lines.push(`  objects: ${o.listed} listed, ${o.checked} checked, ${o.expired} expired, ${o.unread} unread`);
  if (o.expired > 0) {
    lines.push(
      `  expired: ${o.expired} spool ${o.expired === 1 ? "object is" : "objects are"} gone after ${o.expired === 1 ? "its" : "their"} retention, as the spool's lifecycle intends`,
    );
  }
  for (const p of o.named) {
    const word = BREAK_STATES.has(p.problem) ? "BREAK" : "HOLE";
    lines.push(
      `  ${word} at ${p.run_id}: ${p.key === undefined ? "" : `${p.key} `}${OBJECT_TEXT[p.problem] ?? p.problem}`,
    );
  }
  const named = o.named.length;
  const total = Object.values(o.problems).reduce((a, b) => a + (b ?? 0), 0);
  if (total > named) lines.push(`  and ${total - named} more object problems of the same kinds`);
  return lines;
}

export function renderLedger(v: LedgerVerification, group: string): string {
  const lines = [`ledger ${group}`];
  for (const walk of v.profiles) lines.push(...profileLines(walk, LEDGER_RETENTION_DAYS));
  if (v.letter !== null) {
    const { expected, matched, count_checked } = v.letter;
    const seal = `#${expected.count} "${expected.words.join(" ")}"`;
    if (matched === null) {
      lines.push(
        `DIFFERS FROM LETTER: no record in this ledger carries the seal ${seal}${count_checked ? ` at #${expected.count}` : ""}`,
      );
    } else {
      lines.push(
        `letter: ${seal} matches ${matched.profile} run ${matched.run_id}${count_checked ? `, record #${matched.position}` : "; the count was not checked, because the ledger no longer holds its first record"}`,
      );
    }
  }
  lines.push(`ledger outcome: ${v.outcome}`);
  if (v.outcome === "differs_from_letter" || v.outcome === "break") {
    lines.push(
      "Read runbooks/R-run-forged.md before acting. Treat the hub role as held by someone else; never repair history.",
    );
  } else if (v.outcome === "hole") {
    lines.push("A hole is history this walk could not read, not proof that it changed. list-object-versions it first.");
  }
  return `${lines.join("\n")}\n`;
}

export function makeVerifyCommand(deps: VerifyDeps = {}): CommandHandler {
  return async (ctx) => {
    const command = ctx.command;
    if (command.name !== "verify") throw new UsageError("verify handler invoked for another command");
    if (ctx.config === undefined) throw new UsageError("verify needs a loaded configuration");
    // `--defend` walks the Defend undo ledger instead (src/cli/verify-defend.ts).
    if (command.defend === true) return await verifyDefendCommand(ctx, deps.defend);
    // Refused before anything is read: a check the person asked for is never quietly left out.
    if (command.expect_seal !== undefined && deps.seal === undefined) {
      throw new UsageError("--expect-seal needs the seal word list, and this verify handler was built without it");
    }
    const stdout = ctx.stdout ?? ((text: string) => void process.stdout.write(text));
    const env = ctx.env ?? process.env;
    const handle = openStore(ctx.config, env, ctx.log, deps);
    // Any read AWS refused ends the command with that refusal before a verdict line is printed.
    const seen: { refusal?: unknown } = {};
    const store = noticeRefusals(handle.store, seen);
    try {
      const listing = await store.listRuns();
      // The ledger head, read before the walk: the listing cannot show a run whose every object is delete-marked, and
      // the head is the record outside `runs/` that still names it.
      const head = await store.getLedgerHead();
      const walk = await walkChain(store, listing, {
        max: deps.max ?? 0,
        newest_recorded: head?.run_id ?? null,
      });
      if (seen.refusal !== undefined) throw seen.refusal;
      const verification =
        command.ledger === true
          ? await ledgerVerification(ctx.config, env, ctx.log, store, command, deps, listing)
          : null;
      if (seen.refusal !== undefined) throw seen.refusal;
      stdout(renderVerify(walk, bundleUri(handle.store), store.scope));
      const chainOk = walk.verdict.ok && walk.unreadable.length === 0 && walk.missing.length === 0;
      if (verification !== null) stdout(renderLedger(verification, ctx.config.config.ledger.log_group));
      const ok =
        chainOk && (verification === null || verification.outcome === "verified" || verification.outcome === "empty");
      return { kind: "exit", code: ok ? ExitCode.OK : ExitCode.FAILED };
    } finally {
      handle.close();
    }
  };
}

type VerifyCommand = {
  name: "verify";
  ledger?: true;
  expect_seal?: { count: number; words: string[] };
};

// The ledger walk over both profiles, held against the letter head the command named.
async function ledgerVerification(
  config: LoadedConfig,
  env: NodeJS.ProcessEnv,
  log: ObsLog,
  store: StateStore,
  command: VerifyCommand,
  deps: VerifyDeps,
  fullListing: readonly RunListing[],
): Promise<LedgerVerification> {
  const trusted = new TrustedClock();
  const owned: { destroy(): void }[] = [];
  try {
    let logs: CloudWatchLogsClient;
    if (deps.logs !== undefined) {
      logs = deps.logs(config, env, log);
    } else {
      const clients = new ClientFactory({
        runId: ulid(Date.now()),
        env,
        requestHandler: createRequestHandler(env),
        log,
      });
      owned.push(clients);
      logs = clients.client("logs", { region: resolveHomeRegion(env) });
      watchAwsTime(logs, trusted, "other");
    }
    const sources: LedgerProfileSource[] = [];
    for (const profile of PROFILES) {
      const scoped = profile === "full" ? store : store.withProfile(profile);
      const ledger = new Ledger({
        logs,
        store: scoped,
        instance_id: config.config.instance_id,
        profile,
        log_group: config.config.ledger.log_group,
        log,
      });
      // One version listing per profile, read when its first objects list is: after its streams were listed and read,
      // so every object a record in the walk names was written before it. A listing that fails leaves every state
      // object of the profile unread, which the walk reports as a hole and never as a pass.
      type VersionIndex = { index: Map<string, ObjectVersionCount>; complete: boolean } | null;
      let indexing: Promise<VersionIndex> | undefined;
      let index: VersionIndex = null;
      // A profile's counters files live under the instance's obs/counters/<profile>/, outside a non-full profile's own
      // prefix (.2).
      const own = `${scoped.prefix}/`;
      const countersDir = stateKeys.countersDir(scoped.scope);
      const outside = countersDir.startsWith(own) ? null : countersDir;
      const listIndex = async (): Promise<VersionIndex> => {
        const mine = await scoped.listVersions().catch((e: unknown) => {
          if (readRefusalOf(e) !== null) throw e;
          return null;
        });
        if (outside === null || mine === null) return mine;
        const more = await store.listVersions(VERSION_LIST_PAGES, outside).catch((e: unknown) => {
          if (readRefusalOf(e) !== null) throw e;
          return null;
        });
        if (more === null) return { index: mine.index, complete: false };
        return { index: new Map([...mine.index, ...more.index]), complete: mine.complete && more.complete };
      };
      // What the bucket lists for this profile, held against the ledger: the full profile's listing is the one the
      // manifest walk read; the log profile's is read here.
      const runs = (profile === "full" ? fullListing : await scoped.listRuns()).filter((r) => r.manifest || r.post);
      sources.push({
        profile,
        ledger,
        listed: { run_ids: runs.map((r) => r.run_id), set_aside: () => setAsideClaims(scoped, runs) },
        objects: {
          objectsList: async (runId) => {
            indexing ??= listIndex();
            index = await indexing;
            try {
              return await scoped.getBytes(stateKeys.objects(scoped.scope, runId), OBJECTS_LIST_MAX_BYTES);
            } catch (e) {
              // A list too large to be one the run wrote reads as no bytes, which no seal covers: the record chain then
              // names it as its `objects` break, as the run's own check calls it a list that differs.
              if (isStateError(e, "STATE_OBJECT_INVALID")) return new Uint8Array(0);
              throw e;
            }
          },
          stateObject: (key) => (outside !== null && key.startsWith(outside) ? store : scoped).headChecksum(key),
          stateVersions: (key) => {
            if (index === null) return null;
            const found = index.index.get(key);
            if (index.complete) return found ?? { versions: 0, delete_markers: 0 };
            return found && (found.versions > 1 || found.delete_markers > 0) ? found : null;
          },
          ...(deps.spool === undefined ? {} : { spoolObject: deps.spool }),
        },
      });
    }
    return await verifyLedger(sources, {
      now: deps.now ?? (() => trusted.reading().now),
      spool_retention_days: deps.spool_retention_days ?? SPOOL_RETENTION_DEFAULT_DAYS,
      ...(command.expect_seal === undefined || deps.seal === undefined
        ? {}
        : { expect_seal: { expected: command.expect_seal, seal: deps.seal } }),
    });
  } finally {
    for (const o of owned) o.destroy();
  }
}

// Every run a listed manifest set aside.
async function setAsideClaims(store: StateStore, runs: readonly RunListing[]): Promise<ReadonlySet<RunId>> {
  const claimed = new Set<RunId>();
  for (const run of runs) {
    if (!run.manifest) continue;
    const manifest = await store.getManifest(run.run_id).catch(() => null);
    if (manifest === null || manifest.run_id !== run.run_id) continue;
    for (const id of manifest.set_aside ?? []) claimed.add(id);
  }
  return claimed;
}

/** The kernel's seal words of a hash, the ones a daily letter prints for a chain head. */
export const KERNEL_SEAL_WORDS: SealWords = (h) => seal(h)?.words ?? [];

export const verifyCommand: CommandHandler = makeVerifyCommand({ seal: KERNEL_SEAL_WORDS });
