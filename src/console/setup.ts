import { census } from "../authority/kernel/quorum.js";
import { edgeArnParts, type OperatorsFile, signerCount } from "../model/config.js";
import { ECS_SCHEDULE_WORDS } from "../model/hosting-words.js";
import { NOT_PUSHED } from "../model/ledger.js";
import { errorInfo } from "../obs/errors.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { awsErrorName, awsHttpStatus } from "../state/errors.js";
import type { PostRecord } from "../state/s3.js";
import { readFirstScan } from "./first-scan.js";
import { type Freshness, firstRunWords, intervalWords, type ScheduleRead } from "./freshness.js";
import { signOutLocation } from "./http.js";
import { clockOnWords } from "./now.js";
import { liveStatus } from "./routes/read.js";
import { type SigningKeys, signingKeysOf } from "./signing-keys.js";
import type { RequestContext } from "./types.js";
import { SETUP_WORDS } from "./words/install.js";
import { PASSKEY_WORDS } from "./words/passkeys.js";
import { readFailures } from "./words/read-failures.js";
import { isoDateTimeWords } from "./words/when.js";

// The console's own view of its setup: rows S1-S7, from the request and the reads the console already makes. The
// optional sign-in passkey is left out: whether managed login offers one is a stack parameter the console cannot see.
// S6 says how many operators can sign and never asks for a second one.

export type SetupRowId = "S1" | "S2" | "S3" | "S4" | "S5" | "S6" | "S7";

export interface SetupRow {
  id: SetupRowId;
  title: string;
  ok: boolean;
  /** Not in place yet and nothing for a person to do: the first full scan, which is running, answers it. */
  waiting?: true;
  text: string;
  // The next step, when there is one here: one of this console's own paths, never a value read from the estate.
  link?: { href: "/signout" | "/passkeys"; label: string };
}

const RUN_ID = /^[0-9A-HJKMNP-TV-Z]{26}$/;

type BoardRead = { ok: true; board: DashboardInput | null } | { ok: false; denied: boolean };

function counted(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function signInRow(ctx: RequestContext): SetupRow {
  const c = ctx.deps.config.config.console;
  const albArn = c.edge.alb_arn;
  const name = typeof albArn === "string" ? edgeArnParts(albArn)?.name : undefined;
  const row: SetupRow = {
    id: "S1",
    title: "Sign-in",
    ok: true,
    text: `You signed in through Warden's AWS sign-in (load balancer ${name ?? "not named in config"}).`,
  };
  return signOutLocation(c) === null ? row : { ...row, link: { href: "/signout", label: "Sign out" } };
}

function roleRow(ctx: RequestContext): SetupRow {
  return ctx.role === "keeper"
    ? { id: "S2", title: "Your role", ok: true, text: "You are an approver." }
    : {
        id: "S2",
        title: "Your role",
        ok: false,
        text: SETUP_WORDS.viewer,
      };
}

async function readBoard(ctx: RequestContext): Promise<BoardRead> {
  try {
    return { ok: true, board: await ctx.deps.store.dashboard() };
  } catch (e) {
    ctx.deps.log.warn("console.read.failed", { read: "dashboard", error: errorInfo(e) });
    return { ok: false, denied: awsErrorName(e) === "AccessDenied" || awsHttpStatus(e) === 403 };
  }
}

// `nextAt` is null for four reasons and only one of them is "there is no next run", so this row takes the schedule read
// as well: on a suspended CronJob, a missing one, a failed read or a schedule nobody could parse, "The next scheduled
// run writes one" is a promise the console has no grounds for — and this is the row a first-time installer is watching
// while they wait for a board that is never coming.
function recordRow(read: BoardRead, schedule: ScheduleRead, nextAt: string | null): SetupRow {
  const title = "Warden's record";
  if (read.ok && read.board !== null) {
    return { id: "S3", title, ok: true, text: "The console can read Warden's record." };
  }
  if (read.ok) {
    return {
      id: "S3",
      title,
      ok: false,
      text: `No run has written a record yet. ${firstRunWords(schedule, nextAt)}`,
    };
  }
  return {
    id: "S3",
    title,
    ok: false,
    text: read.denied
      ? SETUP_WORDS.bucket_denied
      : "The console could not read Warden's record because the setup request failed. Reload Install to try again.",
  };
}

async function runRow(ctx: RequestContext, read: BoardRead): Promise<SetupRow> {
  const title = "The last run";
  const row = (ok: boolean, text: string): SetupRow => ({ id: "S4", title, ok, text });
  if (!read.ok) return row(false, "The last run cannot be checked until the console can read Warden's record.");
  const board = read.board;
  if (board === null) return row(false, "No run has finished yet, so there is nothing to report here.");
  const finished = isoDateTimeWords(board.run.finished);
  if (!RUN_ID.test(board.run.run_id)) {
    return row(false, `The last run finished at ${finished}, but its run id is not one the console can look up.`);
  }
  let post: PostRecord | null;
  try {
    post = await ctx.deps.store.state.getPost(board.run.run_id);
  } catch (e) {
    ctx.deps.log.warn("console.read.failed", { read: "post", error: errorInfo(e) });
    return row(
      false,
      `The last run finished at ${finished}, but its post record could not be read just now. The run result request failed. Reload Runs.`,
    );
  }
  if (post === null) {
    return row(false, `The last run finished at ${finished} and left no post record, so it did not push anywhere.`);
  }
  if (post.push_status === 200) {
    const named = post.push?.configured ?? [];
    // A record from before the push tally names no destination; "pushed" is all such a record can honestly say.
    return row(
      true,
      `The last run finished at ${finished} and ${named.length === 0 ? "pushed" : `pushed to ${named.join(" and ")}`}.`,
    );
  }
  // NOT_PUSHED measures the run's own notification: it passed the gate and config.yaml names nowhere to push it. Whether
  // a signed channel was sent anything is the courier's record in the ledger, not this one, so the sentence does not
  // say that nobody was told.
  // Only the gate's round records a tally: a run with nothing to itemise wrote its notification and gated nothing.
  if (post.push_status === NOT_PUSHED && post.push === undefined) {
    return row(
      true,
      `The last run finished at ${finished} with nothing to itemise, so its notification was written, not sent. Slack, webhooks and e-mail are channels signed in Settings › Alerts, and what each was sent is in the run records. The run is on the board, in the state bucket and in the run records.`,
    );
  }
  if (post.push_status === NOT_PUSHED) {
    return row(
      true,
      `The last run finished at ${finished} and its notification passed the install service. The run itself is not pushed: Slack, webhooks and e-mail are channels signed in Settings › Alerts, and what each was sent is in the run records. The run is on the board, in the state bucket and in the run records.`,
    );
  }
  const answer = typeof post.push_status === "number" ? `HTTP ${post.push_status}` : post.push_status;
  return row(false, SETUP_WORDS.not_pushed(String(answer)));
}

// The keys this person can sign with (signing-keys.ts): the authority roster's, genesis's among them, and any the
// older credential ledger recorded.
function passkeyRow(ctx: RequestContext, keys: SigningKeys): SetupRow | null {
  // A viewer signs nothing, so the row is for keepers alone.
  if (ctx.role === "viewer") return null;
  // Decisions are signed with the roster's keys, the ones Settings › People lists; the older credential file counts only
  // where the roster holds none for this person.
  const n = keys.roster.length > 0 ? keys.roster.length : keys.all.length;
  if (n === 0 && keys.unread) return { id: "S5", title: "Your passkeys", ok: false, text: PASSKEY_WORDS.ledger_unread };
  return n > 0
    ? { id: "S5", title: "Your passkeys", ok: true, text: `You can sign decisions with ${counted(n, "passkey")}.` }
    : {
        id: "S5",
        title: "Your passkeys",
        ok: false,
        text: "You cannot sign decisions yet. Register this device on Passkeys: the passkey is recorded when the registration finishes, and it can sign from the next run.",
        link: { href: "/passkeys", label: "Passkeys" },
      };
}

// Keepers, not operators.
async function ledgerSigners(ctx: RequestContext): Promise<number | null> {
  const authority = ctx.deps.authority;
  if (authority === undefined) return null;
  try {
    const state = await authority.fold();
    return state.install === null ? null : census(state.roster.keepers);
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "authority_fold", error: errorInfo(e) });
    return null;
  }
}

function keepersCan(n: number): string {
  return `${counted(n, "approver")} can sign decisions.`;
}

function signersRow(operators: OperatorsFile, ledger: number | null): SetupRow {
  if (ledger !== null) {
    return ledger === 0
      ? { id: "S6", title: "Who can sign", ok: false, text: SETUP_WORDS.no_keeper }
      : { id: "S6", title: "Who can sign", ok: true, text: keepersCan(ledger) };
  }
  // The same predicate the shortfall counts with (signerCount): an operator whose only key cannot verify a signature,
  // or who is listed with more passkeys than the signer takes, holds no usable passkey, so the row's number and the
  // sentence beside it always agree — and the row never reads "1 operator can sign decisions" when nobody can.
  const n = signerCount(operators);
  if (n === 0)
    return {
      id: "S6",
      title: "Who can sign",
      ok: false,
      text: SETUP_WORDS.no_signer,
    };
  return { id: "S6", title: "Who can sign", ok: true, text: keepersCan(n) };
}

// S7. What this console can and cannot see of the schedule it depends on. The Kubernetes read is optional everywhere
// else in the console, which is exactly why it needs a row: a status bar reading "unknown" in 13 px grey is not a
// report.
function scheduleRow(read: ScheduleRead, freshness: Freshness, nextAt: string | null): SetupRow {
  const row = (ok: boolean, text: string): SetupRow => ({ id: "S7", title: "The schedule", ok, text });
  if (read.kind === "unreadable") {
    if (read.why === "ecs") return row(false, ECS_SCHEDULE_WORDS.first);
    return row(
      false,
      read.why === "no-reader"
        ? "This console has no Kubernetes reader, so it cannot see the scan schedule or say whether a run is overdue."
        : "The console could not read the wardensec CronJob, so it cannot say whether a run is overdue. The schedule request failed. Check that the Kubernetes role, console-reads in the wardensec namespace, allows get on cronjobs and reload Install.",
    );
  }
  if (read.kind === "absent") {
    return row(false, "There is no CronJob named wardensec in the wardensec namespace, so no run is scheduled.");
  }
  if (read.suspended) {
    return row(false, SETUP_WORDS.suspended(read.schedule));
  }
  // How often Warden scans is config.yaml `scan`, not the CronJob's expression: the expression is a tick and almost
  // every one of its fires writes nothing, so quoting it here would tell an operator the estate is read every two
  // minutes.
  if (read.interval === null) {
    return row(false, readFailures.nextRun("incomplete"));
  }
  if (nextAt === null) {
    return row(
      false,
      `The wardensec CronJob runs on ${read.schedule}, which this console cannot read as a schedule, so it cannot say when the next run is due.`,
    );
  }
  const how = `Warden scans ${intervalWords(read.interval)} (UTC)`;
  return row(
    freshness !== "late",
    freshness === "late"
      ? `${how} and the next run starts at ${nextAt}, but the run that should be current has not arrived.`
      : `${how}. The next run starts at ${nextAt}.`,
  );
}

// A run that posted is in place only while it is still the run that should be current.
function stillCurrent(row: SetupRow, freshness: Freshness): SetupRow {
  if (!row.ok || (freshness !== "late" && freshness !== "suspended")) return row;
  return { ...row, ok: false, text: `${row.text} It is no longer the current run: see the schedule below.` };
}

// While the first full scan runs, the two rows it answers wait on it: the record it writes and the run it is.
function waitingRows(since: string): [SetupRow, SetupRow] {
  return [
    { id: "S3", title: "Warden's record", ok: false, waiting: true, text: SETUP_WORDS.record_starting(since) },
    { id: "S4", title: "The last run", ok: false, waiting: true, text: SETUP_WORDS.run_starting(since) },
  ];
}

export async function setupRows(ctx: RequestContext): Promise<SetupRow[]> {
  const read = await readBoard(ctx);
  const now = ctx.now.getTime();
  const [status, run, operators, ledger, keys, first] = await Promise.all([
    liveStatus(ctx, read.ok ? read.board : null),
    runRow(ctx, read),
    ctx.deps.store.operators(),
    ledgerSigners(ctx),
    signingKeysOf(ctx),
    read.ok && read.board === null ? readFirstScan(ctx.deps, now) : Promise.resolve(null),
  ]);
  const verdict = status.freshness.verdict;
  const started = first === null ? Number.NaN : Date.parse(first.running);
  const waiting = Number.isFinite(started) ? waitingRows(clockOnWords(started, now)) : null;
  const rows: (SetupRow | null)[] = [
    signInRow(ctx),
    roleRow(ctx),
    waiting?.[0] ?? recordRow(read, status.schedule, status.nextAt),
    waiting?.[1] ?? stillCurrent(run, verdict),
    passkeyRow(ctx, keys),
    signersRow(operators, ledger),
    scheduleRow(status.schedule, verdict, status.nextAt),
  ];
  return rows.filter((row): row is SetupRow => row !== null);
}
