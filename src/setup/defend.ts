import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { z } from "zod";
import {
  CONFIRM_TOPIC_NAME,
  type ConfirmPort,
  defendConfirm,
  GLOBAL_PAGER_TOPIC_NAME,
  NOTICE_TOPIC_NAME,
  PAGER_TOPIC_NAME,
} from "../cli/defend-confirm.js";
import { type AnchorJudge, anchorJudgeFrom } from "../cli/defend-judge.js";
import { undoFromLedger } from "../cli/defend-undo-print.js";
import { writeStop } from "../cli/stop-format.js";
import { DEFEND_CONFIRM_WORDS } from "../cli/words.js";
import { AwsCallError, callAllListed, runtimeAwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { ExitCode } from "../model/exit.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { shortCommand } from "../release/command.js";
import { readStack } from "./a06c.js";
import {
  type AlertLinkRefusal,
  type AlertRouteObservation,
  type AlertRouteTarget,
  type AlertTopicName,
  approvedAlertRecipients,
  type DeployedRecipients,
  MAX_CONFIRM_PASTE,
  observeAlertRoutes,
  parseAlertConfirmationInput,
  type SetupAlertAnswers,
  scrubConfirmationText,
  setupAlertTargets,
} from "./alert-routes.js";
import { ownerEmailOf } from "./answers.js";
import type { SetupAws, SetupAwsOptions } from "./aws.js";
import { CONFIRM_ALERTS } from "./defend-on.js";
import type { JournalIo } from "./journal.js";
import { DEFEND_NETWORK_READS, type DefendNetworkCheck, defendNetworkProblem } from "./network/defend.js";
import { DEFEND_UNDO_UNREAD } from "./reader.js";
import type { ReconcileAnswer } from "./refresh.js";
import { raiseSetupRefusal } from "./refusal.js";
import type { installedRecords } from "./uninstall-entry.js";
import { clean } from "./upgrade.js";

/** Only the administrator's Defend command can read the peer and the cluster stack's access entry. */
export function setupDefendNetwork(
  options: SetupAwsOptions,
  scope: { account: string; install: string; cluster: string },
  approval?: DefendNetworkCheck,
) {
  const admin = runtimeAwsCaller({ ...options, allow: DEFEND_NETWORK_READS });
  return defendNetworkProblem(admin, { ...scope, region: options.region }, approval);
}

// The launcher's two Defend commands (wiring audit 2), run by the setup tree with the caller's own session (`wd_exec
// own setup defend...`):

export async function setupDefendUndo(d: {
  records: () => ReturnType<typeof installedRecords>;
  anchors?: () => Promise<AnchorJudge>;
  act12: string;
  stdout: (t: string) => void;
  stderr: (t: string) => void;
}): Promise<number> {
  let out: Awaited<ReturnType<typeof undoFromLedger>>;
  try {
    const records = await d.records();
    out = await undoFromLedger(
      records.ledger,
      d.anchors ??
        (async () => {
          const snap = await records.snapshot();
          if ("unread" in snap) throw new Error(snap.unread);
          return anchorJudgeFrom(snap.snapshot);
        }),
      d.act12,
      DEFEND_UNDO_UNREAD,
    );
  } catch {
    d.stderr(`${DEFEND_UNDO_UNREAD}\n`);
    return ExitCode.FAILED;
  }
  (out.code === ExitCode.OK ? d.stdout : d.stderr)(out.text);
  return out.code;
}

const ConfirmOut = z.object({ SubscriptionArn: z.string() });
const AttributesOut = z.object({ Attributes: z.record(z.string(), z.string()).optional() });

/** The SNS port over setup's door: the one write, sns:ConfirmSubscription, always with AuthenticateOnUnsubscribe. */
export function setupConfirmPort(aws: SetupAws): ConfirmPort {
  return {
    async confirm(topicArn, token) {
      const out = await aws.call(
        "sns",
        "ConfirmSubscription",
        { TopicArn: topicArn, Token: token, AuthenticateOnUnsubscribe: "true" },
        ConfirmOut,
      );
      return { subscriptionArn: out.SubscriptionArn };
    },
    async attributes(subscriptionArn) {
      const a =
        (await aws.call("sns", "GetSubscriptionAttributes", { SubscriptionArn: subscriptionArn }, AttributesOut))
          .Attributes ?? {};
      return {
        topicArn: a.TopicArn ?? "",
        protocol: a.Protocol ?? "",
        authenticated: a.ConfirmationWasAuthenticated === "true",
      };
    },
  };
}

/** Where the confirmed subscriptions' fingerprints are kept, beside the journal in the estate directory. */
export const CONFIRMED_FILE = "defend-confirmed.txt";

export function confirmRingLine(a: ReconcileAnswer | "absent" | "failed"): string {
  if (a === "absent") return DEFEND_CONFIRM_WORDS.notRung("this build cannot reach the install service");
  if (a === "failed") return DEFEND_CONFIRM_WORDS.notRung("the call to the install service failed");
  if (!a.ok && a.late === true) return DEFEND_CONFIRM_WORDS.late;
  if (!a.ok) {
    const why = a.refusals.map((r) => `${r.code}: ${clean(r.detail, 160)}`).join("; ");
    return DEFEND_CONFIRM_WORDS.notRung(`refused, ${why || "no reason given"}`);
  }
  if (a.notices.some((n) => n.code === "GATE_BELL_QUEUED")) return DEFEND_CONFIRM_WORDS.queued;
  return DEFEND_CONFIRM_WORDS.rang(a.seq);
}

export const LISTED_POLLS = 10;
export const LISTED_POLL_MS = 3_000;
const Listed = z.object({ Subscriptions: z.array(z.object({ SubscriptionArn: z.string().optional() })).optional() });

/** Whether SNS's listing of the topic, the gate's own read, shows the subscription confirmed; null, or why not. */
async function awaitListed(
  aws: SetupAws,
  topicArn: string,
  subscriptionArn: string,
  topic: string,
  sleep: (ms: number) => Promise<void>,
): Promise<string | null> {
  let code: string | null = null;
  for (let i = 0; i <= LISTED_POLLS; i++) {
    if (i > 0) await sleep(LISTED_POLL_MS);
    try {
      const out = await callAllListed(
        aws,
        "sns",
        "ListSubscriptionsByTopic",
        { TopicArn: topicArn },
        Listed,
        "Subscriptions",
      );
      if ((out.Subscriptions ?? []).some((x) => x.SubscriptionArn === subscriptionArn)) return null;
      code = null;
    } catch (e) {
      code = e instanceof AwsCallError ? e.code : "an error";
    }
  }
  const seconds = (LISTED_POLLS * LISTED_POLL_MS) / 1000;
  if (topic === NOTICE_TOPIC_NAME)
    return code === null ? DEFEND_CONFIRM_WORDS.noticeUnlisted : DEFEND_CONFIRM_WORDS.noticeUnread;
  return code === null ? DEFEND_CONFIRM_WORDS.notListed(topic, seconds) : DEFEND_CONFIRM_WORDS.listUnread(topic, code);
}

/**
 * `defend confirm <token>` from the setup tree; the fingerprint is appended, with the topic it was confirmed on, only
 * after SNS says it is authenticated. Once SNS lists it confirmed, the reconcile is rung: the act page reads only its journal.
 */
export async function setupDefendConfirm(d: {
  aws: SetupAws;
  at: { partition: string; region: string; account: string };
  token: string;
  topicArn?: string;
  concise?: true;
  dir: string;
  io: JournalIo;
  now: () => Date;
  stdout: (t: string) => void;
  stderr: (t: string) => void;
  /** `{op: "reconcile"}` on `wardensec-gate:live`. */
  ring?: () => Promise<ReconcileAnswer>;
  sleep?: (ms: number) => Promise<void>;
}): Promise<number> {
  const out = await defendConfirm(setupConfirmPort(d.aws), d.at, d.token, d.topicArn);
  if (!out.ok) {
    d.stderr(`${out.lines.join("\n")}\n`);
    return out.usage ? ExitCode.USAGE : ExitCode.FAILED;
  }
  d.io.mkdir(d.dir);
  // A confirmation repeated on a subscription already recorded is the same fact: it is recorded once.
  const record = `${d.dir}/${CONFIRMED_FILE}`;
  const held = ` ${d.at.account} ${out.topic} sha256:${out.fingerprint} authenticated`;
  if (
    !(
      d.io.exists(record) &&
      d.io
        .read(record)
        .split("\n")
        .some((line) => line.endsWith(held))
    )
  )
    d.io.append(record, `confirmed ${d.now().toISOString()}${held}\n`);
  d.stdout(`${(d.concise ? out.lines.slice(0, 1) : out.lines).join("\n")}\n`);
  if (!d.concise) d.stdout(`${CONFIRM_ALERTS}\n`);
  const sleep = d.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const unlisted = await awaitListed(d.aws, out.topicArn, out.subscriptionArn, out.topic, sleep);
  if (unlisted !== null) {
    d.stdout(`${unlisted}\n`);
    return ExitCode.OK;
  }
  if (out.topic === GLOBAL_PAGER_TOPIC_NAME) return ExitCode.OK;
  if (out.topic === NOTICE_TOPIC_NAME) {
    d.stdout(`${DEFEND_CONFIRM_WORDS.noticeListed}\n`);
    return ExitCode.OK;
  }
  let rung: ReconcileAnswer | "absent" | "failed" = "absent";
  if (d.ring !== undefined) rung = await d.ring().catch(() => "failed" as const);
  d.stdout(`${confirmRingLine(rung)}\n`);
  return ExitCode.OK;
}

type ConfirmInput = Parameters<typeof setupDefendConfirm>[0];

export { MAX_CONFIRM_LINKS, MAX_CONFIRM_PASTE } from "./alert-routes.js";

/** The links as read: the text, or why it could not be read (said without echoing anything the input held). */
export type AlertLinksRead =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly cause: string };

/**
 * `--url-file <path>`: a regular file, never followed through a link, readable and writable by its owner alone (mode
 * 0600 or 0400), at most 64 KiB. Read once, through the same descriptor that was checked.
 */
export function readAlertLinksFile(path: string): AlertLinksRead {
  const named = `The links file ${JSON.stringify(path.slice(0, 200))}`;
  let fd: number;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (error) {
    const code = (error as { code?: unknown } | null)?.code;
    return {
      ok: false,
      cause: `${named} could not be opened (${typeof code === "string" && /^[A-Z]{2,12}$/.test(code) ? code : "unreadable"}). It must be an existing file, not a symbolic link.`,
    };
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) return { ok: false, cause: `${named} is not a regular file.` };
    const mode = stat.mode & 0o777;
    if ((mode & 0o077) !== 0)
      return {
        ok: false,
        cause: `${named} can be read or changed by others (mode ${mode.toString(8).padStart(3, "0")}). Make it private with chmod 600, then run the command again.`,
      };
    if (stat.size > MAX_CONFIRM_PASTE) return { ok: false, cause: `${named} is larger than 64 KiB.` };
    return { ok: true, text: readFileSync(fd, "utf8") };
  } catch {
    return { ok: false, cause: `${named} could not be read.` };
  } finally {
    closeSync(fd);
  }
}

/** The links' one source: the private file when named, else standard input (with a prompt only at a terminal). */
export function alertLinksReader(
  file: string | undefined,
  deps: {
    readonly readAlertLinks?: () => Promise<string>;
    readonly isTTY?: boolean;
    readonly stdout: (t: string) => void;
  },
): () => Promise<AlertLinksRead> {
  if (file !== undefined) return () => Promise.resolve(readAlertLinksFile(file));
  return async () => {
    if (deps.readAlertLinks === undefined)
      return { ok: false, cause: "No input was given. Name a private file with --url-file." };
    if (deps.isTTY === true) deps.stdout("Paste the AWS confirmation links, then press Enter on a blank line.\n");
    try {
      return { ok: true, text: await deps.readAlertLinks() };
    } catch {
      return { ok: false, cause: "The links input could not be read whole; it must be at most 64 KiB." };
    }
  };
}

/** The approved alert answers held on this machine, or null when no setup answers name an owner address. */
export function heldAlertAnswers(raw: Readonly<Record<string, unknown>> | undefined): SetupAlertAnswers | null {
  const text = (value: unknown) => (typeof value === "string" && value.trim() !== "" ? value.trim() : undefined);
  const owner = text(raw?.firstOperatorEmail);
  if (owner === undefined) return null;
  const alert = text(raw?.alertEmail);
  const notice = text(raw?.noticeEmail);
  return {
    firstOperatorEmail: owner,
    ...(alert === undefined ? {} : { alertEmail: alert }),
    ...(notice === undefined ? {} : { noticeEmail: notice }),
  };
}

const LINK_REFUSALS: Readonly<Record<AlertLinkRefusal | "no_answers", (topic?: string, address?: string) => string>> = {
  malformed: () => "The input did not contain complete confirmation links for this install.",
  other_topic: () => "A link names a topic outside this install's account or Region. Nothing was confirmed.",
  other_address: (topic, address) =>
    `A link for ${topic} names ${address}, an address neither the approved setup nor the install's stacks name for it. Nothing was confirmed.`,
  no_answers: (topic) =>
    `${topic} links are confirmed only against the approved setup answers, and none are on this machine. Nothing was confirmed.`,
};

/** What the install's own stacks subscribe now, or why they could not be read; a stack not created yet adds none. */
async function deployedRecipients(
  inRegion: (region: string) => SetupAws,
  region: string,
): Promise<
  { readonly ok: true; readonly deployed: DeployedRecipients } | { readonly ok: false; readonly cause: string }
> {
  const list = (...values: (string | undefined)[]) =>
    values
      .flatMap((value) => (value ?? "").split(","))
      .map((value) => value.trim())
      .filter((value) => value !== "");
  try {
    const [gate, hub, global] = await Promise.all([
      readStack(inRegion(region), STACK_NAMES.gate),
      readStack(inRegion(region), STACK_NAMES.hub),
      readStack(inRegion(GLOBAL_REGION), STACK_NAMES.hubGlobal),
    ]);
    const g = gate?.parameters ?? {};
    const h = hub?.parameters ?? {};
    return {
      ok: true,
      deployed: {
        [PAGER_TOPIC_NAME]: list(g.PagerEmail, g.OwnerEmail, h.PagerEndpoint, h.AlertTopicSubscriptions),
        [NOTICE_TOPIC_NAME]: list(h.OwnerEmail, h.NoticeEmail, h.NoticeTopicSubscriptions),
        [GLOBAL_PAGER_TOPIC_NAME]: list(global?.parameters.PagerEndpoint),
      },
    };
  } catch (error) {
    const code = error instanceof AwsCallError ? error.code : "Error";
    return {
      ok: false,
      cause: `The install's stacks could not be read (${code}), so the addresses approved since setup are unknown. Nothing was confirmed.`,
    };
  }
}

type RouteReader = (targets: readonly AlertRouteTarget[]) => Promise<readonly AlertRouteObservation[]>;

/** Null when every address awaiting confirmation on these setup topics is approved; otherwise why nothing may be confirmed. */
async function unapprovedPending(
  topics: readonly AlertTopicName[],
  approved: Readonly<Record<AlertTopicName, readonly string[]>>,
  region: string,
  observe: RouteReader,
): Promise<string | null> {
  if (topics.length === 0) return null;
  const routes = await observe(
    topics.map((topic) => ({
      topic,
      region: topic === GLOBAL_PAGER_TOPIC_NAME ? GLOBAL_REGION : region,
      recipients: [],
    })),
  );
  for (const route of routes) {
    // A topic not created yet (before its act) is SNS's answer that nothing awaits confirmation there.
    if (route.state === "read_failed" && /^NotFound(?:Exception)?$/.test(route.errorCode ?? "")) continue;
    if (route.state === "read_failed")
      return `The subscriptions of ${route.topic} could not be read (${route.errorCode ?? "Error"}), so the address a token confirms cannot be checked. Nothing was confirmed.`;
    const other = (route.pendingRecipients ?? []).find(
      (address) => !approved[route.topic].includes(address.toLowerCase()),
    );
    if (other !== undefined)
      return `${route.topic} awaits confirmation for ${other}, an address neither the approved setup nor the install's stacks name, so Warden cannot tell which subscription a token confirms. Nothing was confirmed.`;
  }
  return null;
}

/**
 * `warden alerts confirm`: links from a private file (`--url-file`) or standard input, bound to this install's topics
 * and approved addresses, each confirmed with an authenticated request; then one status line per route, the same
 * on every run. Nothing it writes carries a link or a token.
 */
export async function setupAlertsConfirm(
  i: Omit<ConfirmInput, "aws" | "token" | "topicArn"> & {
    links: { readonly file: string | undefined; readonly deps: Parameters<typeof alertLinksReader>[1] };
    held: Readonly<Record<string, unknown>> | undefined;
    inRegion: (region: string) => SetupAws;
  },
): Promise<number> {
  const d = { ...i, read: alertLinksReader(i.links.file, i.links.deps), answers: heldAlertAnswers(i.held) };
  const stdout = (text: string) => d.stdout(scrubConfirmationText(text));
  const stderr = (text: string) => d.stderr(scrubConfirmationText(text));
  const refuse = (cause: string, detail: readonly string[] = []) =>
    writeStop(stderr, {
      code: raiseSetupRefusal("ALERT_LINKS", "APPROVED"),
      cause,
      detail: [...detail, "Use the complete links from the AWS confirmation emails."],
      next: `${shortCommand("alerts", "confirm")} --url-file <file>`,
    });
  const input = await d.read();
  if (!input.ok) return refuse(input.cause);
  const recipients = d.answers === null ? null : await deployedRecipients(d.inRegion, d.at.region);
  if (recipients !== null && !recipients.ok) return refuse(recipients.cause);
  const deployed = recipients?.ok ? recipients.deployed : {};
  const parsed = parseAlertConfirmationInput(input.text, d.at, d.answers, deployed);
  if (!parsed.ok) return refuse(LINK_REFUSALS[parsed.refusal](parsed.topic, parsed.address));
  const observe = (targets: readonly AlertRouteTarget[]) =>
    observeAlertRoutes(
      {
        at: d.at,
        aws: d.inRegion,
        retry: { maxAttempts: 1 },
        now: () => d.now().getTime(),
        ...(d.sleep === undefined ? {} : { sleep: d.sleep }),
      },
      targets,
    );
  // The link's Endpoint is the link's own claim, and SNS confirms the subscription a token belongs to on any of the
  // account's topics in its Region, whatever topic the link names. What binds every link is that each of setup's
  // routes awaits confirmation for approved addresses only, so whichever subscription a token confirms is approved.
  if (d.answers !== null) {
    const why = await unapprovedPending(
      [PAGER_TOPIC_NAME, NOTICE_TOPIC_NAME, GLOBAL_PAGER_TOPIC_NAME],
      approvedAlertRecipients(d.answers, deployed),
      d.at.region,
      observe,
    );
    if (why !== null) return refuse(why);
  }
  let exit: number = ExitCode.OK;
  for (const link of parsed.links) {
    const code = await setupDefendConfirm({
      ...d,
      stdout,
      stderr,
      aws: d.inRegion(link.region),
      at: { ...d.at, region: link.region },
      token: link.token,
      topicArn: link.topicArn,
      concise: true,
    });
    if (code !== ExitCode.OK) exit = code;
  }
  if (d.answers !== null) {
    const owner = ownerEmailOf(d.answers).toLowerCase();
    const routes = await observe([
      ...setupAlertTargets(d.at, d.answers),
      { topic: CONFIRM_TOPIC_NAME, region: d.at.region, recipients: [] },
    ]);
    // Defend's confirmation topic holds the keepers' signed addresses, which these answers do not list: counted only.
    const line = (obs: AlertRouteObservation) =>
      obs.topic !== CONFIRM_TOPIC_NAME || obs.state === "read_failed"
        ? obs.line
        : `${obs.topic}: ${obs.confirmedCount ?? 0} confirmed email ${obs.confirmedCount === 1 ? "subscription" : "subscriptions"}, ${obs.pendingCount ?? 0} awaiting confirmation.${obs.pendingRecipients?.some((a) => a.toLowerCase() === owner) ? ` Inbox: ${owner}.` : ""}`;
    const shown = routes.filter(
      (obs) =>
        !(obs.topic === CONFIRM_TOPIC_NAME && obs.state === "read_failed" && /^NotFound/.test(obs.errorCode ?? "")),
    );
    stdout(`${["Alert routes now:", ...shown.map((obs) => `  ${line(obs)}`)].join("\n")}\n`);
  }
  stdout(`${DEFEND_CONFIRM_WORDS.testLater}\n`);
  return exit;
}
