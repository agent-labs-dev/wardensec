import { lookup } from "node:dns/promises";
import type { DefendPending } from "../authority/kernel/kinds/defend.js";
import type { Channel } from "../authority/kernel/kinds/witness-channels.js";
import { seal } from "../authority/kernel/seal.js";
import { type ProxyEnv, shouldProxy } from "../awslite/proxy.js";
import type { LedgerCounts, PushRecord, PushStatus } from "../model/ledger.js";
import { NOT_PUSHED } from "../model/ledger.js";
import type { RunState } from "../model/manifest.js";
import { OWN_HEALTH_RULE } from "../model/own-finding.js";
import { SEVERITY_PATH } from "../model/severity-rise.js";
import { casePath, caseRef } from "../notify/case-notice.js";
import { caseNoticeReference, type OutboxEntry } from "../notify/case-outbox-shapes.js";
import { consoleDestination } from "../notify/console.js";
import { type DefendEnableNotice, defendEnableNotice, defendEnableNoticeShort } from "../notify/defend-notice.js";
import { type DeliverOptions, deliverAll, gateMail } from "../notify/deliver.js";
import type { DeliveryRound, HeadRecord, RunTally } from "../notify/delivery.js";
import {
  type DeliveryOutcome,
  type LICENSE_STATES,
  type RunNotification,
  SEND_TEST_DRAFT,
  SEND_TEST_KIND,
  WEBHOOK_OPEN_ALARMS_MAX,
  WEBHOOK_TEXT_MAX_CHARS,
} from "../notify/destination.js";
import { NOTIFY_REFUSED, notificationLink, pushRecordOf, runSummaryLine } from "../notify/push.js";
import {
  type SlackSendDeps,
  type SlackWebhookTarget,
  sendSlackNotices,
  sendSlackWebhook,
  slackWebhookFingerprint,
  unstagedStatement,
} from "../notify/slack-webhook.js";
import { ALERT_DELIVERY_WORDS } from "../notify/words.js";
import { errorInfo } from "../obs/errors.js";
import { logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { isNoticeCode } from "../obs/thresholds.js";
import { untrusted } from "../obs/untrusted.js";
import { boardUrl, runbooksUrl } from "../render/layouts.js";
import type { DigestInput } from "../render/types.js";
import { isSelfCode, selfCodeSpec } from "../rules/selfcodes/index.js";
import type { PostResult } from "../state/persist.js";
import { type LetterAssurance, letterDraft } from "../witness/courier/letter.js";
import {
  chatFrame,
  courierMark,
  type FramedMail,
  frameMail,
  isReporterLine,
  type MailDraft,
  type MailFrame,
  wrapWords,
} from "../witness/courier/mail.js";
import {
  alarmLines,
  type DeliveryStatement,
  deliveryTally,
  isRaised,
  type MailAlarm,
  type MailSendDeps,
  type MessageKind,
  type NoticeRecord,
  noticeDraft,
  runMailDraft,
  runMailReasons,
  sendMail,
  sendWebhooks,
  type TriggerFinding,
} from "../witness/courier/run.js";
import {
  checkWebhookUrl,
  type DeliverWebhookDeps,
  newDeliveryId,
  pinnedPost,
  type WebhookNetwork,
  type WebhookTarget,
} from "../witness/courier/webhook.js";

// The run's notification round. Nothing is pushed from here: Slack and e-mail reach people through the courier's
// signed channels and the notice topic (courierRound, mailRun). What stays is the never-post gate on the run's own
// notification, through the console destination, the one that is always present and sends nothing. The round is kept
// because that gate is a measurement: a notification it refuses is a NOTIFY_REFUSED push status and a failed post.

// The links a notification may carry: where the record is, and nothing an estate can name.
export function notificationLinks(input: DigestInput): ReturnType<typeof notificationLink> {
  return [
    ...notificationLink("run bundle", boardUrl(input)),
    ...notificationLink("board", input.footer.board_url),
    ...notificationLink("runbooks", runbooksUrl(input)),
  ];
}

// The link prefixes the gate admits, from the same place.
export function allowedLinks(input: DigestInput): string[] {
  return notificationLinks(input).map((l) => l.url);
}

export interface RunNotificationGateOptions {
  notification: RunNotification;
  gate: DeliverOptions;
  log: ObsLog;
}

export interface RunNotificationGateOutcome {
  post: PostResult;
  outcomes: DeliveryOutcome[];
}

// NOT_PUSHED (204): no push destination is configured in config.yaml, so a pass is never a delivery. A refusal names
// the gate; a destination that threw names the failure.
function statusOf(outcomes: readonly DeliveryOutcome[]): PushStatus {
  if (outcomes.some((x) => x.status === "refused")) return NOTIFY_REFUSED;
  if (outcomes.some((x) => x.status === "failed")) return "PUSH_FAILED";
  return NOT_PUSHED;
}

// One round: the run's notification, gated once on its exact bytes by `deliver` and handed to the console destination,
// reduced to the record the ledger and the post record keep.
export async function gateRunNotification(o: RunNotificationGateOptions): Promise<RunNotificationGateOutcome> {
  const outcomes = await deliverAll([consoleDestination()], o.notification, o.gate);
  for (const x of outcomes) {
    if (x.status === "refused")
      o.log.error("push.notify.refused", { destination: x.id, codes: x.codes.map((code) => untrusted(code)) });
    // A delivery failure's reason is a sentence a transport wrote: written as its hash.
    else if (x.status === "failed")
      o.log.warn("push.notify.undelivered", { destination: x.id, reason: untrusted(x.reason) });
  }
  const record: PushRecord = pushRecordOf([], outcomes);
  const post: PostResult = { push_status: statusOf(outcomes), attempts: 1, payloads: 0, push: record };
  // Says where the record is rather than warning about an absent push destination: nothing is broken, and the
  // operator reading this log is being told where to look, not what to fix.
  o.log.info("push.unconfigured", {
    run_id: logId("run_id", o.notification.run_id),
    links: o.notification.links.length,
  });
  return { post, outcomes };
}

// ---- Run mail, alarm lines and authority notices through the notice topic ----
//
// The launch release has no Witness courier, so this step is the sender. It publishes to the account's notice topic
// (wardensec-notice), whose subscribers are the install's NoticeEmail (signed at genesis as a keeper parameter) and
// any keeper address confirmed on it: it never holds an address itself.

/** The notice topic's ARN: fixed name, this account and the home region (wardensec-hub.yaml NoticeTopic). */
export function noticeTopicArn(partition: string, region: string, account: string): string {
  return `arn:${partition}:sns:${region}:${account}:wardensec-notice`;
}

/** A finding as the run-mail trigger reads it: state, assigned band, and the self code when it is one. */
export function triggerFindings(
  findings: readonly {
    rule_id: string;
    state: string;
    severity: { assigned: string };
    facts: Record<string, unknown>;
    change?: readonly { path: string }[] | undefined;
  }[],
): TriggerFinding[] {
  return findings.map((f) => {
    const code = f.rule_id === OWN_HEALTH_RULE && typeof f.facts.code === "string" ? f.facts.code : null;
    const rose = f.state === "CHANGED" && f.change?.some((c) => c.path === SEVERITY_PATH) === true;
    return { state: f.state, severity: f.severity.assigned, self_code: code, ...(rose ? { rose } : {}) };
  });
}

/** The self codes first raised at, or risen to, HIGH or above, by their registry title: fixed words, never a record's text. */
export function raisedAlarms(findings: readonly TriggerFinding[]): MailAlarm[] {
  const seen = new Set<string>();
  const out: MailAlarm[] = [];
  for (const f of findings) {
    const code = f.self_code;
    if (code === null || seen.has(code) || !isSelfCode(code)) continue;
    if (!isRaised(f) || !["high", "critical"].includes(f.severity)) continue;
    seen.add(code);
    out.push({ code, band: f.severity, title: selfCodeSpec(code).title });
  }
  return out;
}

// A run report already lists severe alarms. Group the remaining transitions by code, never by resource.
// A resolved finding alone cannot clear another open or unread instance of the same check.
function operationsNotices(findings: readonly TriggerFinding[], reported: readonly MailAlarm[]): MailDraft[] {
  const opened = new Map<string, MailAlarm>();
  const resolved = new Map<string, MailAlarm>();
  const active = new Set<string>();
  for (const f of findings) {
    const { self_code: code, severity, state } = f;
    if (!isNoticeCode(code)) continue;
    const alarm = { code, band: severity, title: selfCodeSpec(code).title };
    if (state === "RESOLVED") resolved.set(code, alarm);
    else {
      active.add(code);
      if (isRaised(f)) opened.set(code, alarm);
    }
  }
  for (const { code } of reported) opened.delete(code);
  for (const code of active) resolved.delete(code);
  const drafts: MailDraft[] = [];
  for (const [changes, subject] of [
    [opened, ALERT_DELIVERY_WORDS.operations_open],
    [resolved, ALERT_DELIVERY_WORDS.operations_closed],
  ] as const) {
    if (changes.size === 0) continue;
    drafts.push({
      subject,
      lines: [subject + ".", ...alarmLines([...changes.values()]), ALERT_DELIVERY_WORDS.operations_next],
    });
  }
  return drafts;
}

/** The fold's records that took a position after the previous run's head, oldest first; none when that head is unknown. */
export function landedSince(
  decisions: readonly {
    seq: number | null;
    kind: string;
    cls: string;
    counted: readonly string[];
    solo: boolean;
    status: string;
  }[],
  previousHeadSeq: number | null | undefined,
): NoticeRecord[] {
  // Unknown (no previous record, or one written before the authority block): silence rather than every record ever.
  if (previousHeadSeq === undefined) return [];
  const after = previousHeadSeq ?? -1;
  return (
    decisions
      // Every record that took a position since, whatever its status: a locked or pending record is the one a keeper
      // most needs to hear about while it can still be cancelled.
      .filter((d): d is typeof d & { seq: number } => d.seq !== null && d.seq > after && d.kind !== "witness.test")
      .sort((a, b) => a.seq - b.seq)
      .map((d) => ({ seq: d.seq, kind: d.kind, cls: d.cls, keepers: d.counted.length, solo: d.solo, status: d.status }))
  );
}

/**
 * The waiting `defend.enable` records that took a position after the previous run's head: each is noticed once, with
 * every Defend field it carries.
 */
export function defendEnablesSince(
  pending: readonly DefendPending[],
  previousHeadSeq: number | null | undefined,
): DefendEnableNotice[] {
  if (previousHeadSeq === undefined) return [];
  const after = previousHeadSeq ?? -1;
  return pending
    .flatMap((p) => (p.path === "enable" && p.seq !== null && p.seq > after ? [{ seq: p.seq, defend: p.defend }] : []))
    .sort((a, b) => a.seq - b.seq);
}

/** The reader a notice names. Every address of the notice topic gets it: a filter would also drop every other mail. */
export type NoticeAudience = "owner";

export interface NoticeTopic {
  readonly topicArn: string | null;
  readonly publish:
    | ((topicArn: string, subject: string, message: string, audience?: NoticeAudience) => Promise<void>)
    | null;
  readonly hold?: (subject: string, message: string, audience?: NoticeAudience) => Promise<boolean>;
}

export interface RunMailOptions {
  readonly profile: "full" | "log";
  readonly state: string;
  readonly finished: string;
  readonly counts: LedgerCounts;
  readonly findings: readonly TriggerFinding[];
  readonly pagerLoss?: number;
  readonly watchReduced?: boolean;
  readonly license: readonly string[];
  /** the schedule's pause lines for this run (src/run/schedule.ts pauseLines); [] for none. */
  readonly pause?: readonly string[];
  /** the pause lines over the letter's day, for the daily letter; [] for none. */
  readonly letterPause?: readonly string[];
  /** the ledger records the run read, from which the letter takes each chain head's seal. */
  readonly letterSealed?: readonly HeadRecord[];
  readonly notices: readonly NoticeRecord[];
  /** Waiting `defend.enable` records to notice with their fields (`defendEnablesSince`). */
  readonly defendEnables: readonly DefendEnableNotice[];
  /** the case notices and the hourly case digest this run sends, each as a notice mail, in order. */
  readonly cases?: readonly MailDraft[];
  /** A signed Send test named an e-mail channel: the fixed test words go out as one more notice mail. */
  readonly sendTest?: boolean;
  readonly frame: MailFrame;
  readonly gate: Omit<DeliverOptions, "allowed_links">;
  readonly topic: NoticeTopic;
  readonly log: ObsLog;
}

/** Where a mail of this round came from: the case notices sent ledger already re-sends, or one of the others. */
export type MailSource = "case" | "run" | "notice" | "defend";

/** One mail of the round: its statement, and the draft and kind a later run would send again. */
export interface SentMail {
  readonly statement: DeliveryStatement;
  readonly source: MailSource;
  readonly draft: MailDraft;
  readonly kind: MessageKind;
  readonly finished: string | null;
}

/** The frame, gate and topic every mail of a round goes through. */
export function mailDeps(o: Pick<RunMailOptions, "frame" | "gate" | "topic">): MailSendDeps {
  const { topicArn, publish, hold } = o.topic;
  return {
    ...(hold === undefined ? {} : { hold }),
    frame: (d: { subject: string; lines: readonly string[] }) => frameMail(d, o.frame),
    gate: (m: FramedMail, kind: Parameters<typeof gateMail>[1]) => gateMail(m, kind, o.gate),
    publish:
      topicArn === null || publish === null
        ? null
        : (subject: string, message: string) => publish(topicArn, subject, message),
  };
}

/** Sends this run's mail: run mail when a trigger holds, and one notice when records landed. */
export async function mailRun(o: RunMailOptions): Promise<DeliveryStatement[]> {
  return (await mailRunSent(o)).map((m) => m.statement);
}

/** mailRun, keeping each mail's draft beside its statement, so the round can retry what failed. */
export async function mailRunSent(o: RunMailOptions): Promise<SentMail[]> {
  const deps = mailDeps(o);
  const out: SentMail[] = [];
  const send = async (draft: MailDraft, kind: MessageKind, finished: string | null, source: MailSource) => {
    const statement = await sendMail(draft, kind, finished, deps);
    out.push({ statement, source, draft, kind, finished });
    return statement;
  };
  // Case notices first: Blinded and Under attack are the mail a keeper must not wait for.
  for (const draft of o.cases ?? []) await send(draft, "notice", null, "case");
  const reasons = runMailReasons(o.state, o.findings);
  const alarms = raisedAlarms(o.findings);
  const pagerLoss = o.pagerLoss ?? 0;
  if (reasons.length > 0 || pagerLoss > 0 || o.watchReduced === true) {
    const draft = runMailDraft({
      profile: o.profile,
      state: o.state,
      finished: o.finished,
      counts: o.counts,
      reasons,
      alarms,
      license: o.license,
      pause: o.pause ?? [],
    });
    await send(
      pagerLoss === 0
        ? draft
        : {
            subject: ALERT_DELIVERY_WORDS.pager_loss_subject,
            lines: [...wrapWords(ALERT_DELIVERY_WORDS.pager_loss(pagerLoss)), ...draft.lines],
          },
      "run",
      o.finished,
      "run",
    );
  }
  for (const draft of operationsNotices(o.findings, alarms)) await send(draft, "notice", null, "notice");
  if (o.notices.length > 0) await send(noticeDraft(o.notices), "notice", null, "notice");
  const noticeTest = o.sendTest === true ? await send(SEND_TEST_DRAFT, SEND_TEST_KIND, null, "notice") : null;
  // One notice per waiting defend.enable, listing its fields; the short form when the gate would refuse the full one,
  // so nothing a signer put in the body can turn the notice into the bare withheld mail.
  for (const n of o.defendEnables) {
    const full = defendEnableNotice(n);
    const draft = deps.gate(deps.frame(full), "notice").ok ? full : defendEnableNoticeShort(n);
    await send(draft, "notice", null, "defend");
  }
  const tally = deliveryTally(out.map((m) => m.statement)).email;
  if (out.length > 0) {
    o.log.info("push.mail", {
      ...tally,
      ...(noticeTest === null
        ? {}
        : { notice_test: noticeTest.outcome === "delivered" ? "accepted" : noticeTest.outcome }),
    });
  }
  return out;
}

// ---- The delivery round ----
//
// The push step is the launch courier, so it also does what the courier's retry tick and letter do: the run's mail, then
// the daily letter once per UTC day, then every delivery a previous run could not land, tried again for 24 hours from
// its first attempt and then given up (REPORT_WITHHELD).

export function webhookTransport(env: ProxyEnv): WebhookNetwork {
  const proxy = env.https_proxy || env.HTTPS_PROXY;
  return {
    proxyFor: (host) => (proxy && shouldProxy(host, 443, env) ? proxy : null),
    resolve: (host) => lookup(host, { all: true }),
    transport: pinnedPost,
  };
}

/** The Slack side of the round: the targets that receive notices, those that receive the letter, and the transport. */
export interface SlackRound {
  /** Every chat channel of role report or alarm whose staged URL passes the rule (slackTargets). */
  readonly targets: readonly SlackWebhookTarget[];
  /** The report channels among them whose events admit the letter. */
  readonly letterTargets: readonly SlackWebhookTarget[];
  /** Built when the mail is done, so the Slack deadline starts after the primary path. */
  readonly deps: () => SlackSendDeps;
  /**
   * the signed chat channels with no staged URL (unstagedSlackChannels). Each delivery owed to one is a failed
   * statement with reason `unstaged`, never a silent skip, so the book raises REPORT_UNDELIVERED for it.
   */
  readonly unstaged?: readonly { readonly channel_id: string; readonly letter: boolean }[];
}

/**
 * (one signed webhook per run): the run's signed webhook to every `json` channel whose staged URL proves its
 * fingerprint, signed by the courier key derived from the staged webhook_signing_key.
 */
export interface WebhookRound {
  readonly targets: readonly WebhookTarget[];
  /** Signed json channels this run cannot sign for or reach: no staged URL, or no staged signing key. */
  readonly unstaged: readonly string[];
  readonly body: (target_id: string, delivery_id: string) => unknown;
  readonly deps: () => DeliverWebhookDeps;
  readonly newId?: () => string;
}

// The signed webhooks' whole share of persist_post's wall, retries included: dead endpoints can never keep the run's
// post record and ledger record from being written.
export const WEBHOOK_BUDGET_MS = 20_000;
// Targets posted to at once.
export const WEBHOOK_CONCURRENCY = 8;

/** A test uses the same checked targets, signer and outbound gate as the report, with its own delivery id. */
export function sendJsonWebhookTest(
  webhook: WebhookRound,
  channelId: string,
  applied: readonly string[],
): Promise<DeliveryStatement[]> {
  const target = webhook.targets.find(
    (t) => t.target_id === channelId && applied.includes(slackWebhookFingerprint(t.url)),
  );
  if (!target) return Promise.resolve([unstagedStatement(channelId, SEND_TEST_KIND)]);
  const id = (webhook.newId ?? newDeliveryId)();
  const body = {
    text: SEND_TEST_DRAFT.subject,
    wardensec: { v: 2, type: "wardensec.test", delivery_id: id, target_id: channelId },
  };
  return sendWebhooks([target], body, SEND_TEST_KIND, { ...webhook.deps(), newId: () => id });
}

/** What the run's signed webhook says (RunWebhookV2, type wardensec.run), before a target and a delivery id. */
export interface RunWebhookInput {
  readonly run_id: string;
  readonly profile: "full" | "log";
  readonly state: RunState;
  readonly finished: string;
  readonly counts: LedgerCounts;
  /** The run's chain hash: its six seal words name the run a receiver can find in the ledger. */
  readonly chain_hash: string;
  readonly license: (typeof LICENSE_STATES)[number];
  readonly open_alarms: number;
  /** The courier key's SPKI: the install mark is its four seal words, so a receiver can read the key it pins. */
  readonly spki: Buffer;
}

/** The wardensec.run body for one target. */
export function runWebhookBody(i: RunWebhookInput, target_id: string, delivery_id: string): unknown {
  const runSeal = seal(i.chain_hash);
  return {
    text: `Warden run ${i.state}: ${runSummaryLine(i.counts)}`,
    wardensec: {
      v: 2,
      type: "wardensec.run",
      delivery_id,
      target_id,
      install: { mark: courierMark(i.spki) },
      run: {
        run_id: i.run_id,
        profile: i.profile,
        state: i.state,
        finished: i.finished,
        seal: runSeal === null ? "" : runSeal.words.join(" "),
      },
      counts: i.counts,
      license: i.license,
      open_alarms: Math.min(WEBHOOK_OPEN_ALARMS_MAX, Math.max(0, i.open_alarms)),
      links: [],
    },
  };
}

/** What one case alert's webhook says (type wardensec.case), before a target and a delivery id. */
export interface CaseWebhookInput {
  readonly entry: Pick<OutboxEntry, "id" | "notice_id" | "case_id" | "kind" | "severity" | "since" | "detected_at">;
  readonly draft: MailDraft;
  /** The install's account, named in the text when the draft names no account itself. */
  readonly account: string;
  readonly spki: Buffer;
}

/**
 * A draft as one line of webhook text: the subject with its account, then the body, cut to the text's limit. A cut never
 * takes the sentence that says which install reported it.
 */
export function webhookLine(draft: MailDraft, account: string): string {
  const { subject, lines } = chatFrame(draft, { account });
  const all = [`${subject}.`, ...lines.filter((l) => l !== "")];
  const text = all.join(" ");
  if (text.length <= WEBHOOK_TEXT_MAX_CHARS) return text;
  const reporter = lines
    .filter(isReporterLine)
    .map((l) => ` ${l}`)
    .join("");
  const rest = all.filter((l) => !isReporterLine(l)).join(" ");
  return `${rest.slice(0, WEBHOOK_TEXT_MAX_CHARS - 3 - reporter.length).trimEnd()}...${reporter}`;
}

/** The wardensec.case body for one target. */
export function caseWebhookBody(i: CaseWebhookInput, target_id: string, delivery_id: string): unknown {
  const { entry } = i;
  return {
    text: webhookLine(i.draft, i.account),
    wardensec: {
      v: 2,
      type: "wardensec.case",
      delivery_id,
      target_id,
      install: { mark: courierMark(i.spki) },
      case: {
        state: entry.kind,
        ref: caseRef(entry.case_id),
        path: casePath(entry.case_id),
        severity: entry.severity,
        since: entry.since,
        detected_at: entry.detected_at,
        notice_id: caseNoticeReference(entry.notice_id ?? entry.id),
      },
    },
  };
}

/** The signed json channels that take case alerts: role alarm, for every event or for alarms among them. */
export function alarmWebhooks(channels: readonly Channel[] | null): Channel[] {
  return (channels ?? []).filter(
    (c) =>
      c.kind === "webhook" &&
      c.format === "json" &&
      c.role === "alarm" &&
      (c.events === null || c.events.includes("alarm")),
  );
}

/**
 * the json channels the run's webhook may reach: each staged URL that passes the webhook URL rule and whose sha256 is
 * the fingerprint of a `json` webhook channel of role report or alarm.
 */
export function jsonWebhookTargets(channels: readonly Channel[] | null, staged: readonly string[]): WebhookTarget[] {
  if (channels === null) return [];
  const out: WebhookTarget[] = [];
  for (const url of [...new Set(staged)]) {
    if (!checkWebhookUrl(url).ok) continue;
    const fp = slackWebhookFingerprint(url);
    const ch = channels.find((c) => c.kind === "webhook" && c.format === "json" && c.role !== "notice" && c.fp === fp);
    if (ch !== undefined && !out.some((t) => t.target_id === ch.channel_id))
      out.push({ target_id: ch.channel_id, url, format: "json" });
  }
  return out.sort((a, b) => (a.target_id < b.target_id ? -1 : a.target_id > b.target_id ? 1 : 0));
}

/** The signed json channels, by id, a webhook round owes a statement to. */
export function jsonChannelIds(channels: readonly Channel[] | null): string[] {
  return (channels ?? [])
    .filter((c) => c.kind === "webhook" && c.format === "json" && c.role !== "notice")
    .map((c) => c.channel_id)
    .sort();
}

/** The genesis readback, sent once by the push step. */
export interface ReadbackRound {
  readonly genesis_hash: string;
  /** The readback's parts, in order (notify/readback.ts readbackDrafts); one when it fits a mail. */
  readonly drafts: readonly MailDraft[];
  readonly sent: () => Promise<boolean>;
  readonly mark: () => Promise<void>;
}

export interface CourierRoundOptions {
  readonly round: DeliveryRound;
  readonly mail: RunMailOptions;
  /** This run, as the letter's day counts it. */
  readonly tally: RunTally;
  /** Null when this run holds no staged Slack URL: Slack retries wait for a run that does. */
  readonly slack: SlackRound | null;
  /** The letter's assurance line, from the facts this run wrote; null prints none. */
  readonly assurance?: LetterAssurance | null;
  /** the signed webhook round; absent or null sends none. */
  readonly webhook?: WebhookRound | null;
  /** the genesis readback; absent or null sends none (no genesis yet, or a degraded fold). */
  readonly readback?: ReadbackRound | null;
  readonly log: ObsLog;
}

export interface CourierRoundResult {
  /** The run's own mail, in mailRun's order (the case notices first, for sent ledger). */
  readonly mailed: readonly DeliveryStatement[];
  /** the readback's statement when this run sent it, else null. */
  readonly readback?: DeliveryStatement | null;
  /** Every statement of the round, retries and the letter included. */
  readonly statements: readonly DeliveryStatement[];
  /** This round's Slack statements, for the additive per-run delivery receipt. */
  readonly slack: readonly DeliveryStatement[];
  /** This round's signed JSON webhook statements, for the additive per-run delivery receipt. */
  readonly webhooks: readonly DeliveryStatement[];
  readonly letter: boolean;
}

export async function courierRound(o: CourierRoundOptions): Promise<CourierRoundResult> {
  const { round } = o;
  const statements: DeliveryStatement[] = [];
  round.tallyRun(o.tally);
  const retries = round.takeRetries();
  const deps = mailDeps(o.mail);

  // 1. The run's own mail. Case notices are not queued: sent ledger mails an undelivered state again itself.
  const sent = await mailRunSent(o.mail);
  for (const m of sent) {
    round.record(m.statement, m.source === "case" ? null : { route: "email", draft: m.draft, finished: m.finished });
    statements.push(m.statement);
  }

  // 1b: the genesis readback, for the owner, once per genesis. Not queued: until its marker is written
  // every run is its retry, so a failed send is stated and sent again, never dropped.
  let readback: DeliveryStatement | null = null;
  if (o.readback != null) {
    const rb = o.readback;
    let due = false;
    try {
      due = !(await rb.sent());
    } catch (e) {
      o.log.warn("push.notify.undelivered", { destination: "readback_marker", error: errorInfo(e) });
    }
    if (due) {
      const { topicArn, publish, hold } = o.mail.topic;
      const owner = mailDeps({
        ...o.mail,
        topic: {
          topicArn,
          ...(hold === undefined ? {} : { hold: (subject, message) => hold(subject, message, "owner") }),
          publish: publish === null ? null : (arn, subject, message) => publish(arn, subject, message, "owner"),
        },
      });
      // Every part in order; the first that is not delivered ends the round, and the marker waits for all of them.
      let all = rb.drafts.length > 0;
      for (const draft of rb.drafts) {
        readback = await sendMail(draft, "notice", null, owner);
        round.record(readback, null);
        statements.push(readback);
        // A held readback now belongs to the durable first-Notice replay.
        if (
          readback.outcome !== "delivered" &&
          !(readback.outcome === "skipped" && readback.reason === "confirmation_pending")
        ) {
          all = false;
          break;
        }
      }
      if (all) {
        try {
          await rb.mark();
        } catch (e) {
          o.log.warn("push.notify.undelivered", { destination: "readback_marker", error: errorInfo(e) });
        }
      }
    }
  }

  // 2. The daily letter to the notice topic, once per UTC day.
  const letter = round.letterDue()
    ? letterDraft(
        round.letterInput(o.mail.license, o.assurance ?? null, o.mail.letterPause ?? [], o.mail.letterSealed ?? []),
      )
    : null;
  if (letter !== null) {
    const s = await sendMail(letter, "letter", null, deps);
    round.record(s, { route: "email", draft: letter, finished: null });
    statements.push(s);
  }

  // 3. Mail a previous run could not land.
  for (const r of retries.filter((x) => x.route === "email")) {
    const draft = { subject: r.subject, lines: r.lines };
    const s = await sendMail(draft, r.message, r.finished, deps);
    round.record(s, { route: "email", draft, finished: r.finished, first_at: r.first_at, tries: r.tries });
    statements.push(s);
  }
  const mailed = sent.map((m) => m.statement);
  const mailTally = deliveryTally(statements).email;
  if (statements.length > sent.length) o.log.info("push.mail", { ...mailTally });

  // 4. Slack: this run's notices, the letter to the report channels, then Slack's retries, inside one deadline.
  const slackStatements: DeliveryStatement[] = [];
  // Predecessor case drafts lack commit proof and a durable reservation. Preserve them for rollback.
  const legacyCaseRetries = retries.filter((x) => x.route === "slack" && x.message === "notice");
  for (const r of legacyCaseRetries) round.keep(r);
  if (legacyCaseRetries.length > 0)
    o.log.warn("push.notify.undelivered", { destination: "case_outbox", reason: "LEGACY_SLACK_RETRY_HELD" });
  const slackRetries = retries.filter((x) => x.route === "slack" && x.message !== "notice");
  if (o.slack === null) {
    for (const r of slackRetries) round.keep(r);
  } else {
    const sl = { ...o.slack, deps: o.slack.deps() };
    const cases = sent.filter((m) => m.source === "case").map((m) => m.draft);
    const notices = await sendSlackNotices(sl.targets, cases, sl.deps);
    const jobs = cases.flatMap((d) => sl.targets.map((t) => [t, d] as const));
    notices.forEach((s, i) => {
      const job = jobs[i];
      round.record(s, job === undefined ? null : { route: "slack", draft: job[1], finished: null });
      slackStatements.push(s);
    });
    if (letter !== null) {
      for (const t of sl.letterTargets) {
        const s = await sendSlackWebhook(t, letter, "letter", sl.deps);
        round.record(s, { route: "slack", draft: letter, finished: null });
        slackStatements.push(s);
      }
    }
    // what each signed channel without a staged address was owed and did not get.
    for (const u of sl.unstaged ?? []) {
      const owed = [...cases.map(() => "notice" as const), ...(letter !== null && u.letter ? ["letter" as const] : [])];
      for (const message of owed) {
        const s = unstagedStatement(u.channel_id, message);
        round.record(s, null);
        slackStatements.push(s);
      }
    }
    for (const r of slackRetries) {
      const t = sl.targets.find((x) => x.channel_id === r.target_id);
      // A channel not in the signed set, or whose address is not staged, has nobody to retry to.
      if (t === undefined) {
        round.giveUp(r, "target");
        continue;
      }
      const draft = { subject: r.subject, lines: r.lines };
      const s = await sendSlackWebhook(t, draft, r.message, sl.deps);
      round.record(s, { route: "slack", draft, finished: r.finished, first_at: r.first_at, tries: r.tries });
      slackStatements.push(s);
    }
    if (slackStatements.length > 0) o.log.info("push.slack", { ...deliveryTally(slackStatements).webhook });
  }
  // 5: one signed webhook per run to each json channel, a fresh body each run, so nothing is queued for retry: the
  // next run's webhook is the retry. A signed channel that cannot be signed for or reached is stated `unstaged`.
  const webhookStatements: DeliveryStatement[] = [];
  if (o.webhook != null) {
    const w = o.webhook;
    if (w.targets.length > 0) {
      const given = w.deps();
      const webhookDeps = { ...given, deadline: given.deadline ?? given.now() + WEBHOOK_BUDGET_MS };
      const sentTo: (DeliveryStatement | undefined)[] = new Array(w.targets.length);
      let next = 0;
      const worker = async (): Promise<void> => {
        while (next < w.targets.length) {
          const i = next++;
          const t = w.targets[i] as WebhookTarget;
          const id = (w.newId ?? newDeliveryId)();
          [sentTo[i]] = await sendWebhooks([t], w.body(t.target_id, id), "run", { ...webhookDeps, newId: () => id });
        }
      };
      await Promise.all(Array.from({ length: Math.min(WEBHOOK_CONCURRENCY, w.targets.length) }, worker));
      // Recorded in target order, whichever answered first.
      for (const s of sentTo) {
        if (s === undefined) continue;
        round.record(s, null);
        webhookStatements.push(s);
      }
    }
    for (const id of w.unstaged) {
      const s = unstagedStatement(id, "run");
      round.record(s, null);
      webhookStatements.push(s);
    }
    if (webhookStatements.length > 0) o.log.info("push.webhook", { ...deliveryTally(webhookStatements).webhook });
  }
  statements.push(...webhookStatements);
  for (const r of retries.filter((x) => x.route === "webhook")) round.keep(r);
  if (letter !== null) round.letterSent();
  statements.push(...slackStatements);
  const block = round.block();
  if (block.pending > 0 || block.given_up > 0 || block.withheld > 0) {
    o.log.info("push.delivery", { pending: block.pending, given_up: block.given_up, withheld: block.withheld });
  }
  return { mailed, statements, slack: slackStatements, webhooks: webhookStatements, letter: letter !== null, readback };
}
