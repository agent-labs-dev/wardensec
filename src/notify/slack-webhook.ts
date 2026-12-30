// Slack by incoming-webhook URL only ("Slack").

import { createHash } from "node:crypto";
import type { Channel } from "../authority/kernel/kinds/witness-channels.js";
import type { MailDraft } from "../witness/courier/mail.js";
import type { DeliveryReason, DeliveryStatement, MessageKind } from "../witness/courier/run.js";
import {
  checkWebhookUrl,
  newDeliveryId,
  proxyRefusalStatus,
  WEBHOOK_RETRY_DELAYS_MS,
  WEBHOOK_TIMEOUT_MS,
  type WebhookNetwork,
  webhookRoute,
  within,
} from "../witness/courier/webhook.js";
import type { DeliverOptions } from "./deliver.js";
import { gateMail } from "./deliver.js";
import { WITHHELD_WORDS } from "./words.js";

export const SLACK_WEBHOOK_HOST = "hooks.slack.com";
const SLACK_PATH = /^\/services\/T[A-Z0-9]{6,15}\/B[A-Z0-9]{6,15}\/[A-Za-z0-9]{20,40}$/;
/** Workflow Builder's addresses, on the same host: they start a workflow and take none of Warden's notices. */
const SLACK_WORKFLOW_PATH = /^\/(?:workflows|triggers)\//;
/** Slack refuses a text past 40,000 characters; ours is a short notice, so a far lower cap keeps it one. */
export const SLACK_TEXT_MAX_CHARS = 3_000;

export type SlackUrlCheck = { readonly ok: true; readonly url: URL } | { readonly ok: false; readonly why: string };

/** A Slack incoming-webhook URL, exactly: the courier's URL rule, then the host and the path shape. */
export function checkSlackWebhookUrl(raw: string): SlackUrlCheck {
  const base = checkWebhookUrl(raw);
  if (!base.ok) return base;
  const url = base.url;
  if (url.hostname !== SLACK_WEBHOOK_HOST) return { ok: false, why: "host" };
  if (SLACK_WORKFLOW_PATH.test(url.pathname)) return { ok: false, why: "workflow" };
  if (url.port !== "") return { ok: false, why: "port" };
  if (url.search !== "" || url.hash !== "" || raw.includes("?") || raw.includes("#")) {
    return { ok: false, why: "query" };
  }
  if (!SLACK_PATH.test(url.pathname) || raw !== `https://${SLACK_WEBHOOK_HOST}${url.pathname}`) {
    return { ok: false, why: "path" };
  }
  return { ok: true, url };
}

/** The fingerprint a `witness.channels` entry records for a Slack channel: sha256 of the URL's exact bytes. */
export function slackWebhookFingerprint(url: string): string {
  return createHash("sha256").update(url, "utf8").digest("hex");
}

export interface SlackWebhookTarget {
  /** The signed channel's id, for the delivery statement. Never the URL. */
  readonly channel_id: string;
  readonly url: string;
}

/**
 * The Slack targets this send may use: each staged URL that passes the URL rule and whose fingerprint is a `chat`
 * webhook channel of role report or alarm in the effective signed set.
 */
export function slackTargets(channels: readonly Channel[] | null, staged: readonly string[]): SlackWebhookTarget[] {
  if (channels === null) return [];
  const out: SlackWebhookTarget[] = [];
  for (const url of [...new Set(staged)]) {
    if (!checkSlackWebhookUrl(url).ok) continue;
    const fp = slackWebhookFingerprint(url);
    const ch = channels.find((c) => c.kind === "webhook" && c.format === "chat" && c.role !== "notice" && c.fp === fp);
    if (ch !== undefined) out.push({ channel_id: ch.channel_id, url });
  }
  return out.sort((a, b) => (a.channel_id < b.channel_id ? -1 : a.channel_id > b.channel_id ? 1 : 0));
}

/**
 * the signed Slack channels this send cannot reach because no staged URL proves their fingerprint: each `chat` webhook
 * channel of role report or alarm without a target, and whether it would have received the letter.
 */
export function unstagedSlackChannels(
  channels: readonly Channel[] | null,
  targets: readonly SlackWebhookTarget[],
): { readonly channel_id: string; readonly letter: boolean }[] {
  if (channels === null) return [];
  return channels
    .filter((c) => c.kind === "webhook" && c.format === "chat" && c.role !== "notice")
    .filter((c) => !targets.some((t) => t.channel_id === c.channel_id))
    .map((c) => ({
      channel_id: c.channel_id,
      letter: c.role === "report" && (c.events === null || c.events.includes("letter")),
    }))
    .sort((a, b) => (a.channel_id < b.channel_id ? -1 : a.channel_id > b.channel_id ? 1 : 0));
}

/** the statement for a delivery owed to a signed channel whose address is not staged. Nothing was sent. */
export function unstagedStatement(channel_id: string, message: MessageKind): DeliveryStatement {
  return {
    v: 1,
    delivery_id: newDeliveryId(),
    channel_kind: "webhook",
    outcome: "failed",
    message,
    attempts: 0,
    withheld: false,
    reason: "unstaged",
    target_id: channel_id,
  };
}

/**
 * the one target a Send test may reach: the named channel, when it is an effective Slack channel, its address is the
 * value of an applied `notify_address` stage, and that value is among the URLs staged for the push step.
 */
export function sendTestTargets(
  channels: readonly Channel[] | null,
  stagedFingerprints: readonly string[],
  staged: readonly string[],
  channel_id: string,
): SlackWebhookTarget[] {
  return slackTargets(channels, staged).filter(
    (t) => t.channel_id === channel_id && stagedFingerprints.includes(slackWebhookFingerprint(t.url)),
  );
}

// Slack reads `<`, `>` and `&` as markup: `<!channel>` pages a room, `<url|label>` is a link. Our text is code words,
// and is escaped anyway.
const escapeSlack = (s: string): string => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** A notice as one Slack text: the subject on the first line, then the body, the same words as the mail. */
export function slackText(d: MailDraft): string {
  const text = [d.subject, ...d.lines].join("\n");
  return escapeSlack(text.length <= SLACK_TEXT_MAX_CHARS ? text : `${text.slice(0, SLACK_TEXT_MAX_CHARS - 3)}...`);
}

/** The JSON Slack's incoming webhook takes: the text, with link and media previews off. */
export function slackBody(d: MailDraft): string {
  return JSON.stringify({ text: slackText(d), unfurl_links: false, unfurl_media: false });
}

/** The fixed text sent in place of a refused one: it names the kind and the first bare code. */
export function slackWithheldDraft(kind: MessageKind, code: string): MailDraft {
  const bare = /^(?:G[0-9]{1,2}:)?[A-Z][A-Z0-9_]{1,47}$/.test(code) ? code : "UNKNOWN";
  return {
    subject: WITHHELD_WORDS.slackSubject(kind),
    lines: [WITHHELD_WORDS.slackBody(kind, bare), WITHHELD_WORDS.slackRead],
  };
}

export interface SlackSendDeps extends WebhookNetwork {
  readonly gate: Omit<DeliverOptions, "allowed_links">;
  readonly sleep: (ms: number) => Promise<void>;
  readonly release: string;
  readonly timeoutMs?: number;
  readonly singleAttempt?: true;
  /** Adds the account, the console's host and the install id (mail.ts chatFrame) before the gate reads the text. */
  readonly frame?: (d: MailDraft) => MailDraft;
  /** The fixed text sent in place of a refused one; slackWithheldDraft for the message's kind when absent. */
  readonly withheldDraft?: (code: string) => MailDraft;
  readonly newId?: () => string;
  /**
   * The instant (epoch ms, by `now`) past which no attempt starts and no retry waits: Slack is optional and never holds
   * the run's post step. Absent, there is no deadline.
   */
  readonly deadline?: number;
  readonly now?: () => number;
}

// The whole Slack round's share of persist_post's wall, after the notice mail has gone: every notice to every target,
// retries included, fits in it, so a slow or unreachable Slack can never delay or breach the primary path.
export const SLACK_NOTICE_BUDGET_MS = 8_000;
// Targets posted to at once.
export const SLACK_CONCURRENCY = 4;

/** Gates, then posts one notice to one Slack target. Never throws: every outcome is a statement. */
export async function sendSlackWebhook(
  target: SlackWebhookTarget,
  draft: MailDraft,
  kind: MessageKind,
  deps: SlackSendDeps,
): Promise<DeliveryStatement> {
  const delivery_id = (deps.newId ?? newDeliveryId)();
  const base = {
    v: 1 as const,
    delivery_id,
    channel_kind: "webhook" as const,
    message: kind,
    target_id: target.channel_id,
  };
  const refused = (reason: DeliveryReason, withheld = false): DeliveryStatement => ({
    ...base,
    outcome: "refused",
    attempts: 0,
    withheld,
    reason,
  });
  const frame = deps.frame ?? ((d: MailDraft) => d);
  let body = frame(draft);
  let withheld = false;
  const verdict = gateMail(body, kind, deps.gate);
  if (!verdict.ok) {
    withheld = true;
    const code = (verdict.codes[0] ?? "").split(" ", 1)[0] ?? "";
    body = frame(deps.withheldDraft?.(code) ?? slackWithheldDraft(kind, code));
    if (!gateMail(body, kind, deps.gate).ok) return refused("withheld", true);
  }
  const checked = checkSlackWebhookUrl(target.url);
  if (!checked.ok) return refused("url", withheld);
  const clock = deps.now ?? Date.now;
  // A lookup that never answers ends at the deadline, like a post that never answers.
  const left = deps.deadline === undefined ? null : deps.deadline - clock();
  const route = await within(webhookRoute(checked.url, deps), left, deps.signal).catch(
    () => ({ ok: false, reason: "resolve" }) as const,
  );
  if (!route.ok) {
    const { reason } = route;
    return reason === "address" || reason === "url"
      ? refused(reason, withheld)
      : { ...base, outcome: "failed", attempts: 0, withheld, reason };
  }
  const payload = slackBody(body);
  let last: DeliveryStatement = { ...base, outcome: "failed", attempts: 0, withheld, reason: "network" };
  const timeout = deps.timeoutMs ?? WEBHOOK_TIMEOUT_MS;
  const delays = deps.singleAttempt === true ? [0] : WEBHOOK_RETRY_DELAYS_MS;
  for (const [index, delay] of delays.entries()) {
    // Past the deadline, or a wait that would cross it: stop with what the last attempt said (skipped when none ran).
    const passed = (wait: number) =>
      deps.signal?.aborted === true || (deps.deadline !== undefined && clock() + wait >= deps.deadline);
    if (passed(delay)) return index === 0 ? { ...base, outcome: "skipped", attempts: 0, withheld } : last;
    if (delay > 0) {
      await within(deps.sleep(delay), null, deps.signal).catch(() => undefined);
      if (passed(0)) return last;
    }
    const attempts = index + 1;
    let status: number;
    try {
      const post = deps.transport({
        url: checked.url,
        hostname: SLACK_WEBHOOK_HOST,
        ...route.pin,
        headers: { "content-type": "application/json", "user-agent": `wardensec/${deps.release}` },
        body: payload,
        timeoutMs: deps.deadline === undefined ? timeout : Math.max(1, Math.min(timeout, deps.deadline - clock())),
        ...(deps.signal === undefined ? {} : { signal: deps.signal }),
      });
      ({ status } = await within(post, null, deps.signal));
    } catch (error) {
      if (proxyRefusalStatus(error) !== undefined)
        return { ...base, outcome: "refused", attempts, withheld, reason: "proxy_refused" };
      last = { ...base, outcome: "failed", attempts, withheld, reason: "network" };
      continue;
    }
    if (status >= 200 && status < 300) {
      return withheld
        ? { ...base, outcome: "refused", attempts, withheld: true, reason: "withheld" }
        : { ...base, outcome: "delivered", attempts, withheld: false };
    }
    if (status >= 300 && status < 400) return { ...base, outcome: "failed", attempts, withheld, reason: "redirect" };
    last = { ...base, outcome: "failed", attempts, withheld, reason: "status" };
    if (status < 500) return last;
  }
  return last;
}

/** Every notice to every target, at most SLACK_CONCURRENCY at once; statements in draft-then-target order. */
export async function sendSlackNotices(
  targets: readonly SlackWebhookTarget[],
  drafts: readonly MailDraft[],
  deps: SlackSendDeps,
): Promise<DeliveryStatement[]> {
  const jobs = drafts.flatMap((d) => targets.map((t) => [t, d] as const));
  const out: DeliveryStatement[] = new Array(jobs.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < jobs.length) {
      const i = next++;
      const [t, d] = jobs[i] as (typeof jobs)[number];
      out[i] = await sendSlackWebhook(t, d, "notice", deps);
    }
  };
  await Promise.all(Array.from({ length: Math.min(SLACK_CONCURRENCY, jobs.length) }, worker));
  return out;
}
