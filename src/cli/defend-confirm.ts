import { createHash } from "node:crypto";
import { DEFEND_CONFIRM_WORDS } from "./words.js";

// `warden defend confirm <token>`. The gate subscribes the first approver's address to two topics,
// the confirm topic (the four words) and the hub's pager (Defend's results and Warden's alarms). A token belongs to one
// topic and its mail is not to be followed, so the command tries the confirm topic, then the pager, then Notice, and says which.
// SNS takes a same-account token on the other topic's ARN and confirms the subscription the token belongs to, so
// the topic is the confirmed subscription's own TopicArn, not the ARN the call was sent to.

export const CONFIRM_TOPIC_NAME = "wardensec-defend-confirm";
export const PAGER_TOPIC_NAME = "wardensec-pager";
export const NOTICE_TOPIC_NAME = "wardensec-notice";
export const GLOBAL_PAGER_TOPIC_NAME = "wardensec-pager-global";
export const REGIONAL_CONFIRM_TOPICS = [CONFIRM_TOPIC_NAME, PAGER_TOPIC_NAME, NOTICE_TOPIC_NAME] as const;
const TOPICS = [...REGIONAL_CONFIRM_TOPICS, GLOBAL_PAGER_TOPIC_NAME] as const;
/** What each topic carries, in the words the command prints. */
const TOPIC_WORDS: Readonly<Record<(typeof TOPICS)[number], string>> = {
  [CONFIRM_TOPIC_NAME]: "the four words of a second reading",
  [PAGER_TOPIC_NAME]: "Defend's results and Warden's alarms",
  [GLOBAL_PAGER_TOPIC_NAME]: "Warden’s global alarms",
  [NOTICE_TOPIC_NAME]: "Warden notices and subscription loss warnings",
};
export const DEFEND_CONFIRM_COMMAND = "warden defend confirm <token>";
export const DEFEND_UNDO_COMMAND = "warden defend undo --print <act12>";

/** The token SNS puts in the confirmation link: hexadecimal, and bounded. */
export const CONFIRM_TOKEN = /^[0-9a-f]{64,2048}$/;
const PARTITION = /^aws(-[a-z]+)*$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const ACCOUNT = /^[0-9]{12}$/;
const SUBSCRIPTION_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

export interface ConfirmPort {
  /** sns:ConfirmSubscription with AuthenticateOnUnsubscribe "true"; the subscription's ARN. */
  confirm(topicArn: string, token: string): Promise<{ readonly subscriptionArn: string }>;
  /** sns:GetSubscriptionAttributes: the topic, the protocol and ConfirmationWasAuthenticated. */
  attributes(subscriptionArn: string): Promise<{
    readonly topicArn: string;
    readonly protocol: string;
    readonly authenticated: boolean;
  }>;
}

export type ConfirmOutcome =
  | {
      readonly ok: true;
      readonly fingerprint: string;
      readonly topic: string;
      readonly topicArn: string;
      readonly subscriptionArn: string;
      readonly lines: readonly string[];
    }
  | { readonly ok: false; readonly usage: boolean; readonly lines: readonly string[] };

export function confirmTopicArn(
  at: { partition: string; region: string; account: string },
  name: (typeof TOPICS)[number] = CONFIRM_TOPIC_NAME,
): string {
  if (!PARTITION.test(at.partition) || !REGION.test(at.region) || !ACCOUNT.test(at.account)) {
    throw new Error("confirmTopicArn: not a partition, region and account");
  }
  return `arn:${at.partition}:sns:${at.region}:${at.account}:${name}`;
}

/** The fingerprint recorded for a confirmed subscription: never the address, only the subscription's ARN hashed. */
export function subscriptionFingerprint(subscriptionArn: string): string {
  return createHash("sha256").update(subscriptionArn, "utf8").digest("hex");
}

const errorCode = (e: unknown): string => {
  const name = (e as { code?: unknown; name?: unknown } | null)?.code ?? (e as { name?: unknown } | null)?.name;
  return typeof name === "string" && /^[A-Za-z0-9.]{1,64}$/.test(name) ? name : "an error";
};

export async function defendConfirm(
  port: ConfirmPort,
  at: { partition: string; region: string; account: string },
  token: string,
  topic?: string,
): Promise<ConfirmOutcome> {
  if (!CONFIRM_TOKEN.test(token)) {
    return {
      ok: false,
      usage: true,
      lines: [
        `${DEFEND_CONFIRM_COMMAND}: the token is the long hexadecimal value after Token= in the confirmation mail's link. Nothing was confirmed.`,
      ],
    };
  }
  let subscriptionArn = "";
  // Each topic's refusal is kept: the pager's may be the real reason (an expired token) behind the confirm topic's.
  const refused: string[] = [];
  const names = topic === undefined ? REGIONAL_CONFIRM_TOPICS : TOPICS.filter((n) => confirmTopicArn(at, n) === topic);
  if (names.length === 0) return { ok: false, usage: true, lines: [DEFEND_CONFIRM_WORDS.otherTopic] };
  for (const n of names) {
    try {
      subscriptionArn = (await port.confirm(confirmTopicArn(at, n), token)).subscriptionArn;
      refused.length = 0;
      break;
    } catch (e) {
      refused.push(`${n}: ${errorCode(e)}`);
    }
  }
  if (refused.length > 0) {
    return {
      ok: false,
      usage: false,
      lines: [DEFEND_CONFIRM_WORDS.refused(refused)],
    };
  }
  const name = (topic === undefined ? REGIONAL_CONFIRM_TOPICS : names).find((n) => {
    const topic = confirmTopicArn(at, n);
    return subscriptionArn.startsWith(`${topic}:`) && SUBSCRIPTION_ID.test(subscriptionArn.slice(topic.length + 1));
  });
  if (name === undefined) {
    return { ok: false, usage: false, lines: [DEFEND_CONFIRM_WORDS.otherTopic] };
  }
  const topicArn = confirmTopicArn(at, name);
  let attrs: Awaited<ReturnType<ConfirmPort["attributes"]>>;
  try {
    attrs = await port.attributes(subscriptionArn);
  } catch (e) {
    return {
      ok: false,
      usage: false,
      lines: [
        `The subscription was confirmed, but reading it back failed (${errorCode(e)}), so nothing says it was authenticated. Run the command again with the same token; nothing was recorded.`,
      ],
    };
  }
  if (attrs.topicArn !== topicArn || attrs.protocol !== "email" || !attrs.authenticated) {
    return { ok: false, usage: false, lines: [DEFEND_CONFIRM_WORDS.unverified(name)] };
  }
  const fingerprint = subscriptionFingerprint(subscriptionArn);
  return {
    ok: true,
    fingerprint,
    topic: name,
    topicArn,
    subscriptionArn,
    lines: [
      DEFEND_CONFIRM_WORDS.confirmed(name, TOPIC_WORDS[name]),
      `Subscription fingerprint sha256:${fingerprint}, recorded.`,
    ],
  };
}
