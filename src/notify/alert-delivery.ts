import { ALERT_DELIVERY_WORDS } from "./words.js";

export type PagerRead =
  | "confirmed"
  | "pending"
  | "none"
  | "no_email"
  | "protection_unverified"
  | "unconfirmed"
  | "cannot_page"
  | "unread";

interface TopicEmailFacts {
  confirmed: number;
  pending: number;
  authenticated: number;
  state: "read" | "empty" | "unread";
}

export interface EmailCheckFacts {
  readonly pager: TopicEmailFacts;
  readonly notice: TopicEmailFacts;
}

export type AlertDeliveryKind = keyof typeof ALERT_DELIVERY_WORDS.status;

export interface DatedPagerRead {
  readonly pager: PagerRead;
  readonly at: string;
  /** The confirmed subscriptions SNS counted on the Pager topic, when this reading is SNS's own count. */
  readonly active?: number;
}

/** Whether the silence alarm pages the Pager topic, apart from who is subscribed to that topic. */
export interface DatedRouteRead {
  readonly at: string;
  readonly pages: boolean;
  readonly from: "scan" | "change" | "alarms";
}

export interface AlertDeliveryFacts {
  readonly scan: DatedPagerRead | null;
  readonly change?: DatedPagerRead | null;
  readonly current?: DatedPagerRead;
  /** The newest CloudWatch read of the alarm's actions, live or kept from an earlier visit. */
  readonly route?: DatedRouteRead | null;
  /** Defend was chosen at setup and its pager subscription step A17 has not run. */
  readonly defendWaiting: boolean;
  readonly check?: { readonly facts: EmailCheckFacts; readonly at: string; readonly automatic?: boolean } | null;
}

export interface TopicCount {
  readonly confirmed: number;
  readonly pending: number;
}

export interface TopicRead {
  readonly at: string;
  readonly pager: TopicCount | null;
  readonly notice: TopicCount | null;
}

export interface AlertDelivery {
  readonly kind: AlertDeliveryKind;
  /** What the subscriptions say alone: a silence alarm that cannot page is the `kind`, and hides who is subscribed. */
  readonly subscribed: AlertDeliveryKind;
  readonly status: string;
  readonly sentence: string;
  readonly todo: string;
  readonly scan: DatedPagerRead | null;
  readonly change: DatedPagerRead | null;
  readonly current?: DatedPagerRead;
  /** The newest reading of the alarm's route; a failure here stands until a newer one reads the alarm pages. */
  readonly route?: DatedRouteRead | null;
  readonly topics?: TopicRead;
  readonly nextScan?: string;
  readonly check: { readonly at: string; readonly pager: string; readonly notice: string } | null;
}

export { ALERT_DELIVERY_WORDS, CONFIRM_COMMAND, PAGER_TEST_RUNBOOK } from "./words.js";

// An unread result never overrules known trouble, or lends confidence to another read.
const WORST_FIRST: readonly PagerRead[] = [
  "cannot_page",
  "none",
  "no_email",
  "unconfirmed",
  "pending",
  "unread",
  "protection_unverified",
  "confirmed",
];

export function worstPagerRead(reads: readonly PagerRead[]): PagerRead {
  return WORST_FIRST.find((read) => reads.includes(read)) ?? "unread";
}

function emailRead(topic: TopicEmailFacts): PagerRead {
  if (topic.state === "unread") return "unread";
  if (topic.state === "empty") return "no_email";
  if (topic.confirmed === 0 && topic.pending > 0) return "pending";
  return "protection_unverified";
}

export function pagerKind(pager: PagerRead, defendWaiting = false): AlertDeliveryKind {
  if (pager === "confirmed") return "test_needed";
  return defendWaiting && pager === "none" ? "awaiting_defend" : pager;
}

// A scan or a change check reads the subscriptions of whatever topic the alarm names, not the Pager topic itself, so
// it can say the route fails and never that it pages: only a live alarm read of the Pager ARN clears a failure.
function routeOf(read: DatedPagerRead | null | undefined, from: DatedRouteRead["from"]): DatedRouteRead | null {
  return read?.pager === "cannot_page" ? { at: read.at, pages: false, from } : null;
}

/** The newest alarm-route reading; at the same time, the failure. */
export function newestRoute(reads: readonly (DatedRouteRead | null | undefined)[]): DatedRouteRead | null {
  return (
    reads
      .filter((r): r is DatedRouteRead => r != null && Number.isFinite(Date.parse(r.at)))
      .sort((a, b) => Date.parse(b.at) - Date.parse(a.at) || Number(a.pages) - Number(b.pages))[0] ?? null
  );
}

export function alertDelivery(f: AlertDeliveryFacts): AlertDelivery {
  const W = ALERT_DELIVERY_WORDS;
  // The alarm's route and the topic's subscriptions are read apart and dated apart: neither reading hides the other.
  const route = newestRoute([
    f.route,
    routeOf(f.current, "alarms"),
    routeOf(f.scan, "scan"),
    routeOf(f.change, "change"),
  ]);
  const subscription = (read: DatedPagerRead): DatedPagerRead =>
    read.pager === "cannot_page" ? { ...read, pager: "unread" } : read;
  // Home checks email before the first board exists. Its confirmation corroborates the SNS count even
  // when it finished later. Keep the protection caveat in the evidence and in explicit checks.
  const corroborated =
    f.scan === null &&
    f.check?.automatic === true &&
    f.current?.pager === "confirmed" &&
    (f.current.active ?? 0) > 0 &&
    f.check.facts.pager.state === "read" &&
    f.check.facts.pager.confirmed > 0 &&
    f.check.facts.pager.pending === 0;
  const reads = [
    f.scan == null ? null : subscription(f.scan),
    f.change == null ? null : subscription(f.change),
    f.check == null || corroborated ? null : { at: f.check.at, pager: emailRead(f.check.facts.pager) },
  ];
  const current = f.current === undefined ? undefined : subscription(f.current);
  // A reading that could not be read, older or newer, never overrules a known current one.
  const known = current !== undefined && current.pager !== "unread";
  const comparable = reads.flatMap((read) =>
    read != null &&
    (current === undefined || current.pager === "unread" || Date.parse(read.at) > Date.parse(current.at)) &&
    !(known && read.pager === "unread")
      ? [read.pager]
      : [],
  );
  const subscribed = pagerKind(
    worstPagerRead(current === undefined ? comparable : [current.pager, ...comparable]),
    f.defendWaiting,
  );
  const kind = route?.pages === false ? "cannot_page" : subscribed;
  const active = subscribed === "test_needed" && current?.pager === "confirmed" ? current.active : undefined;
  const words = active === undefined ? W.status[subscribed] : W.confirmed(active);
  const counted = subscribed === "test_needed" && active === undefined ? W.subscribed : words;
  const beside = kind !== subscribed && subscribed !== "unread" ? ` ${W.subscriptions_beside(counted)}` : "";
  return {
    kind,
    subscribed,
    status: kind === subscribed ? words : W.status[kind],
    sentence: `${W.sentence[kind]}${beside}`,
    todo: W.todo[kind],
    scan: f.scan,
    change: f.change ?? null,
    ...(f.current === undefined ? {} : { current: f.current }),
    route,
    check:
      f.check == null
        ? null
        : {
            at: f.check.at,
            pager: W.topic("Pager", f.check.facts.pager),
            notice: W.topic("Notice", f.check.facts.notice),
          },
  };
}

export function emailCheckFacts(answer: {
  readonly items: readonly {
    readonly subject: string;
    readonly reason: string;
    readonly detail?: string;
  }[];
}): EmailCheckFacts {
  const empty = (): TopicEmailFacts => ({ confirmed: 0, pending: 0, authenticated: 0, state: "unread" });
  const topics = { pager: empty(), notice: empty() };
  for (const i of answer.items) {
    const topic =
      i.subject === "wardensec-pager" ? topics.pager : i.subject === "wardensec-notice" ? topics.notice : null;
    if (topic === null) continue;
    if (i.reason === "no_email_subscription") {
      topic.state = "empty";
      continue;
    }
    const count = Number.parseInt(i.detail ?? "0", 10);
    if (!Number.isSafeInteger(count) || count <= 0) continue;
    if (i.reason === "sub_authenticated" || i.reason === "sub_protected") {
      topic.authenticated += count;
      topic.confirmed += count;
      topic.state = "read";
    } else if (i.reason === "sub_protection_unverified" || i.reason === "sub_confirmed") {
      topic.confirmed += count;
      topic.state = "read";
    } else if (i.reason === "sub_pending") {
      topic.pending += count;
      topic.state = "read";
    }
  }
  return topics;
}
