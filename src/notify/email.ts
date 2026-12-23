import { MAIL_LINE_MAX_CHARS, wrapWords } from "../witness/courier/mail.js";
import { type DeliveryResult, type Destination, isRunNotification, type Notification } from "./destination.js";
import { EMAIL_WORDS } from "./words.js";

// The e-mail destination, through the hub's own SNS pager topic rather than SES. SES direct is refused as a default: it
// needs a verified identity, DKIM and a sending domain the customer owns — real work for a worse default.

export type PagerPublish = (input: {
  topicArn: string;
  subject: string;
  message: string;
}) => Promise<{ MessageId?: string } | undefined>;

export interface EmailDestinationOptions {
  // The hub stack's PagerTopicArn output. Absent = not configured.
  topicArn?: string;
  // A principal that may publish to it. Absent = not configured, which is the deployed shape.
  publish?: PagerPublish;
}

// SNS requires a Subject of ASCII printable characters, with no line breaks, and LESS THAN 100 characters long — so the
// bound is 99, not 100. A subject it refuses is a notification nobody gets, reported as a transport error hours later.
export const SUBJECT_MAX_CHARS = 99;

// The cut mark is three full stops, not U+2026.
const ELLIPSIS = "...";

// An alarm or an ember touch has no run state to name.
export function emailSubject(n: Notification): string {
  const raw = isRunNotification(n) ? `Warden ${n.state}: ${n.summary}` : `Warden: ${n.summary}`;
  const ascii = raw
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return ascii.length <= SUBJECT_MAX_CHARS
    ? ascii
    : `${ascii.slice(0, SUBJECT_MAX_CHARS - ELLIPSIS.length).trimEnd()}${ELLIPSIS}`;
}

// The body is the summary, the counts and the links — the same three things the interface carries, and nothing
// assembled from anywhere else.
export function emailBody(n: Notification): string {
  // The fixed-word lines (the license line) sit under the summary, before anything else the mail says.
  const wrap = (line: string): string[] => (line === "" ? [""] : wrapWords(line, MAIL_LINE_MAX_CHARS));
  const lines = [...wrap(n.summary), ...(n.lines ?? []).flatMap(wrap)];
  // An alarm or an ember touch may have no run (v2 kinds); a run's notification always has one.
  if (isRunNotification(n)) {
    const counts = n.counts;
    lines.push("", ...wrap(`run ${n.run_id} · ${n.state}`), ...wrap(EMAIL_WORDS.counts(counts)));
  }
  if (n.links.length > 0) {
    lines.push("");
    for (const l of n.links) {
      const joined = `${l.label}: ${l.url}`;
      if (joined.length <= MAIL_LINE_MAX_CHARS) lines.push(joined);
      else lines.push(`${l.label}:`, l.url);
    }
  }
  const detailLines = EMAIL_WORDS.findingDetails.split(/(?<=\.)\s+/).flatMap((sentence) => wrap(sentence));
  lines.push("", ...detailLines);
  return lines.join("\n");
}

export function emailDestination(options: EmailDestinationOptions): Destination {
  const topicArn = options.topicArn;
  const publish = options.publish;
  const configured = topicArn !== undefined && topicArn !== "" && publish !== undefined;
  return {
    id: "email",
    configured,
    async deliver(n: Notification): Promise<DeliveryResult> {
      if (topicArn === undefined || topicArn === "" || publish === undefined) {
        return {
          status: "skipped",
          id: "email",
          reason: "no pager topic, or no principal that may publish to it",
        };
      }
      await publish({ topicArn, subject: emailSubject(n), message: emailBody(n) });
      return { status: "delivered", id: "email", detail: `published to ${topicArn.split(":").pop() ?? topicArn}` };
    },
  };
}
