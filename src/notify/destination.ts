import { z } from "zod";
import { LedgerCounts } from "../model/ledger.js";
import { RunState } from "../model/manifest.js";
import { IsoDateTime, RunId, Sev } from "../model/primitives.js";
import { RunProfile } from "../model/profile.js";
import { LABEL_DOMAINS } from "../obs/labels.js";
import type { HealthVerdict } from "../obs/telemetry.js";
import { SelfCodeSchema } from "../rules/selfcodes/index.js";
import {
  MAIL_LINE_MAX_CHARS,
  MAIL_LINES_MAX,
  MAIL_SUBJECT_MAX_CHARS,
  type MailDraft,
} from "../witness/courier/mail.js";
import {
  DELIVERY_ATTEMPT_REASONS,
  DELIVERY_CHANNEL_KINDS,
  DELIVERY_OUTCOMES,
  MESSAGE_KINDS,
} from "../witness/courier/run.js";
import { SEND_TEST_WORDS } from "./words.js";

// The destination interface. The rule this file exists to make structural: a notification carries a summary and a link,
// never a finding's evidence.

export const DESTINATION_IDS = ["slack", "email", "console"] as const;
export const DestinationId = z.enum(DESTINATION_IDS);
export type DestinationId = z.infer<typeof DestinationId>;

// The destinations an operator configures. `console` is not one: it
// sends nothing, it is always present, and it is why "no destination configured" is never a state.
export const PUSH_DESTINATION_IDS = ["slack", "email"] as const;
export const PushDestinationId = z.enum(PUSH_DESTINATION_IDS);
export type PushDestinationId = z.infer<typeof PushDestinationId>;

/**
 * The push destination a signed channel is: an e-mail channel is `email`, a `chat` webhook is `slack` (Slack's incoming
 * webhook takes the chat body); a `json` webhook is a report receiver, not a destination here.
 */
export function destinationOfChannel(c: {
  readonly kind: "email" | "webhook";
  readonly format: "chat" | "json" | null;
}): PushDestinationId | null {
  if (c.kind === "email") return "email";
  return c.format === "chat" ? "slack" : null;
}

// ---- Send test (and 6) ----

// What Send test sends: fixed words, the same for every install and every press. The request that asks for it names a
// channel and nothing else, so a stolen console session can make one effective channel receive these two lines, and
// cannot choose a word of them or a place to send them.
export const SEND_TEST_DRAFT: MailDraft = Object.freeze({
  subject: SEND_TEST_WORDS.subject,
  lines: SEND_TEST_WORDS.lines,
});
/** The closed kind a Send test is delivered and stated as: a notice, which a person reads and nobody answers. */
export const SEND_TEST_KIND = "notice" as const satisfies (typeof MESSAGE_KINDS)[number];

// One line.
export const SUMMARY_MAX_CHARS = 280;
export const LABEL_MAX_CHARS = 40;
export const MAX_LINKS = 4;

export const NotificationLink = z.strictObject({
  label: z.string().min(1).max(LABEL_MAX_CHARS),
  url: z.url({ protocol: /^https$/ }),
});
export type NotificationLink = z.infer<typeof NotificationLink>;

// v2: `digest` is the per-run message, `heartbeat` the daily letter, `self` a Witness alarm, its reminder and its
// clearing, and an authority notice; `ember` an ember touch.
export const NotificationKind = z.enum(["digest", "heartbeat", "self", "ember"]);
export type NotificationKind = z.infer<typeof NotificationKind>;

// The kinds that are about a run, and so must name it, say how it ended and count what it found.
const RUN_KINDS: ReadonlySet<NotificationKind> = new Set(["digest", "heartbeat"]);

// Fixed words, never somebody else's text: printable ASCII without the two characters JSON must escape. No control
// character either, so a line cannot end early and forge the next one ("Signature:", "Open:").
const FIXED_TEXT = /^[\x20\x21\x23-\x5b\x5d-\x7e]+$/;
export const LINES_MAX = 16;
export const LINE_MAX_CHARS = 80;
export const NotificationLine = z.string().min(1).max(LINE_MAX_CHARS).regex(FIXED_TEXT, "expected fixed words");

// Strict, so a field nobody declared is a parse failure rather than a payload.
export const Notification = z
  .strictObject({
    kind: NotificationKind,
    // Required of a run's kinds (`digest`, `heartbeat`) by the refinement below; an alarm or an ember touch may have
    // no run to name.
    run_id: RunId.optional(),
    state: RunState.optional(),
    // One line, already swept by its producer; swept again here because this is the last place it can be.
    summary: z.string().min(1).max(SUMMARY_MAX_CHARS),
    // Numbers only.
    counts: LedgerCounts.optional(),
    // The doorbell, not the door: reading what is behind one of these needs the analyst role or a console sign-in.
    links: z.array(NotificationLink).max(MAX_LINKS),
    // Lines from the fixed-word builders (letter, alarm, notice), never from a record's free text.
    lines: z.array(NotificationLine).max(LINES_MAX).optional(),
  })
  .superRefine((n, ctx) => {
    if (!RUN_KINDS.has(n.kind)) return;
    for (const key of ["run_id", "state", "counts"] as const) {
      if (n[key] === undefined) ctx.addIssue({ code: "custom", path: [key], message: `required for ${n.kind}` });
    }
  });
export type Notification = z.infer<typeof Notification>;

// A notification about a run: the refinement's guarantee for `digest` and `heartbeat`, as a type.
export type RunNotification = Notification & { run_id: RunId; state: RunState; counts: LedgerCounts };
export function isRunNotification(n: Notification): n is RunNotification {
  return n.run_id !== undefined && n.state !== undefined && n.counts !== undefined;
}

// The exact bytes a destination would be handed, and the exact bytes the gate reads. One function, so the two can
// never be different strings.
export function notificationBytes(n: Notification): string {
  return JSON.stringify(n);
}

export type DeliveryResult =
  | { status: "delivered"; id: DestinationId; detail: string }
  // Nothing was sent and nothing was wrong: this destination is not configured, or it is the console, which is durable
  // already. A skip is never a failure and never pages anybody.
  | { status: "skipped"; id: DestinationId; reason: string }
  | { status: "failed"; id: DestinationId; reason: string };

// What `deliver()` adds: the gate's verdict, which no destination can return because no destination is reached.
export type DeliveryOutcome = DeliveryResult | { status: "refused"; id: DestinationId; codes: readonly string[] };

export interface Destination {
  readonly id: DestinationId;
  // False when the operator has not configured this destination. `deliver()` skips it without building a payload.
  readonly configured: boolean;
  deliver(n: Notification): Promise<DeliveryResult>;
}

// ---- The courier's channels and its webhook body ----

// The kinds of channel the courier delivers to. The console is not one: it sends nothing and is always there.
export const CHANNEL_KINDS = DELIVERY_CHANNEL_KINDS;
export const ChannelKind = z.enum(CHANNEL_KINDS);
export type ChannelKind = z.infer<typeof ChannelKind>;

// `chat` sends `{text}` only, which every chat tool's incoming webhook shows; `json` sends the whole body.
export const WEBHOOK_FORMATS = ["chat", "json"] as const;
export const WebhookFormat = z.enum(WEBHOOK_FORMATS);
export type WebhookFormat = z.infer<typeof WebhookFormat>;

// Every field below is bounded so the largest body the schema admits, at the worst bytes per character, still fits the
// gate's 4,096 bytes (deliver.ts NOTIFICATION_MAX_BYTES; deliver.test.ts builds that body).
export const WEBHOOK_TEXT_MAX_CHARS = 440;
export const WEBHOOK_URL_MAX_CHARS = 160;
export const WEBHOOK_MAX_LINKS = 3;
export const WEBHOOK_SUBJECT_MAX_CHARS = 120;
export const WEBHOOK_OPEN_ALARMS_MAX = 999;
export const WEBHOOK_TIME_MAX_CHARS = 30;
// Nine digits at most per count.
export const WEBHOOK_COUNT_MAX = 999_999_999;

function countsWithin(c: LedgerCounts): boolean {
  const values = [
    ...Object.values(c).filter((v): v is number => typeof v === "number"),
    ...Object.values(c.by_severity),
  ];
  return values.every((v) => v <= WEBHOOK_COUNT_MAX);
}

// Free text a person may have written (a summary carrying an estate's names): any character but a control character or
// a lone surrogate, so nothing in it is escaped to six bytes and nothing in it starts a new line.
const PLAIN_TEXT = /^[^\p{Cc}\p{Cs}]+$/u;
// The product's own ids. Never a run of twelve digits or thirty-two hex characters, which the gate reads as an account
// number or a keyed hash: an id the gate refuses would withhold every message that carries it.
const COURIER_ID = /^(?![\s\S]*[0-9]{12})(?![\s\S]*[0-9a-fA-F]{32})[A-Za-z0-9_-]{1,40}$/;
// Seal words (the authority kernel's `seal()`): lowercase words, four for the install mark, six for a chain seal.
const words = (n: number) => new RegExp(`^[a-z]{1,12}(?: [a-z]{1,12}){${n - 1}}$`);

const FixedText = (max: number) => z.string().min(1).max(max).regex(FIXED_TEXT, "expected fixed words");

export const WebhookLink = z.strictObject({
  label: FixedText(LABEL_MAX_CHARS),
  url: z
    .url({ protocol: /^https$/ })
    .max(WEBHOOK_URL_MAX_CHARS)
    .regex(/^[\x21-\x7e]+$/, "expected an ASCII URL"),
});
export type WebhookLink = z.infer<typeof WebhookLink>;

export const WEBHOOK_TYPES = ["wardensec.run", "wardensec.alarm", "wardensec.ember", "wardensec.letter"] as const;
export const WebhookType = z.enum(WEBHOOK_TYPES);
export type WebhookType = z.infer<typeof WebhookType>;

// Reserved here, written by the courier only: the INTEGRITY verdict and what drives it, as two closed ids.
export const WebhookHealth = z.strictObject({
  verdict: z.enum(LABEL_DOMAINS.verdict),
  driver: z.enum(LABEL_DOMAINS.driver),
});
export type WebhookHealth = z.infer<typeof WebhookHealth>;

export const LICENSE_STATES = ["valid", "expiring", "expired", "unlicensed", "invalid"] as const;

export const RunWebhookV2 = z.strictObject({
  text: z.string().min(1).max(WEBHOOK_TEXT_MAX_CHARS).regex(PLAIN_TEXT, "expected one line of text"),
  wardensec: z
    .strictObject({
      v: z.literal(2),
      type: WebhookType,
      delivery_id: z.string().regex(COURIER_ID, "expected a notifier id"),
      target_id: z.string().regex(COURIER_ID, "expected a notifier id"),
      install: z.strictObject({ mark: z.string().regex(words(4), "expected four check words") }),
      run: z
        .strictObject({
          run_id: RunId,
          profile: RunProfile,
          state: RunState,
          // Capped: the timestamp format admits any number of fractional digits.
          finished: IsoDateTime.max(WEBHOOK_TIME_MAX_CHARS),
          seal: z.string().regex(words(6), "expected six check words"),
        })
        .optional(),
      counts: LedgerCounts.refine(countsWithin, `every count at most ${WEBHOOK_COUNT_MAX}`).optional(),
      summary: z.string().min(1).max(SUMMARY_MAX_CHARS).regex(PLAIN_TEXT, "expected one line of text").optional(),
      alarm: z
        .strictObject({
          code: SelfCodeSchema,
          band: Sev,
          event: z.enum(["opened", "repeated", "cleared"]),
          subject: FixedText(WEBHOOK_SUBJECT_MAX_CHARS),
        })
        .optional(),
      license: z.enum(LICENSE_STATES),
      open_alarms: z.number().int().min(0).max(WEBHOOK_OPEN_ALARMS_MAX),
      links: z.array(WebhookLink).max(WEBHOOK_MAX_LINKS),
      health: WebhookHealth.optional(),
    })
    .superRefine((wd, ctx) => {
      // A run message names its run and only a run message does; likewise an alarm. A body that carries both, or
      // neither, is a message whose reader cannot tell what it is about.
      if ((wd.type === "wardensec.run") !== (wd.run !== undefined)) {
        ctx.addIssue({ code: "custom", path: ["run"], message: "a run exactly when type is wardensec.run" });
      }
      if ((wd.type === "wardensec.alarm") !== (wd.alarm !== undefined)) {
        ctx.addIssue({ code: "custom", path: ["alarm"], message: "an alarm exactly when type is wardensec.alarm" });
      }
    }),
});
export type RunWebhookV2 = z.infer<typeof RunWebhookV2>;

// One case alert, for a signed webhook that receives alarms. A sibling of wardensec.alarm, which names a self-check.
// `delivery_id` is new on every try, so a receiver matches repeats on `notice_id` and `since` together.
const CaseWebhook = z.strictObject({
  text: z.string().min(1).max(WEBHOOK_TEXT_MAX_CHARS).regex(PLAIN_TEXT, "expected one line of text"),
  wardensec: z.strictObject({
    v: z.literal(2),
    type: z.literal("wardensec.case"),
    delivery_id: z.string().regex(COURIER_ID, "expected a notifier id"),
    target_id: z.string().regex(COURIER_ID, "expected a notifier id"),
    install: z.strictObject({ mark: z.string().regex(words(4), "expected four check words") }),
    case: z.strictObject({
      state: z.enum(["under_attack", "blinded"]),
      ref: z.string().regex(/^k-[0-9a-f]{8}$/),
      path: z.string().regex(/^\/c\/k-[0-9a-f]{8}$/),
      severity: Sev,
      since: IsoDateTime.max(WEBHOOK_TIME_MAX_CHARS),
      detected_at: IsoDateTime.max(WEBHOOK_TIME_MAX_CHARS),
      notice_id: z.string().regex(/^n(?:-[0-9a-f]{8}){4}$/),
    }),
  }),
});

// A test identifies the delivery without reporting a run, an alarm or any estate data.
export const WebhookBody = z.union([
  RunWebhookV2,
  CaseWebhook,
  z.strictObject({
    text: z.literal(SEND_TEST_DRAFT.subject),
    wardensec: z.strictObject({
      v: z.literal(2),
      type: z.literal("wardensec.test"),
      delivery_id: z.string().regex(COURIER_ID),
      target_id: z.string().regex(COURIER_ID),
    }),
  }),
]);
export type WebhookBody = z.infer<typeof WebhookBody>;

// The only way a verdict reaches a webhook body: the integrity verdict, cut to its two ids. A full verdict (which reads
// the findings) is refused, because the Witness, the only sender, vouches for integrity and nothing else.
export function webhookHealth(v: HealthVerdict): WebhookHealth {
  if (v.scope !== "integrity") throw new Error("webhook health carries the integrity verdict only");
  return { verdict: v.verdict, driver: v.driver };
}

// The exact bytes a webhook target is handed.
export function webhookBytes(body: WebhookBody, format: WebhookFormat): string {
  return format === "chat" ? JSON.stringify({ text: body.text }) : JSON.stringify(body);
}

// ---- Mail and delivery statements ----

// One mail as the gate reads it: an ASCII subject SNS accepts, and fixed-word lines of at most 80 characters ("" is a
// blank line).
export const MailLine = z.union([
  z.literal(""),
  z.string().max(MAIL_LINE_MAX_CHARS).regex(FIXED_TEXT, "expected fixed words"),
]);
export const MailMessage = z.strictObject({
  subject: z
    .string()
    .min(1)
    .max(MAIL_SUBJECT_MAX_CHARS)
    .regex(/^[\x20-\x7e]+$/, "expected an ASCII subject"),
  // One line fewer than the cap: the signature line is added after the gate.
  lines: z
    .array(MailLine)
    .min(1)
    .max(MAIL_LINES_MAX - 1),
});
export type MailMessage = z.infer<typeof MailMessage>;

export const MessageKind = z.enum(MESSAGE_KINDS);
export type MessageKind = z.infer<typeof MessageKind>;

// What a delivery leaves behind (observability fit 1.5): `channel_kind` and `outcome` are closed enums, and nothing in
// it is an address, a URL or a body.
export const DeliveryStatement = z.strictObject({
  v: z.literal(1),
  delivery_id: z.string().regex(COURIER_ID, "expected a notifier id"),
  channel_kind: z.enum(DELIVERY_CHANNEL_KINDS),
  outcome: z.enum(DELIVERY_OUTCOMES),
  message: MessageKind,
  attempts: z.number().int().min(0).max(3),
  withheld: z.boolean(),
  reason: z.enum(DELIVERY_ATTEMPT_REASONS).optional(),
  target_id: z.string().regex(COURIER_ID, "expected a notifier id").optional(),
});
export type DeliveryStatement = z.infer<typeof DeliveryStatement>;
