import { gateCodes, gateOutbound } from "../llm/gate.js";
import { RunId } from "../model/primitives.js";
import type { DetectorPackId } from "../redact/redact.js";
import {
  type DeliveryOutcome,
  type Destination,
  MailMessage,
  type MessageKind,
  type Notification,
  Notification as NotificationSchema,
  notificationBytes,
  WebhookBody,
  webhookBytes,
} from "./destination.js";
import { neverPostBytes, neverPostNotification, notifyGateCodes } from "./gate.js";
import { CONFIRM_WORDS_ASK, MAIL_ASKS } from "./patterns.js";
import { WITHHELD_WORDS } from "./words.js";

// The boundary. The gate is the interface's obligation, not one destination's: `deliver` runs it on the exact bytes
// before any destination is handed anything, so a destination added later cannot forget to run it — it never gets the
// chance.

export interface DeliverOptions {
  packs: readonly DetectorPackId[];
  canaries: readonly string[];
  allowed_links: readonly string[];
  // The notification cap. Smaller than the digest's, because a notification is one line and four links.
  max_bytes?: number;
}

export const NOTIFICATION_MAX_BYTES = 4096;

export async function deliver(dest: Destination, n: Notification, options: DeliverOptions): Promise<DeliveryOutcome> {
  // Not configured is not a failure and never pages anybody: console-only is a supported configuration, and an install
  // that pushes nowhere is an install whose runs are read in the console.
  if (!dest.configured) {
    return { status: "skipped", id: dest.id, reason: `${dest.id} is not configured` };
  }
  // Re-parsed here and not only at its producer: `Notification` is strict, so a field nobody declared — an evidence
  // body most of all — is refused at the boundary rather than serialised past it.
  const parsed = NotificationSchema.safeParse(n);
  if (!parsed.success) {
    const detail = parsed.error.issues.slice(0, 4).map((i) => `${i.path.join(".")}: ${i.message}`);
    return { status: "refused", id: dest.id, codes: [`PAYLOAD_INVALID ${detail.join("; ")}`] };
  }
  const value = parsed.data;
  const violations = neverPostNotification(value, options);
  if (violations.length > 0) {
    return { status: "refused", id: dest.id, codes: notifyGateCodes(violations) };
  }
  // on the same bytes: size, the detector sweep, synthetic secrets.
  const outbound = gateOutbound(notificationBytes(value), {
    canaries: options.canaries,
    packs: options.packs,
    max_bytes: options.max_bytes ?? NOTIFICATION_MAX_BYTES,
  });
  if (!outbound.ok) {
    return { status: "refused", id: dest.id, codes: gateCodes(outbound) };
  }
  try {
    return await dest.deliver(value);
  } catch (e) {
    // A destination that threw told nobody, which is what the caller has to record. It is never a run failure: the
    // findings are in the state bucket and the board whatever the transport did.
    return { status: "failed", id: dest.id, reason: e instanceof Error ? e.message : "delivery threw" };
  }
}

// Every destination, in the order given, each gated on its own. One refusing does not stop the others: a notification
// the e-mail topic refused is still one the console has already made durable.
export async function deliverAll(
  destinations: readonly Destination[],
  n: Notification,
  options: DeliverOptions,
): Promise<DeliveryOutcome[]> {
  const out: DeliveryOutcome[] = [];
  for (const d of destinations) out.push(await deliver(d, n, options));
  return out;
}

// What the ledger records about a notification round: whether anybody was told, and whether anything refused.
export function deliverySummary(outcomes: readonly DeliveryOutcome[]): {
  delivered: number;
  refused: number;
  failed: number;
  skipped: number;
} {
  const count = (status: DeliveryOutcome["status"]): number => outcomes.filter((o) => o.status === status).length;
  return {
    delivered: count("delivered"),
    refused: count("refused"),
    failed: count("failed"),
    skipped: count("skipped"),
  };
}

// ---- The courier's webhook body ----

export type WebhookGate = { ok: true; body: WebhookBody } | { ok: false; codes: string[] };

// Every webhook body passes here before any target is handed it, by the same three walls as a notification: the strict
// re-parse, the never-post checks, and at 4,096 bytes.
export function gateWebhook(body: unknown, options: DeliverOptions): WebhookGate {
  const parsed = WebhookBody.safeParse(body);
  if (!parsed.success) {
    // Paths and issue codes only: an issue's message can quote the input, and the input is what was refused.
    const detail = parsed.error.issues.slice(0, 4).map((i) => `${i.path.join(".")}: ${i.code}`);
    return { ok: false, codes: [`PAYLOAD_INVALID ${detail.join("; ")}`] };
  }
  const value = parsed.data;
  const bytes = webhookBytes(value, "json");
  const violations = neverPostBytes(
    bytes,
    "links" in value.wardensec ? value.wardensec.links.map((l) => l.url) : [],
    options,
  );
  if (violations.length > 0) return { ok: false, codes: notifyGateCodes(violations) };
  const outbound = gateOutbound(bytes, {
    canaries: options.canaries,
    packs: options.packs,
    max_bytes: options.max_bytes ?? NOTIFICATION_MAX_BYTES,
  });
  if (!outbound.ok) return { ok: false, codes: gateCodes(outbound) };
  return { ok: true, body: value };
}

// A gate code as our code wrote it: an optional gate id, then the code. Whatever follows the first space is detail,
// and detail is never sent.
const BARE_CODE = /^(?:G[0-9]{1,2}:)?[A-Z][A-Z0-9_]{1,47}$/;

// The fixed message the courier sends in place of a withheld report (and then opens REPORT_WITHHELD): never silence.
export function withheldText(runId: string, codes: readonly string[]): string {
  const run = RunId.parse(runId);
  const first = (codes[0] ?? "").split(" ", 1)[0] ?? "";
  const code = BARE_CODE.test(first) ? first : "UNKNOWN";
  return WITHHELD_WORDS.run(run, code);
}

// ---- Mail (the narrowed mail rule) ----

export type MailGate = { ok: true; mail: MailMessage } | { ok: false; codes: string[] };

// Every mail passes here before it is signed and published, by the walls a notification passes and two of its own: the
// strict re-parse; the never-post checks with NO admitted link, so any URL is a FOREIGN_LINK (Warden's own mail
// never contains a link); MAIL_ASKS, a body that asks its reader to act; MAIL_WORDS, words to type in any mail but the
// confirmation mail; and at 4,096 bytes with the caller's fresh canaries.
export function gateMail(mail: unknown, kind: MessageKind, options: Omit<DeliverOptions, "allowed_links">): MailGate {
  const parsed = MailMessage.safeParse(mail);
  if (!parsed.success) {
    const detail = parsed.error.issues.slice(0, 4).map((i) => `${i.path.join(".")}: ${i.code}`);
    return { ok: false, codes: [`PAYLOAD_INVALID ${detail.join("; ")}`] };
  }
  const value = parsed.data;
  const text = [value.subject, ...value.lines].join("\n");
  const violations = neverPostBytes(text, [], { ...options, allowed_links: [] }).filter(
    (v) => !(kind === "confirm" && v.code === "ACCOUNT_NUMBER"),
  );
  const codes = notifyGateCodes(violations);
  if (MAIL_ASKS.some((re) => re.test(text))) codes.push("MAIL_ASKS");
  if (kind !== "confirm" && CONFIRM_WORDS_ASK.test(text)) codes.push("MAIL_WORDS");
  if (codes.length > 0) return { ok: false, codes };
  const outbound = gateOutbound(text, {
    canaries: options.canaries,
    packs: options.packs,
    max_bytes: options.max_bytes ?? NOTIFICATION_MAX_BYTES,
  });
  if (!outbound.ok) return { ok: false, codes: gateCodes(outbound) };
  return { ok: true, mail: value };
}
