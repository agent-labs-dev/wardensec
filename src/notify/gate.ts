import { type DetectorPackId, survivingCanaries, sweep, withoutLinks } from "../redact/redact.js";
import type { NeverPostCode } from "../render/neverPost.js";
import { type Notification, notificationBytes } from "./destination.js";
import {
  ACCOUNT_NUMBER,
  CHAT_CONTROL,
  EVIDENCE_REF,
  HEX_RUN,
  MENTION,
  MODEL_REASONING_PATTERNS,
  MUTATING,
  TRUNCATED_IDS,
  URL_IN_TEXT,
} from "./patterns.js";

// The never-post rule at the notification boundary. `EVIDENCE_REF` is the runtime witness of the structural rule: a
// notification carries a summary and a link, never a finding's evidence, and an evidence id in the bytes is that rule
// being broken by whoever wrote the summary.
export type NotifyGateCode = NeverPostCode | "EVIDENCE_REF";

export interface NotifyViolation {
  code: NotifyGateCode;
  detail: string;
}

export interface NotifyGateOptions {
  packs: readonly DetectorPackId[];
  canaries: readonly string[];
  // Link prefixes a notification may carry: the board, the console, the runbook repository.
  allowed_links: readonly string[];
}

function urlAllowed(url: string, allowed: readonly string[]): boolean {
  return allowed.some((prefix) => url === prefix || url.startsWith(prefix));
}

// Every check a notification can fail, on the exact bytes a destination would be handed.
export function neverPostNotification(n: Notification, o: NotifyGateOptions): NotifyViolation[] {
  return neverPostBytes(
    notificationBytes(n),
    n.links.map((l) => l.url),
    o,
  );
}

// The same checks over any outbound body's exact bytes, given the link URLs that body itself carries (and which
// `allowed_links` must still admit).
export function neverPostBytes(bytes: string, links: readonly string[], o: NotifyGateOptions): NotifyViolation[] {
  const out: NotifyViolation[] = [];
  const push = (code: NotifyGateCode, detail: string) => out.push({ code, detail });

  const bare = withoutLinks(bytes, links);

  const swept = sweep(bare, { packs: o.packs });
  for (const [detector, count] of Object.entries(swept.counts)) {
    if (detector === "ipv4" || detector === "ipv6") push("IP_ADDRESS", `${detector} ×${count}`);
    else push("SWEEP_HIT", `${detector} ×${count}`);
  }
  // Canaries are judged on the wire bytes, links and all: a synthetic secret inside a URL is still on the wire.
  for (const c of survivingCanaries(bytes, o.canaries)) push("CANARY_SURVIVED", c.slice(0, 8));

  if (HEX_RUN.test(bare)) push("KEYED_HASH", "hex run >= 32");
  for (const m of bare.matchAll(ACCOUNT_NUMBER)) push("ACCOUNT_NUMBER", m[0].slice(0, 4));
  for (const m of bare.matchAll(EVIDENCE_REF)) push("EVIDENCE_REF", m[0].slice(0, 8));

  if (CHAT_CONTROL.test(bytes)) push("SLACK_CONTROL", "control sequence");
  if (MENTION.test(bytes)) push("MENTION", "@");
  for (const re of MODEL_REASONING_PATTERNS) if (re.test(bare)) push("MODEL_REASONING", re.source.slice(0, 16));
  for (const re of MUTATING) if (re.test(bare)) push("MUTATING_COMMAND", re.source.slice(0, 24));
  for (const re of TRUNCATED_IDS) for (const m of bare.matchAll(re)) push("TRUNCATED_ID", m[0]);

  for (const m of bytes.matchAll(URL_IN_TEXT)) {
    if (!urlAllowed(m[0], o.allowed_links)) push("FOREIGN_LINK", m[0].slice(0, 40));
  }
  return out;
}

export function notifyGateCodes(violations: readonly NotifyViolation[]): string[] {
  return violations.map((v) => (v.detail === "" ? v.code : `${v.code} ${v.detail}`));
}
