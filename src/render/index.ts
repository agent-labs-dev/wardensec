import { sha256Hex } from "../model/primitives.js";
import { survivingCanaries, sweep, withoutLinks } from "../redact/redact.js";
import {
  type Assembled,
  MAX_PAYLOAD_BYTES,
  messageText,
  payloadBytes,
  SlackMessage,
  toMessages,
  toThread,
} from "./blocks.js";
import { buildDoc, buildThread, type DigestDoc, type ThreadDoc } from "./layouts.js";
import { linkTargets, type NeverPostViolation, neverPost, neverPostThread, type ThreadGate } from "./neverPost.js";
import { DigestInput, DigestThread, type LayoutKind } from "./types.js";

// Stage 8a: verified structured data → Block Kit.

export interface RenderOk {
  ok: true;
  layout: LayoutKind;
  doc: DigestDoc;
  messages: SlackMessage[];
  // The parent everyone reads, then one reply per finding.
  thread: DigestThread;
  digest_sha256: string;
  demoted: string[];
  dropped_overflow: number;
  dropped_critical: number;
  // Replies the never-post gate refused.
  refused_replies: number;
}

export interface RenderRefused {
  ok: false;
  layout: LayoutKind;
  doc: DigestDoc;
  violations: NeverPostViolation[];
}

export type RenderResult = RenderOk | RenderRefused;

// Assembly can throw where the contract says refuse: a reply that will not fit its own caps, a parent whose context and
// footer alone exceed MAX_BLOCKS, or a thread the schema rejects.
function assemble(doc: ThreadDoc): DigestThread | null {
  try {
    const assembled = toThread(doc);
    return DigestThread.parse({ parent: assembled.parent, replies: assembled.replies });
  } catch {
    return null;
  }
}

export function renderDigest(raw: unknown): RenderResult {
  const input = DigestInput.parse(raw);
  const doc = buildDoc(input);
  const assembled: Assembled = toMessages(doc);
  const messages = assembled.messages.map((m) => SlackMessage.parse(m));
  const violations = neverPost(input, { doc, messages });

  // The thread is judged message by message: a violation names the message by position, never by content.
  const threadDoc = buildThread(input);
  const thread = assemble(threadDoc);
  const gate: ThreadGate | null = thread === null ? null : neverPostThread(input, thread, threadDoc.disclosed);
  const refused = gate === null ? 0 : gate.refused_replies.length;
  if (thread === null || gate === null) {
    violations.push({ code: "PAYLOAD_INVALID", detail: "thread" });
    return { ok: false, layout: doc.layout, doc, violations };
  }
  for (const v of gate.violations) {
    // A reply still refused after the drop pass is a gate the composer cannot satisfy: refuse the render.
    const at = v.at === "parent" ? "parent" : `reply ${v.index}`;
    violations.push({ code: v.code, detail: at });
  }

  // Sweep and canary check over the exact bytes that would leave; neverPost reads the text of the single-message path,
  // this reads the serialised payload including block keys. The links the config yields are held out of the sweep (the
  // switch-role one names the hub account), never out of the canary check.
  const links = linkTargets(input);
  for (const m of messages) {
    const bytes = JSON.stringify(m);
    if (payloadBytes(m) > MAX_PAYLOAD_BYTES) violations.push({ code: "PAYLOAD_INVALID", detail: "size" });
    if (sweep(withoutLinks(bytes, links), { packs: input.detector_packs }).hits > 0)
      violations.push({ code: "SWEEP_HIT", detail: "payload" });
    for (const c of survivingCanaries(bytes, input.canaries))
      violations.push({ code: "CANARY_SURVIVED", detail: c.slice(0, 8) });
  }
  // The doc gate and the thread gate both run dataChecks, so one PERSISTING item reports twice; the report names codes,
  // and a code repeated says nothing the first did not.
  const seen = new Set<string>();
  const unique = violations.filter((v) => {
    const key = `${v.code}:${v.detail}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  if (unique.length > 0) return { ok: false, layout: doc.layout, doc, violations: unique };
  return {
    ok: true,
    layout: doc.layout,
    doc,
    messages,
    thread,
    digest_sha256: sha256Hex(messages.map((m) => JSON.stringify(m)).join("\n")),
    demoted: assembled.demoted,
    dropped_overflow: assembled.dropped_overflow,
    dropped_critical: assembled.dropped_critical,
    refused_replies: refused,
  };
}

export function renderedText(result: RenderResult): string {
  if (!result.ok) return "";
  return result.messages.map(messageText).join("\n---\n");
}

export { EV_REF_WIDTH, evRef, MAX_PAYLOAD_BYTES, OVERFLOW_MAX_LINES, SlackMessage, toThread } from "./blocks.js";
export { esc, expandUntrusted, UNTRUSTED_MAX } from "./escape.js";
export { buildDoc, buildThread, chooseLayout, renderItem, renderReminder } from "./layouts.js";
export {
  type NeverPostCode,
  type NeverPostViolation,
  neverPost,
  neverPostThread,
  type ThreadGate,
  type ThreadViolation,
} from "./neverPost.js";
export { DigestInput, type DigestItem, type DigestThread, type LayoutKind, MAX_REPLIES } from "./types.js";

export const AREA_INDEX = {
  area: "Verified structured data to digest blocks, check words and the never-post gate.",
  short: "Digest blocks and check words",
} as const;
