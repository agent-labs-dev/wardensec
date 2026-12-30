import { admitValue } from "../fieldpolicy/finding-value.js";
import type { Finding } from "../model/finding.js";
import { type CollectorReceipt, receiptScopeKey } from "../model/receipt.js";
import {
  MODEL_REASONING_PATTERNS,
  MUTATING,
  TRUNCATED_FINDING_ID,
  TRUNCATED_IDS,
  TRUNCATED_SUPPRESSION_ID,
} from "../notify/patterns.js";
import { denylistHits } from "../redact/denylist.js";
import { survivingCanaries, sweep, withoutLinks } from "../redact/redact.js";
import { inventoryScopes } from "../vulns/view.js";
import {
  HEADER_MAX_CHARS,
  HEADER_SAFE,
  MAX_MESSAGES,
  MAX_PAYLOAD_BYTES,
  messageText,
  payloadBytes,
  type SlackMessage,
} from "./blocks.js";
import { isEscaped, TAG_CLOSE, TAG_OPEN, UNTRUSTED_MAX } from "./escape.js";
import type { DigestDoc } from "./layouts.js";
import {
  allReceiptsClean,
  CLUSTERS_FROM_AWS,
  CLUSTERS_FROM_INSIDE,
  clusterRatioPhrases,
  clusterRatios,
  declaredByDesign,
  digestLinks,
  rulesBlind,
} from "./layouts.js";
import { bodyWord, headerWord, namesTheAccount } from "./own-words.js";
import { type DigestInput, type DigestThread, MAX_REPLIES } from "./types.js";

// The never-post list as a pure function over the input and the rendered output.

export type NeverPostCode =
  | "SWEEP_HIT"
  | "CANARY_SURVIVED"
  | "KEYED_HASH"
  | "ACCOUNT_NUMBER"
  | "IP_ADDRESS"
  | "UNTAGGED_UNTRUSTED"
  | "UNTRUSTED_TOO_LONG"
  | "UNBALANCED_TAG"
  | "HEADER_UNSAFE"
  | "HEADER_UNTRUSTED"
  | "EMOJI_OUTSIDE_VOCABULARY"
  | "MENTION"
  | "SLACK_CONTROL"
  | "UNESCAPED_MARKUP"
  | "UNVERIFIED_CLAIM"
  | "MODEL_REASON_DENIED"
  | "PERSISTING_ITEM"
  | "FALSE_ALL_CLEAR"
  | "FALSE_CLUSTER_CLEAR"
  | "FALSE_WHOLE"
  | "RESOLVED_UNDER_PARTIAL"
  | "RESOLVED_HELD_BY_C4"
  | "MUTATING_COMMAND"
  | "TRUNCATED_ID"
  | "TOO_MANY_MESSAGES"
  | "SEVERITY_OUTSIDE_BAND"
  | "SUPPRESSED_ITEM"
  | "SHADOW_ITEM"
  | "MODEL_REASONING"
  | "INCIDENT_REF"
  | "FOREIGN_LINK"
  | "LAYOUT_SHAPE"
  | "WORK_ORDER_UNFENCED"
  | "PAYLOAD_INVALID";

export interface NeverPostViolation {
  code: NeverPostCode;
  detail: string;
}

export interface RenderedDigest {
  doc: DigestDoc;
  messages: SlackMessage[];
}

// How a check reports. `detail` is for the single-message gate; `length` is what a length violation observed.
type Emit = (code: NeverPostCode, detail: string, length?: number) => void;

// Where a thread violation came from: the parent, or the reply at that position in DigestThread.replies.
export type ThreadAt = { at: "parent" } | { at: "reply"; index: number };

// A thread violation names the message by position and never by content: the text that tripped the gate is exactly the
// text that may be the leak.
export type ThreadViolation = ThreadAt & { code: NeverPostCode; length?: number };

export interface ThreadGate {
  ok: boolean;
  // The parent must stand alone; refused, there is no post whatever the replies did.
  parent_ok: boolean;
  // Reply positions to drop, ascending. The rest still post under the parent.
  refused_replies: number[];
  violations: ThreadViolation[];
}

// The severity rail: four literal code points, and nothing else in a digest is a picture.
export const SEVERITY_GLYPHS: ReadonlySet<string> = new Set(["🔴", "🟠", "🟡", "⚪"]);
const PICTOGRAPHIC = /\p{Extended_Pictographic}/gu;

// The pattern lists live in notify/patterns.ts, the one definition every outbound wall reads; re-exported here for the
// digest's own tests.
export { MODEL_REASONING_PATTERNS, MUTATING, TRUNCATED_IDS };

const REASONING = MODEL_REASONING_PATTERNS;
const URL = /https?:\/\/[^\s<>)"'|]+/g;

// The URLs a digest may link to, in one place: the escape carve-out, the FOREIGN_LINK check and the account number
// exemption must not be able to disagree about what is allowed.
export function linkTargets(input: DigestInput): string[] {
  return digestLinks(input).map((l) => l.url);
}

function urlAllowed(url: string, allowed: readonly string[]): boolean {
  return allowed.includes(url);
}

function scopeKeyOf(f: Finding): string {
  return receiptScopeKey({ account: f.account, region: f.region, cluster: f.cluster });
}

// Every side-table handle the document can render: what-line segments, owners, policy details, suggested
// deployers and board rows.
function referencedHandles(input: DigestInput): Set<string> {
  const out = new Set<string>();
  const add = (
    entries: readonly {
      what: readonly { kind: string; handle?: string }[];
      owner_handle?: string;
      finding: { resources: readonly { handle: string }[] };
    }[],
  ) => {
    for (const e of entries) {
      for (const s of e.what) if (s.kind === "handle" && s.handle !== undefined) out.add(s.handle);
      if (e.owner_handle !== undefined) out.add(e.owner_handle);
      // The reply title renders the finding's first resource; without it the UNTAGGED_UNTRUSTED backstop does not cover
      // the one class of string the thread introduced.
      for (const r of e.finding.resources) out.add(r.handle);
    }
  };
  add(input.items);
  add(input.board?.open ?? []);
  for (const a of input.policy?.allowlists ?? []) for (const d of a.details) out.add(d.handle);
  for (const h of input.baseline?.suggested_deployers ?? []) out.add(h);
  for (const h of input.unobserved?.accounts ?? []) out.add(h);
  return out;
}

// Every finding whose fixed copy the document can print.
function shownFindings(input: DigestInput): Finding[] {
  const listed = [...input.items, ...(input.board?.open ?? [])].map((e) => e.finding);
  return [...listed, ...input.resolved, ...input.standing_crit];
}

// Strings that legitimately occur untagged in a digest, so a label or tag carrying one is no leak.
const STATIC_VOCABULARY: readonly RegExp[] = [
  /^(us|eu|ap|sa|ca|me|af|il|mx|cn)(-gov|-iso[a-z]?)?-(east|west|north|south|central|northeast|southeast|northwest|southwest)-[0-9]$/, // a region
  /^wardensec(-sink|-egress)?$/, // the scanner's own namespaces
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9:.]+Z?)?$/, // a date or timestamp, whole: a prefix is not an exemption
  /^V-[0-9]{3}[a-z]?$/, // a rule id
  /^CR-[0-9]{3}$/, // a customer rule id
  /^P-[0-9]{3}$/, // a vendor pack rule id
  /^(COMPLETE|PARTIAL|DEGRADED|FAILED|BASELINE|NEW|CHANGED|RESOLVED|REOPENED|OPEN|SUPPRESSED|LEARNING|SHADOW)$/,
  /^(info|low|medium|high|critical|INFO|LOW|MEDIUM|HIGH|CRITICAL)$/,
];

function staticVocabulary(raw: string): boolean {
  return STATIC_VOCABULARY.some((re) => re.test(raw));
}

function fullText(m: SlackMessage): string {
  return `${m.text}\n${messageText(m)}`;
}

// The words a message uses to say nothing was wrong or nothing was missed.
const CLEAN_WORDING = /nothing was left unread|\b(?:all clear|no change)\b/i;

// A collect step's overrun said whole, and the words a message uses to say a read was cut short.
const WHOLE_CLAIM = /collect[^\n;]* steps? overran (?:its wall|their walls); (?:its|their) output is whole/;
// The cut wording is the collect steps' own: the model step's timeout line beside a whole collect line is two true
// sentences about two steps, and reading it as a contradiction posted the failure layout on a whole day.
const CUT_WORDING = /abandoned a planned read|did not report|collect step ran out of time|findings are incomplete/;

// Everything a single message's text can violate on its own, so a thread reply is judged without its siblings.
function textChecks(input: DigestInput, all: string, push: Emit): void {
  // Secret values, key ids, tokens, connection strings, PII, IPs: the detector sweep must find nothing.
  const swept = sweep(withoutLinks(all, linkTargets(input)), { packs: input.detector_packs });
  for (const [detector, n] of Object.entries(swept.counts)) {
    if (detector === "ipv4" || detector === "ipv6") push("IP_ADDRESS", `${detector} ×${n}`);
    else push("SWEEP_HIT", `${detector} ×${n}`);
  }
  for (const c of survivingCanaries(all, input.canaries)) push("CANARY_SURVIVED", c.slice(0, 8));
  // Untrusted strings appear only tagged and only truncated: strip every ‹…› span, and what is left is the tool's own
  // words.
  const tagRe = new RegExp(`${TAG_OPEN}([^${TAG_CLOSE}\\n]*)${TAG_CLOSE}`, "g");
  const untagged = all.replace(tagRe, "");
  // Fingerprints render as detector + location only, never a hash.
  if (/(?<![0-9a-f])[0-9a-f]{32,}(?![0-9a-f])/i.test(untagged)) push("KEYED_HASH", "hex run >= 32");

  // Full account numbers: the only 12-digit runs allowed are the hub account inside the links the gate itself derives —
  // the state-bucket name of the bundle and board links, the `account=` of the switch-role link.
  const bucket = input.footer.state_bucket;
  const links = linkTargets(input);
  const insideLink = (start: number): boolean =>
    links.some((u) => {
      for (let at = all.indexOf(u); at >= 0; at = all.indexOf(u, at + 1)) {
        if (at <= start && start + 12 <= at + u.length) return true;
      }
      return false;
    });
  for (const m of all.matchAll(/[0-9]{12}/g)) {
    const start = m.index;
    const context = all.slice(Math.max(0, start - bucket.length), start + 12);
    if (!context.endsWith(bucket) && !insideLink(start)) push("ACCOUNT_NUMBER", m[0].slice(0, 4));
  }

  const referenced = referencedHandles(input);
  const own = bodyWord(shownFindings(input));
  for (const [handle, raw] of Object.entries(input.handles)) {
    if (!referenced.has(handle)) continue;
    const probe = raw.trim();
    if (probe.length >= 6 && !staticVocabulary(probe) && namesTheAccount(untagged, probe, own)) {
      push("UNTAGGED_UNTRUSTED", handle);
    }
  }
  for (const m of all.matchAll(tagRe)) {
    const span = m[1] ?? "";
    if (span.length > UNTRUSTED_MAX) push("UNTRUSTED_TOO_LONG", span.slice(0, 8), span.length);
  }
  // A tag that opens and never closes is an estate string standing outside its own quarantine, and the check above
  // cannot see it: `UNTAGGED_UNTRUSTED` looks for the WHOLE side-table value, and a cut span leaves a prefix.
  const opens = (all.match(new RegExp(TAG_OPEN, "g")) ?? []).length;
  const closes = (all.match(new RegExp(TAG_CLOSE, "g")) ?? []).length;
  if (opens !== closes) push("UNBALANCED_TAG", `${opens} open, ${closes} closed`);

  for (const m of untagged.matchAll(PICTOGRAPHIC)) {
    if (!SEVERITY_GLYPHS.has(m[0])) push("EMOJI_OUTSIDE_VOCABULARY", m[0]);
  }

  // Mentions and control sequences; everything unescaped.
  if (/<[@!#]|&lt;[@!#]/.test(all)) push("SLACK_CONTROL", "control sequence");
  if (/(?<![\w.:/])@(?:channel|here|everyone|[A-Za-z][\w.-]*)/.test(all)) push("MENTION", "@");
  // The escape invariant, with exactly one carve-out: the two links the digest is allowed to carry, in Slack's
  // `<url|label>` form.
  let bare = all;
  for (const { url, label } of digestLinks(input)) bare = bare.split(`<${url}|${label}>`).join("");
  if (!isEscaped(bare)) push("UNESCAPED_MARKUP", "raw < > or &");

  // Model reasoning never leaves the sink.
  for (const re of REASONING) if (re.test(untagged)) push("MODEL_REASONING", re.source.slice(0, 16));

  // Commands: only the paste-ready `warden suppress …`; never a mutating one.
  for (const re of MUTATING) if (re.test(untagged)) push("MUTATING_COMMAND", re.source.slice(0, 24));

  // Ids always in full — judged outside the spans, for the same reason as the hash check above.
  for (const m of untagged.matchAll(TRUNCATED_FINDING_ID)) push("TRUNCATED_ID", m[0]);
  for (const m of untagged.matchAll(TRUNCATED_SUPPRESSION_ID)) push("TRUNCATED_ID", m[0]);

  // Reference-intrusion identifiers (DESIGN) stay in runbooks.
  if (/\bINC-[0-9]{2,}\b/.test(untagged)) push("INCIDENT_REF", "INC-");

  // Links only to the state bucket and the runbook repo.
  const allowed = linkTargets(input);
  for (const m of all.matchAll(URL)) if (!urlAllowed(m[0], allowed)) push("FOREIGN_LINK", m[0].slice(0, 40));

  // Clean wording only when every receipt is OK, no control failed and nothing degraded the run past them.
  if (CLEAN_WORDING.test(all) && !allClear(input)) push("FALSE_ALL_CLEAR", "wording");
  // And only beside both cluster ratios.
  const missing = clusterRatiosMissing(input, all);
  if (CLEAN_WORDING.test(all) && missing !== null) push("FALSE_CLUSTER_CLEAR", missing);
  // A collect step's output called whole in the same message that says a read was cut short: one of the two is false,
  // and the message that contradicts itself is the one a reader learns to skip.
  if (WHOLE_CLAIM.test(untagged) && CUT_WORDING.test(untagged)) push("FALSE_WHOLE", "wording");
}

// One message alone: its text, and the exact bytes that would leave — a payload past the cap, or a secret in a block
// key the text checks never see.
function headerChecks(input: DigestInput, message: SlackMessage, push: Emit): void {
  for (const b of message.blocks) {
    if (b.type !== "header") continue;
    const text = b.text.text;
    if (!HEADER_SAFE.test(text) || text.length > HEADER_MAX_CHARS) push("HEADER_UNSAFE", text.slice(0, 16));
    if (text.includes(TAG_OPEN) || text.includes(TAG_CLOSE)) push("HEADER_UNTRUSTED", "tagged span");
    for (const [handle, raw] of Object.entries(input.handles)) {
      const probe = raw.trim();
      if (probe.length >= 6 && !staticVocabulary(probe) && namesTheAccount(text, probe, headerWord)) {
        push("HEADER_UNTRUSTED", handle);
      }
    }
  }
}

function messageChecks(input: DigestInput, message: SlackMessage, push: Emit): void {
  textChecks(input, fullText(message), push);
  headerChecks(input, message, push);
  const size = payloadBytes(message);
  if (size > MAX_PAYLOAD_BYTES) push("PAYLOAD_INVALID", "size", size);
  const bytes = JSON.stringify(message);
  if (sweep(withoutLinks(bytes, linkTargets(input)), { packs: input.detector_packs }).hits > 0)
    push("SWEEP_HIT", "payload");
  for (const c of survivingCanaries(bytes, input.canaries)) push("CANARY_SURVIVED", c.slice(0, 8));
}

// Every handle a model sentence may name: the side table, and the account handles that live under `accounts`.
function knownHandles(input: DigestInput): Set<string> {
  return new Set([...Object.keys(input.handles), ...Object.values(input.accounts).map((a) => a.handle)]);
}

// Every receipt OK or expected, no control FAILed, and nothing degraded the run past what the receipts show: the
// precondition for saying nothing happened.
function allClear(input: DigestInput): boolean {
  return (
    allReceiptsClean(input.coverage) &&
    input.coverage.controls.fail === 0 &&
    !input.coverage.receipts.some((r) => r.controls.some((c) => c.status === "FAIL")) &&
    rulesBlind(input).length === 0
  );
}

// Which cluster ratio a message that states a clean result failed to state, or null when both are there.
export function clusterRatiosMissing(input: Pick<DigestInput, "coverage">, text: string): string | null {
  const cov = input.coverage;
  if (cov.clusters.length === 0) return null;
  const r = clusterRatios(cov);
  const long = clusterRatioPhrases(r, "long");
  const compact = clusterRatioPhrases(r, "compact");
  const stated = (phrase: string): boolean => {
    for (let at = text.indexOf(phrase); at !== -1; at = text.indexOf(phrase, at + 1)) {
      const before = text[at - 1] ?? "";
      const after = text[at + phrase.length] ?? "";
      if (!/[0-9,]/.test(before) && !/[0-9]/.test(after)) return true;
    }
    return false;
  };
  if (!stated(long.fromAws) && !stated(compact.fromAws)) return CLUSTERS_FROM_AWS;
  if (!stated(long.fromInside) && !stated(compact.fromInside)) return CLUSTERS_FROM_INSIDE;
  return null;
}

// A declared gap is a read stated rather than made, and it keeps a quiet day quiet only while it is stated: a message
// that says nothing was left unread, or no change, over a declaration it does not carry has turned a stated gap back
// into a silent one.
function declaredUnstated(input: DigestInput, text: string): boolean {
  return declaredByDesign(input.coverage) > 0 && CLEAN_WORDING.test(text) && !/\bdeclare[sd]?\b/i.test(text);
}

// Checks over the run's data rather than one message's text: which findings the post was allowed to carry, and the
// claims behind them.
function dataChecks(input: DigestInput, shown: (finding_id: string) => boolean, push: Emit): void {
  // Model text: only verifier-supported claims, each with an evidence id.
  const analysis = input.analysis;
  if (analysis !== undefined) {
    const claims = [
      ...analysis.groups.flatMap((g) => g.claims),
      ...(analysis.summary === undefined ? [] : [analysis.summary]),
    ];
    if (claims.length > analysis.verified.supported) push("UNVERIFIED_CLAIM", "claims exceed supported");
    for (const c of claims) if (c.ev.length === 0) push("UNVERIFIED_CLAIM", c.text.slice(0, 16));
  }

  // Items: never PERSISTING, never outside the band, never under an unexpired unchanged suppression.
  for (const item of input.items) {
    const f = item.finding;
    if (!shown(f.finding_id)) continue;
    if (f.state === "PERSISTING") push("PERSISTING_ITEM", f.finding_id);
    // A rule in shadow (policy/shadow.ts) is stored and shown, never told.
    if (f.state === "SHADOW") push("SHADOW_ITEM", f.finding_id);
    const order = { info: 0, low: 1, medium: 2, high: 3, critical: 4 } as const;
    const a = order[f.severity.assigned];
    if (a < order[f.severity.floor] || a > order[f.severity.ceiling]) push("SEVERITY_OUTSIDE_BAND", f.finding_id);
    if (f.suppression !== undefined && f.suppression.expires > input.now && f.state !== "CHANGED") {
      push("SUPPRESSED_ITEM", f.finding_id);
    }
    // A verdict's reason is model text: the denylist again, with the side table, so a handle the model invented or a
    // name it could not have seen never reaches the channel.
    if (item.verdict !== undefined) {
      for (const h of denylistHits(item.verdict.reason, knownHandles(input)))
        push("MODEL_REASON_DENIED", `${f.finding_id}: ${h.code}`);
    }
    if (f.state === "SUPPRESSED") push("SUPPRESSED_ITEM", f.finding_id);
  }

  // RESOLVED needs a positively observed scope (a receipt, and every receipt OK) and PASS. A meta (V-025) finding is
  // recomputed from this run's receipts, always fully observed, and its scope is the hub account.
  const receiptsByScope = new Map<string, DigestInput["coverage"]["receipts"]>();
  for (const r of input.coverage.receipts) {
    const k = receiptScopeKey({
      account: r.account,
      region: r.region === undefined ? undefined : admitValue(r.region),
      cluster: r.cluster === undefined ? undefined : admitValue(r.cluster),
    });
    receiptsByScope.set(k, [...(receiptsByScope.get(k) ?? []), r]);
  }
  // A resolved finding must name the scopes it depended on, and every one of them must have read OK. Without a claim
  // the gate still applies what it can check on its own: the scope must have been read at all, and no collector there
  // may have FAILED outright.
  const byCollectorScope = new Map<string, CollectorReceipt>();
  for (const r of input.coverage.receipts)
    byCollectorScope.set(`${r.collector}|${r.account}|${r.region ?? r.cluster}`, r);
  for (const f of input.resolved) {
    if (f.mode === "meta") continue;
    const rs = receiptsByScope.get(scopeKeyOf(f)) ?? [];
    const claimed = input.resolved_scopes[f.finding_id];
    const inventory = inventoryScopes(f, input.vuln_cells);
    if (inventory !== undefined && (!inventory || !claimed || inventory.some((s) => !claimed.includes(s)))) {
      push("RESOLVED_UNDER_PARTIAL", f.finding_id);
      continue;
    }
    // An account-wide finding (one per account over every region read: the snapshot block-public-access state, the IMDS
    // account defaults) has no region of its own, so no receipt sits under its scope key.
    const accountWide =
      f.region === undefined && f.cluster === undefined && claimed !== undefined && claimed.length > 0;
    if (rs.length === 0 && !accountWide && !inventory) push("RESOLVED_UNDER_PARTIAL", f.finding_id);
    else if (claimed === undefined || claimed.length === 0) {
      // An empty list is not a claim.
      if (rs.some((r) => r.status !== "OK")) push("RESOLVED_UNDER_PARTIAL", f.finding_id);
    } else if (
      rs.some((r) => r.status === "FAILED") ||
      claimed.some((k) => !inventory?.includes(k) && byCollectorScope.get(k)?.status !== "OK")
    ) {
      // A FAILED receipt stays disqualifying whoever it belongs to: a collector that read nothing at all in this scope
      // is a bad enough sign to hold a "fixed" claim, whatever the finding depended on.
      push("RESOLVED_UNDER_PARTIAL", f.finding_id);
    }
    if (rs.some((r) => r.controls.some((c) => c.control_id === "C4" && c.status === "FAIL"))) {
      push("RESOLVED_HELD_BY_C4", f.finding_id);
    }
  }
}

export function neverPost(input: DigestInput, rendered: RenderedDigest): NeverPostViolation[] {
  const v: NeverPostViolation[] = [];
  const push: Emit = (code, detail) => v.push({ code, detail });
  const all = rendered.messages.map(fullText).join("\n");

  if (rendered.messages.length > MAX_MESSAGES) push("TOO_MANY_MESSAGES", String(rendered.messages.length));
  textChecks(input, all, push);

  // Document-shaped: only a rendered document knows which lines are the model's and which layout it chose.
  if (rendered.doc.analysis !== undefined) {
    const lines = rendered.doc.analysis.split("\n").slice(1);
    for (const line of lines) {
      if (/^g-[0-9]+ · /.test(line)) continue;
      // The advisory line carries finding ids, severities and a template id only (render/types AdvisoryInput).
      if (line.startsWith("advisory (model suggests, not applied): ")) continue;
      if (!/\((?:e|t)\/[A-Za-z0-9]{8}/.test(line)) push("UNVERIFIED_CLAIM", line.slice(0, 16));
    }
  }
  if (rendered.doc.layout === "quiet" && !allClear(input)) push("FALSE_ALL_CLEAR", rendered.doc.layout);
  if (declaredUnstated(input, all)) push("FALSE_ALL_CLEAR", "declared gap unstated");

  const renderedIds = new Set(rendered.doc.items.map((i) => i.finding_id));
  dataChecks(input, (id) => renderedIds.has(id) || rendered.doc.overflow.some((l) => l.startsWith(id)), push);
  return v;
}

// The block grammar, re-asserted on the wire.
function parentShape(message: SlackMessage, push: Emit): void {
  const blocks = message.blocks;
  if (blocks[0]?.type !== "header") push("LAYOUT_SHAPE", "parent: first block is not a header");
  const dividers = blocks.filter((b) => b.type === "divider").length;
  if (dividers !== 1) push("LAYOUT_SHAPE", `parent: ${dividers} dividers`);
  const line = blocks.findIndex((b) => b.type === "divider");
  if (line < 0) return;
  if (blocks.slice(line + 1).some((b) => b.type !== "context"))
    push("LAYOUT_SHAPE", "parent: a body block below the divider");
  if (blocks.slice(line + 1).length < 2) push("LAYOUT_SHAPE", "parent: provenance is missing");
  if (blocks.slice(1, line).some((b) => b.type !== "section"))
    push("LAYOUT_SHAPE", "parent: a block above the divider is not a section");
  // Fields are reply 1's alone: a two-column grid on the parent is where a number ends up without the
  // sentence that says what it cost.
  if (blocks.some((b) => b.type === "section" && b.fields !== undefined))
    push("LAYOUT_SHAPE", "parent: a section carries fields");
}

const FENCE = "```";
const FENCE_OPEN = `${FENCE}\n`;
const FENCE_CLOSE = `\n${FENCE}`;

// The board reply may carry the removal work order (D5) among its rows: a block that holds a fence holds one whole
// fence, as a work order's body does.
function boardPromptShape(message: SlackMessage, push: Emit): void {
  for (const b of message.blocks) {
    const text = (b.type === "section" ? b.text?.text : undefined) ?? "";
    if (!text.includes(FENCE)) continue;
    const fenced = text.startsWith(FENCE_OPEN) && text.endsWith(FENCE_CLOSE) && text.split(FENCE).length === 3;
    if (!fenced) push("WORK_ORDER_UNFENCED", "board: a prompt block is not one whole fence");
  }
}

// The thread gate: the parent and every reply are judged on their own, so one bad reply is refused without taking the
// post with it. A violation names the message by position only — the text that tripped the gate is exactly the text
// that must not be repeated in a report.
export function neverPostThread(
  input: DigestInput,
  thread: DigestThread,
  disclosed: readonly string[] = [],
): ThreadGate {
  const violations: ThreadViolation[] = [];
  const emitAt =
    (where: ThreadAt): Emit =>
    (code, _detail, length) => {
      violations.push(length === undefined ? { ...where, code } : { ...where, code, length });
    };
  const parent = emitAt({ at: "parent" });

  // Past the cap the post is malformed, not merely long: the composer counts the remainder on the parent.
  if (thread.replies.length > MAX_REPLIES) parent("TOO_MANY_MESSAGES", "replies", thread.replies.length);

  messageChecks(input, thread.parent, parent);
  parentShape(thread.parent, parent);
  if (declaredUnstated(input, fullText(thread.parent))) parent("FALSE_ALL_CLEAR", "declared gap unstated");
  for (const [index, reply] of thread.replies.entries()) {
    const push = emitAt({ at: "reply", index });
    messageChecks(input, reply.message, push);
    if (reply.role === "board") boardPromptShape(reply.message, push);
  }

  // A finding the post carried: named by a reply, written into any message, or disclosed by a grouped parent line,
  // which states its label, its severity and its account without its id.
  const explained = new Set([...thread.replies.map((r) => r.finding_id), ...disclosed]);
  const all = [thread.parent, ...thread.replies.map((r) => r.message)].map(fullText).join("\n");
  dataChecks(input, (id) => explained.has(id) || all.includes(id), parent);

  const refused = new Set(violations.flatMap((x) => (x.at === "reply" ? [x.index] : [])));
  return {
    ok: violations.length === 0,
    parent_ok: !violations.some((x) => x.at === "parent"),
    refused_replies: [...refused].sort((a, b) => a - b),
    violations,
  };
}
