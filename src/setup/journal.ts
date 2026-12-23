import { randomBytes } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { SETUP_AUDIT_WORDS } from "../cli/words.js";
import type { DetectorId } from "../model/evidence.js";
import { chainHash, GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { AccountId, IsoDateTime, type JsonValue, RunId, Sha256Hex } from "../model/primitives.js";
import { canonicalHash } from "../normalise/canonical.js";
import { sweep } from "../redact/redact.js";
// From escape.js and not dashboard.js: the dashboard pulls the renderer, the remediation templates and their eager
// readFileSync in behind it, and this tree ships to /opt/wardensec where that data file is not copied and the
// permission model denies the path the loader falls back to.
import { escHtml } from "../render/escape.js";
import type { ActId } from "./act.js";
import { type JournalParameter, parameterText } from "./plan.js";

// The journal records setup in order so the operator can read it afterwards.

export const JOURNAL_VERSION = 1;
export const JOURNAL_NDJSON = "journal.ndjson";
export const JOURNAL_HTML = "journal.html";
export const JOURNAL_MD = "journal.md";

// Detectors held out of the sweep, with the reason.
export const JOURNAL_KEEP: readonly DetectorId[] = ["email", "ipv4", "ipv6", "phone"];

export const JournalEvent = z.enum([
  "opened",
  "shown",
  "approved",
  "planned",
  "submitted",
  "stack_event",
  "executed",
  "verified",
  "diverged",
  "failed",
  "unknown",
  // "I do not want a front door" is a decision no read of the estate can recover, so the journal is where it lives —
  // and its reversal has to live there too, as its own line rather than as a line removed.
  "skipped",
  "unskipped",
  "handoff",
  "closed",
  // One per act run (OBSERVABILITY-FIT 1.3): how the act came out, when it started and finished, how long it took, the
  // plan it ran and, for a refusal, the sentence id.
  "outcome",
]);
export type JournalEvent = z.infer<typeof JournalEvent>;

export const JournalParameterValue = z.union([
  z.string().max(4096),
  z.strictObject({ noEcho: z.literal(true), sha256: Sha256Hex }),
]);

export const TEXT_MAX = 2000;

export const ActOutcomeKind = z.enum(["verified", "executed", "refused", "failed", "stopped", "unknown"]);
export type ActOutcomeKind = z.infer<typeof ActOutcomeKind>;
// A refusal is a closed sentence id (src/setup/preflight.ts PREFLIGHT_SENTENCES), never free text.
export const RefusalId = z.string().regex(/^[A-Z][A-Z0-9_]{2,40}$/);
const Stocked = z.union([
  z.strictObject({
    file: z.string().max(255),
    key: z.string().max(1024),
    version_id: z.string().max(1024),
    sha256: Sha256Hex,
  }),
  z.strictObject({ repository: z.string().max(256), digest: z.string().regex(/^sha256:[0-9a-f]{64}$/) }),
]);
const Text = z.string().max(TEXT_MAX);

// One line.
export const JournalLine = z.strictObject({
  v: z.literal(JOURNAL_VERSION),
  ts: IsoDateTime,
  install_id: RunId,
  // This line's place in its own install's sequence, from 1. It is in the hashed body, so a verifier can say how many
  // lines an install wrote as well as that they chain — the chain alone cannot, because removing lines from the end
  // leaves a chain that still verifies.
  seq: z.number().int().positive().max(1_000_000),
  act_id: z.string().max(8),
  event: JournalEvent,
  // The caller ARN and account AS AWS REPORTED THEM, never as configured.
  actor: z.string().max(2048),
  account: AccountId,
  session_expires: IsoDateTime.nullable(),
  release: z.string().max(63),
  capabilities_sha256: Sha256Hex.nullable(),
  acts_sha256: Sha256Hex.nullable(),
  plan_sha256: Sha256Hex.optional(),
  parameters: z.record(z.string().max(255), JournalParameterValue).optional(),
  stack_id: z.string().max(2048).optional(),
  change_set_id: z.string().max(2048).optional(),
  client_token: z.string().max(128).optional(),
  // Absent today: the shared AWS door strips `$metadata` from every response before a caller sees it
  // (src/install/aws-call.ts), so no request id reaches this file.
  aws_request_id: z.string().max(128).optional(),
  status: Text.optional(),
  reason: Text.optional(),
  row: z.string().max(8).optional(),
  evidence: z
    .array(z.strictObject({ label: Text, value: Text }))
    .max(24)
    .optional(),
  // The outcome line.
  started: IsoDateTime.optional(),
  finished: IsoDateTime.optional(),
  outcome: ActOutcomeKind.optional(),
  duration_ms: z
    .number()
    .int()
    .nonnegative()
    .max(7 * 86_400_000)
    .optional(),
  refusal: RefusalId.optional(),
  // What a release-aware act read and wrote. The journal is the laptop's diary; nothing reads it as authority.
  root_serial: z.number().int().nonnegative().optional(),
  index_serial: z.number().int().nonnegative().optional(),
  release_seq: z.number().int().nonnegative().optional(),
  release_sha256: Sha256Hex.optional(),
  gate_plan_sha256: Sha256Hex.optional(),
  kube_plan_sha256: Sha256Hex.optional(),
  stocked: z.array(Stocked).max(512).optional(),
  prev_sha256: Sha256Hex,
  sha256: Sha256Hex,
});
export type JournalLine = z.infer<typeof JournalLine>;

// Set once when the journal is opened; every line carries it, so a line read on its own says who was acting, against
// which release, under which reviewed powers.
export interface JournalContext {
  install_id: string;
  actor: string;
  account: string;
  sessionExpires: string | null;
  release: string;
  capabilitiesSha256: string | null;
  actsSha256: string | null;
}

export interface JournalEntry {
  act_id: ActId | "-";
  event: JournalEvent;
  plan_sha256?: string;
  parameters?: Readonly<Record<string, JournalParameter>>;
  stack_id?: string;
  change_set_id?: string;
  client_token?: string;
  status?: string;
  reason?: string;
  row?: string;
  evidence?: readonly { label: string; value: string }[];
  outcome?: { started: string; finished: string; outcome: ActOutcomeKind; duration_ms: number; refusal?: string };
  release?: Pick<
    JournalLine,
    | "root_serial"
    | "index_serial"
    | "release_seq"
    | "release_sha256"
    | "gate_plan_sha256"
    | "kube_plan_sha256"
    | "stocked"
  >;
}

export interface JournalIo {
  exists(file: string): boolean;
  mkdir(dir: string): void;
  read(file: string): string;
  append(file: string, text: string): void;
  write(file: string, text: string): void;
  replace?(file: string, text: string): void;
  // The writers' lock. An io that leaves these out has a single writer and needs none: a test's memory.
  /** Creates the file only if it is not there; false when it is. */
  claim?(file: string, text: string): boolean;
  /** Milliseconds since the file was written; undefined when it is gone. */
  age?(file: string): number | undefined;
  remove?(file: string): void;
  pause?(ms: number): void;
}

function errno(e: unknown): unknown {
  return e instanceof Error && "code" in e ? e.code : undefined;
}

export function nodeJournalIo(): JournalIo {
  return {
    exists: (file) => existsSync(file),
    mkdir: (dir) => void mkdirSync(dir, { recursive: true }),
    read: (file) => readFileSync(file, "utf8"),
    append: (file, text) => void appendFileSync(file, text, "utf8"),
    write: (file, text) => void writeFileSync(file, text, "utf8"),
    replace: (file, text) => {
      const staged = `${file}.${randomBytes(12).toString("hex")}`;
      const fd = openSync(staged, "wx", 0o600);
      try {
        try {
          writeFileSync(fd, text, "utf8");
        } finally {
          closeSync(fd);
        }
        renameSync(staged, file);
      } finally {
        if (existsSync(staged)) unlinkSync(staged);
      }
    },
    claim: (file, text) => {
      try {
        writeFileSync(file, text, { encoding: "utf8", flag: "wx", mode: 0o600 });
        return true;
      } catch (e) {
        if (errno(e) === "EEXIST") return false;
        throw e;
      }
    },
    age: (file) => {
      try {
        return Date.now() - statSync(file).mtimeMs;
      } catch (e) {
        if (errno(e) === "ENOENT") return undefined;
        throw e;
      }
    },
    remove: (file) => {
      try {
        unlinkSync(file);
      } catch (e) {
        if (errno(e) !== "ENOENT") throw e;
      }
    },
    // Blocks the event loop while it waits (lease renewals and progress included); holds last milliseconds.
    pause: (ms) => void Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms),
  };
}

// ---- one writer at a time ----

// Two setup commands on one machine share this file, and a long one (the A17 walk waits minutes on a stack) writes
// between another's lines. Every append takes the lock, re-reads the chain's tail under it and chains to that; no
// command holds it between its lines, and a read takes it only to tell a half-written line from a real hole.
export const JOURNAL_LOCK = `${JOURNAL_NDJSON}.lock`;
// An append holds the lock for one read, one line and the two rendered files: milliseconds. A lock older than this is
// a writer that died holding it, and the next writer removes it and takes its own.
export const LOCK_STALE_MS = 10_000;
// Longer than the stale bound, so a dead writer's lock never refuses anyone.
export const LOCK_WAIT_MS = 15_000;
const LOCK_STEP_MS = 50;

// The refusals a person reads when the journal cannot take a line. Every sentence about this file lives here.
export class JournalRefusal extends Error {
  constructor(readonly lines: readonly string[]) {
    super(lines.join(" "));
    this.name = "JournalRefusal";
  }
}

export function journalBusyLines(dir: string): string[] {
  return [
    `Another \`warden setup\` command is writing to the journal in ${dir} and did not finish within ${LOCK_WAIT_MS / 1000} seconds.`,
    "This command stopped before writing its line. Let the other one finish and run this again — the install itself is",
    "unaffected, because every step's state is read from your environment and not from that file.",
  ];
}

// fork: the broken line follows an earlier line of this file. A line that follows a sha no line here has was removed.
export function journalBrokenLines(dir: string, reason: string, fork = false): string[] {
  return [
    `The journal in ${dir} does not verify: ${reason}.`,
    "Warden will not append onto a chain with a hole in it. Move that file aside and run this again — the install",
    "itself is unaffected, because every step's state is read from your environment and not from that file.",
    ...(fork
      ? [
          "That line follows an earlier line of this file, so two setup commands wrote here at once; releases before this",
          "one did not stop that.",
        ]
      : []),
  ];
}

function heldBy(io: JournalIo, lock: string): string | null {
  try {
    return io.exists(lock) ? io.read(lock) : null;
  } catch {
    return null;
  }
}

function withLock<T>(io: JournalIo, dir: string, token: string, body: () => T): T {
  const { claim, age, remove, pause } = io;
  if (claim === undefined || age === undefined || remove === undefined || pause === undefined) return body();
  const lock = join(dir, JOURNAL_LOCK);
  for (let waited = 0; !claim(lock, token); waited += LOCK_STEP_MS) {
    if (waited >= LOCK_WAIT_MS) throw new JournalRefusal(journalBusyLines(dir));
    const held = age(lock);
    if (held !== undefined && held >= LOCK_STALE_MS) remove(lock);
    else pause(LOCK_STEP_MS);
  }
  try {
    return body();
  } finally {
    // Only its own: a hold past the stale bound may have been taken over, and the lock there now is another writer's.
    if (heldBy(io, lock) === token) remove(lock);
  }
}

// The sweep runs on the WHOLE string and the cap is applied to what comes back.
const SWEEP_MAX = 64 * 1024;
const TOKEN_TAIL_MAX = 256;
const TOKEN_TAIL = new RegExp(`[A-Za-z0-9+/=_.:@-]{1,${TOKEN_TAIL_MAX}}$`);

export function boundedForSweep(text: string): string {
  return text.length <= SWEEP_MAX ? text : text.slice(0, SWEEP_MAX).replace(TOKEN_TAIL, "");
}

function clean(text: string | undefined): string | undefined {
  if (text === undefined) return undefined;
  return sweep(boundedForSweep(text), { keep: JOURNAL_KEEP }).text.slice(0, TEXT_MAX);
}

// A submitted parameter value is free text a person typed, and the template — not Warden — decides which values are
// NoEcho.
function cleanParameters(parameters: Readonly<Record<string, JournalParameter>>): Record<string, JournalParameter> {
  const out: Record<string, JournalParameter> = {};
  for (const [name, value] of Object.entries(parameters)) {
    out[name] = typeof value === "string" ? (clean(value) ?? "") : value;
  }
  return out;
}

// sha256 over the RFC 8785 form of the line without its two hash fields, then chained with the same chainHash the run
// manifests use: sha256(prev || body || install_id).
export function lineHash(body: Omit<JournalLine, "sha256">): Sha256Hex {
  const { prev_sha256, ...rest } = body;
  return chainHash(prev_sha256, canonicalHash(rest as unknown as JsonValue), body.install_id);
}

export interface Journal {
  readonly dir: string;
  readonly file: string;
  append(entry: JournalEntry, now: Date): JournalLine;
  lines(): readonly JournalLine[];
  render(): void;
}

export type JournalOpen = { ok: true; journal: Journal } | { ok: false; reason: string; fork: boolean };

// Opening a journal that is already there continues its chain — a resumed install writes into the same file under a new
// install id.
export function openJournal(dir: string, context: JournalContext, io: JournalIo = nodeJournalIo()): JournalOpen {
  const file = join(dir, JOURNAL_NDJSON);
  const token = `${context.install_id}\n`;
  const lines: JournalLine[] = [];
  const reread = (): JournalWalk => verifyJournal(io.exists(file) ? io.read(file) : "");
  if (io.exists(file)) {
    let walk = reread();
    // A read beside a writer can catch its line half written; the same read under the lock tells that from a hole.
    if (!walk.ok) walk = withLock(io, dir, token, reread);
    if (!walk.ok) return { ok: false, reason: walk.reason, fork: walk.fork === true };
    lines.push(...walk.lines);
  } else {
    io.mkdir(dir);
  }
  const journal: Journal = {
    dir,
    file,
    append: (entry, now) =>
      withLock(io, dir, token, () => {
        // The tail as it stands now, not as this command first read it: another command may have written since.
        const walk = reread();
        if (!walk.ok) throw new JournalRefusal(journalBrokenLines(dir, walk.reason, walk.fork === true));
        lines.splice(0, lines.length, ...walk.lines);
        return appendLine(entry, now);
      }),
    lines: () => lines,
    render() {
      io.write(join(dir, JOURNAL_HTML), renderJournalHtml(lines));
      io.write(join(dir, JOURNAL_MD), renderJournalMarkdown(lines));
    },
  };
  function appendLine(entry: JournalEntry, now: Date): JournalLine {
    const prev = lines.at(-1)?.sha256 ?? GENESIS_CHAIN_HASH;
    const last = lines.at(-1);
    const seq = last !== undefined && last.install_id === context.install_id ? last.seq + 1 : 1;
    const body: Omit<JournalLine, "sha256"> = {
      v: JOURNAL_VERSION,
      ts: now.toISOString(),
      install_id: context.install_id,
      seq,
      act_id: entry.act_id,
      event: entry.event,
      actor: context.actor,
      account: context.account,
      session_expires: context.sessionExpires,
      release: context.release,
      capabilities_sha256: context.capabilitiesSha256,
      acts_sha256: context.actsSha256,
      prev_sha256: prev,
      ...(entry.plan_sha256 === undefined ? {} : { plan_sha256: entry.plan_sha256 }),
      ...(entry.parameters === undefined ? {} : { parameters: cleanParameters(entry.parameters) }),
      ...(entry.stack_id === undefined ? {} : { stack_id: entry.stack_id }),
      ...(entry.change_set_id === undefined ? {} : { change_set_id: entry.change_set_id }),
      ...(entry.client_token === undefined ? {} : { client_token: entry.client_token }),
      ...(entry.status === undefined ? {} : { status: clean(entry.status) }),
      ...(entry.reason === undefined ? {} : { reason: clean(entry.reason) }),
      ...(entry.row === undefined ? {} : { row: entry.row }),
      ...(entry.evidence === undefined
        ? {}
        : {
            evidence: entry.evidence
              .slice(0, 24)
              .map((e) => ({ label: clean(e.label) ?? "", value: clean(e.value) ?? "" })),
          }),
      ...(entry.outcome ?? {}),
      ...(entry.release ?? {}),
    };
    const line = JournalLine.parse({ ...body, sha256: lineHash(body) });
    io.append(file, `${JSON.stringify(line)}\n`);
    lines.push(line);
    journal.render();
    return line;
  }
  return { ok: true, journal };
}

// ---- the outcome line ----

export interface OutcomeInput {
  act: ActId;
  started: Date;
  finished: Date;
  outcome: ActOutcomeKind;
  plan_sha256?: string;
  refusal?: string;
}

// One line per act run.
export function journalOutcome(journal: Journal, o: OutcomeInput): JournalLine {
  const duration = o.finished.getTime() - o.started.getTime();
  if (!(duration >= 0)) throw new Error(`${o.act}: a step cannot finish before it starts`);
  if (o.refusal !== undefined) RefusalId.parse(o.refusal);
  return journal.append(
    {
      act_id: o.act,
      event: "outcome",
      ...(o.plan_sha256 === undefined ? {} : { plan_sha256: o.plan_sha256 }),
      outcome: {
        started: o.started.toISOString(),
        finished: o.finished.toISOString(),
        outcome: o.outcome,
        duration_ms: duration,
        ...(o.refusal === undefined ? {} : { refusal: o.refusal }),
      },
    },
    o.finished,
  );
}

export interface ActTiming {
  act: string;
  started: string;
  finished: string;
  outcome: ActOutcomeKind;
  duration_ms: number;
  plan_sha256?: string;
  refusal?: string;
}

// The latest outcome of each act, in the order acts first appear.
export function actTimings(lines: readonly JournalLine[]): ActTiming[] {
  const latest = new Map<string, ActTiming>();
  for (const l of lines) {
    if (l.event !== "outcome" || l.started === undefined || l.finished === undefined || l.outcome === undefined)
      continue;
    const timing: ActTiming = {
      act: l.act_id,
      started: l.started,
      finished: l.finished,
      outcome: l.outcome,
      duration_ms: l.duration_ms ?? 0,
      ...(l.plan_sha256 === undefined ? {} : { plan_sha256: l.plan_sha256 }),
      ...(l.refusal === undefined ? {} : { refusal: l.refusal }),
    };
    // Map keeps the first insertion's place, so a re-run updates the act where it first appeared.
    latest.set(l.act_id, timing);
  }
  return [...latest.values()];
}

// ---- reading it back ----

export type JournalWalk =
  | { ok: true; lines: readonly JournalLine[] }
  | { ok: false; reason: string; lines: readonly JournalLine[]; fork?: boolean };

// Oldest to newest.
export function verifyJournal(text: string): JournalWalk {
  const lines: JournalLine[] = [];
  const rows = text.split("\n").filter((row) => row.trim() !== "");
  for (const [index, row] of rows.entries()) {
    const at = index + 1;
    let parsed: unknown;
    try {
      parsed = JSON.parse(row);
    } catch {
      return { ok: false, reason: `line ${at} is not JSON`, lines };
    }
    const line = JournalLine.safeParse(parsed);
    if (!line.success) {
      const where = line.error.issues[0]?.path.map(String).join(".") || "<root>";
      return { ok: false, reason: `line ${at} is not a journal line (at ${where})`, lines };
    }
    const expectedPrev = lines.at(-1)?.sha256 ?? GENESIS_CHAIN_HASH;
    if (line.data.prev_sha256 !== expectedPrev) {
      return {
        ok: false,
        reason: `line ${at} follows ${line.data.prev_sha256.slice(0, 12)}, not the line above it`,
        lines,
        fork: lines.some((l) => l.sha256 === line.data.prev_sha256),
      };
    }
    const { sha256, ...body } = line.data;
    if (lineHash(body) !== sha256) return { ok: false, reason: `line ${at} does not hash to its own sha256`, lines };
    const previous = lines.at(-1);
    const expectedSeq = previous !== undefined && previous.install_id === line.data.install_id ? previous.seq + 1 : 1;
    if (line.data.seq !== expectedSeq) {
      return {
        ok: false,
        reason: `line ${at} is seq ${line.data.seq} where its install's next line is ${expectedSeq}`,
        lines,
      };
    }
    lines.push(line.data);
  }
  return { ok: true, lines };
}

// What the verifier may say and what it may not.
export const NOT_YOURS_TO_EDIT =
  "a chain cannot detect lines removed from the end — `aws cloudformation describe-stack-events --stack-name <stack>` and `aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=cloudformation.amazonaws.com` are the record you do not control.";

export function verifyJournalSentence(walk: JournalWalk): string {
  if (walk.ok) {
    return walk.lines.length === 0
      ? "journal empty: no step has been recorded"
      : `journal unbroken up to line ${walk.lines.length}, chained from the first signature — ${NOT_YOURS_TO_EDIT}`;
  }
  return `BREAK: ${walk.reason}. Unbroken up to line ${walk.lines.length} before it. This file is tamper-evident, not tamper-proof — ${NOT_YOURS_TO_EDIT}`;
}

// ---- what a person reads ----

export const JOURNAL_HEADER = `This file records setup steps in order. It is tamper-evident, not tamper-proof: you hold it and could rewrite it whole, and a chain cannot detect lines removed from its end. ${SETUP_AUDIT_WORDS} To read the records AWS keeps, use \`aws cloudformation describe-stack-events --stack-name <stack>\` and \`aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=cloudformation.amazonaws.com\`.`;

function detailLines(line: JournalLine): string[] {
  const out: string[] = [];
  if (line.status !== undefined) out.push(`status ${line.status}`);
  if (line.reason !== undefined) out.push(line.reason);
  if (line.plan_sha256 !== undefined) out.push(`plan ${line.plan_sha256.slice(0, 16)}…`);
  if (line.stack_id !== undefined) out.push(line.stack_id);
  if (line.change_set_id !== undefined) out.push(line.change_set_id);
  if (line.client_token !== undefined) out.push(`client token ${line.client_token.slice(0, 16)}…`);
  if (line.row !== undefined) out.push(`verified by ${line.row}`);
  for (const e of line.evidence ?? []) out.push(`${e.label}: ${e.value}`);
  for (const [name, value] of Object.entries(line.parameters ?? {})) out.push(`${name} = ${parameterText(value)}`);
  return out;
}

export function renderJournalMarkdown(lines: readonly JournalLine[]): string {
  const out = ["# Warden AI setup journal", "", JOURNAL_HEADER, ""];
  const first = lines[0];
  if (first !== undefined) {
    out.push(`Acting as \`${first.actor}\` in account ${first.account}, release ${first.release}.`, "");
  }
  out.push("| when | step | event | detail |", "| --- | --- | --- | --- |");
  for (const line of lines) {
    const detail = detailLines(line).join("<br>").replaceAll("|", "\\|");
    out.push(`| ${line.ts} | ${line.act_id} | ${line.event} | ${detail} |`);
  }
  out.push("", `${lines.length} lines. ${NOT_YOURS_TO_EDIT}`, "");
  return out.join("\n");
}

export function renderJournalHtml(lines: readonly JournalLine[]): string {
  const rows = lines
    .map((line) => {
      const detail = detailLines(line)
        .map((d) => `<div>${escHtml(d)}</div>`)
        .join("");
      return `<tr><td class="ts">${escHtml(line.ts)}</td><td>${escHtml(line.act_id)}</td><td class="ev ${escHtml(line.event)}">${escHtml(line.event)}</td><td>${detail}</td></tr>`;
    })
    .join("\n");
  const first = lines[0];
  const who =
    first === undefined
      ? ""
      : `<p class="who">Acting as <code>${escHtml(first.actor)}</code> in account ${escHtml(first.account)}, release ${escHtml(first.release)}.</p>`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Warden AI setup journal</title>
<style>
body{margin:0;padding:24px;font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#1d2433;background:#f7f7f5}
@media (prefers-color-scheme:dark){body{color:#e6e8ee;background:#0f1115}table{background:#171a21}td,th{border-color:#2a2f3a}}
h1{font-size:20px;margin:0 0 8px}p.note{color:#5b6475;max-width:70ch}
table{border-collapse:collapse;width:100%;background:#fff}
td,th{border:1px solid #e3e5ea;padding:6px 8px;text-align:left;vertical-align:top;font-size:13px}
td.ts{white-space:nowrap;font-variant-numeric:tabular-nums}
td.ev{font-weight:600}td.ev.failed,td.ev.diverged{color:#b42318}td.ev.verified{color:#177245}td.ev.unknown{color:#a15c07}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
</style></head><body>
<h1>Warden AI setup journal</h1>
<p class="note">${escHtml(JOURNAL_HEADER)}</p>
${who}
<table><thead><tr><th>when</th><th>step</th><th>event</th><th>detail</th></tr></thead>
<tbody>
${rows}
</tbody></table>
<p class="note">${lines.length} lines. ${escHtml(NOT_YOURS_TO_EDIT)}</p>
</body></html>
`;
}
