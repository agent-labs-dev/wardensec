import { lstatSync, realpathSync } from "node:fs";
import { basename, dirname, resolve, sep } from "node:path";
import { createInterface, type Interface } from "node:readline/promises";
import { evidenceLine, evidenceOf } from "../authority/evidence.js";
import { MAX_SEQ } from "../authority/kernel/body.js";
import { lockRow } from "../authority/kernel/classes.js";
import { isNow } from "../authority/kernel/clock.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { census } from "../authority/kernel/quorum.js";
import { MAX_RECORD_BYTES } from "../authority/kernel/record.js";
import { MAX_MAILBOX_OBJECTS } from "../authority/kernel/walk.js";
import { isClean } from "../authority/lkg.js";
import type { Folded } from "../authority/snapshot.js";
import { publishReady } from "../console/authority/proof-forms.js";
import { WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { sha256Hex } from "../model/primitives.js";
import { PublicationCheckTimeout } from "../notary/publication-invoke.js";
import {
  isPublicationDecision,
  type PublicationReference,
  type PublicationState,
  sameHead as sameLink,
  samePublicationState,
} from "../notary/publication-state.js";
import { ownTerminalStdout } from "../obs/stdio-guard.js";
import {
  canonicalJson,
  duration,
  MAX_WDPROOF_BYTES,
  parseStrictJson,
  report,
  verifyWdproof,
} from "../proof/wdp2/wdproof-verify.mjs";
import {
  endedPublishOutcome,
  findApproval,
  isSignedResponse,
  keeperChoices,
  makeSigningLink,
  type Operation,
} from "./publication-approval.js";
import {
  objectOf,
  type PartialVerdict,
  type RequestSite,
  requestSite,
  sendApproval,
  utc,
  verifiedPartial,
} from "./publication-service.js";
import { hasOwnWords, operatorCause, PublicationRefusal } from "./stop-format.js";
import { CLI_FAILURE_CAUSES, PUBLICATION_SERVICE_WORDS, PUBLICATION_WORDS, publicationDisclosure } from "./words.js";

export interface PublicationPort {
  read(path: string, limit: number, label: string): Buffer;
  ledger(): Promise<Folded>;
  observe(ref: PublicationReference): Promise<unknown>;
  submit(bytes: Buffer): Promise<number>;
  out(lines: readonly string[]): void;
  /** Takes a failure, so stdout holds the report alone. */
  fail(lines: readonly string[]): void;
  /** Records an error whose message is not printed. */
  record?: (error: unknown) => void;
  question?: (prompt: string) => Promise<string>;
  request?: RequestSite;
  clock?: () => number;
}

type Approval = NonNullable<Awaited<ReturnType<typeof findApproval>>>;

/** When the publication hold ends: the kernel's own lock, and nothing after it. */
function holdEnds(approval: Approval): number {
  return Math.max(approval.decision.apply_at ?? 0, approval.decision.effective_at ?? 0);
}
/** The wait this install's publication still faces, for planning only: the access row's applicable lock. */
function holdHorizonMs(state: FoldState): number {
  const row = lockRow("access");
  return (isSoloInstall(state) ? row.solo_lock_s : row.lock_s) * 1000;
}

const { expired, nextPublication, recordsChanged: moved } = PUBLICATION_WORDS;

type FileContext = {
  readonly file: string;
  readonly statement: string;
  readonly seal: string;
  readonly expires: number;
  readonly origin: unknown;
  readonly proof: PartialVerdict;
};

const MAX_LEDGER_AGE_MS = 60_000;
const READ_PART_WORDS = {
  hub: "the list of signed records",
  mailbox: "the list of pending signed records",
  tags: "the install’s ledger binding",
  checkpoint: "the independent ledger checkpoint",
};
const PREVIEW_MOVE_NAMES: Readonly<Record<string, string>> = {
  read: "reads",
  user: "decoy users",
  key: "decoy keys",
  role: "decoy roles",
};

const isSoloInstall = (state: FoldState): boolean => census(state.roster.keepers) <= 1;

/** Extra details the public Proof page shows beyond the standalone verifier's summary words. */
export function publicPreviewLines(statement: unknown): string[] {
  const st = objectOf(statement);
  if (!st || !Array.isArray(st.steps)) return [];
  const time = (seconds: unknown): string => (typeof seconds === "number" ? duration(seconds) : "—");
  const lines: string[] = [PUBLICATION_WORDS.publicPageDetailsHeading];
  for (const raw of st.steps) {
    const step = objectOf(raw);
    if (!step || typeof step.move !== "string") continue;
    const label = PREVIEW_MOVE_NAMES[step.move] ?? step.move;
    let line = `  ${label}: first seen ${time(step.first_seen_s)}, last seen ${time(step.worst_seen_s)}`;
    if (step.contained !== null) {
      line += ` · median containment ${time(step.median_contained_s)}, worst containment ${time(step.worst_contained_s)}`;
    }
    lines.push(line);
  }
  const coverage = objectOf(st.coverage);
  if (coverage) {
    lines.push(
      `  coverage: ${coverage.accounts_watched} of ${coverage.accounts_in_org} accounts watched, ${coverage.regions} Regions · trail ${coverage.trail_ok ? "OK" : "check failed"}`,
    );
  }
  const open = objectOf(st.open_findings);
  if (open) {
    lines.push(`  open findings: ${open.critical} critical, ${open.high} high, ${open.medium} medium, ${open.low} low`);
  }
  return lines;
}

function onlineCheckLines(proof: PartialVerdict): string[] {
  const st = objectOf(proof.statement);
  const release = objectOf(st?.release);
  const version = typeof release?.version === "string" ? release.version : "";
  const fingerprints = [...new Set(proof.keys.map((key) => key.spki_sha256))];
  return [
    PUBLICATION_WORDS.onlineChecksHeading,
    ...(version ? [PUBLICATION_WORDS.onlineCheckRelease(version)] : []),
    PUBLICATION_WORDS.onlineCheckDns(proof.dns.name, fingerprints),
    PUBLICATION_WORDS.onlineCheckWithdrawal,
  ];
}

function assertLedger(ledger: Folded, file: FileContext, now: number) {
  const report = ledger.report;
  if (ledger.from !== "aws" || report === null) throw new PublicationRefusal(PUBLICATION_WORDS.missingReadReport);
  if (report.unread.length > 0)
    throw new PublicationRefusal(
      PUBLICATION_WORDS.unread(report.unread.map((part) => READ_PART_WORDS[part]).join(", ")),
    );
  if (ledger.input.capped || report.capped !== null) throw new PublicationRefusal(PUBLICATION_WORDS.recordLimit);
  const gaps = evidenceOf(ledger.state);
  if (gaps.length > 0) throw new PublicationRefusal(gaps.map(evidenceLine).join(" "));
  if (report.unfetched > 0 || ledger.state.degraded === "unfetchable")
    throw new PublicationRefusal(PUBLICATION_WORDS.unfetchedRecords);
  if (!isClean(ledger.state) || ledger.input.hub === null || ledger.input.mailbox === null)
    throw new PublicationRefusal(PUBLICATION_WORDS.invalidChain);
  if (
    !isNow(ledger.now) ||
    !ledger.aws_answers ||
    ledger.skewed ||
    now - ledger.now.early > MAX_LEDGER_AGE_MS ||
    ledger.now.late - now > MAX_LEDGER_AGE_MS
  )
    throw new PublicationRefusal(PUBLICATION_WORDS.staleRead);
  const install = ledger.state.install;
  const seal = objectOf(parseStrictJson(file.seal));
  if (
    !install ||
    install.signing_origin !== file.origin ||
    seal?.instance_id !== install.instance_id ||
    seal.hub_account_id !== install.hub_account_id ||
    seal.generation !== install.generation
  )
    throw new PublicationRefusal(PUBLICATION_WORDS.otherInstall);
}

function stateRefusal(approval: Approval): string | null {
  if (approval.decision.status === "vetoed") return PUBLICATION_WORDS.approvalVetoed;
  if (approval.decision.status === "withdrawn") return PUBLICATION_WORDS.approvalWithdrawn;
  if (approval.decision.status !== "applied") return PUBLICATION_WORDS.approvalWaiting;
  return null;
}

function canonicalPath(path: string): string | null {
  const segments: string[] = [];
  let current = path;
  for (;;) {
    let exists = true;
    try {
      lstatSync(current);
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== "ENOENT") return null;
      exists = false;
    }
    if (exists) {
      try {
        const base = realpathSync(current);
        return segments.length === 0 ? base : resolve(base, ...segments.reverse());
      } catch {
        return null;
      }
    }
    const parent = dirname(current);
    if (parent === current) return null;
    segments.push(basename(current));
    current = parent;
  }
}

export function insideWork(path: string, workdir: string = process.cwd()): boolean {
  try {
    const root = realpathSync(workdir);
    const target = canonicalPath(resolve(root, path));
    if (target === null || target === root) return false;
    const prefix = root.endsWith(sep) ? root : `${root}${sep}`;
    return target.startsWith(prefix);
  } catch {
    return false;
  }
}

async function sign(
  operation: Operation,
  context: FileContext,
  target: string | undefined,
  ledger: Folded,
  question: (prompt: string) => Promise<string>,
  port: PublicationPort,
): Promise<{ approval: Approval; ledger: Folded }> {
  const choices = keeperChoices(ledger.state, context.proof.keys);
  let choice = choices[0];
  if (choices.length > 1) {
    port.out(choices.map(({ actor }, i) => `${i + 1}. Approver ${actor}`));
    const selected = (await question("Choose your approver number: ")).trim();
    choice = choices[Number(selected) - 1];
  }
  if (!choice) throw new PublicationRefusal(PUBLICATION_WORDS.inactiveApprover);
  const link = await makeSigningLink(
    ledger,
    operation,
    context.statement,
    operation === "publish" ? sha256Hex(context.seal) : (target ?? ""),
    choice,
  );
  port.out([PUBLICATION_WORDS.signingLink(link.url)]);
  const path = (await question(PUBLICATION_WORDS.signedRecordPath)).trim();
  if (!path || !insideWork(path)) throw new PublicationRefusal(PUBLICATION_WORDS.recordOutsideDirectory);
  const raw = port.read(path, MAX_RECORD_BYTES, "signed approval");
  if (!(await isSignedResponse(raw, link.body, context.file, operation)))
    throw new PublicationRefusal(PUBLICATION_WORDS.wrongSignedResponse);
  const code = await port.submit(raw);
  const current = await port.ledger();
  assertLedger(current, context, (port.clock ?? Date.now)());
  const approval = await findApproval(current, operation, context.file, target, link.body);
  if (!approval)
    throw new PublicationRefusal(
      code === ExitCode.OK ? PUBLICATION_WORDS.acceptedButMissing : PUBLICATION_WORDS.recordNotConfirmed,
    );
  return { approval, ledger: current };
}

function assertRecordedApproval(
  approval: NonNullable<Awaited<ReturnType<typeof findApproval>>>,
  state: FoldState,
  expires: number,
  now: number,
) {
  if (approval.decision.status === "pending") {
    if (now + holdHorizonMs(state) >= expires) throw new PublicationRefusal(PUBLICATION_WORDS.expiresDuringHold);
    return;
  }
  if (!["locked", "applied"].includes(approval.decision.status))
    throw new PublicationRefusal(stateRefusal(approval) as string);
  const until = holdEnds(approval);
  // Expiry is judged against the hold's own end (the lock's effective time); the settle window after it is the
  // kernel's maturation lag, not part of the hold the file must outlive to be recorded.
  const holdEnd = approval.decision.effective_at ?? until;
  if (holdEnd >= expires) throw new PublicationRefusal(PUBLICATION_WORDS.expiresDuringHold);
}

async function prepare(
  path: string,
  context: FileContext,
  question: (prompt: string) => Promise<string>,
  requireTerminal: () => void,
  port: PublicationPort,
) {
  const clock = port.clock ?? Date.now;
  const ledger = await port.ledger();
  assertLedger(ledger, context, clock());
  let approval = await findApproval(ledger, "publish", context.file);
  if (approval) {
    assertRecordedApproval(approval, ledger.state, context.expires, clock());
  } else {
    if (clock() + holdHorizonMs(ledger.state) >= context.expires)
      throw new PublicationRefusal(PUBLICATION_WORDS.expiresBeforePublication);
    // Before any output: without a prompt nothing can be approved, so stdout stays empty.
    requireTerminal();
  }
  port.out(report(context.proof));
  port.out(publicPreviewLines(context.proof.statement));
  port.out(onlineCheckLines(context.proof));
  if (!approval) {
    port.out(publicationDisclosure(isSoloInstall(ledger.state)));
    if ((await question(PUBLICATION_WORDS.confirmPublish)) !== "publish") {
      port.fail([PUBLICATION_WORDS.publicSharingDeclined]);
      return ExitCode.FAILED;
    }
    const signed = await sign("publish", context, undefined, ledger, question, port);
    approval = signed.approval;
    assertRecordedApproval(approval, signed.ledger.state, context.expires, clock());
  }
  if (approval.decision.status === "pending") {
    port.out([PUBLICATION_WORDS.approvalRecorded, PUBLICATION_WORDS.approvalNeedsQuorum(path)]);
    return ExitCode.OK;
  }
  const until = holdEnds(approval);
  if (until >= context.expires) {
    port.out([PUBLICATION_WORDS.approvalRecorded, PUBLICATION_WORDS.expiresBeforeSubmission]);
    return ExitCode.OK;
  }
  port.out([PUBLICATION_WORDS.approvalRecorded, nextPublication(path, until)]);
  return ExitCode.OK;
}

function failureLine(port: PublicationPort, error: unknown): string {
  if (error instanceof PublicationRefusal || error instanceof PublicationCheckTimeout) return error.message;
  const known = error instanceof WardenError;
  if (!known || !hasOwnWords(error)) port.record?.(error);
  return known ? operatorCause(error, CLI_FAILURE_CAUSES[error.code]) : PUBLICATION_WORDS.requestFailed;
}

async function observe(port: PublicationPort, ref: PublicationReference): Promise<PublicationState> {
  let body: ReturnType<typeof objectOf>;
  try {
    body = objectOf(await port.observe(ref));
  } catch (error) {
    if (error instanceof PublicationCheckTimeout) throw error;
    throw new PublicationRefusal(PUBLICATION_WORDS.recordCheckFailed);
  }
  if (body?.outcome === "no_such_publication" && body.status === 404 && Object.keys(body).length === 2)
    throw new PublicationRefusal(PUBLICATION_WORDS.publicationMissing);
  const refused = body?.outcome === "refused" && Object.keys(body).length === 3;
  if (refused && body?.status === 400 && body.reason === "bad_request")
    throw new PublicationRefusal(PUBLICATION_WORDS.oldInstall);
  if (refused && body?.status === 503 && body.reason === "unavailable")
    throw new PublicationRefusal(PUBLICATION_WORDS.incompleteRead);
  const observation = objectOf(body?.publication);
  const hash = /^[0-9a-f]{64}$/;
  const linkOf = (value: unknown) => {
    const head = objectOf(value);
    return head &&
      typeof head.seq === "number" &&
      Number.isSafeInteger(head.seq) &&
      head.seq >= ref.seq &&
      head.seq <= MAX_SEQ &&
      Object.keys(head).length === 2 &&
      typeof head.hash === "string" &&
      hash.test(head.hash)
      ? { seq: head.seq, hash: head.hash }
      : null;
  };
  const start = linkOf(observation?.head_start);
  const end = linkOf(observation?.head_end);
  const mailbox = objectOf(observation?.mailbox);
  const withdrawal = objectOf(observation?.withdrawal);
  const signedRecord = (value: unknown): value is string =>
    typeof value === "string" && value.length > 0 && value.length <= MAX_RECORD_BYTES;
  if (
    !observation ||
    body?.outcome !== "publication_state" ||
    body.status !== 200 ||
    Object.keys(body).length !== 3 ||
    Object.keys(observation).length !==
      5 + Number(observation.signed !== undefined) + Number(observation.withdrawal !== undefined) ||
    !start ||
    !end ||
    !mailbox ||
    typeof mailbox.count !== "number" ||
    !Number.isSafeInteger(mailbox.count) ||
    mailbox.count < 0 ||
    mailbox.count > MAX_MAILBOX_OBJECTS ||
    Object.keys(mailbox).length !== 2 ||
    typeof mailbox.hash !== "string" ||
    !hash.test(mailbox.hash) ||
    !isPublicationDecision(observation.decision) ||
    typeof observation.signer_active !== "boolean" ||
    (observation.signed !== undefined && (observation.decision !== "vetoed" || !signedRecord(observation.signed))) ||
    (observation.withdrawal !== undefined &&
      (observation.decision !== "applied" ||
        !withdrawal ||
        Object.keys(withdrawal).length !== 2 ||
        (withdrawal.signed !== null && !signedRecord(withdrawal.signed)) ||
        typeof withdrawal.signer_active !== "boolean"))
  )
    throw new PublicationRefusal(PUBLICATION_WORDS.unconfirmedRead);
  if (!sameLink(start, end)) throw new PublicationRefusal(moved);
  return {
    head_start: start,
    head_end: end,
    mailbox: { count: mailbox.count, hash: mailbox.hash },
    decision: observation.decision,
    signer_active: observation.signer_active,
    ...(typeof observation.signed === "string" ? { signed: observation.signed } : {}),
    ...(withdrawal && typeof withdrawal.signer_active === "boolean"
      ? {
          withdrawal: {
            signed: typeof withdrawal.signed === "string" ? withdrawal.signed : null,
            signer_active: withdrawal.signer_active,
          },
        }
      : {}),
  };
}

function observedRefusal(observed: PublicationState, step: "resume" | "withdraw", approval?: Approval): string | null {
  if (observed.decision === "vetoed") return PUBLICATION_WORDS.publicationVetoed;
  if (observed.decision === "withdrawn") return PUBLICATION_WORDS.approvalWithdrawn;
  if (observed.decision === "applied") {
    if (step === "resume") {
      return !observed.withdrawal && observed.signer_active ? null : PUBLICATION_WORDS.actionUnconfirmed;
    }
    if (!approval) return !observed.withdrawal ? null : PUBLICATION_WORDS.actionUnconfirmed;
    const withdrawal = observed.withdrawal;
    if (withdrawal?.signer_active && withdrawal.signed) {
      const signed = objectOf(parseStrictJson(withdrawal.signed));
      if (
        signed?.body_c14n === approval.record.body_c14n &&
        canonicalJson(signed.sig) === canonicalJson(approval.record.sig)
      )
        return null;
    }
  }
  return PUBLICATION_WORDS.actionUnconfirmed;
}

function sameHead(ledger: Folded, observed: PublicationState) {
  return ledger.state.head !== null && sameLink(ledger.state.head, observed.head_start);
}

async function send(
  step: "resume" | "withdraw",
  path: string,
  context: FileContext,
  question: (prompt: string) => Promise<string>,
  port: PublicationPort,
) {
  const clock = port.clock ?? Date.now;
  const request = port.request ?? requestSite;
  const operation = step === "withdraw" ? "withdraw" : "publish";
  let ledger = await port.ledger();
  assertLedger(ledger, context, clock());
  if (step === "resume" && clock() >= context.expires) throw new PublicationRefusal(expired(context.expires));
  let target: string | undefined;
  let publication: Approval | null = null;
  if (step === "withdraw") {
    const matching = ledger.state.proof_records.publishes.filter(
      (entry) => entry.statement_sha256 === context.proof.statement_sha256 && entry.level === "public",
    );
    const live = matching.filter((entry) => entry.withdrawn_at === null);
    if (live.length > 1) throw new PublicationRefusal(PUBLICATION_WORDS.oneApprovalRequired);
    const chosen = live[0] ?? (matching.length === 1 ? matching[0] : undefined);
    if (!chosen) throw new PublicationRefusal(PUBLICATION_WORDS.oneApprovalRequired);
    target = chosen.body_sha256;
    publication = await findApproval(ledger, "publish", context.file, target);
    if (publication?.decision.status !== "applied")
      throw new PublicationRefusal(PUBLICATION_WORDS.originalApprovalMissing);
  }
  let approval = await findApproval(ledger, operation, context.file, target);
  if (!approval) {
    if (step === "resume") {
      const ended = await endedPublishOutcome(ledger, context.file);
      if (ended === "vetoed") throw new PublicationRefusal(PUBLICATION_WORDS.approvalVetoed);
      if (ended === "withdrawn") throw new PublicationRefusal(PUBLICATION_WORDS.approvalWithdrawn);
      if (ended === "taken_back") throw new PublicationRefusal(PUBLICATION_WORDS.approvalTakenBack);
      throw new PublicationRefusal(PUBLICATION_WORDS.noSignedApproval(path));
    }
    const ref =
      publication?.decision.seq == null || !target ? null : { seq: publication.decision.seq, body_sha256: target };
    if (!ref) throw new PublicationRefusal(PUBLICATION_WORDS.originalApprovalMissing);
    const beforeSigning = await observe(port, ref);
    const refusal = observedRefusal(beforeSigning, step);
    if (refusal) throw new PublicationRefusal(refusal);
    if (!sameHead(ledger, beforeSigning)) throw new PublicationRefusal(moved);
    ({ ledger, approval } = await sign(operation, context, target, ledger, question, port));
  }
  if (step === "resume" && approval.decision.status === "pending") {
    throw new PublicationRefusal(PUBLICATION_WORDS.approvalNeedsQuorum(path));
  }
  const until = holdEnds(approval);
  if (
    step === "resume" &&
    ["locked", "applied"].includes(approval.decision.status) &&
    Math.min(ledger.now.early, clock()) < until
  )
    throw new PublicationRefusal(nextPublication(path, until));
  const original = publication ?? approval;
  if (original.decision.seq === null) throw new PublicationRefusal(PUBLICATION_WORDS.approvalPositionMissing);
  const ref = { seq: original.decision.seq, body_sha256: original.signed.body_sha256 };
  const initialRefusal = stateRefusal(approval);
  if (initialRefusal) throw new PublicationRefusal(initialRefusal);
  const observed = await observe(port, ref);
  const observationRefusal = observedRefusal(observed, step, approval);
  if (observationRefusal) throw new PublicationRefusal(observationRefusal);
  ledger = await port.ledger();
  assertLedger(ledger, context, clock());
  if (!sameHead(ledger, observed)) throw new PublicationRefusal(moved);
  const exact = await findApproval(ledger, operation, context.file, target, approval.record.body_c14n);
  if (!exact) throw new PublicationRefusal(moved);
  const selected = exact;
  const check = () => {
    if (step === "resume" && clock() >= context.expires) return expired(context.expires);
    assertLedger(ledger, context, clock());
    const refusal = stateRefusal(selected);
    if (refusal) return refusal;
    const signer = selected.record.sig?.credential_id;
    const active = keeperChoices(ledger.state, context.proof.keys).some(
      (choice) => signer !== undefined && choice.allowed.includes(signer),
    );
    if (!active) return PUBLICATION_WORDS.passkeyInactive;
    if (step === "withdraw") return null;
    if (selected.decision.seq === null) return PUBLICATION_WORDS.approvalAbsent;
    const ready = publishReady(ledger.state, selected.decision.seq, ledger.now.early, context.statement);
    if (ready.ok && ready.body_sha256 === selected.signed.body_sha256) return null;
    return !ready.ok && ready.refusal === "taken_back"
      ? PUBLICATION_WORDS.approvalTakenBack
      : PUBLICATION_WORDS.approvalMismatch;
  };
  let requestRefused: string | null = null;
  let sent = false;
  const guardedRequest: RequestSite = async (url, init) => {
    if (requestRefused !== null) throw new PublicationRefusal(requestRefused);
    try {
      if (step === "resume" && clock() >= context.expires) throw new PublicationRefusal(expired(context.expires));
      const latest = await observe(port, ref);
      if (!samePublicationState(observed, latest))
        throw new PublicationRefusal(observedRefusal(latest, step, selected) ?? moved);
      if (step === "resume" && clock() >= context.expires) throw new PublicationRefusal(expired(context.expires));
      const refusal = check();
      if (refusal) throw new PublicationRefusal(refusal);
    } catch (error) {
      requestRefused = failureLine(port, error);
      throw error;
    }
    const previouslySent = sent;
    if (init.method === "POST") sent = true;
    if (step === "resume" && clock() >= context.expires) {
      sent = previouslySent;
      requestRefused = expired(context.expires);
      throw new PublicationRefusal(requestRefused);
    }
    return request(url, init);
  };
  const result = await sendApproval({
    operation,
    file: context.file,
    approval: selected.record,
    now: clock(),
    clock,
    request: guardedRequest,
    check,
  });
  if (requestRefused) {
    if (!sent) throw new PublicationRefusal(requestRefused);
    port.fail([requestRefused]);
  }
  (result.ok ? port.out : port.fail)([result.line]);
  return result.ok ? ExitCode.OK : ExitCode.FAILED;
}

function signedText(bytes: Buffer): string {
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new PublicationRefusal(PUBLICATION_WORDS.originalFileRequired);
  }
}

export async function runPublication(step: "prepare" | "resume" | "withdraw", path: string, port: PublicationPort) {
  let terminal: Interface | undefined;
  const requireTerminal = () => {
    if (!port.question && !process.stdin.isTTY) throw new PublicationRefusal(PUBLICATION_WORDS.terminalRequired);
  };
  const question =
    port.question ??
    ((prompt: string) => {
      requireTerminal();
      terminal ??= createInterface({ input: process.stdin, output: ownTerminalStdout() });
      return terminal.question(prompt);
    });
  try {
    if (!insideWork(path)) throw new PublicationRefusal(PUBLICATION_WORDS.fileOutsideDirectory);
    const bytes = port.read(path, MAX_WDPROOF_BYTES, "signed file");
    const now = (port.clock ?? Date.now)();
    const file = signedText(bytes);
    const doc = objectOf(parseStrictJson(file));
    const validity = objectOf(objectOf(doc?.statement)?.validity);
    const verifiedAt = step === "prepare" ? now : (utc(validity?.issued) ?? now);
    const verdict = await verifyWdproof(bytes, Math.min(verifiedAt, now));
    const proof = verifiedPartial(verdict);
    if (!proof) {
      port.fail(report(verdict));
      if (verdict.outcome === "not_verified") {
        const expires = utc(validity?.expires);
        if (verdict.code === "expired" && expires !== null) port.fail([expired(expires)]);
      } else {
        port.fail([PUBLICATION_SERVICE_WORDS.unverifiedOnlineChecks]);
      }
      return ExitCode.FAILED;
    }
    const statement = canonicalJson(doc?.statement);
    const seal = objectOf(doc?.seal)?.body_c14n;
    const expires = utc(validity?.expires);
    if (!statement || typeof seal !== "string" || expires === null)
      throw new PublicationRefusal(PUBLICATION_WORDS.originalFileRequired);
    const context = { file, statement, seal, proof, expires, origin: objectOf(doc?.party)?.origin };
    return step === "prepare"
      ? await prepare(path, context, question, requireTerminal, port)
      : await send(step, path, context, question, port);
  } catch (error) {
    port.fail([failureLine(port, error)]);
    return ExitCode.FAILED;
  } finally {
    terminal?.close();
  }
}
