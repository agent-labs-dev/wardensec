import { bootstrapWindow } from "../gate/mode.js";
import type { AwsCaller } from "../install/aws-call.js";
import { SILENCE_COUNTS_FROM } from "../install/contract.js";
import { sealSetupLicense } from "../license/setup-carry.js";
import { consoleHostnameFor } from "../model/hostnames.js";
import { firstFullScanDeadline, silenceStartMs } from "../model/scan-deadline.js";
import { readStack } from "./a06c.js";
import { ACT } from "./act-record.js";
import { type Answers, ownerEmailOf } from "./answers.js";
import type { SetupAws } from "./aws.js";
import { readLedger } from "./gate-client.js";
import {
  drawSetupCode,
  GENESIS_COMMITMENT,
  GENESIS_PARAMETER,
  readPositionZero,
  setupWordsWalkLines,
} from "./genesis.js";
import type { Journal, JournalLine } from "./journal.js";
import type { Survey } from "./verify.js";

export const SETUP_CODE_STATUS = "setup code drawn";
export const SETUP_CODE_LANDED = "setup code put on the hub";

const drewOrLanded = (line: JournalLine): boolean =>
  (line.act_id === "A06" && line.event === "shown" && line.status === SETUP_CODE_STATUS) ||
  (line.act_id === ACT.newCode && line.event === "executed" && line.status === SETUP_CODE_LANDED);

/** The newest of a walk's draw and an A06b that carried redrawn words to the hub. */
export function drawnCommitment(journal: Pick<Journal, "lines">): string | undefined {
  for (const line of [...journal.lines()].reverse()) {
    if (!drewOrLanded(line)) continue;
    const value = line.parameters?.[GENESIS_PARAMETER];
    return typeof value === "string" && GENESIS_COMMITMENT.test(value) ? value : undefined;
  }
  return undefined;
}

export async function hubClosingFacts(aws: AwsCaller): Promise<{ commitment?: string; firstFullScanDue?: number }> {
  try {
    const hub = await readStack(aws, "wardensec-hub");
    const value = hub?.parameters[GENESIS_PARAMETER];
    const created = silenceStartMs(hub?.parameters[SILENCE_COUNTS_FROM]) ?? hub?.created_ms;
    return {
      ...(typeof value === "string" && GENESIS_COMMITMENT.test(value) ? { commitment: value } : {}),
      ...(created === undefined ? {} : { firstFullScanDue: firstFullScanDeadline(created) }),
    };
  } catch {
    return {};
  }
}

export async function hubCommitment(aws: AwsCaller): Promise<string | undefined> {
  return (await hubClosingFacts(aws)).commitment;
}

export interface SetupWordsDeps {
  journal: Pick<Journal, "append">;
  answers: Answers;
  drawBytes: ((n: number) => Uint8Array) | undefined;
  say(lines: readonly string[]): void;
  now(): Date;
}

/**
 * Words drawn in memory: their commitment, the lines that show them, and `keep`, which journals the commitment. A
 * caller shows and keeps them in one step, so a run stopped before that leaves no commitment for words nobody saw.
 */
export interface PendingWords {
  readonly code: string;
  readonly commitment: string;
  readonly lines: readonly string[];
  keep(): void;
  sealLicense(token: string): Buffer;
}

export function drawPendingWords(d: Omit<SetupWordsDeps, "say">): PendingWords {
  const drawn = drawSetupCode(d.drawBytes, ownerEmailOf(d.answers));
  return {
    code: drawn.code,
    commitment: drawn.commitment,
    sealLicense: (token) => sealSetupLicense(token, drawn.code, drawn.commitment),
    lines: setupWordsWalkLines(drawn, consoleHostnameFor(d.answers.zone), ownerEmailOf(d.answers)),
    keep: () =>
      d.journal.append(
        {
          act_id: "A06",
          event: "shown",
          status: SETUP_CODE_STATUS,
          parameters: { [GENESIS_PARAMETER]: drawn.commitment },
        },
        d.now(),
      ),
  };
}

export function drawSetupWords(d: SetupWordsDeps): string {
  const pending = drawPendingWords(d);
  d.say(["", ...pending.lines, ""]);
  pending.keep();
  return pending.commitment;
}

/** Journaled when A06b lands, so the words on this machine are read as the ones it carried. */
export function journalLandedCode(
  journal: Pick<Journal, "append">,
  actId: string,
  params: Readonly<Record<string, string>>,
  now: Date,
): void {
  const value = params[GENESIS_PARAMETER];
  if (actId !== ACT.newCode || value === undefined || !GENESIS_COMMITMENT.test(value)) return;
  journal.append(
    { act_id: actId, event: "executed", status: SETUP_CODE_LANDED, parameters: { [GENESIS_PARAMETER]: value } },
    now,
  );
}

/** Whether new words could still reach the hub through A06b, read as the install service reads it. */
export type CodeWindow =
  | { readonly state: "open" }
  | { readonly state: "shut"; readonly detail: string }
  | { readonly unread: string };

// The window is the install service's own (bootstrapWindow); shut only before the first signature, since after it
// the close is the approvers' and A06b answers for itself. No gate stack is no install yet.
export async function setupCodeWindow(aws: SetupAws, account: string, now: number): Promise<CodeWindow> {
  let gate: Awaited<ReturnType<typeof readStack>>;
  try {
    gate = await readStack(aws, "wardensec-gate");
  } catch {
    return { unread: "wardensec-gate was not read" };
  }
  if (gate === null) return { state: "open" };
  if (gate.created_ms === undefined) return { unread: "wardensec-gate's creation time was not read" };
  const window = bootstrapWindow({ params: gate.parameters, created_ms: gate.created_ms }, now);
  if (window.open) return { state: "open" };
  const at = await readLedger(aws, account, (bucket) => readPositionZero(aws, bucket, account));
  if (typeof at === "object") return { unread: at.unread };
  return at === "pre_genesis" ? { state: "shut", detail: window.issue.detail } : { state: "open" };
}

export function setupCodeShutLines(detail: string): string[] {
  return [
    `warden setup code: no words were drawn. The install service's bootstrap window is closed and there is no first signature yet, so ${ACT.newCode} would be refused GATE_BOOTSTRAP_CLOSED and new words could never reach the hub.`,
    `${detail}.`,
  ];
}

/** A06b read done by its row is not done when the words on this machine are not the ones the hub holds. */
export function heldToHub(survey: Survey, drawn: string | undefined, hub: string | undefined): Survey {
  const verdict = survey.verdicts.get(ACT.newCode);
  if (verdict?.verdict !== "verified") return survey;
  const verdicts = new Map(survey.verdicts);
  if (drawn === undefined) {
    verdicts.set(ACT.newCode, {
      verdict: "not_needed",
      result: { ...verdict.result, status: "not_needed", summary: "No replacement code was drawn in this setup." },
    });
    return { ...survey, verdicts };
  }
  if (hub === undefined) {
    verdicts.set(ACT.newCode, {
      verdict: "unverifiable",
      reason: "The hub’s setup-code commitment could not be read.",
    });
    const states = new Map(survey.states);
    states.set(ACT.newCode, "pending");
    return { ...survey, verdicts, states };
  }
  if (drawn === hub) {
    verdicts.set(ACT.newCode, {
      ...verdict,
      result: { ...verdict.result, summary: "The hub holds the replacement setup code’s commitment." },
    });
    return { ...survey, verdicts };
  }
  verdicts.set(ACT.newCode, {
    verdict: "failed",
    result: {
      ...verdict.result,
      status: "problem",
      summary: `the hub holds ${GENESIS_PARAMETER} ${hub.slice(0, 8)}..., not ${drawn.slice(0, 8)}..., the one drawn on this machine, so the setup words on this machine are not the hub's`,
    },
  });
  const states = new Map(survey.states);
  states.set(ACT.newCode, "pending");
  return { ...survey, verdicts, states };
}
