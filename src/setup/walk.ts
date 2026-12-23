import { cellsFit, terminalRow, terminalWidth, wrapLines } from "../cli/terminal.js";
import { SETUP_PROGRESS_WORDS } from "../cli/words.js";
import { PRICES, regionalPriceSource, shortInstallQuoteBasis } from "../footprint/list-prices.js";
import { isNotFound } from "../install/aws.js";
import type { AwsCaller } from "../install/aws-call.js";
import { admissionParameter } from "../install/cidr-patterns.js";
import { INSTALL_ROWS } from "../install/contract.js";
import { R6, R11 } from "../install/copy.js";
import { releaseCommand } from "../release/command.js";
import {
  type Act,
  type ActId,
  type ActState,
  costPerMonth,
  cursorFor,
  monthlyPlanCost,
  usd,
  whatVerifierReads,
} from "./act.js";
import { ACT } from "./act-record.js";
import {
  ADOPTION_UNREAD,
  type AdoptionWait,
  adoptionBanner,
  adoptionNext,
  RELEASE_ACTS,
  upgradeNext,
  upgrades,
  upgradeWhy,
  waitingWhy,
} from "./adoption.js";
import { ANSWER_KEYS, type Answers } from "./answers.js";
import type { BoundCatalogue } from "./catalogue.js";
import { A17_SUBSCRIBES_PAGER, PAGER_WAITS_ON_A17 } from "./defend-bell.js";
import type { Journal, JournalLine } from "./journal.js";
import { isPerformedAct, performedDoLine } from "./performed.js";
import { HELPER_ZIP, RESPONDER_ZIP, type ReleaseVersions, SIGNER_ZIP } from "./release.js";
import { EMPTY_RESOLUTION, type Resolution, type Unread, unreadLine } from "./resolve.js";
import type { RowsUnavailable } from "./rows.js";
import { type NonAnswerSource, type ParameterSource, parseKeptSource } from "./sources.js";
import type { Survey, VerifyVerdict } from "./verify.js";
import { verifySentence } from "./verify.js";
import { DescribeStacksOut } from "./watch.js";

// The walk: five words, each meaning one thing. The cursor is computed, never stored, so a second run resumes from
// the estate, not a journal.

export type WalkState =
  | "done"
  | "executed"
  | "now"
  | "later"
  | "handoff"
  | "skipped"
  | "blocked"
  | "adoption"
  | "upgrade"
  // Nothing observed in the account says this step applies yet (Defend not on, no recovery needed): not done.
  | "inactive";

export interface ActLine {
  act: Act;
  state: WalkState;
  // The row's sentence or the stack's state. Always present: a state with no reason asks for trust.
  why: string;
  missing: readonly ActId[];
  // The cursor passes this act until that act is done.
  readAfter?: ActId;
}

export interface Walk {
  lines: readonly ActLine[];
  cursor: ActId | null;
  // AWS says settled; no row has verified yet.
  unverified: readonly ActId[];
  handoffs: readonly ActId[];
  monthlyUsd: number;
  defendUsd: number;
  includesDefend?: true;
  /** The Region the figure was priced in, and whether a rate was unavailable there. */
  priceRegion?: string;
  costIncomplete?: true;
  /** the loaded release is not the adopted one; the cursor stops here. */
  adoption?: AdoptionWait;
  /** After the first signature A11's chart moves through `warden upgrade`, never setup. */
  upgrade?: true;
  adoptionUnread?: true;
}

export type StackState =
  | {
      known: true;
      status: string;
      id: string;
      // What the stack holds, where an act's fixed values tell its acts apart (wardensec-ecs: Workload off, then on).
      parameters?: Readonly<Record<string, string>>;
    }
  | { known: false };

const SETTLED: ReadonlySet<string> = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "IMPORT_COMPLETE"]);
const CHECKLIST_ROWS: ReadonlySet<string> = new Set(INSTALL_ROWS.map((r) => r.id));
const ROWS_FILL_IN = `The ${INSTALL_ROWS.length} checklist rows read the console; they fill in after ${ACT.frontDoor}.`;

export async function readStackStates(aws: AwsCaller, acts: readonly Act[]): Promise<Map<ActId, StackState>> {
  const out = new Map<ActId, StackState>();
  for (const act of acts) {
    const stack = act.stack;
    if (stack === undefined) continue;
    try {
      const described = await aws.call(
        "cloudformation",
        "DescribeStacks",
        { StackName: stack.name },
        DescribeStacksOut,
        {
          region: stack.region,
        },
      );
      const first = (described.Stacks ?? [])[0];
      out.set(
        act.id,
        first === undefined
          ? { known: false }
          : {
              known: true,
              status: first.StackStatus ?? "",
              id: first.StackId ?? stack.name,
              parameters: Object.fromEntries(
                (first.Parameters ?? []).flatMap((p) =>
                  p.ParameterKey === undefined ? [] : [[p.ParameterKey, p.ParameterValue ?? ""]],
                ),
              ),
            },
      );
    } catch (e) {
      // Absent is the ordinary first-install case, a ValidationError.
      out.set(act.id, isNotFound(e, "ValidationError") ? { known: false } : { known: false });
    }
  }
  return out;
}

// Newest decision wins; an unskip is a later line, never an erasure.
export function skippedActs(lines: readonly JournalLine[]): Set<ActId> {
  const out = new Set<ActId>();
  for (const line of lines) {
    if (line.event === "skipped") out.add(line.act_id);
    else if (line.event === "unskipped") out.delete(line.act_id);
  }
  return out;
}

export interface WalkInput {
  catalogue: BoundCatalogue;
  survey: Survey;
  stacks: ReadonlyMap<ActId, StackState>;
  skipped: ReadonlySet<ActId>;
  /** Why Defend acts wait on genesis's readback. */
  readbackOwed?: string | null;
  /**
   * A17b or A17c whose own stacks do not stand as its readback needs, with why. Absent when their stacks were not
   * read (Defend not in effect, or no first signature): the plan then never reads them done.
   */
  defendOwed?: ReadonlyMap<ActId, string>;
  adoption?: AdoptionWait | null | "unread";
  /** Defend on or signed in the ledger; absent before genesis. */
  defendOn?: boolean;
}

// Only after the first signature (src/install/checks/r11-deploy.ts).
const upgradeOwed = (id: ActId, v: VerifyVerdict | undefined): boolean => {
  const copy = v?.verdict === "pending" ? v.result.fix?.copy : undefined;
  return id === ACT.deploy && copy !== undefined && copy === R11.upgradeCommand(copy.split(" --to ")[1] ?? "");
};

const DEFEND_ACTS: ReadonlySet<ActId> = new Set([ACT.defend, ACT.defendHands, ACT.defendClusters]);

const DEFEND_STACK = "wardensec-defend";

/**
 * Done means observed in the account R3 reads only the widening stacks that exist, so with no Defend stack it
 * reads every Defend step verified, and R5 answers for the hub's endpoints, not for a new approver set. A Defend step
 * is done only when wardensec-defend stands (A17b and A17c only when their own stacks were read too, as defendOwed
 * does once Defend is in effect); A18 is done only by an observation this plan does not make, so it is never read
 * done here. Null: the row's verdict decides as before. Otherwise the state and its words.
 */
function unobserved(act: Act, input: WalkInput): { state: "inactive"; why: string } | null {
  if (act.id === ACT.newGeneration) {
    return {
      state: "inactive",
      why: `${act.id} starts a new approver set, for when every passkey is lost. Nothing in this account says one is needed, and none has been read as made, so this step is not done and does not apply now; it needs nothing from you.`,
    };
  }
  if (!DEFEND_ACTS.has(act.id)) return null;
  const defend = input.stacks.get(ACT.defend);
  const stands = defend?.known === true && SETTLED.has(defend.status);
  const read = act.id === ACT.defend || input.defendOwed !== undefined;
  if (stands && read) return null;
  const stack =
    defend?.known === true
      ? `the ${DEFEND_STACK} stack is ${defend.status}, not standing`
      : `no ${DEFEND_STACK} stack stands in this account`;
  // Chosen from whether the stack stands, so a settled status is never called "not standing".
  const standing = defend?.known === true ? `the ${DEFEND_STACK} stack still stands (${defend.status})` : "";
  const genesis = input.survey.states.get(ACT.genesis) === "verified";
  if (input.defendOn === true) {
    return {
      state: "inactive",
      why: stands
        ? `${act.id} is not done: Defend is signed and not in effect yet, so its own stacks have not been read. They are read once Defend takes effect.`
        : `${act.id} is not done: Defend is signed and not in effect yet, and ${stack}. The install service deploys it once Defend takes effect, and this step is done only when it stands.`,
    };
  }
  return {
    state: "inactive",
    why: genesis
      ? `${act.id} does not apply yet: Defend is off in your ledger${stands ? `, though ${standing}` : ` and ${stack}`}. It applies once Defend is turned on with a signed defend.enable (Settings > Defend).`
      : stands
        ? `${act.id} does not apply yet. You can turn on Defend in the first signature (A13) or sign to turn it on later in Settings > Defend. A ${DEFEND_STACK} stack already stands (${defend?.status}). Setup reads this step from that stack once Defend is on.`
        : `${act.id} does not apply yet: Defend is turned on in the first signature (A13), or later with a signed defend.enable (Settings > Defend), and ${stack}. Nothing of Defend is made before then.`,
  };
}

function reasonFor(act: Act, verdict: VerifyVerdict | undefined, stack: StackState | undefined): string {
  if (verdict !== undefined && verdict.verdict !== "failed" && verdict.verdict !== "pending") {
    return verifySentence(act, verdict);
  }
  if (stack?.known === true && SETTLED.has(stack.status)) {
    return `AWS reports ${act.stack?.name ?? act.id} as ${stack.status}, so this step has run. ${
      verdict === undefined ? `${act.verifiedBy} has not answered.` : verifySentence(act, verdict)
    }`;
  }
  if (verdict !== undefined) return verifySentence(act, verdict);
  return `${act.verifiedBy} has not been read.`;
}

/**
 * Whether a settled stack is this act's doing. One stack two acts submit with different fixed values (wardensec-ecs:
 * A05e's Workload=off, A11e's on) is an act's only when it holds that act's values, or a later act's on the same stack,
 * which builds on it. A value the stack does not carry yet (an older template) decides nothing.
 */
export function holdsAct(
  catalogue: BoundCatalogue,
  act: Act,
  stack: { readonly parameters?: Readonly<Record<string, string>> },
): boolean {
  const held = stack.parameters;
  if (held === undefined || act.stack === undefined) return true;
  const matches = (id: string) =>
    Object.entries(catalogue.fixed.get(id) ?? {}).every(
      ([name, value]) => held[name] === undefined || held[name] === value,
    );
  const at = catalogue.acts.findIndex((a) => a.id === act.id);
  return catalogue.acts.some(
    (a, i) => (a.id === act.id || i > at) && a.stack?.name === act.stack?.name && matches(a.id),
  );
}

/** R6 failed on the pager having no confirmed subscription, and nothing else. */
function pagerUnconfirmed(verdict: VerifyVerdict | undefined): boolean {
  if (verdict?.verdict !== "failed" || verdict.result.id !== "R6") return false;
  const topic = /^The pager topic (\S+) has /.exec(verdict.result.summary)?.[1];
  return topic !== undefined && verdict.result.summary === R6.pagerUnconfirmed(topic);
}

export function walkOf(input: WalkInput): Walk {
  const { catalogue, survey, skipped } = input;
  const acts = catalogue.acts;
  // A stack that holds another act's values is not this act's: A11e is still to do on a stack A05e made.
  const stacks = new Map(
    [...input.stacks].map(([id, stack]): [ActId, StackState] => {
      const act = acts.find((a) => a.id === id);
      return stack.known && act !== undefined && !holdsAct(catalogue, act, stack)
        ? [id, { known: false }]
        : [id, stack];
    }),
  );

  const forCursor = new Map<ActId, ActState>();
  const display = new Map<ActId, WalkState>();
  // Why a step's row reads it done while nothing in the account was observed to say so.
  const unseen = new Map<ActId, string>();
  const owed = skipped.has(ACT.defend) ? null : (input.readbackOwed ?? null);
  const adoption = input.adoption === "unread" ? null : (input.adoption ?? null);
  const waits = (id: ActId): boolean => adoption !== null && RELEASE_ACTS.has(id) && !skipped.has(id);
  for (const act of acts) {
    const stack = stacks.get(act.id);
    if (skipped.has(act.id)) {
      forCursor.set(act.id, "skipped");
      display.set(act.id, "skipped");
      continue;
    }
    if (waits(act.id)) {
      forCursor.set(act.id, "skipped");
      display.set(act.id, "adoption");
      continue;
    }
    if (owed !== null && DEFEND_ACTS.has(act.id)) {
      forCursor.set(act.id, "pending");
      continue;
    }
    if (input.defendOwed?.has(act.id) === true) {
      forCursor.set(act.id, "pending");
      continue;
    }
    if (upgradeOwed(act.id, survey.verdicts.get(act.id))) {
      forCursor.set(act.id, "skipped");
      display.set(act.id, "upgrade");
      continue;
    }
    const notSeen = unobserved(act, input);
    if (notSeen !== null) {
      // The cursor passes it as it passes a skipped step; the plan never counts it done.
      forCursor.set(act.id, "skipped");
      display.set(act.id, notSeen.state);
      unseen.set(act.id, notSeen.why);
      continue;
    }
    if (survey.states.get(act.id) === "verified") {
      forCursor.set(act.id, "verified");
      display.set(act.id, survey.verdicts.get(act.id)?.verdict === "not_needed" ? "skipped" : "done");
      continue;
    }
    if (act.kind === "stack" && stack?.known === true && SETTLED.has(stack.status)) {
      forCursor.set(act.id, "skipped");
      display.set(act.id, "executed");
      continue;
    }
    if (act.kind === "handoff") {
      forCursor.set(act.id, "skipped");
      display.set(act.id, "handoff");
      continue;
    }
    forCursor.set(act.id, "pending");
  }
  // Rows read through the front door (src/setup/rows.ts): their local acts wait for it to settle.
  const door = stacks.get(ACT.frontDoor);
  const doorUp = !acts.some((a) => a.id === ACT.frontDoor) || (door?.known === true && SETTLED.has(door.status));
  const readLater = new Set(
    doorUp
      ? []
      : acts
          .filter(
            (a) =>
              a.kind === "local" &&
              !isPerformedAct(a) &&
              CHECKLIST_ROWS.has(a.verifiedBy) &&
              forCursor.get(a.id) === "pending",
          )
          .map((a) => a.id),
  );
  const cursor = cursorFor(acts, forCursor, readLater);
  const blocked = new Map(cursor.blocked.map((b) => [b.id, b.missing]));
  // Ahead of A16 and later acts, never an earlier act still to do.
  const at = (id: ActId | null): number => (id === null ? acts.length : acts.findIndex((a) => a.id === id));
  const yields = cursor.next === null || cursor.next === ACT.firstRun || at(cursor.next) > at(ACT.defend);
  if (owed !== null && yields && forCursor.get(ACT.defend) === "pending" && !blocked.has(ACT.defend)) {
    cursor.next = ACT.defend;
  }
  // Nothing past the first waiting act until the adoption: the install service would refuse it.
  const firstWait = acts.findIndex((a) => waits(a.id));
  if (adoption !== null && firstWait >= 0 && at(cursor.next) > firstWait) cursor.next = null;

  const lines: ActLine[] = acts.map((act) => {
    const already = display.get(act.id);
    const state: WalkState = already ?? (act.id === cursor.next ? "now" : blocked.has(act.id) ? "blocked" : "later");
    return {
      act,
      state,
      why:
        adoption !== null && waits(act.id)
          ? waitingWhy(act.id, adoption, reasonFor(act, survey.verdicts.get(act.id), stacks.get(act.id)))
          : owed !== null && DEFEND_ACTS.has(act.id) && !skipped.has(act.id)
            ? `${act.id} is not finished yet. ${owed}${act.id === ACT.defend ? ` ${A17_SUBSCRIBES_PAGER}` : ""}`
            : owed !== null && pagerUnconfirmed(survey.verdicts.get(act.id))
              ? `${act.id} waits on ${ACT.defend} — ${act.verifiedBy}: ${PAGER_WAITS_ON_A17}`
              : input.defendOwed?.has(act.id) === true && !skipped.has(act.id)
                ? `${act.id} is NOT done. ${input.defendOwed.get(act.id)}`
                : display.get(act.id) === "upgrade"
                  ? upgradeWhy(reasonFor(act, survey.verdicts.get(act.id), stacks.get(act.id)), catalogue.release)
                  : (unseen.get(act.id) ?? reasonFor(act, survey.verdicts.get(act.id), stacks.get(act.id))),
      missing: blocked.get(act.id) ?? [],
      ...(readLater.has(act.id) && !blocked.has(act.id) ? { readAfter: ACT.frontDoor } : {}),
    };
  });

  const defendLines = lines.filter((l) => DEFEND_ACTS.has(l.act.id) && l.state !== "skipped");
  const defendStands = [...DEFEND_ACTS].some((id) => {
    const stack = input.stacks.get(id);
    return stack?.known === true && SETTLED.has(stack.status);
  });
  const defendCounted = input.defendOn === true || defendStands;
  const prices = installPrices(
    catalogue,
    lines.filter((line) => line.state !== "skipped").map((line) => line.act),
  );
  const monthlyUsd = defendCounted ? prices.withDefend : prices.watch;

  return {
    lines,
    cursor: cursor.next,
    unverified: lines.filter((l) => l.state === "executed").map((l) => l.act.id),
    handoffs: lines.filter((l) => l.state === "handoff").map((l) => l.act.id),
    monthlyUsd,
    defendUsd: defendCounted ? 0 : prices.defend,
    ...(catalogue.priceRegion === undefined ? {} : { priceRegion: catalogue.priceRegion }),
    ...(prices.incomplete ? { costIncomplete: true as const } : {}),
    ...(defendCounted && defendLines.length > 0 ? { includesDefend: true as const } : {}),
    ...(adoption !== null && firstWait >= 0 ? { adoption } : {}),
    ...(lines.some((l) => l.state === "upgrade") ? { upgrade: true as const } : {}),
    ...(input.adoption === "unread" ? { adoptionUnread: true as const } : {}),
  };
}

// One stack, one bill, whichever acts apply it.
export function installPrices(catalogue: BoundCatalogue, acts = catalogue.acts) {
  const total = (withDefend: boolean) =>
    monthlyPlanCost(
      acts
        .filter((act) => withDefend || !DEFEND_ACTS.has(act.id))
        .map((act) => ({
          id: act.id,
          stack: act.stack === undefined ? undefined : `${act.stack.account}/${act.stack.region}/${act.stack.name}`,
          usd: costPerMonth({
            cost: (withDefend ? catalogue.defendCosts?.get(act.id) : undefined) ?? act.disclosure.cost,
          }),
        })),
    );
  const watch = total(false);
  const withDefend = total(true);
  const incomplete = acts.some((act) =>
    [...act.disclosure.cost, ...(catalogue.defendCosts?.get(act.id) ?? [])].some(
      (line) => line.kind === "quoted" && line.incomplete === true,
    ),
  );
  const source = catalogue.priceRegion === undefined ? PRICES.source : regionalPriceSource(catalogue.priceRegion);
  return { watch, withDefend, defend: Math.round((withDefend - watch) * 100) / 100, source, incomplete };
}

// ---- what the operator reads ----

// Done acts are in the figure: it prices the whole plan.
function monthlyLine(walk: Walk): string {
  const basis = shortInstallQuoteBasis(walk.priceRegion);
  const about = walk.costIncomplete === true ? "Incomplete subtotal:" : "About";
  if (walk.defendUsd > 0) {
    return `${about} ${usd(walk.monthlyUsd)} a month for Watch. Defend adds about ${usd(walk.defendUsd)} a month when on. ${basis}`;
  }
  return `${about} ${usd(walk.monthlyUsd)} a month${walk.includesDefend === true ? " including Defend" : ""}. ${basis}`;
}

export function indented(text: string, margin: string): string[] {
  return text.split("\n").map((line) => `${margin}${line}`);
}

export function stepsDone(done: number, total: number): string {
  return `${done} of ${total} ${total === 1 ? "step" : "steps"} ${done === 1 ? "is" : "are"} done`;
}

const WALK_STEP: Readonly<Record<string, readonly [title: string, purpose: string]>> = {
  A00: ["Check install requirements", "Read the account and report anything that blocks setup."],
  A01: ["Verify the release", "Read the verified release for this install."],
  A02: ["Set up install permissions", "Create the roles and install service used by the remaining steps."],
  A03: ["Copy the release", "Copy the verified release into storage in your account."],
  A04: ["Review what Warden may do", "Read the capabilities and check that you reviewed them."],
  A05: ["Prepare the cluster", "Prepare the nodes for Warden and verify the cluster's prerequisites."],
  A05e: ["Build the Fargate network", "Create the private network, endpoints and execution roles for Fargate."],
  A06: ["Set up storage and alerts", "Create Warden's hub for findings, signed decisions and alert delivery."],
  A06b: ["Replace the setup code", "Set the new setup code for the first signature."],
  A06c: ["Connect the install service", "Give the install service the hub's verified storage locations."],
  A07: ["Set up global monitoring", "Create account-wide event forwarding and the global pager."],
  A07b: ["Connect watched accounts", "Read access to the accounts you asked Watch to cover."],
  A08: ["Set up console DNS", "Use the existing zone or create the zone that serves the console name."],
  A09: ["Delegate console DNS", "At your DNS provider, publish the name servers shown in the details."],
  A10: ["Set up the console endpoint", "Create the console endpoint and first sign-in route."],
  A10b: ["Protect the console load balancer", "Enable deletion protection and confirm it is on."],
  A11: ["Deploy the scanner to EKS", "Apply the workload objects from the verified release."],
  A11b: ["Review notifications", "Read the alert destinations for this install."],
  A11e: ["Start Warden on Fargate", "Start the console, scanner, event reader and egress proxy."],
  A13: ["Make the first signature", "Open the console and use the private setup words to found the install."],
  A15: ["Connect the organization", "Check access to the organization's watched accounts."],
  A16: ["Check the first full scan", "Read the scanner's first recorded result."],
  A17: ["Set up the verifier and containment", "Review the Defend resources and the permissions they need."],
  A17b: ["Set up Defend's executor", "Ask the install service to reconcile the Defend executor."],
  A17c: ["Set up Defend in each cluster", "Ask the install service to reconcile the approved cluster workloads."],
  A18: ["Set up a new approver set", "Review and apply the separately approved change to the approver set."],
};

export function walkStep(act: Pick<Act, "id" | "title">): readonly [string, string] {
  return WALK_STEP[act.id] ?? [act.title, "Review this step before continuing."];
}

// The catalogue’s full hand-off instructions belong on the step card.
const HANDOFF_ACTORS: Readonly<Record<string, string>> = {
  A07b: "an administrator in each account",
  A09: "the parent domain’s DNS administrator",
  A11b: "a Slack webhook creator and an approver",
  A13: "the first approver",
  A15: "an organization administrator",
};

function handoffActor(id: ActId): string {
  return HANDOFF_ACTORS[id] ?? "the person named in the step summary";
}

export function planLines(
  walk: Walk,
  catalogue: BoundCatalogue,
  unavailable: RowsUnavailable | null,
  due: readonly string[] = [],
  // At a terminal the card follows and names the plan hash or the refusal, so the list never names an unread hash.
  opts: { cardFollows?: boolean; concise?: boolean; columns?: number | undefined } = {},
): string[] {
  const width = terminalWidth(opts.columns);
  const widths = [Math.max(4, ...walk.lines.map(({ act }) => act.id.length)), width >= 80 ? 30 : 22, 10];
  const ownerWidth = width - widths.reduce((sum, cell) => sum + cell, 8);
  const finish = (lines: readonly string[]) => wrapLines(lines, width);
  if (opts.concise && walk.cursor !== null) return finish([monthlyLine(walk)]);
  const out: string[] = walk.adoption === undefined ? [] : adoptionBanner(walk.adoption);
  // On a running install the steps a release moves are done for the release it runs: a tally would call them undone.
  const moving = walk.lines.some((l) => l.state === "adoption" || l.state === "upgrade");
  out.push(
    ...(moving
      ? []
      : [
          `${stepsDone(walk.lines.filter((l) => l.state === "done").length, walk.lines.length)}, read from your environment just now.`,
        ]),
    monthlyLine(walk),
    ...(walk.adoptionUnread === true ? [ADOPTION_UNREAD] : []),
    "",
  );
  // A first run is one line, not an error; a failed read keeps its reason.
  if (unavailable?.firstRun === true) out.push(ROWS_FILL_IN, "");
  else if (unavailable !== null) {
    out.push(`None of the ${INSTALL_ROWS.length} checklist rows could be read:`, `  ${unavailable.reason}`, "");
  }
  const whereOf = (act: Act): string =>
    act.stack === undefined
      ? act.kind === "handoff"
        ? handoffActor(act.id)
        : "your machine"
      : `stack ${act.stack.name} in ${act.stack.region}`;
  const cellsOf = (line: ActLine) => [line.act.id, line.act.title, SETUP_PROGRESS_WORDS[line.state], whereOf(line.act)];
  // A table that would cut a stack name, Region or id stacks every row instead, so each value is printed whole.
  const stacked = ownerWidth < 12 || walk.lines.some((line) => !cellsFit(cellsOf(line), [...widths, ownerWidth]));
  for (const line of walk.lines) {
    const act = line.act;
    const where = whereOf(act);
    // No row readable: the reason prints once above; a first run adds no line.
    const why =
      unavailable === null || !line.why.includes(unavailable.reason)
        ? line.why
        : unavailable.firstRun
          ? null
          : `${act.verifiedBy} could not be read yet, for the reason above.`;
    out.push(
      ...(stacked
        ? [`  ${act.id.padEnd(widths[0] ?? 0)}  ${SETUP_PROGRESS_WORDS[line.state]}  ${act.title}`, `       ${where}`]
        : terminalRow(cellsOf(line), [...widths, ownerWidth]).map((row) => `  ${row}`)),
      ...(line.state === "upgrade" ? [`       ${upgrades(catalogue.release)}`] : []),
      ...(why === null ? [] : indented(why, "       ")),
    );
    if (line.missing.length > 0) out.push(`       it needs ${line.missing.join(", ")} first.`);
    if (line.readAfter !== undefined) {
      out.push(`       read after ${line.readAfter}: ${act.verifiedBy} reads it once that step has run.`);
    }
    out.push("");
  }
  if (walk.unverified.length > 0) {
    out.push(
      "CloudFormation completed these changes. The corresponding readiness checks have yet to confirm them.",
      "",
    );
  }
  if (walk.handoffs.length > 0) {
    for (const id of walk.handoffs) {
      const act = walk.lines.find((line) => line.act.id === id)?.act;
      out.push(
        `Hand-off ${id} — ${act?.title ?? "Administrator action required"}`,
        `  Ask ${handoffActor(id)} to complete this step.`,
        `  read it:  ${releaseCommand("setup", "show", ["--step", id], catalogue.release)}`,
        "",
      );
    }
  }
  out.push(...due);
  if (walk.cursor === null) {
    if (due.length > 0) return finish(out);
    if (walk.adoption !== undefined) {
      out.push(...adoptionNext(walk.adoption));
      return finish(out);
    }
    if (walk.upgrade === true) {
      out.push(...upgradeNext(catalogue.release));
      return finish(out);
    }
    out.push(finishedLine(walk));
    return finish(out);
  }
  const next = walk.lines.find((l) => l.act.id === walk.cursor);
  out.push(
    `NEXT: ${walk.cursor} — ${next?.act.title ?? ""}`,
    `  read it:     ${releaseCommand("setup", "show", ["--step", walk.cursor], catalogue.release)}`,
    ...(next !== undefined && isPerformedAct(next.act)
      ? opts.cardFollows === true
        ? []
        : [`  approve it:  ${performedDoLine(walk.cursor, null, catalogue.release)}`]
      : next?.act.stack === undefined
        ? [
            "  Complete this step manually. Warden checks it by reading",
            `  ${next === undefined ? "your environment" : whatVerifierReads(next.act)} afterwards (${next?.act.verifiedBy}).`,
          ]
        : [
            `  approve it:  ${releaseCommand("setup", "do", ["--step", walk.cursor, "--plan-sha", "<hash>", "--yes"], catalogue.release)}`,
          ]),
    "",
    `release ${catalogue.release} · steps ${catalogue.sha256.slice(0, 4)}…${catalogue.sha256.slice(-2)}`,
  );
  return finish(out);
}

/** The plan's last line when nothing is next: a step that does not apply yet is named as such, never as done. */
export function finishedLine(walk: Walk): string {
  const left = walk.lines.filter((l) => l.state !== "done" && l.state !== "skipped");
  if (left.length === 0) return "Every step is done or skipped. Nothing is waiting on you.";
  if (left.every((l) => l.state === "inactive")) {
    return `Every step is done or skipped, but for ${left.map((l) => l.act.id).join(", ")}, which ${left.length === 1 ? "does" : "do"} not apply yet. Nothing is waiting on you.`;
  }
  return "Setup is waiting for a hand-off or a readiness check to finish.";
}

// From the operator's answers plus anything typed for this act alone.
export interface ParameterInput {
  catalogue: BoundCatalogue;
  act: Act;
  answers: Answers;
  capabilitiesSha256: string | null;
  versions?: ReleaseVersions | null;
  // Absent means read-nothing: a denied read costs one parameter, not a card.
  resolution?: Resolution;
  extra?: Readonly<Record<string, string>>;
}

// So an act with no estate-derived parameters makes no AWS call.
export function sourcesFor(catalogue: BoundCatalogue, act: Act): Set<ParameterSource> {
  return new Set((catalogue.parameters.get(act.id) ?? []).map((p) => p.from));
}

// Required typed parameters not given: AWS would refuse them only after the card and the typed id, and say nothing
// of how to supply one.
export function missingTyped(
  catalogue: BoundCatalogue,
  act: Act,
  extra: Readonly<Record<string, string>>,
): readonly string[] {
  return (catalogue.typed.get(act.id) ?? []).filter((name) => !(name in extra));
}

export function typedRefusal(act: Act, missing: readonly string[]): string[] {
  return [
    `${act.id} needs ${missing.join(", ")}, which you supply for this one step rather than answering once.`,
    "These are values Warden will not write down: the answers file holds nothing a template marks NoEcho, so they",
    "are typed here, used for this step, and kept nowhere.",
    "",
    ...missing.map((name) => `  --parameter ${name}=<value>`),
    "",
    "This step submitted nothing.",
  ];
}

// Unread sources whose template default must not apply (resolve.ts refuseDefault), untyped: refused before planning.
export function unreadBlocking(
  catalogue: BoundCatalogue,
  act: Act,
  extra: Readonly<Record<string, string>>,
  resolution: Resolution,
): readonly { name: string; unread: Unread }[] {
  const out: { name: string; unread: Unread }[] = [];
  for (const p of catalogue.parameters.get(act.id) ?? []) {
    const unread = resolution.unread.find(
      (u) => u.source === p.from && (p.name in extra ? u.refuseTyped === true : u.refuseDefault === true),
    );
    if (unread !== undefined) out.push({ name: p.name, unread });
  }
  return out;
}

export function unreadRefusal(act: Act, blocking: readonly { name: string; unread: Unread }[]): string[] {
  // Refused even when typed: not offered.
  const typeable = blocking.filter((b) => b.unread.refuseTyped !== true);
  return [
    `${act.id} needs ${blocking.map((b) => b.name).join(", ")}, which Warden could not read and will not guess.`,
    ...blocking.map((b) => `  ${b.name}: ${unreadLine(b.unread)}`),
    "",
    // The prerequisite is the card's, whatever the resolver said: the read has to succeed, or the value be typed.
    "Before this step can run, fix what stopped each read above and run it again: Warden reads the value afresh.",
    ...(typeable.length === 0
      ? []
      : ["If you know the value, type it instead:", ...typeable.map((b) => `  --parameter ${b.name}=<value>`)]),
    "",
    "This step submitted nothing.",
  ];
}

export function savedAdmissionAnswer(source: ParameterSource, answers: Answers): string | undefined {
  const kept = parseKeptSource(source);
  if (kept?.stack !== "edge" || !admissionParameter(kept.parameter)) return undefined;
  return kept.parameter === "ConsoleIngressCidrs" ? answers.consoleIngressCidrs : answers.signerIngressCidrs;
}

export function parametersFor(input: ParameterInput): Record<string, string> {
  const { catalogue, act, answers, capabilitiesSha256 } = input;
  const versions = input.versions ?? null;
  const resolution = input.resolution ?? EMPTY_RESOLUTION;
  const extra = input.extra ?? {};
  const out: Record<string, string> = {};
  for (const p of catalogue.parameters.get(act.id) ?? []) {
    if (p.from === "capabilitiesSha256") {
      if (capabilitiesSha256 !== null) out[p.name] = capabilitiesSha256;
      continue;
    }
    // From A03's code record.
    if (p.from === "helperCodeVersion" || p.from === "responderCodeVersion" || p.from === "signerCodeVersion") {
      const value = versions?.[p.from];
      if (value !== undefined) out[p.name] = value;
      continue;
    }
    // A carried admission value takes precedence over a saved setup answer.
    if (!isAnswerKey(p.from)) {
      const value = resolution.values.get(p.from) ?? savedAdmissionAnswer(p.from, answers);
      if (value !== undefined) out[p.name] = value;
      continue;
    }
    out[p.name] = String(answers[p.from]);
  }
  // The act's own defaults, which --parameter may still override (the card shows the winner); a default for a value
  // read back from its stack gives way to the stack's.
  for (const [name, value] of Object.entries(catalogue.defaults.get(act.id) ?? {}))
    if (!(name in out)) out[name] = value;
  for (const [name, value] of Object.entries(catalogue.fixed.get(act.id) ?? {})) out[name] = value;
  for (const [name, value] of Object.entries(extra)) {
    if (name === "ManagementAccount") continue;
    if (name === "TrailLogGroupName" && resolution.values.has("trailLogGroupName")) continue;
    if (name === "TrailLogGroupInAccount" && resolution.values.has("trailLogGroupInAccount")) continue;
    out[name] = value;
  }
  return out;
}

// `null`: the sentence names what only the read knows (which cluster, which stack); the resolver supplies it.
const WHERE: Readonly<Record<NonAnswerSource, string | null>> = {
  capabilitiesSha256: "the capability manifest this image carries, hashed",
  helperCodeVersion: `A03's code record — the S3 object version of ${HELPER_ZIP}`,
  responderCodeVersion: `A03's code record — the S3 object version of ${RESPONDER_ZIP}`,
  signerCodeVersion: `A03's code record — the S3 object version of ${SIGNER_ZIP}`,
  auditHubRegion: null,
  globalWatcherZones: null,
  consoleHostname: null,
  signingHostname: null,
  consoleEnabled: null,
  noticeEmail: null,
  alertEmail: null,
  nodeGroupName: null,
  releaseBucket: null,
  release: null,
  trailLogGroupName: null,
  wardensecSourceAddressPrefix: null,
  addressZoneId: null,
  addressExistingZoneId: null,
  addressZoneNameServers: null,
  addressVpcId: null,
  addressClusterSecurityGroupId: null,
  addressEdgeSubnetCidrs: null,
  addressEdgeAvailabilityZones: null,
  addressInternetGatewayId: null,
  addressControllerRoleArn: null,
  addressControllerServiceAccount: null,
  addressPagerTopicArn: null,
  clusterVpcId: null,
  clusterSecurityGroupId: null,
  clusterOidcIssuerHost: null,
  clusterOidcProviderArn: null,
  clusterEndpointSubnetIds: null,
  ecsChecksSubnetId: null,
  ecsEndpointSecurityGroupId: null,
  clusterPrivateSubnetIds: null,
  clusterPodIdentityAddon: null,
  clusterExistingOidcProviderArn: null,
  baseNodeRoleArn: null,
  vpcRouteTableIds: null,
  vpcEndpointIngressCidr: null,
  vpcNatEgressCidrs: null,
  vpcS3EndpointId: null,
  managementAccount: null,
  organizationId: null,
  trailLogGroupInAccount: null,
  installId: null,
  authorityGeneration: null,
  genesisCommitment: null,
  genesisReissue: null,
  authorityGenerationNext: null,
  genesisNewGeneration: null,
  notaryReleaseBucket: null,
  notaryRelease: null,
  notaryCodeVersion: null,
  checksCodeVersion: null,
  advisoriesCodeVersion: null,
  notaryReleaseSha256: null,
  notaryKernelSha256: null,
  defendEnabled: null,
  clusterDefendEnabled: null,
  clusterVerifierSecurityGroupId: null,
  agentModelArns: null,
  agentRoutedModelArns: null,
  proxiedRegions: null,
  workloadEgressHosts: null,
  webhookHosts: null,
  flowLogsSensor: null,
  advisoriesFetch: null,
  sbomExport: null,
  sbomAdminAccount: null,
  a17Readback: null,
  alertTopicSubscriptions: null,
  noticeTopicSubscriptions: null,
  hosting: null,
  consoleClusterName: null,
  foundationConfirmKeyArn: null,
  baseSecretsKeyArn: null,
  baseLedgerKeyArn: null,
  foundationEdgeUserPoolArn: null,
  foundationEdgeUserPoolId: null,
  foundationEdgeClientId: null,
  foundationEdgeDomain: null,
  foundationEdgeWebAclArn: null,

  baseOwnVpcId: null,
  consoleTargetNaming: null,
  ecsZoneA: null,
  ecsZoneB: null,
  s3PrefixListId: null,
  deployRoleArn: null,
  installerRoleArn: null,
  clusterAuditLogGroup: null,
  analystRoleName: null,
  auditorRoleName: null,
  operatorRoleName: null,
  hubStateBucket: null,
  hubAuthorityBucket: null,
  controlPlaneSubnetCidr1: null,
  controlPlaneSubnetCidr2: null,
  controlPlaneSubnetCidr3: null,
  controlPlaneSubnetCidr4: null,
  controlPlaneRouteTable1: null,
  controlPlaneRouteTable2: null,
  controlPlaneRouteTable3: null,
  controlPlaneRouteTable4: null,
  verifierCodeSha256: null,
  verifierRuntimeVersionArn: null,
  genesisSha256: null,
  verifierReserveConcurrency: null,
  codeSigningConfigArn: null,
  signedCodeBucket: null,
  verifierSignedKey: null,
  signerSignedKey: null,
  signerCodeSha256: null,
};

function isAnswerKey(source: ParameterSource): source is (typeof ANSWER_KEYS)[number] {
  return (ANSWER_KEYS as readonly string[]).includes(source);
}

export function parameterProvenance(
  catalogue: BoundCatalogue,
  act: Act,
  opts: { extra?: Readonly<Record<string, string>>; resolution?: Resolution } = {},
): string[] {
  const mapped = catalogue.parameters.get(act.id) ?? [];
  const extra = opts.extra ?? {};
  const resolution = opts.resolution ?? EMPTY_RESOLUTION;
  const lines = mapped.flatMap((p) => {
    // Typed over a kept stack value: "you typed it" says it all.
    const kept = parseKeptSource(p.from);
    if (kept !== null && p.name in extra) return [];
    const admissionFallback =
      kept?.stack === "edge" &&
      admissionParameter(kept.parameter) &&
      !resolution.values.has(p.from) &&
      resolution.provenance.has(p.from);
    const where = isAnswerKey(p.from)
      ? `your answer "${p.from}"`
      : (WHERE[p.from] ??
        (admissionFallback ? "the saved admission answer or the edge template's default" : undefined) ??
        resolution.provenance.get(p.from) ??
        unreadLine(
          resolution.unread.find((u) => u.source === p.from) ?? {
            source: p.from,
            why: "nothing read it on this run",
          },
        ));
    return [`  ${p.name.padEnd(26)} ← ${where}`];
  });
  for (const [name, value] of Object.entries(catalogue.fixed.get(act.id) ?? {}).sort()) {
    if (name in extra) continue;
    lines.push(`  ${name.padEnd(26)} ← this step sets it to "${value}"; it is what the step does`);
  }
  for (const [name, value] of Object.entries(catalogue.defaults.get(act.id) ?? {}).sort()) {
    // A read-back value has its own line above.
    if (name in extra || mapped.some((p) => p.name === name)) continue;
    lines.push(`  ${name.padEnd(26)} ← the template's default, "${value}", stated so the install service plans it`);
  }
  for (const name of Object.keys(extra).sort()) {
    if (name === "TrailLogGroupName" || name === "TrailLogGroupInAccount") continue;
    lines.push(`  ${name.padEnd(26)} ← you typed it for this step only`);
  }
  return lines.length === 0 ? [] : ["WHERE EACH VALUE CAME FROM", ...lines, ""];
}

// A warning, never a refusal; the journal records the operator was told.
export function actWarnings(line: ActLine, headroomSentence: string | null): string[] {
  const out: string[] = [];
  if (line.missing.length > 0) {
    out.push(
      `WARNING  ${line.act.id} needs ${line.missing.join(", ")}, and the environment does not report ${line.missing.length === 1 ? "it" : "them"} as done.`,
      "         This is a warning and not a refusal. If you run it anyway and AWS refuses, the refusal will be AWS's",
      "         own and nothing will have been created.",
    );
  }
  if (headroomSentence !== null) out.push(`WARNING  ${headroomSentence}`);
  return out;
}

// A stack writing resource policies naming roles has to be run BY one of them.
const ROLE_NAMING_SOURCES = ["deployRoleArn", "operatorRoleName"] as const;

export function callerWarning(catalogue: BoundCatalogue, act: Act, arn: string, resolution: Resolution): string[] {
  const named = (catalogue.parameters.get(act.id) ?? [])
    .filter((p) => (ROLE_NAMING_SOURCES as readonly string[]).includes(p.from))
    .map((p) => resolution.values.get(p.from))
    .filter((v): v is string => v !== undefined && v !== "")
    // The deploy role is an ARN; a session compares by role name.
    .map((v) => (v.startsWith("arn:") ? v.slice(v.lastIndexOf("/") + 1) : v));
  if (named.length === 0) return [];
  // arn:aws:sts::<account>:assumed-role/<RoleName>/<session>.
  const assumed = /:assumed-role\/([^/]+)\//.exec(arn)?.[1];
  if (assumed !== undefined && named.includes(assumed)) return [];
  return [
    `WARNING  ${act.id} writes resource policies that name ${named.join(" and ")} and deny every other principal.`,
    `         You are ${arn}. AWS refuses a resource policy that would stop the principal creating it from`,
    "         managing it afterwards, so this step is likely to fail part-built and keep what it made.",
    `         Run it with a session that has assumed ${named[0]} — your own profile does the assuming; Warden`,
    "         holds no sts:AssumeRole and will not do it for you.",
  ];
}

// Whether this install watches Warden itself, said on the card either way.
const TRAIL_SELF_WATCH_SOURCE = "trailLogGroupInAccount";

export function trailSelfWatchNote(catalogue: BoundCatalogue, act: Act, resolution: Resolution): string[] {
  const takes = (catalogue.parameters.get(act.id) ?? []).some((p) => p.from === TRAIL_SELF_WATCH_SOURCE);
  if (!takes) return [];
  const value = resolution.values.get(TRAIL_SELF_WATCH_SOURCE);
  // Only the resolver's sentence can name the trail, group and region.
  const because =
    resolution.provenance.get(TRAIL_SELF_WATCH_SOURCE) ??
    "nothing read your trail on this run, so CloudFormation applies the template's own default of false";
  if (value === "true") {
    return [
      "SELF-WATCH   this step creates the two alarms that watch Warden's own sessions:",
      "  · wardensec-unexpected-write — a Warden session made a management write. It has no write path by design, so",
      "    this is a template change that widened its grant, or somebody else holding its credentials.",
      "  · wardensec-error-burst — more than 50 denied or failed calls by a Warden session in five minutes.",
      `  Both page the hub's pager topic, and runbooks/SELF-revoke.md answers them. ${because}`,
    ];
  }
  return [
    "SELF-WATCH   this step creates NO alarm on what Warden's own sessions do.",
    `  ${because}`,
    "  wardensec-unexpected-write and wardensec-error-burst are the two alarms that would have told you a Warden session",
    "  made a management write it has no path for, or burned through 50 denied calls in five minutes. Neither is",
    "  created here, and runbooks/SELF-revoke.md is written for alarms this install does not have. The global",
    "  watchers A07 creates are not a substitute: they report somebody CHANGING Warden's roles and policies, and say",
    "  nothing about what a session holding its credentials went on to do.",
    "  To include these alarms, turn on CloudWatch Logs delivery in this account and Region before installing.",
  ];
}

export function journalSkip(journal: Journal, act: Act, now: Date, reason: string): void {
  journal.append({ act_id: act.id, event: "skipped", status: "skipped", reason }, now);
}

export function journalUnskip(journal: Journal, act: Act, now: Date): void {
  journal.append(
    {
      act_id: act.id,
      event: "unskipped",
      status: "unskipped",
      reason: `${act.id} is wanted again. Nothing in AWS changed when it was skipped and nothing changes now: its state is read from the environment like every other step.`,
    },
    now,
  );
}
