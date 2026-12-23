import { describe, expect, it } from "vitest";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import { uninstallPlan } from "../../footprint/uninstall-plan.js";
import { readProgress } from "../../footprint/uninstall-progress.js";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { expectUninstallWrites, signedUninstallScope } from "../../install/__fixtures__/uninstall-writes.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { STACK_NAMES } from "../../install/contract.js";
import { GRANT_PROPAGATION_MS, WINDOW_CLOSURE_SETTLEMENT_MS } from "../../install/deploy-window.js";
import { expiringSession, type SessionCall } from "../__fixtures__/expiring-session.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { setupAws } from "../aws.js";
import { uninstallEntry } from "../uninstall-entry.js";
import { CONTINUING_HUB_DELETE, sessionEndedStop } from "../uninstall-words.js";
import type { UninstallPorts } from "./execute.js";
import { uninstallCommand } from "./index.js";
import { DEFEND_DELETE_MS, HUB_DELETE_MS, OTHER_REMOVAL_MS, removalSession, usualRemovalMs } from "./session-end.js";

// a signed removal outlasts many administrator sessions (an hour is common). Before it starts the person is told
// so with the numbers; a session that ends part way stops the run with one paragraph and nothing recorded as failed;
// a later run in a fresh session goes on from there with no new signature. Each moment below is one where a live
// session can end, on both hostings.

const NOW = Date.parse("2026-10-23T10:00:00Z");
const MIN = 60_000;
// The protection change creates and executes under separate leases before stack removal begins.
const EDGE_SETTLE_MINUTES = (2 * WINDOW_CLOSURE_SETTLEMENT_MS) / MIN;
type Hosting = "eks" | "ecs";
type Files = Map<string, { text: string; mode: number }>;
const EXPIRED = /^Your AWS session (has expired \(AWS refused it at \d\d:\d\d UTC\)|expired at \d\d:\d\d UTC), /;
const WINDOW_LEFT =
  "The administrator's deploy role Wardensec-Deploy stays open until that run closes it, or, if the signed removal's window has ended by then, lists the commands that close it. For up to 20 minutes after this stop the role's lease is still running: a rerun in that time says when it ends and asks you to run it again then.";

/** The estate with Defend and the hub deleting as slowly as they did live, on a clock the run moves. */
function world(hosting: Hosting) {
  const clock = { t: NOW };
  const e = uninstallEstate({
    ...(hosting === "ecs" ? { ecs: { scanner: { pending: 1, scheduled: 0 } } } : {}),
    slowDelete: {
      ms: { [STACK_NAMES.defend]: 22 * MIN, [STACK_NAMES.hub]: 21 * MIN },
      advance: (ms) => (clock.t += ms),
    },
  });
  e.clock = () => clock.t;
  return { e, clock };
}
type World = ReturnType<typeof world>;

async function run(
  w: World,
  files: Files,
  ends: (c: SessionCall) => boolean,
  o: { endsAt?: number; answer?: string } = {},
) {
  const { e, clock } = w;
  const s = expiringSession(e, ends);
  const printed: string[] = [];
  const callsStart = e.calls.length;
  const writesStart = e.otherWrites.length;
  const r = await uninstallEntry({
    aws: setupAws({ region: "us-east-1", loader: s.loader }),
    readOnly: readOnlyAws({ region: "us-east-1", loader: s.loader }),
    loader: s.loader,
    transport: s.transport,
    region: "us-east-1",
    account: "111111111111",
    partition: "aws",
    caller: "arn:aws:sts::111111111111:assumed-role/Admin/you",
    sessionEnds: o.endsAt === undefined ? null : new Date(o.endsAt),
    ask: (q) => {
      printed.push(`ASK ${q}`);
      return Promise.resolve(o.answer ?? e.inventory.install_id);
    },
    print: (lines) => printed.push(...lines),
    now: () => clock.t,
    sleep: (ms) => {
      clock.t += ms;
      return Promise.resolve();
    },
    fold: e.fold,
    journalDir: "/journal",
    namesIo: withdrawnZoneJournal(memoryNamesIo(files)),
  });
  // Nothing acts beyond what the person signed, in the run the session ended and in the one after.
  expectUninstallWrites([...e.calls.slice(callsStart), ...e.otherWrites.slice(writesStart)], true, (write) =>
    signedUninstallScope(e, write),
  );
  const last = e.progress.at(-1);
  const progress = last === undefined ? null : readProgress(JSON.parse(last.slice(last.indexOf("\n") + 1)));
  return { r, printed, progress, refused: s.refused };
}

const stackDeletes = (w: World) => w.e.deletes.filter((d) => / stack /.test(d)).map((d) => d.replace(/^\S+ /, ""));
const named = (c: SessionCall, stack: string) => JSON.stringify(c.input).includes(stack);

interface Moment {
  readonly name: string;
  readonly hostings: readonly Hosting[];
  readonly ends: (w: World) => (c: SessionCall) => boolean;
  /** Where the paragraph says the run stood. */
  readonly when: RegExp;
  /** The administrator's deploy window is left with no install service to close it. */
  readonly windowLeft?: boolean;
  /** The later run's first words. */
  readonly goesOn: RegExp | string;
  /** The rerun's own end, when another unit's defect stops it (named there). */
  readonly rerun?: "deploy-window";
  /** Minutes until the later run; default 5. */
  readonly after?: number;
}

const both = ["eks", "ecs"] as const;
const at = (w: World, m: number) => w.clock.t >= NOW + m * MIN;
const CONTINUING = /^Continuing the removal approved on this machine from step \d+ \(/;
const MOMENTS: readonly Moment[] = [
  {
    name: "before the card, reading what needs approval",
    hostings: both,
    ends: () => (c) => c.action === "ListStackResources",
    when: /, before this run started a removal step, /,
    goesOn: /^ASK To remove this install/,
    // Two ticks of the still-enabled scanner schedule (ECS): the rerun stops the tasks they started.
    after: 11,
  },
  {
    name: "between two steps (the receipts, then step 5 or 3)",
    hostings: both,
    ends: () => (c) => c.action.startsWith("POST") && c.input.op === "uninstall.receipts",
    when: /, while step \d \(Turn off deletion protection on Alb\) was running, /,
    goesOn: CONTINUING,
  },
  {
    name: "inside a step (the load balancer's protection)",
    hostings: both,
    ends: () => (c) => c.action === "DescribeChangeSet" && named(c, "wd-edge-unprotect-"),
    when: /, while step \d \(Turn off deletion protection on Alb\) was running, /,
    goesOn: CONTINUING,
  },
  {
    name: "while waiting for the install service's stacks",
    hostings: both,
    ends: (w) => (c) => c.action === "DescribeStackEvents" && at(w, 13),
    when: /, during the stack removals that begin with step \d \(Delete the stack wardensec-edge\), /,
    goesOn: CONTINUING,
  },
  {
    name: "while waiting for the hub by its own reads",
    hostings: both,
    ends: (w) => (c) =>
      c.action === "DescribeStackEvents" && named(c, STACK_NAMES.hub) && at(w, 35 + EDGE_SETTLE_MINUTES),
    when: /, during the stack removals, with step \d+ \(Delete the stack wardensec-hub\) last read as deleting, /,
    goesOn: CONTINUING_HUB_DELETE,
  },
  {
    name: "in the administrator's steps after the hub",
    hostings: both,
    ends: () => (c) => c.action === "DeleteAlias",
    when: /, while step \d+ \(Delete what the stack retained: SecretsKeyAlias\) was running, /,
    goesOn: CONTINUING,
  },
  {
    name: "stopping the scanner's tasks (ECS)",
    hostings: ["ecs"],
    ends: () => (c) => c.action === "ListTasks",
    when: /, before this run started a removal step, /,
    goesOn: CONTINUING,
  },
  {
    name: "deleting the runtime stack (ECS)",
    hostings: ["ecs"],
    ends: () => (c) => c.action === "DeleteStack" && named(c, STACK_NAMES.runtime),
    when: /, while step 14 \(Delete the stack wardensec-ecs\) was running, /,
    goesOn: CONTINUING,
  },
  {
    name: "inside the deploy window while wardensec-gate stands",
    hostings: both,
    ends: () => (c) => c.action === "ExecuteChangeSet" && named(c, "wd-retiring"),
    when: /, while step \d+ \(Empty ChartRepository\) was running, /,
    goesOn: CONTINUING,
    rerun: "deploy-window",
  },
  {
    name: "asking for the gate's deletion",
    hostings: both,
    ends: () => (c) => c.action === "DeleteStack" && named(c, STACK_NAMES.gate),
    when: /, while step \d+ \(Delete the stack wardensec-gate\) was running, /,
    goesOn: CONTINUING,
  },
  {
    name: "inside the deploy window after wardensec-gate is gone (the live EKS case)",
    hostings: both,
    ends: (w) => (c) => c.action === "DescribeStacks" && w.e.deletes.includes("admin stack wardensec-release"),
    when: /, while step \d+ \(Delete the stack wardensec-release\) was running, /,
    windowLeft: true,
    goesOn: CONTINUING,
    // The stopped run's lease lasts 20 minutes; a rerun before its end is told to wait (src/install/uninstall-left-window.test.ts),
    // and one after it closes the window the stopped run left and finishes.
    after: 25,
  },
  {
    name: "during the final search",
    hostings: both,
    ends: (w) => (c) => c.action === "GetResources" && w.e.deletes.includes(`admin stack ${STACK_NAMES.base}`),
    when: /, while step \d+ \(the final search for anything left with the install's tag\) was running, /,
    goesOn: /^Earlier removal record: \d+\. Delete the stack wardensec-base: done$/,
  },
];

describe("the session ends part way through a signed removal", () => {
  for (const m of MOMENTS)
    for (const hosting of m.hostings)
      it(`${hosting}: ${m.name}`, async () => {
        const w = world(hosting);
        const files: Files = new Map();
        const first = await run(w, files, m.ends(w));
        expect(first.refused.length).toBeGreaterThan(0);
        expect(first.r).toEqual({ exit: 1, code: "UNINSTALL_SESSION_EXPIRED" });
        // One paragraph, last; no raw SDK error after it and no step recorded as failed.
        const said = first.printed.filter((l) => EXPIRED.test(l));
        expect(said).toHaveLength(1);
        const paragraph = said[0] ?? "";
        expect(first.printed.at(-1)).toBe(paragraph);
        expect(paragraph).toMatch(m.when);
        expect(paragraph).toContain(
          "A stack deletion already asked for goes on in AWS by itself, and nothing is lost.",
        );
        expect(paragraph).toMatch(
          /then run `warden uninstall` on this machine: it continues .*, with no new signature until 2026-10-26 08:56 UTC, when the signed removal's window ends\./,
        );
        expect(paragraph.includes(WINDOW_LEFT)).toBe(m.windowLeft === true);
        expect(first.printed.join("\n")).not.toMatch(/failed \(Expired|Stopped at step|could not be confirmed/);
        expect(first.progress?.steps.filter((s) => s.status === "failed") ?? []).toEqual([]);
        expect(first.progress?.state ?? "running").not.toBe("stopped");

        w.clock.t += (m.after ?? 5) * MIN;
        const deletesBefore = stackDeletes(w);
        const again = await run(w, files, () => false);
        const words = again.printed.filter((l) => !/^Earlier removal record: /.test(l) || typeof m.goesOn !== "string");
        expect(words.find((l) => (typeof m.goesOn === "string" ? l === m.goesOn : m.goesOn.test(l)))).toBeDefined();
        // A stack whose deletion was asked for is never asked again.
        const asked = stackDeletes(w);
        expect(new Set(asked).size).toBe(asked.length);
        expect(asked.slice(0, deletesBefore.length)).toEqual(deletesBefore);
        if (m.rerun === "deploy-window") {
          // The window the first run left behind while the gate stood is settled by src/install/deploy-window.ts.
          expect(again.progress?.steps.find((s) => s.status === "failed")?.code).toBe("DeployWindowBusy");
          return;
        }
        expect(again.r).toEqual({ exit: 0, code: null });
        expect(again.progress?.state).toBe("done");
        expect(again.printed.filter((l) => EXPIRED.test(l))).toEqual([]);
      });

  it("ecs: a declined run leaves the schedule on; the signed rerun stops the tasks it started and goes on", async () => {
    const w = world("ecs");
    const files: Files = new Map();
    const declined = await run(w, files, () => false, { answer: "no" });
    expect(declined.r).toEqual({ exit: 1, code: "UNINSTALL_NOT_APPROVED" });
    expect(declined.printed.at(-1)).toBe("Nothing was started.");
    expect(w.e.otherWrites).toEqual([]);
    // The schedule, still on, starts a scanner task at 10:05 and at 10:10.
    w.clock.t += 12 * MIN;
    const again = await run(w, files, () => false);
    expect(again.r, again.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(again.progress?.state).toBe("done");
    const writes = w.e.otherWrites.map((x) => x.action);
    expect(writes.indexOf("UpdateSchedule")).toBeGreaterThanOrEqual(0);
    expect(writes.indexOf("UpdateSchedule")).toBeLessThan(writes.indexOf("StopTask"));
    const stopped = w.e.otherWrites.filter((x) => x.action === "StopTask").map((x) => String(x.input.task));
    expect(stopped.filter((t) => /\/5[0-9a-f]{31}$/.test(t))).toHaveLength(2);
    expect(stopped).toHaveLength(3);
    expect(stackDeletes(w).filter((d) => d === `stack ${STACK_NAMES.runtime}`)).toHaveLength(1);
    expect(again.printed.join("\n")).not.toMatch(/RetrySubmissionPending/);
  });

  it("says when the session carried its end, and the rerun in a fresh session finishes", async () => {
    const w = world("eks");
    const files: Files = new Map();
    // Each of the two deploy windows before that point gives its newly attached grants their propagation time.
    const propagated = (2 * GRANT_PROPAGATION_MS) / MIN;
    const endsAt = NOW + (15 + EDGE_SETTLE_MINUTES + propagated) * MIN;
    const first = await run(w, files, () => at(w, 15 + EDGE_SETTLE_MINUTES + propagated), { endsAt });
    expect(first.printed.at(-1)).toMatch(
      /^Your AWS session expired at 10:17 UTC, during the stack removals, with step 9 \(Delete the stack wardensec-defend\) last read as deleting, so this run stopped there\./,
    );
    w.clock.t += 5 * MIN;
    expect((await run(w, files, () => false, { endsAt: w.clock.t + 12 * 60 * MIN })).r).toEqual({
      exit: 0,
      code: null,
    });
  });
});

describe("before the removal, a session shorter than it", () => {
  const sentence = (left: string, end: string, usual = "1 h 22 min with Defend") =>
    `Removing this install usually takes about ${usual}, and your AWS session ends in ${left}, at ${end} UTC: the removal will stop then, and running \`warden uninstall\` on this machine after you sign in again continues from where it stopped, with no new signature while the signed removal is in force; to finish in one run, start from a session that lasts longer.`;

  it.each(both)("%s: the card says it before the id is typed, and the removal goes on", async (hosting) => {
    const w = world(hosting);
    const r = await run(w, new Map(), () => false, { endsAt: NOW + 50 * MIN });
    const ask = r.printed.findIndex((l) => l.startsWith("ASK To remove this install"));
    expect(r.printed.indexOf(sentence("50 min", "10:50"))).toBeGreaterThan(0);
    expect(r.printed.indexOf(sentence("50 min", "10:50"))).toBeLessThan(ask);
    expect(r.r).toEqual({ exit: 0, code: null });
  });

  it.each([
    ["an unknown end", undefined],
    ["a session longer than the removal", NOW + 2 * 60 * MIN],
  ] as const)("says nothing for %s", async (_, endsAt) => {
    const w = world("eks");
    const r = await run(w, new Map(), () => false, endsAt === undefined ? {} : { endsAt });
    expect(r.printed.join("\n")).not.toContain("usually takes about");
  });

  it("the rerun while the hub still deletes counts only what is left", async () => {
    const w = world("ecs");
    const files: Files = new Map();
    await run(w, files, (c) => c.action === "DescribeStackEvents" && at(w, 30 + EDGE_SETTLE_MINUTES));
    w.clock.t += 2 * MIN;
    const end = w.clock.t + 20 * MIN;
    const again = await run(w, files, () => false, { endsAt: end });
    expect(again.printed).toContain(
      `Finishing this removal usually takes up to about 59 min, and your AWS session ends in 20 min, at ${new Date(end).toISOString().slice(11, 16)} UTC: the removal will stop then, and running \`warden uninstall\` on this machine after you sign in again continues from where it stopped, with no new signature while the signed removal is in force; to finish in one run, start from a session that lasts longer.`,
    );
  });

  it("derives the usual time from the slow stacks the plan still deletes", () => {
    expect([DEFEND_DELETE_MS, HUB_DELETE_MS, OTHER_REMOVAL_MS]).toEqual([23 * MIN, 22 * MIN, 37 * MIN]);
    expect(usualRemovalMs([STACK_NAMES.defend, STACK_NAMES.hub])).toBe(82 * MIN);
    expect(usualRemovalMs([STACK_NAMES.hub])).toBe(59 * MIN);
    expect(usualRemovalMs([])).toBe(37 * MIN);
    const s = (endsAt: Date | null) =>
      removalSession({ aws: setupAws({ region: "us-east-1" }), endsAt, now: () => NOW });
    expect(s(null).outlasts([STACK_NAMES.defend, STACK_NAMES.hub], false)).toBeNull();
    expect(s(new Date(NOW + 82 * MIN)).outlasts([STACK_NAMES.defend, STACK_NAMES.hub], false)).toBeNull();
    expect(s(new Date(NOW + 45 * MIN)).outlasts([STACK_NAMES.hub], false)).toBe(sentence("45 min", "10:45", "59 min"));
  });

  it("warns every session shorter than a measured removal with Defend: 75 min on ECS, about 80 on EKS", () => {
    const s = (endsAt: Date) => removalSession({ aws: setupAws({ region: "us-east-1" }), endsAt, now: () => NOW });
    for (const minutes of [70, 75, 76, 80])
      expect(s(new Date(NOW + minutes * MIN)).outlasts([STACK_NAMES.defend, STACK_NAMES.hub], false)).toContain(
        `your AWS session ends in 1 h ${minutes - 60} min`,
      );
  });
});

describe("the paragraph's own words", () => {
  const base = { at: NOW, given: true, now: NOW + MIN, windowLeft: null } as const;
  it("names no window unless one is left with no install service to close it", () => {
    const step = uninstallPlan({ inventory: inventory(), defend: { on: false, live_items: 0 } }).steps.find(
      (s) => s.action === "delete_stack" && s.target === "wardensec-release",
    );
    if (step === undefined) throw new Error("no release step");
    expect(sessionEndedStop({ ...base, signedUntil: null, running: [step] })).toBe(
      "Your AWS session expired at 10:00 UTC, while step 29 (Delete the stack wardensec-release) was running, so this run stopped there. A stack deletion already asked for goes on in AWS by itself, and nothing is lost. Sign in to AWS again (`aws sso login` for an SSO profile, or your usual MFA or access-key step), then run `warden uninstall` on this machine: it continues from step 29.",
    );
    expect(sessionEndedStop({ ...base, signedUntil: null, running: [step], windowLeft: "Wardensec-Deploy" })).toMatch(
      new RegExp(`it continues from step 29\\. ${WINDOW_LEFT.replace(/[.()`]/g, "\\$&")}$`),
    );
  });

  it("does not promise to continue once the signed removal's window has ended", () => {
    expect(sessionEndedStop({ ...base, signedUntil: NOW, next: undefined })).toMatch(
      /: it says what remains and how to remove it, since the signed removal's window ended at 2026-10-23 10:00 UTC\.$/,
    );
    // A run after the window's end lists the deploy role's own detach commands and closes nothing itself.
    expect(sessionEndedStop({ ...base, signedUntil: NOW, next: undefined, windowLeft: "Wardensec-Deploy" })).toMatch(
      /ended at 2026-10-23 10:00 UTC\. The administrator's deploy role Wardensec-Deploy stays open: that run lists the commands that close it\.$/,
    );
  });

  it("waiting for the signature: the session's end, not three unread statuses", async () => {
    const printed: string[] = [];
    const r = await uninstallCommand({
      inventory: () => Promise.resolve(inventory()),
      defend: () => Promise.resolve({ on: false, live_items: 0 }),
      trail: () => Promise.resolve(undefined),
      decommission: () => Promise.resolve(false),
      wait: true,
      decommissionStatus: () => Promise.reject(new Error("ExpiredToken")),
      newId: () => "01JABCDEFGHJKMNPQRSTVWXYZ0",
      ask: () => Promise.resolve(inventory().install_id),
      print: (l) => printed.push(...l),
      ports: {} as UninstallPorts,
      sleep: () => Promise.resolve(),
      sessionEnded: (stop) => Promise.resolve(sessionEndedStop({ ...base, ...stop, signedUntil: null })),
    });
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_SESSION_EXPIRED" });
    expect(printed.at(-1)).toMatch(
      /, while Warden waited for the removal to be signed, .*then run `warden uninstall --wait` on this machine: it continues from where the removal stands\.$/,
    );
    expect(printed.join("\n")).not.toContain("times in a row");
    expect(uninstallPlan({ inventory: inventory(), defend: { on: false, live_items: 0 } }).refusal).toBeNull();
  });
});

describe("the role a left window names", () => {
  it.each([
    ["2", "Wardensec-DeployV2"],
    [undefined, "Wardensec-Deploy"],
  ] as const)("names the watched port's own role (generation %s)", async (generation, role) => {
    const expired = Object.assign(new Error("The security token included in the request is expired"), {
      name: "ExpiredToken",
    });
    const session = removalSession({
      aws: { call: () => Promise.reject(expired) } as unknown as ReturnType<typeof setupAws>,
      endsAt: new Date(NOW - MIN),
      now: () => NOW,
    });
    const port = session.watch({
      tagRole: () => Promise.resolve(),
      ...(generation === undefined ? {} : { roleGeneration: generation }),
    } as unknown as Parameters<typeof session.watch>[0]);
    await port.tagRole({ "wardensec:window:admin:0123456789abcdef": String(NOW / 1000 + 600) });
    const gate = { n: 30, action: "delete_stack", target: STACK_NAMES.gate, quarantined: false } as const;
    const release = { ...gate, n: 31, target: "wardensec-release" };
    const said = await session.stopped({ running: [release], plan: { steps: [gate, release] } }, null);
    expect(said).toContain(`The administrator's deploy role ${role} stays open`);
    if (generation === "2") expect(said).not.toMatch(/deploy role Wardensec-Deploy(?!V2)/);
  });
});
