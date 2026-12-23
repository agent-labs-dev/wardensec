import { describe, expect, it } from "vitest";
import type { HttpRequest } from "../../awslite/http.js";
import { readProgress } from "../../footprint/uninstall-progress.js";
import { RETIRE_STACK_ORDER } from "../../gate/retire/index.js";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { expectUninstallWrites, signedUninstallScope } from "../../install/__fixtures__/uninstall-writes.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { WINDOW_CLOSURE_SETTLEMENT_MS } from "../../install/deploy-window.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { setupAws } from "../aws.js";
import { uninstallEntry } from "../uninstall-entry.js";

// A signed uninstall whose Defend stack takes longer to delete than one call of the install service lasts
// (28 minutes against 830 seconds). Over the production composition: the gate's own retire behind a Lambda
// endpoint, the uninstall's own ports, only AWS replaced, one clock for the service, the program and its waits.

const HUB_ACCOUNT = "111111111111";
const REGION = "us-east-1";
const NOW = Date.parse("2026-10-23T10:00:00Z");
const MIN = 60_000;
const DEFEND = "wardensec-defend";
const HUB = "wardensec-hub";

type Hosting = "eks" | "ecs";
type Slow = { ms: Readonly<Record<string, number>>; failed?: string; foreign?: true };

type Scanner = {
  changedTarget?: boolean;
  stillEnabled?: boolean;
  departed?: boolean;
  service?: "owned" | "orphan";
  pending: number;
  scheduled: number;
  foreign?: boolean;
  stuck?: boolean;
  race?: boolean;
};
function world(hosting: Hosting, slow: Slow, start = NOW, scanner?: Scanner) {
  const clock = { t: start };
  const e = uninstallEstate({
    ...(hosting === "ecs" ? { ecs: { ...(scanner ? { scanner } : {}) } } : {}),
    slowDelete: {
      ...slow,
      advance: (ms) => {
        clock.t += ms;
      },
    },
  });
  e.clock = () => clock.t;
  return { e, clock };
}

async function run(
  w: ReturnType<typeof world>,
  o: {
    files?: Map<string, { text: string; mode: number }>;
    lose?: (req: HttpRequest) => boolean;
    /** Sees each request this run sends, as it is sent. */
    tap?: (req: HttpRequest) => void;
    /** Runs at each of the program's waits, on the world as it then is. */
    waits?: () => Promise<void>;
  } = {},
) {
  const { e, clock } = w;
  const printed: { at: number; line: string }[] = [];
  const callsStart = e.calls.length;
  const writesStart = e.otherWrites.length;
  let approved = false;
  const r = await uninstallEntry({
    aws: setupAws({ region: REGION, loader: e.loader }),
    readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: async (req) => {
      o.tap?.(req);
      const answer = await e.transport(req);
      if (o.lose?.(req)) throw new Error("the connection closed before the answer arrived");
      return answer;
    },
    region: REGION,
    account: HUB_ACCOUNT,
    partition: "aws",
    caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
    ask: () => {
      approved = true;
      return Promise.resolve(e.inventory.install_id);
    },
    print: (lines) => void printed.push(...lines.map((line) => ({ at: clock.t, line }))),
    now: () => clock.t,
    sleep: async (ms: number) => {
      clock.t += ms;
      await o.waits?.();
    },
    fold: e.fold,
    journalDir: "/journal",
    namesIo: withdrawnZoneJournal(memoryNamesIo(o.files ?? new Map())),
  });
  expectUninstallWrites([...e.calls.slice(callsStart), ...e.otherWrites.slice(writesStart)], approved, (write) =>
    signedUninstallScope(e, write),
  );
  const last = e.progress.at(-1);
  const progress = last === undefined ? null : readProgress(JSON.parse(last.slice(last.indexOf("\n") + 1)));
  const lines = printed.map((p) => p.line);
  const waiting = printed.filter((p) => p.line.startsWith("Still waiting for ‹"));
  return { r, lines, waiting, progress };
}

describe("the signed scanner removal", () => {
  const line = "Stop the scheduled scanner and any scanner task still running or waiting to start.";
  const make = (scanner: Scanner) => world("ecs", { ms: { [DEFEND]: 37 * MIN, [HUB]: 24 * MIN } }, NOW, scanner);
  it("disables the five-minute schedule first and drains four pending scanner tasks", async () => {
    const scanner = { pending: 4, scheduled: 0 };
    const w = make(scanner);
    const { r, lines } = await run(w);
    expect(lines.join("\n")).toContain(line);
    expect(r, lines.join("\n")).toEqual({ exit: 0, code: null });
    expect(scanner.scheduled).toBe(0);
    expect(
      w.e.otherWrites.filter((w) => w.action === "UpdateSchedule" && w.input.GroupName === "wardensec-ecs"),
    ).toHaveLength(1);
    expect(w.clock.t - NOW).toBeGreaterThanOrEqual(60 * MIN);
    expect(w.e.otherWrites.filter((w) => w.action === "StopTask")).toHaveLength(4);
    expect(w.e.otherWrites.findIndex((w) => w.action === "UpdateSchedule")).toBeLessThan(
      w.e.otherWrites.findIndex((w) => w.action === "DeleteStack"),
    );
    expect(w.e.stacks.size).toBe(0);
  });
  it.each(["foreign", "stuck"] as const)("names a %s task and keeps the runtime stack", async (fault) => {
    const w = make({ pending: 1, scheduled: 0, [fault]: true });
    const observations: number[] = [];
    const { r, lines } = await run(w, {
      waits: () => {
        observations.push(w.clock.t);
        return Promise.resolve();
      },
    });
    expect(r.exit).toBe(1);
    if (fault === "stuck") {
      const waits = lines.filter((line) => line.includes("in cluster wardensec to stop"));
      expect(waits.length).toBeGreaterThan(0);
      expect(w.clock.t - NOW).toBeLessThanOrEqual(5 * MIN);
      expect((observations.at(-1) ?? 0) - (observations.at(-2) ?? 0)).toBe(5_000);
      expect(w.e.deletes).toEqual([]);
    }
    expect(lines.join("\n")).toContain("task/wardensec/" + "0".repeat(32));
    expect(w.e.otherWrites.filter((w) => w.action === "StopTask")).toHaveLength(fault === "foreign" ? 0 : 1);
    expect(w.e.stacks.has("wardensec-ecs")).toBe(true);
  });
  it.each(["changedTarget", "stillEnabled"] as const)(
    "refuses to begin stack removal with an unverified schedule (%s)",
    async (fault) => {
      const w = make({ pending: 0, scheduled: 0, [fault]: true });
      const { r, lines } = await run(w);
      expect(r.exit).toBe(1);
      expect(lines.join("\n")).toContain("Could not verify that the ECS scan schedule stopped");
      expect(
        w.e.otherWrites.filter((w) => w.action === "UpdateSchedule" && w.input.GroupName === "wardensec-ecs"),
      ).toHaveLength(fault === "changedTarget" ? 0 : 1);
      expect(w.e.deletes).toEqual([]);
    },
  );
  it.each(["owned", "orphan"] as const)("leaves a service task to its verified service (%s)", async (service) => {
    const w = make({ pending: 1, scheduled: 0, service });
    const { r, lines } = await run(w);
    expect(r.exit, lines.join("\n")).toBe(service === "owned" ? 0 : 1);
    if (service === "orphan") expect(lines.join("\n")).toContain("task/wardensec/" + "0".repeat(32));
    expect(w.e.otherWrites.filter((w) => w.action === "StopTask")).toEqual([]);
  });
  it.each([0, 1])("resumes the failed runtime delete with %i remaining tasks", async (remaining) => {
    const scanner: Scanner = { pending: 0, scheduled: 0, race: true, stuck: true };
    const w = make(scanner);
    const files = new Map<string, { text: string; mode: number }>();
    expect((await run(w, { files })).r.exit).toBe(1);
    expect(w.e.deletes.filter((d) => d === "admin stack wardensec-ecs")).toHaveLength(1);
    scanner.stuck = false;
    if (!remaining) scanner.departed = true;
    const again = await run(w, { files });
    expect(again.r, again.lines.join("\n")).toEqual({ exit: 0, code: null });
    expect(w.e.deletes.filter((d) => d === "admin stack wardensec-ecs")).toHaveLength(2);
    expect(w.e.otherWrites.filter((w) => w.action === "StopTask")).toHaveLength(1 + remaining);
    expect(
      w.e.otherWrites.filter(
        (w) => w.action === "PutObject" && w.input.IfMatch && String(w.input.Key).includes("/uninstall/retry-"),
      ),
    ).toHaveLength(1);
    expect(w.e.stacks.size).toBe(0);
  });
});

const stackDeletes = (e: ReturnType<typeof uninstallEstate>) => e.deletes.filter((d) => d.startsWith("retire stack "));
const stepOf = (p: ReturnType<typeof readProgress>, target: string) =>
  p?.steps.find((s) => s.action === "delete_stack" && s.target === target);
/** The steps of the stacks the install service removes in one stacks step, in order. */
const retired = (p: ReturnType<typeof readProgress>) =>
  (p?.steps ?? []).filter((s) => s.action === "delete_stack" && RETIRE_STACK_ORDER.includes(s.target));

const stacksStepRequest = (req: HttpRequest) =>
  req.path.includes("/functions/wardensec-gate-retire/invocations") &&
  (JSON.parse(req.body.toString("utf8")) as { step?: string }).step === "stacks";

describe.each(["eks", "ecs"] as const)("a %s uninstall while Defend's stack takes 28 minutes to delete", (hosting) => {
  it("waits for it and finishes in one run: one delete per stack, a waiting line a minute at most", async () => {
    const w = world(hosting, { ms: { [DEFEND]: 28 * MIN } });
    const { r, lines, waiting, progress } = await run(w);
    expect(r, lines.join("\n")).toEqual({ exit: 0, code: null });
    expect(lines).toContain("Uninstall finished.");
    expect(lines.some((l) => l.includes("could not be confirmed"))).toBe(false);
    // Every stack was asked to delete once, Defend's included, though the service was asked about it twice.
    const deletes = stackDeletes(w.e);
    expect(new Set(deletes).size).toBe(deletes.length);
    expect(deletes.filter((d) => d === `retire stack ${DEFEND}`)).toHaveLength(1);
    expect(w.e.retireCalls.filter((c) => c.step === "stacks").length).toBeGreaterThanOrEqual(2);
    expect(w.e.stacks.size).toBe(0);
    // The waiting lines name Defend's stack alone, say why, and come a minute apart at least.
    expect(waiting.length).toBeGreaterThan(0);
    for (const { line } of waiting)
      expect(line).toBe(
        `Still waiting for ‹${DEFEND}›. Its deletion is in progress and can take half an hour or more.`,
      );
    for (let i = 1; i < waiting.length; i++)
      expect((waiting[i]?.at ?? 0) - (waiting[i - 1]?.at ?? 0)).toBeGreaterThanOrEqual(MIN);
    // The stacks removed before Defend are reported finished while it deletes, once each.
    const defend = stepOf(progress, DEFEND)?.n ?? 0;
    for (const row of retired(progress).filter((s) => s.n < defend)) {
      const at = lines.indexOf(`Step ${row.n} finished.`);
      expect(at, `step ${row.n}`).toBeGreaterThanOrEqual(0);
      expect(at).toBeLessThan(lines.indexOf(waiting[0]?.line ?? ""));
      expect(lines.filter((l) => l === `Step ${row.n} finished.`)).toHaveLength(1);
    }
    expect(progress?.state).toBe("done");
  });

  it("reads the removal again after a lost answer, and waits on while the stack deletes under this removal", async () => {
    const w = world(hosting, { ms: { [DEFEND]: 28 * MIN } });
    let lost = 0;
    const { r, lines } = await run(w, { lose: (req) => stacksStepRequest(req) && lost++ === 0 });
    expect(lost).toBeGreaterThan(1);
    expect(r, lines.join("\n")).toEqual({ exit: 0, code: null });
    expect(stackDeletes(w.e).filter((d) => d === `retire stack ${DEFEND}`)).toHaveLength(1);
  });

  it("does not wait on a delete it cannot attribute to this removal, and names what it could not confirm", async () => {
    const w = world(hosting, { ms: { [DEFEND]: 28 * MIN }, foreign: true });
    const { r, lines, progress } = await run(w);
    expect(r.exit).toBe(1);
    expect(w.e.retireCalls.filter((c) => c.step === "stacks")).toHaveLength(1);
    const defend = stepOf(progress, DEFEND);
    expect(defend).toMatchObject({ status: "failed", code: "RemovalUnconfirmed" });
    for (const row of retired(progress).filter((s) => s.n > (defend?.n ?? 0))) expect(row.status).toBe("not_started");
    expect(lines.some((l) => l.startsWith("Still waiting for ‹"))).toBe(false);
  });

  it("stops at a real DELETE_FAILED, naming the failed stack, and the stacks behind it not started", async () => {
    const w = world(hosting, { ms: { [DEFEND]: 20 * MIN }, failed: DEFEND });
    const { r, lines, progress } = await run(w);
    expect(r, lines.join("\n")).toEqual({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
    const defend = stepOf(progress, DEFEND);
    expect(defend).toMatchObject({ status: "failed", code: "StackStillPresent" });
    const behind = retired(progress).filter((s) => s.n > (defend?.n ?? 0));
    expect(behind.length).toBeGreaterThan(0);
    for (const row of behind) {
      expect(row.status).toBe("not_started");
      expect(lines).toContain(`Step ${row.n} did not start.`);
    }
    expect(lines.filter((l) => l.includes("could not be confirmed"))).toEqual([
      `Step ${defend?.n} could not be confirmed (StackStillPresent). Check the report and run warden uninstall again.`,
    ]);
    expect(stackDeletes(w.e).filter((d) => d === `retire stack ${DEFEND}`)).toHaveLength(1);
  });

  it("stops waiting when the signed removal's window is about to end, and says so", async () => {
    const probe = uninstallEstate(hosting === "ecs" ? { ecs: {} } : {});
    const until = (await probe.fold()).state.install_records.decommissions.find(
      (d) => d.status === "in_force",
    )?.until_ms;
    if (until == null) throw new Error("the fixture's decommission has no window end");
    const w = world(hosting, { ms: { [DEFEND]: 28 * MIN } }, until - 20 * MIN - 2 * WINDOW_CLOSURE_SETTLEMENT_MS);
    const { r, lines, progress } = await run(w);
    expect(r.exit).toBe(1);
    expect(w.e.retireCalls.filter((c) => c.step === "stacks")).toHaveLength(1);
    expect(stepOf(progress, DEFEND)).toMatchObject({ status: "failed", code: "StackStillPresent" });
    expect(lines).toContain(
      `Stopped waiting: the signed removal's window ends at ${new Date(until).toISOString().slice(0, 16).replace("T", " ")} UTC, too soon for another check.`,
    );
  });

  it("stops after two hours, and a later manual run finishes it with no second delete", async () => {
    const w = world(hosting, { ms: { [DEFEND]: 3 * 60 * MIN } });
    const files = new Map<string, { text: string; mode: number }>();
    const first = await run(w, { files });
    expect(first.r.exit).toBe(1);
    expect(stepOf(first.progress, DEFEND)).toMatchObject({ status: "failed", code: "StackStillPresent" });
    expect(first.lines).toContain("Stopped waiting after 2 hours.");
    expect(first.lines.filter((l) => l.includes("could not be confirmed"))).toHaveLength(1);
    w.clock.t += 60 * MIN;
    const again = await run(w, { files });
    expect(again.r, again.lines.join("\n")).toEqual({ exit: 0, code: null });
    expect(stackDeletes(w.e).filter((d) => d === `retire stack ${DEFEND}`)).toHaveLength(1);
  });
});

/** The stacks that stand in the world, in the plan's order. */
const standing = (e: ReturnType<typeof uninstallEstate>, p: ReturnType<typeof readProgress>) =>
  (p?.steps ?? []).filter((s) => s.action === "delete_stack" && e.stackStatus(s.target)).map((s) => s.target);

/** The stop report names every stack that stands: the hub still present, the rest never started. */
function expectStanding(e: ReturnType<typeof uninstallEstate>, p: ReturnType<typeof readProgress>, lines: string[]) {
  const stands = standing(e, p);
  expect(stands[0]).toBe(HUB);
  expect(lines).toContain(`Stacks still present: ${HUB}.`);
  expect(lines).toContain("Stack removals not confirmed: none.");
  expect(lines).toContain(`Stack removals not started: ${stands.slice(1).join(", ")}.`);
}

// The hub's own stack outlasts one call of the install service (for example 1,221 seconds while its checks function waits on
// Lambda's network interfaces), after a Defend stack that deletes for 22 minutes. Once the hub's delete has begun the
// service refuses every request: it folds the signed records with the hub's role, which goes first.
describe.each(["eks", "ecs"] as const)("a %s uninstall whose hub stack takes 21 minutes to delete", (hosting) => {
  const slow = { [DEFEND]: 22 * MIN, [HUB]: 21 * MIN };

  it("finishes the removal and names the retained node access entry by principal", async () => {
    const w = world(hosting, { ms: slow });
    let progressAsk: HttpRequest | undefined;
    const refused: unknown[] = [];
    let asksWhileDeleting = 0;
    const hubDeleting = () => w.e.stackStatus(HUB) === "DELETE_IN_PROGRESS";
    const { r, lines, waiting, progress } = await run(w, {
      tap: (req) => {
        if (!req.path.includes("/functions/wardensec-gate-retire/invocations")) return;
        if (hubDeleting()) asksWhileDeleting++;
        else if ((JSON.parse(req.body.toString("utf8")) as { op?: string }).op === "uninstall.progress")
          progressAsk = req;
      },
      // At each wait while the hub deletes, the service is asked again what the run asked it last: it refuses.
      waits: async () => {
        if (!hubDeleting() || !progressAsk) return;
        refused.push(JSON.parse((await w.e.transport(progressAsk)).body.toString("utf8")));
      },
    });
    expect(r, lines.join("\n")).toEqual({ exit: 0, code: null });
    expect(refused.length).toBeGreaterThan(5);
    for (const answer of refused) expect(answer).toMatchObject({ ok: false, code: "RETIRE_UNINSTALL_REFUSED" });
    // Nothing of the run itself reached the service while the hub deleted.
    expect(asksWhileDeleting).toBe(0);
    // One delete per stack, the hub's and Defend's included, and every stack gone.
    const deletes = w.e.deletes.filter((d) => /^(retire|admin) stack /.test(d));
    expect(new Set(deletes).size, deletes.join("\n")).toBe(deletes.length);
    for (const name of [DEFEND, HUB]) expect(deletes.filter((d) => d === `retire stack ${name}`)).toHaveLength(1);
    expect(w.e.stacks.size).toBe(0);
    // The waiting lines name what is deleting, the hub among them, a minute apart at least.
    const said = (name: string) =>
      `Still waiting for ‹${name}›. Its deletion is in progress and can take half an hour or more.`;
    expect(waiting.filter((l) => l.line === said(HUB)).length).toBeGreaterThan(5);
    for (const { line } of waiting) expect([said(DEFEND), said(HUB)]).toContain(line);
    for (let i = 1; i < waiting.length; i++)
      expect((waiting[i]?.at ?? 0) - (waiting[i - 1]?.at ?? 0)).toBeGreaterThanOrEqual(MIN);
    // The hub's step finishes, then the steps after it run in this same run, through to the final tag search.
    const hub = stepOf(progress, HUB)?.n ?? 0;
    const going = lines.indexOf(
      "The approved hub deletion was confirmed. Going on with the rest of the removal plan, as approved.",
    );
    expect(lines.indexOf(`Step ${hub} finished.`)).toBeGreaterThan(lines.indexOf(waiting.at(-1)?.line ?? ""));
    expect(going).toBeGreaterThan(lines.indexOf(`Step ${hub} finished.`));
    const after = lines.slice(going);
    for (const step of progress?.steps.filter((s) => s.n > hub) ?? [])
      expect(
        after.some((l) => l.startsWith(`Starting step ${step.n}.`)),
        `step ${step.n}`,
      ).toBe(true);
    const finalText = lines.slice(lines.indexOf("Uninstall finished."));
    expect(finalText).toContain("What stays, and why:");
    // The access entry EKS made for the node role the cluster stack created stays, named on the card and at the end.
    const entry =
      "  EKS access entry for role arn:aws:iam::111111111111:role/wd-NodeRole in cluster prod, 111111111111/us-east-1: EKS made it with Warden's node group and keeps it after the group and the role are deleted. It carries no install tag, so the final search does not list it. Remove it with: aws eks delete-access-entry --region us-east-1 --cluster-name prod --principal-arn arn:aws:iam::111111111111:role/wd-NodeRole";
    expect(lines.filter((l) => l === entry)).toHaveLength(hosting === "eks" ? 2 : 0);
    if (hosting === "eks") {
      expect(lines.indexOf(entry)).toBeLessThan(lines.indexOf("Checking the install service’s create receipts."));
      expect(finalText).toContain(entry);
    }
    expect(lines.some((l) => l.includes("could not be confirmed"))).toBe(false);
    expect(lines).not.toContain(`To finish this removal, type its id: ${w.e.inventory.install_id}`);
    // The record holds every step as done or absent, read back, and the proof.
    expect(progress?.state).toBe("done");
    for (const step of progress?.steps ?? [])
      expect(["done", "absent", "keeper"], `${step.n} ${step.target}`).toContain(step.status);
  });

  it("stops at a hub DELETE_FAILED, naming the hub and listing the stacks that stand", async () => {
    const w = world(hosting, { ms: slow, failed: HUB });
    const { r, lines, progress } = await run(w);
    expect(r, lines.join("\n")).toEqual({ exit: 1, code: "UNINSTALL_PROGRESS_UNWRITTEN" });
    const hub = stepOf(progress, HUB)?.n ?? 0;
    expect(lines).toContain(`${hub}. Delete the stack wardensec-hub: failed (StackStillPresent)`);
    expectStanding(w.e, progress, lines);
    // No step reads both finished and unconfirmed: the service could not take the record, and the run says so once.
    expect(lines.filter((l) => l.includes("could not be confirmed"))).toEqual([
      "The last progress update could not be confirmed. The report above records the outcomes observed by this run.",
    ]);
    // The record holds what was read back before the hub's delete began, and no more: nothing that stands is done.
    const record = recorded(w.e);
    expect(record?.steps.some((s) => s.status === "done")).toBe(true);
    for (const name of standing(w.e, progress)) expect(stepOf(record, name)?.status).not.toBe("done");
    expect(stackDeletes(w.e).filter((d) => d === `retire stack ${HUB}`)).toHaveLength(1);
  });

  it("stops waiting for the hub when the signed window is about to end, and says so", async () => {
    const probe = uninstallEstate(hosting === "ecs" ? { ecs: {} } : {});
    const until = (await probe.fold()).state.install_records.decommissions.find(
      (d) => d.status === "in_force",
    )?.until_ms;
    if (until == null) throw new Error("the fixture's decommission has no window end");
    const w = world(hosting, { ms: slow }, until - 40 * MIN - 2 * WINDOW_CLOSURE_SETTLEMENT_MS);
    const { r, lines, progress } = await run(w);
    expect(r.exit).toBe(1);
    expect(w.e.stackStatus(HUB)).toBe("DELETE_IN_PROGRESS");
    const hub = stepOf(progress, HUB)?.n ?? 0;
    expect(lines).toContain(`${hub}. Delete the stack wardensec-hub: failed (StackStillPresent)`);
    expect(lines).toContain(
      `Stopped waiting: the signed removal's window ends at ${new Date(until).toISOString().slice(0, 16).replace("T", " ")} UTC, too soon for another check.`,
    );
    expectStanding(w.e, progress, lines);
    for (const name of standing(w.e, recorded(w.e))) expect(stepOf(recorded(w.e), name)?.status).not.toBe("done");
  });

  it("after a stop while the hub deletes, a later run finishes it with no second delete", async () => {
    const w = world(hosting, { ms: { [DEFEND]: 100 * MIN, [HUB]: 40 * MIN } });
    const files = new Map<string, { text: string; mode: number }>();
    const first = await run(w, { files });
    expect(first.r.exit).toBe(1);
    expect(first.lines).toContain("Stopped waiting after 2 hours.");
    expect(w.e.stackStatus(HUB)).toBe("DELETE_IN_PROGRESS");
    w.clock.t += 60 * MIN;
    const again = await run(w, { files });
    expect(again.r, again.lines.join("\n")).toEqual({ exit: 0, code: null });
    const deletes = w.e.deletes.filter((d) => /^(retire|admin) stack /.test(d));
    expect(new Set(deletes).size).toBe(deletes.length);
    expect(w.e.stacks.size).toBe(0);
    expect(again.progress?.state).toBe("done");
  });
});

/** The progress record as the state bucket holds it now. */
function recorded(e: ReturnType<typeof uninstallEstate>) {
  const last = e.progress.at(-1);
  return last === undefined ? null : readProgress(JSON.parse(last.slice(last.indexOf("\n") + 1)));
}
