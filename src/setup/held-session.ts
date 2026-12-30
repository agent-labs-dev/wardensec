import {
  CLOCK_SKEW_SECONDS,
  HELD_CAP_MS,
  MAX_WINDOW_TAGS,
  type OperationRef,
  RenewalRefused,
  renewLease,
  soleDispatchLease,
  WINDOW_SETTLE_MS,
  WINDOW_TAG_PREFIX,
  WindowHeld,
  WindowJournalHold,
  type WindowPort,
  windowDeployRoleName,
} from "../install/deploy-window.js";
import {
  announceWindowSettling,
  type HeldFinish,
  type HeldOutcome,
  type HeldWait,
  HeldWindow,
  type InWindow,
  requireSetupStackBudget,
  SetupWindowSessionEnded,
  WindowCleanupError,
} from "../install/deploy-window-caller.js";
import { withWindowDispatch } from "../install/window-dispatch.js";
import { SERIAL_IAM_WINDOW_MS } from "../install/window-journal.js";
import { closeBudgetMs, proposalBudgetMs } from "./session-budget.js";

/** Owned by one approved walk. Only the live process can consume a park. */
export class SetupHeldSession {
  private current?: HeldWindow;
  private parked = false;
  private failure?: WindowCleanupError;
  private closing?: Promise<void>;
  private cancelled = false;

  /** Signals never detach under a running stack. Stop at the next settled boundary. */
  cancel() {
    if (!this.current) return false;
    this.cancelled = true;
    return true;
  }

  checkRunning() {
    if (this.cancelled) throw new WindowJournalHold("Setup was interrupted. No further steps will start.");
  }

  constructor(
    readonly plan: string,
    readonly install: string,
    private readonly now: () => number,
    private readonly deadline: number,
  ) {}

  get active() {
    return this.current !== undefined;
  }

  get readback() {
    return this.current?.lease.journalPort;
  }

  get retained() {
    return !!this.failure || !!this.current?.retained;
  }

  private check(work: number) {
    this.checkRunning();
    const needed = work + closeBudgetMs();
    if (this.failure) throw this.failure;
    if (this.retained) throw new WindowJournalHold("A possibly running operation retains the deploy window.");
    if (needed > HELD_CAP_MS || this.now() + needed >= this.deadline) throw new SetupWindowSessionEnded(needed, "");
    requireSetupStackBudget(closeBudgetMs(), work);
    return needed;
  }

  async acquire(port: WindowPort, work: number): Promise<InWindow<HeldWindow>> {
    if (port.roleGeneration !== "2" || !port.openingPort)
      throw new WindowJournalHold("A shared setup window requires the approved serial deployment journal.");
    const needed = this.check(work);
    if (this.current) {
      const lease = this.current.lease;
      const tags = await (lease.journalPort ?? port).roleTags();
      const full = Object.keys(tags).filter((key) => key.startsWith(WINDOW_TAG_PREFIX)).length >= MAX_WINDOW_TAGS;
      // Reopening attaches grants before the first renewal. Budget the work and
      // propagation against the old lease. Settlement has its own closing renewal.
      const now = this.parked
        ? Math.max(this.now(), (await lease.journalPort?.serialWindow?.now()) ?? Infinity)
        : this.now();
      const stale =
        this.parked &&
        (now + work + WINDOW_SETTLE_MS + CLOCK_SKEW_SECONDS * 1000 >= lease.expires * 1000 ||
          now + WINDOW_SETTLE_MS + 60_000 >= (lease.parkUntil ?? 0));
      if (full || stale || now + needed > lease.openedMs + HELD_CAP_MS) await this.finish();
    }
    for (let attempt = 0; ; attempt++) {
      this.check(work);
      if (!this.current) {
        const opened = await HeldWindow.open(port, true);
        if (!opened.ok) return opened;
        this.current = opened.held;
      } else if (this.parked) {
        await this.current.reopen();
        this.parked = false;
      }
      const lease = this.current.lease;
      if (!lease.journalPort?.serialWindow) throw new WindowJournalHold("The approved serial writer is missing.");
      lease.dispatchDeadline = () => Math.min(this.deadline, lease.openedMs + HELD_CAP_MS) - needed;
      this.check(work);
      if (this.now() <= lease.dispatchDeadline()) return { ok: true, value: this.current };
      await this.finish();
      if (attempt) throw new WindowJournalHold("A fresh deploy window cannot fit the next operation and close.");
    }
  }

  async create<T>(port: WindowPort, make: () => Promise<T>, work: number): Promise<InWindow<T>> {
    const opened = await this.acquire(port, work + proposalBudgetMs());
    if (!opened.ok) return opened;
    return { ok: true, value: await withWindowDispatch(port, opened.value.lease, make) };
  }

  // A regional poll resumes with the writer held, but another Region may have rolled the lease.
  readProposal<T>(port: WindowPort, read: () => Promise<T>): Promise<T> {
    this.checkRunning();
    if (this.failure) throw this.failure;
    if (!this.current || this.parked || this.closing || this.retained)
      throw new WindowJournalHold("The regional proposal needs an active deployment window.");
    return withWindowDispatch(port, this.current.lease, read);
  }

  async operate<T>(
    port: WindowPort,
    work: number,
    ref: OperationRef,
    start: () => Promise<void>,
    wait: HeldWait<T>,
    sleep: (ms: number) => Promise<void>,
    approvedRequest?: Uint8Array,
  ): Promise<HeldOutcome<T>> {
    if (!ref.exact || ref.exact.owner !== this.install)
      throw new WindowJournalHold("The approved install and the exact deployment marker differ.");
    for (let attempt = 0; ; attempt++) {
      const opened = await this.acquire(port, work);
      if (!opened.ok)
        throw opened.holder ? new WindowHeld(opened.detail, opened.holder) : new WindowJournalHold(opened.detail);
      const guarded = async () => {
        if (!(await soleDispatchLease(port, opened.value.lease, ref)))
          throw new WindowJournalHold("The exact marked operation no longer owns the sole deploy lease.");
        await start();
      };
      const result = await opened.value.operate(ref, guarded, wait, sleep, ref.exact.stackId, approvedRequest);
      // Only a pre-send refusal is repeatable. Never replay a submitted operation on another lease.
      if (
        attempt ||
        result.state !== "failed" ||
        result.started ||
        !(result.error instanceof RenewalRefused) ||
        (result.error.reason !== "cap" && result.error.reason !== "expired")
      )
        return result;
      await this.finish();
    }
  }

  async execute<T>(
    port: WindowPort,
    work: number,
    ref: OperationRef,
    start: () => Promise<void>,
    wait: HeldWait<T>,
    sleep: (ms: number) => Promise<void>,
    approvedRequest?: Uint8Array,
  ): Promise<InWindow<T>> {
    const out = await this.operate(port, work, ref, start, wait, sleep, approvedRequest);
    if (out.state !== "settled") throw out.error ?? new WindowJournalHold("The stack operation did not settle.");
    return { ok: true, value: out.value };
  }

  async park(work = 0) {
    if (!this.current) return;
    const { lease } = this.current;
    const port = lease.journalPort;
    if (
      !port?.serialWindow ||
      this.now() + work + closeBudgetMs() > lease.openedMs + HELD_CAP_MS ||
      this.now() + work + closeBudgetMs() >= this.deadline ||
      (this.parked && this.now() + work + 2 * 60_000 >= lease.expires * 1000)
    )
      return this.finish();
    this.check(work);
    if (this.parked) return;
    await renewLease(port, lease);
    await this.current.park();
    this.parked = true;
  }

  async finish(cause?: unknown) {
    if (this.closing) return this.closing;
    this.closing = this.closeSegment(cause);
    try {
      await this.closing;
    } finally {
      this.closing = undefined;
    }
  }

  private async closeSegment(cause?: unknown) {
    if (this.failure) throw this.failure;
    const held = this.current;
    if (!held) return;
    let result: HeldFinish = await held.finish();
    const port = held.lease.journalPort;
    if (result.state === "settling" && port?.serialWindow) {
      // A signed attach may still arrive. Reconcile once under the original lease,
      // leaving a minute for the writer and the full settlement on this sign-in.
      const until = result.settlingUntil;
      const now = this.now();
      const delay = Math.max(0, until - now);
      const at = now + delay;
      if (
        delay <= SERIAL_IAM_WINDOW_MS + 1000 &&
        at + 60_000 < held.lease.expires * 1000 &&
        at + closeBudgetMs() < this.deadline
      ) {
        try {
          announceWindowSettling(port, until);
          await port.sleep(delay);
          result = await held.finish(true);
        } catch (error) {
          result = { state: "failed", detail: error instanceof Error ? error.message : "settlement interrupted" };
        }
      }
    }
    if (result.state !== "released") {
      const detail =
        result.state === "handed_off"
          ? `held by ${result.opener} under lease ${result.key} until ${new Date(result.expires * 1000).toISOString()}`
          : result.state === "failed"
            ? result.detail
            : result.state === "settling"
              ? `settling until ${new Date(result.settlingUntil).toISOString()}`
              : result.state === "held" && result.own
                ? `lease ${held.lease.key} retained for an unverified operation`
                : result.state;
      this.failure = new WindowCleanupError(
        `Deploy window close incomplete (${detail}). Resume setup to reconcile it.`,
        windowDeployRoleName(held.lease.journalPort ?? {}),
        cause,
      );
      throw this.failure;
    }
    this.current = undefined;
    this.parked = false;
  }

  async run<T>(body: () => Promise<T>): Promise<T> {
    let result: T;
    try {
      result = await body();
      this.checkRunning();
    } catch (error) {
      await this.finish(error);
      throw error;
    }
    await this.finish();
    return result;
  }
}
