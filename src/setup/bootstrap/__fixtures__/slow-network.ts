import type { SdkLoader } from "../../../install/aws-call.js";
import type { serialAccount } from "./serial-account.js";

// Test-only: the distance between setup and AWS, and the ways a process can die on it. Every call takes half a round
// trip out and half back on the account's one clock, calls in flight together share the wait, and nothing really
// sleeps: the clock moves to the next arrival once the program has nothing left to do.

/**
 * Where one process dies: at its nth write, or the first that matches, before AWS accepts it or after AWS has and
 * before the answer is back.
 */
export interface Kill {
  readonly write: number | ((action: string, input: Record<string, unknown>) => boolean);
  readonly when: "before" | "after";
}

export interface WireWrite {
  readonly service: string;
  readonly action: string;
  readonly target: string;
  readonly input: Record<string, unknown>;
  /** The deploy window's phase and claim when AWS accepted it. */
  readonly window: string;
  /** When AWS accepted it, and the round trips its process had taken by then. */
  readonly at: number;
  readonly trip: number;
}

const READ = /^(?:Get|List|Describe|Head|Simulate|Lookup|Validate)/;
export const isWrite = (service: string, action: string) => service !== "sts" && !READ.test(action);
const never = () => new Promise<never>(() => undefined);

export function slowNetwork(account: ReturnType<typeof serialAccount>, roundTripMs: number) {
  let arrivals: { at: number; land: () => void }[] = [];
  let turning = false;
  const turn = () => {
    if (turning) return;
    turning = true;
    // After every microtask has run: whatever is still waiting now waits for the network or the clock.
    setImmediate(() => {
      turning = false;
      const at = Math.min(...arrivals.map((a) => a.at));
      if (!Number.isFinite(at)) return;
      const landing = arrivals.filter((a) => a.at <= at);
      arrivals = arrivals.filter((a) => a.at > at);
      void account.sleep(at - account.now());
      for (const { land } of landing) land();
      if (arrivals.length) turn();
    });
  };
  const wait = (ms: number) =>
    new Promise<void>((land) => {
      arrivals.push({ at: account.now() + Math.max(0, ms), land });
      turn();
    });

  /** Every write AWS accepted, from every process, in order. */
  const accepted: WireWrite[] = [];
  let iamWrites = 0;
  let mostIamWrites = 0;

  /** A new process: its own wire to the same account. Once killed, nothing it still holds can reach AWS or wake. */
  const process = (kill?: Kill) => {
    let dead = false;
    let sent = 0;
    let trips = 0;
    let quiet = 0;
    let died: () => void = () => undefined;
    const killed = new Promise<"killed">((resolve) => {
      died = () => resolve("killed");
    });
    const die = () => {
      dead = true;
      arrivals = [];
      died();
      return never();
    };
    const loader: SdkLoader = account.sdk(async ({ service, action, input }, answer) => {
      if (dead) return never();
      // Calls sent while another is in flight share its round trip.
      if (account.now() >= quiet) {
        trips += 1;
        quiet = account.now() + roundTripMs;
      }
      const write = isWrite(service, action);
      if (write && service === "iam") mostIamWrites = Math.max(mostIamWrites, ++iamWrites);
      await wait(roundTripMs / 2);
      if (write) sent += 1;
      const here = write && (typeof kill?.write === "function" ? kill.write(action, input) : kill?.write === sent);
      if (here && kill?.when === "before") return die();
      if (dead) return never();
      let reply: () => unknown;
      try {
        const value = await answer();
        reply = () => value;
        if (write) {
          const journal = account.journal() as { phase?: string; claims?: { state: string }[] } | null;
          accepted.push({
            service,
            action,
            target: String(input.Key ?? input.ChangeSetName ?? input.StackName ?? input.PolicyArn ?? input.RoleName),
            input,
            window: [journal?.phase ?? "none", ...(journal?.claims ?? []).map((c) => c.state)].join(" "),
            at: account.now(),
            trip: trips,
          });
        }
      } catch (error) {
        reply = () => {
          throw error;
        };
      }
      if (here) return die();
      await wait(roundTripMs / 2);
      if (write && service === "iam") iamWrites -= 1;
      return dead ? never() : reply();
    });
    return {
      loader,
      now: account.now,
      sleep: async (ms: number) => {
        if (dead) return never();
        await wait(ms);
      },
      killed,
      get writes() {
        return sent;
      },
      /** Round trips one after another, counting calls in flight together as one. */
      get trips() {
        return trips;
      },
    };
  };
  return {
    process,
    accepted,
    /** The most IAM writes that were ever in flight together. */
    get mostIamWrites() {
      return mostIamWrites;
    },
  };
}
