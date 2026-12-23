import { describe, expect, it } from "vitest";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import {
  allWindowPolicies,
  attachmentRecord,
  CLOCK_SKEW_SECONDS,
  closeWindow,
  completeWindowSet,
  detachFrozenOrphans,
  FUSE_GRACE_SECONDS,
  fuseDocumentText,
  LEASE_TTL_SECONDS,
  type OperationRef,
  openWindow,
  readWindowHold,
  recordValue,
  settleLeftWindow,
  verifiedWindowCall,
  verifyWindowClose,
  type WindowLease,
  type WindowPort,
  windowPolicySets,
} from "./deploy-window.js";
import { leftWindowWords } from "./left-window-words.js";

// A generated model of the deploy window: every operation that opens, closes, sweeps or settles the window, run over
// worlds where an IAM call fails, a reply is lost, a detach answers NoSuchEntity, an attachment record is complete,
// cut short, too long, of mixed hosting, missing or unreadable, and another opener of either hosting appears mid-close.
// After every step: nothing that releases a lease, marker or record does so unless a complete list read just before
// showed no window policy attached; no attach is for a policy that no live opener's complete record names; and once the
// faults stop, cleanup reaches an idle role within a bounded number of passes.

const OPS = ["open EKS", "open ECS", "close", "sweep", "uninstall", "upgrade"] as const;
const FAULTS = ["fail", "lost"] as const;
const SHAPES = ["complete", "truncated", "superset", "mixed", "missing", "unreadable"] as const;
const RIVALS = ["none", "eks", "ecs"] as const;
type Op = (typeof OPS)[number];
type Shape = (typeof SHAPES)[number];
type Fault = { kind: (typeof FAULTS)[number]; at: number } | null;

const REGION = "us-east-1";
const TOKEN = "wardensec-remove-2b9f2ce029aaff2d75250c6a";
const LEASE = /^wardensec:window:(gate|retire|admin):[0-9a-f]{16}$/;
const RELEASED = /^wardensec:window:(gate|retire|admin|stack|targets:(gate|retire|admin)):/;
const recordKeyOf = (lease: string) => lease.replace(":window:", ":window:targets:");

const ref = (world: WindowWorld, stack: string): OperationRef => ({
  region: REGION,
  stack,
  token: TOKEN,
  exact: {
    stackId: `arn:aws:cloudformation:${REGION}:${world.account}:stack/${stack}/00000000-0000-0000-0000-000000000001`,
    owner: "q2r3s4t5",
  },
});

function recordFor(world: WindowWorld, policies: readonly string[]): string {
  if (completeWindowSet(world.policyArns, policies) !== null) return attachmentRecord(policies);
  const namespace = world.policyArns[0]?.split(":policy/")[0];
  return [`${namespace}:role/Wardensec-Deploy`, ...policies.map((arn) => arn.slice(arn.indexOf("/") + 1))].join(" ");
}

/** The record an opener of `hosting` left, reshaped. */
function shaped(world: WindowWorld, hosting: "eks" | "ecs", shape: Shape): string | null {
  const sets = windowPolicySets(world.policyArns);
  const own = sets[hosting];
  const other = sets[hosting === "eks" ? "ecs" : "eks"];
  switch (shape) {
    case "complete":
      return recordFor(world, own);
    case "truncated":
      return recordFor(world, own.slice(0, 1));
    case "superset":
      return recordFor(world, [...own, ...other]);
    case "mixed":
      return recordFor(world, [...own.slice(0, 3), ...other.slice(3)]);
    case "missing":
      return null;
    case "unreadable":
      return "damaged";
  }
}

const seconds = (ms: number) => Math.floor(ms / 1000);
const windowArns = (world: WindowWorld) => allWindowPolicies(world.policyArns);
const anyAttached = (world: WindowWorld) => windowArns(world).some((arn) => world.attached.has(arn));
const windowTags = (world: WindowWorld) => [...world.tags.keys()].filter((k) => k.startsWith("wardensec:window:"));

/** Each live lease's complete record: the only policies an attach may name. */
function askedFor(world: WindowWorld, except: string | null): Set<string> {
  const asked = new Set<string>();
  const nowS = seconds(world.nowMs);
  for (const [key, value] of world.tags) {
    if (!LEASE.test(key) || key === except || Number(value) <= nowS) continue;
    const policies = recordValue(world.policyArns, world.tags.get(recordKeyOf(key)));
    if (policies !== null) for (const arn of policies) asked.add(arn);
  }
  return asked;
}

interface Step {
  fault: Fault;
  rival: { hosting: "eks" | "ecs"; shape: Shape } | null;
  closing: string | null;
}

/** A port over the world with IAM's NoSuchEntity, the step's fault and rival, and the invariants checked at each call. */
function harness(world: WindowWorld, step: Step, violations: string[]): { port: WindowPort; calls: () => number } {
  const base = world.port();
  let n = 0;
  let lastRead: "clean" | "dirty" | "failed" | null = null;
  let rivalDone = false;
  const iam = async <T>(name: string, effect: () => Promise<T>, writes: boolean): Promise<T> => {
    const i = n++;
    if (step.fault !== null && step.fault.at === i) {
      if (step.fault.kind === "lost" && writes) await effect().catch(() => undefined);
      throw Object.assign(new Error(name), { name: "Throttling", code: "Throttling" });
    }
    return effect();
  };
  const port: WindowPort = {
    ...base,
    roleTags: () => iam("ListRoleTags", base.roleTags, false),
    tagRole: (tags) => iam("TagRole", () => base.tagRole(tags), true),
    inlinePolicies: () => iam("ListRolePolicies", base.inlinePolicies, false),
    untagRole(keys) {
      if (keys.some((key) => RELEASED.test(key)) && (lastRead !== "clean" || anyAttached(world)))
        violations.push(`released ${keys.join(",")} after a ${lastRead ?? "missing"} read with ${[...world.attached]}`);
      return iam("UntagRole", () => base.untagRole(keys), true);
    },
    async attachedPolicies() {
      try {
        const out = await iam("ListAttachedRolePolicies", base.attachedPolicies, false);
        lastRead = windowArns(world).some((arn) => out.includes(arn)) ? "dirty" : "clean";
        return out;
      } catch (e) {
        lastRead = "failed";
        throw e;
      }
    },
    attachPolicy(arn) {
      lastRead = null;
      if (!askedFor(world, step.closing).has(arn)) violations.push(`attached ${arn} that no complete record asked for`);
      return iam("AttachRolePolicy", () => base.attachPolicy(arn), true);
    },
    detachPolicy(arn) {
      lastRead = null;
      if (step.rival !== null && !rivalDone) {
        rivalDone = true;
        const key = `wardensec:window:gate:${"f".repeat(15)}${world.leases().length}`;
        world.tags.set(key, String(seconds(world.nowMs) + LEASE_TTL_SECONDS));
        const value = shaped(world, step.rival.hosting, step.rival.shape);
        if (value !== null) world.tags.set(recordKeyOf(key), value);
        for (const p of windowPolicySets(world.policyArns)[step.rival.hosting]) world.attached.add(p);
      }
      return iam(
        "DetachRolePolicy",
        async () => {
          if (!world.attached.has(arn))
            throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity", code: "NoSuchEntity" });
          await base.detachPolicy(arn);
        },
        true,
      );
    },
  };
  return { port, calls: () => n };
}

interface Model {
  world: WindowWorld;
  leases: { lease: WindowLease; verified: boolean }[];
}

function snapshot(m: Model): () => Model {
  const tags = new Map(m.world.tags);
  const attached = new Set(m.world.attached);
  const nowMs = m.world.nowMs;
  const leases = m.leases.map((l) => ({ ...l, lease: structuredClone(l.lease) }));
  return () => {
    const world = new WindowWorld();
    for (const [k, v] of tags) world.tags.set(k, v);
    for (const a of attached) world.attached.add(a);
    world.nowMs = nowMs;
    return { world, leases: leases.map((l) => ({ ...l, lease: structuredClone(l.lease) })) };
  };
}

/** Runs one operation and checks what it reports against the world. */
async function run(m: Model, op: Op, step: Omit<Step, "closing">, violations: string[]): Promise<number> {
  const { world } = m;
  const pick = m.leases.at(-1);
  const closing = op === "close" && pick ? pick.lease.key : null;
  const { port, calls } = harness(world, { ...step, closing }, violations);
  const claim = (what: string, idle: boolean) => {
    if (idle && anyAttached(world)) violations.push(`${op} answered ${what} with ${[...world.attached]} attached`);
  };
  try {
    switch (op) {
      case "open EKS":
      case "open ECS": {
        world.tags.set("wardensec:hosting", op === "open EKS" ? "eks" : "ecs");
        const verified = m.leases.length % 2 === 1;
        const opened = await openWindow(
          port,
          verified ? "admin" : "gate",
          verified ? ref(world, "wardensec-gate") : null,
          verified,
        );
        if (opened.ok) m.leases.push({ lease: opened.lease, verified });
        break;
      }
      case "close": {
        if (!pick) break;
        m.leases.pop();
        if (pick.verified) claim("closed", (await verifyWindowClose(port, pick.lease, true)) === null);
        else {
          const report = await closeWindow(port, pick.lease, { settled: true });
          claim("not attached", !report.attached);
        }
        break;
      }
      case "sweep": {
        const report = await closeWindow(port, null);
        claim("not attached", !report.attached);
        break;
      }
      case "uninstall": {
        const left = await settleLeftWindow(port, () => true);
        claim(left.state, left.state === "clear" || left.state === "settled");
        break;
      }
      case "upgrade": {
        const hold = await readWindowHold(port);
        claim("idle", hold === null);
        if (hold === null && windowTags(world).length > 0)
          violations.push(`upgrade read idle with ${windowTags(world)}`);
        break;
      }
    }
  } catch {
    // A failed call is the fault the step injected; the invariants above and the world decide.
  }
  return calls();
}

/** Faults stopped: expire every lease, then sweep and settle in turn until the role reads idle. */
async function converge(m: Model, violations: string[]): Promise<number> {
  const { world } = m;
  world.nowMs += (LEASE_TTL_SECONDS + CLOCK_SKEW_SECONDS + 1) * 1000;
  for (let pass = 1; pass <= 4; pass++) {
    const { port } = harness(world, { fault: null, rival: null, closing: null }, violations);
    if (pass % 2 === 1) await closeWindow(port, null).catch(() => undefined);
    else await settleLeftWindow(port, () => true).catch(() => undefined);
    if (!anyAttached(world) && windowTags(world).length === 0) return pass;
  }
  violations.push(`no convergence: ${windowTags(world)} with ${[...world.attached]}`);
  return Number.POSITIVE_INFINITY;
}

/** A small deterministic generator, so a failing case names its seed. */
function rng(seed: number) {
  let x = seed * 2654435761 + 1;
  return (k: number) => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return Math.abs(x) % k;
  };
}

async function prefix(seed: number, shape: Shape): Promise<Model> {
  const r = rng(seed);
  const m: Model = { world: new WindowWorld(), leases: [] };
  const violations: string[] = [];
  const steps = 1 + r(3);
  for (let i = 0; i < steps; i++) {
    const op = i === 0 ? (r(2) ? "open EKS" : "open ECS") : (OPS[r(OPS.length)] as Op);
    await run(m, op, { fault: null, rival: null }, violations);
    if (r(3) === 0) m.world.nowMs += (LEASE_TTL_SECONDS + 1) * 1000;
  }
  // The newest opener's record takes the shape under test.
  const newest = [...m.world.tags.keys()].filter((k) => LEASE.test(k)).at(-1);
  if (newest !== undefined) {
    const hosting = m.world.tags.get(recordKeyOf(newest))?.includes("Ecs-") ? "ecs" : "eks";
    const value = shaped(m.world, hosting, shape);
    if (value === null) m.world.tags.delete(recordKeyOf(newest));
    else m.world.tags.set(recordKeyOf(newest), value);
  }
  expect(violations).toEqual([]);
  return m;
}

describe.each(OPS)("the deploy window model: %s", (op) => {
  it("holds every invariant at every fault, record shape and rival", { timeout: 120_000 }, async () => {
    let cases = 0;
    let longest = 0;
    for (const shape of SHAPES) {
      for (const rival of RIVALS) {
        for (const seed of [1, 2, 3]) {
          const restore = snapshot(await prefix(seed * 97 + SHAPES.indexOf(shape) * 7 + RIVALS.indexOf(rival), shape));
          const rivalStep = rival === "none" ? null : { hosting: rival, shape };
          const dry = restore();
          const total = await run(dry, op, { fault: null, rival: rivalStep }, []);
          for (const fault of [
            null,
            ...FAULTS.flatMap((kind) => Array.from({ length: total }, (_, at) => ({ kind, at }))),
          ]) {
            const m = restore();
            const violations: string[] = [];
            await run(m, op, { fault, rival: rivalStep }, violations);
            longest = Math.max(longest, await converge(m, violations));
            cases++;
            if (violations.length > 0)
              throw new Error(
                `${op} seed ${seed} ${shape} rival ${rival} fault ${JSON.stringify(fault)}: ${violations[0]}`,
              );
          }
        }
      }
    }
    expect(cases).toBeGreaterThan(SHAPES.length * RIVALS.length * 3);
    expect(longest).toBeLessThanOrEqual(4);
  });
});

describe("reproduced cleanup faults", () => {
  /** A world whose detach of a policy not attached answers NoSuchEntity, as IAM does. */
  const strict = (world: WindowWorld, failDetach: ReadonlySet<string> = new Set()): WindowPort => {
    const port = world.port();
    return {
      ...port,
      async detachPolicy(arn) {
        if (failDetach.has(arn)) throw Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
        if (!world.attached.has(arn))
          throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity", code: "NoSuchEntity" });
        await port.detachPolicy(arn);
      },
    };
  };

  it("a record shortened to one valid ECS policy name does not leave the other six attached across two retries", async () => {
    const world = new WindowWorld();
    world.tags.set("wardensec:hosting", "ecs");
    const opened = await openWindow(world.port(), "admin", ref(world, "wardensec-gate"), true);
    if (!opened.ok) throw new Error(opened.detail);
    const ecs = windowPolicySets(world.policyArns).ecs;
    world.tags.set(recordKeyOf(opened.lease.key), recordFor(world, ecs.slice(0, 1)));
    world.nowMs = (opened.lease.expires + 1) * 1000;
    const first = await settleLeftWindow(strict(world), () => true);
    const second = await settleLeftWindow(strict(world), () => true);
    expect([...world.attached]).toEqual([]);
    expect(first).toMatchObject({ state: "settled", detached: 7 });
    expect(second).toEqual({ state: "clear" });
    expect(windowTags(world)).toEqual([]);
  });

  it("after one failed detach, the next retry releases lease and marker despite NoSuchEntity for the rest", async () => {
    const world = new WindowWorld();
    const opened = await openWindow(world.port(), "admin", ref(world, "wardensec-gate"), true);
    if (!opened.ok) throw new Error(opened.detail);
    world.nowMs = (opened.lease.expires + 1) * 1000;
    const last = world.policyArns.at(-1) as string;
    expect(await settleLeftWindow(strict(world, new Set([last])), () => true)).toMatchObject({
      state: "held",
      by: "unclosed",
    });
    expect([...world.attached]).toEqual([windowPolicySets(world.policyArns).eks.at(-1) as string, last]);
    expect(world.leases()).toHaveLength(1);
    expect(await settleLeftWindow(strict(world), () => true)).toMatchObject({ state: "settled" });
    expect([...world.attached]).toEqual([]);
    expect(world.leases()).toEqual([]);
    expect(world.markers()).toEqual([]);
    expect(windowTags(world)).toEqual([]);
  });

  it.each(["close", "verified close", "uninstall"] as const)(
    "%s: an ECS opener appearing mid-close without a record gets nothing restored, and never the closer's EKS set",
    async (path) => {
      const world = new WindowWorld();
      const verified = path !== "close";
      const opened = await openWindow(
        world.port(),
        verified ? "admin" : "gate",
        ref(world, "wardensec-gate"),
        verified,
      );
      if (!opened.ok) throw new Error(opened.detail);
      if (path === "uninstall") world.nowMs = (opened.lease.expires + 1) * 1000;
      const eks = windowPolicySets(world.policyArns).eks;
      const ecs = windowPolicySets(world.policyArns).ecs;
      world.beforeDetach = () => {
        world.tags.set("wardensec:window:gate:00000000000000ec", String(seconds(world.nowMs) + LEASE_TTL_SECONDS));
        for (const arn of ecs) world.attached.add(arn);
      };
      const port = world.port();
      let words: string | null = null;
      if (path === "close") {
        const report = await closeWindow(port, opened.lease, { settled: true });
        expect(report).toMatchObject({ restored: true, unrecorded: 1 });
      } else if (path === "verified close") {
        words = await verifyWindowClose(port, opened.lease, true);
      } else {
        const left = await settleLeftWindow(port, () => true);
        expect(left).toMatchObject({ state: "held", by: "changed" });
        words = leftWindowWords(left, "earlier", "Wardensec-Deploy");
      }
      if (words !== null) expect(words).toContain("attachment record is missing or incomplete");
      else expect(path).toBe("close");
      expect(world.calls.filter((c) => c.startsWith("AttachRolePolicy Wardensec-Deploy-"))).toEqual(
        // The open's own fuse first and its six grants, and nothing after.
        [eks.at(-1) as string, ...eks.slice(0, -1)].map(
          (arn) => `AttachRolePolicy ${arn.slice(arn.lastIndexOf("/") + 1)}`,
        ),
      );
      expect(eks.filter((arn) => world.attached.has(arn))).toEqual(eks.slice(1));
      expect(ecs.every((arn) => world.attached.has(arn))).toBe(true);
      expect(world.tags.has("wardensec:window:gate:00000000000000ec")).toBe(true);
    },
  );

  it.each(["truncated", "superset", "mixed", "unreadable"] as const)(
    "an opener appearing mid-close with a %s record gets nothing restored",
    async (shape) => {
      const world = new WindowWorld();
      const opened = await openWindow(world.port(), "gate");
      if (!opened.ok) throw new Error(opened.detail);
      const ecs = windowPolicySets(world.policyArns).ecs;
      const attachesBefore = world.calls.filter((c) => c.startsWith("AttachRolePolicy")).length;
      world.beforeDetach = () => {
        const key = "wardensec:window:gate:00000000000000ec";
        world.tags.set(key, String(seconds(world.nowMs) + LEASE_TTL_SECONDS));
        world.tags.set(recordKeyOf(key), shaped(world, "ecs", shape) as string);
      };
      const report = await closeWindow(world.port(), opened.lease, { settled: true });
      expect(report).toMatchObject({ restored: true, unrecorded: 1 });
      expect(world.calls.filter((c) => c.startsWith("AttachRolePolicy")).length).toBe(attachesBefore);
      expect([...world.attached]).toEqual([
        windowPolicySets(world.policyArns).eks.at(-1) as string,
        ...world.policyArns.slice(1),
      ]);
      world.nowMs += (LEASE_TTL_SECONDS + 1) * 1000;
      await closeWindow(world.port(), null);
      expect(world.attached.size).toBe(0);
      expect(ecs.length).toBe(7);
    },
  );

  it("an opener appearing mid-close with its complete record gets exactly its own set back", async () => {
    const world = new WindowWorld();
    const opened = await openWindow(world.port(), "gate");
    if (!opened.ok) throw new Error(opened.detail);
    const ecs = windowPolicySets(world.policyArns).ecs;
    world.beforeDetach = () => {
      world.fuseDocument(fuseDocumentText(seconds(world.nowMs) + FUSE_GRACE_SECONDS), "ecs");
      const key = "wardensec:window:gate:00000000000000ec";
      world.tags.set(key, String(seconds(world.nowMs) + LEASE_TTL_SECONDS));
      world.tags.set(recordKeyOf(key), recordFor(world, ecs));
    };
    const report = await closeWindow(world.port(), opened.lease, { settled: true });
    expect(report.restored).toBe(true);
    expect(report.unrecorded).toBeUndefined();
    expect([...world.attached].sort()).toEqual(
      [...world.policyArns.slice(1), windowPolicySets(world.policyArns).eks.at(-1) as string, ...ecs].sort(),
    );
    world.nowMs += (LEASE_TTL_SECONDS + 1) * 1000;
    await closeWindow(world.port(), null);
    expect(world.attached.size).toBe(0);
  });
});

it("recovers two bootstrap openers and reports every grant that appears after release", async () => {
  function* schedules(a: number, b: number, path: string): Generator<string> {
    if (a === 0 && b === 0) yield path;
    if (a > 0) yield* schedules(a - 1, b, path + "a");
    if (b > 0) yield* schedules(a, b - 1, path + "b");
  }
  let worlds = 0;
  for (const order of schedules(6, 3, "")) {
    const w = new WindowWorld();
    w.fuseDocument(fuseDocumentText(seconds(w.nowMs) + FUSE_GRACE_SECONDS));
    const port = w.port();
    const leases = [0, 1].map((n) => ({
      key: `wardensec:window:admin:000000000000000${n}`,
      opener: "admin" as const,
      expires: seconds(w.nowMs) + LEASE_TTL_SECONDS,
      openedMs: w.nowMs,
      renewedMs: w.nowMs,
      policies: windowPolicySets(w.policyArns).eks,
      marker: null,
    }));
    const phase = [0, 0];
    let detach = false;
    let completed = 0;
    for (const actor of order) {
      const idx = actor === "a" ? 0 : 1;
      const lease = leases[idx] as WindowLease;
      const stage = phase[idx] ?? 0;
      phase[idx] = stage + 1;
      if (stage === 0) {
        await port.tagRole({
          [lease.key]: String(lease.expires),
          [recordKeyOf(lease.key)]: recordFor(w, windowPolicySets(w.policyArns).eks),
        });
      } else if (stage === 1) {
        for (const policy of windowPolicySets(w.policyArns).eks) await port.attachPolicy(policy);
      } else if (stage === 2) {
        await verifiedWindowCall(
          port,
          lease,
          () => {
            expect(w.open()).toBe(true);
            return Promise.resolve();
          },
          () => false,
        );
        completed++;
      } else if (stage === 3) {
        const other = leases[1] as WindowLease;
        detach = !(other.key in (await port.roleTags()));
      } else if (stage === 5 && detach) {
        await port.detachPolicy(w.policyArns[0] as string);
      }
    }
    expect(completed).toBe(2);
    w.nowMs += (LEASE_TTL_SECONDS + 1) * 1000;
    await closeWindow(port, null);
    expect(w.leases()).toEqual([]);
    const late = w.policyArns[0] as string;
    await port.attachPolicy(late);
    w.nowMs += 60 * 60_000;
    const pages: string[] = [];
    await detachFrozenOrphans(port, (arns) => {
      pages.push(...arns);
      return Promise.resolve();
    });
    expect(w.attached.size).toBe(0);
    expect(pages).toEqual([late]);
    worlds++;
  }
  expect(worlds).toBe(84);
});
