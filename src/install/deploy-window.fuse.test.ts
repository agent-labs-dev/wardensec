import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { gateWindowMaintenance } from "../gate/window-maintenance.js";
import { evaluate, type PolicyDoc } from "../proof/policy-eval.js";
import { releaseCommand } from "../release/command.js";
import { WindowWorld } from "./__fixtures__/deploy-window.js";
import {
  assertSafeToDetachFuse,
  attachmentRecord,
  bellFuseReport,
  closeWindow,
  completeWindowSet,
  detachFrozenOrphans,
  ensureFuse,
  FUSE_GRACE_SECONDS,
  FUSE_POLICY_NAMES,
  FUSE_TEMPLATE_DEADLINE_S,
  FuseReadbackError,
  fuseDeadlineState,
  fuseDocument,
  fuseDocumentText,
  fuseLast,
  fusePolicyArn,
  fuseStaleWords,
  LEASE_TTL_SECONDS,
  MAX_FUSE_SPAN_SECONDS,
  openWindow,
  parseFuseDocument,
  RenewalRefused,
  recordValue,
  renewLease,
  staleWords,
  verifiedWindowCall,
  verifyAttachedFuseForGrant,
  type WindowOpened,
  type WindowPort,
  type WindowReport,
  windowPolicySets,
  windowStale,
} from "./deploy-window.js";
import { windowJournal } from "./window-journal.js";

// The window fuse: one timed Deny policy per hosting. Its document is built by one constructor and read by one
// strict parser; anything else in that policy's default version is damage, never a deadline to keep.

const DEADLINE_S = 1_900_003_600;

describe("the fuse document", () => {
  it("is built from the deadline alone and round-trips through its parser", () => {
    const text = fuseDocumentText(DEADLINE_S);
    expect(parseFuseDocument(text)).toEqual({ deadlineS: DEADLINE_S });
    expect(fuseDocument(DEADLINE_S).Statement.map((s) => s.Sid)).toEqual(["FuseTime", "FuseMissing"]);
    expect(text.length).toBeLessThan(400);
  });

  it("parses the URL-encoded form GetPolicyVersion returns", () => {
    expect(parseFuseDocument(encodeURIComponent(fuseDocumentText(DEADLINE_S)))).toEqual({
      deadlineS: DEADLINE_S,
    });
  });

  it("denies after its deadline and on a missing time key, and allows before it", () => {
    const allow: PolicyDoc = {
      Version: "2012-10-17",
      Statement: [{ Sid: "A", Effect: "Allow", Action: "*", Resource: "*" }],
    };
    const req = (at: string | null) => ({
      action: "lambda:UpdateFunctionCode",
      resource: "arn:aws:lambda:us-east-1:111122223333:function:wardensec-gate",
      context: (at === null ? {} : { "aws:CurrentTime": at }) as Record<string, string>,
    });
    const docs: PolicyDoc[] = [allow, fuseDocument(DEADLINE_S) as unknown as PolicyDoc];
    const before = new Date((DEADLINE_S - 1) * 1000).toISOString();
    const after = new Date((DEADLINE_S + 1) * 1000).toISOString();
    expect(evaluate({ identity: docs, boundary: null }, req(before))).toBe("allow");
    expect(evaluate({ identity: docs, boundary: null }, req(after))).toBe("explicit_deny");
    expect(evaluate({ identity: docs, boundary: null }, req(null))).toBe("explicit_deny");
  });

  it.each([
    ["a millisecond deadline written where seconds were meant", fuseDocumentText(DEADLINE_S * 1000)],
    [
      "the FuseMissing statement dropped",
      JSON.stringify({ ...fuseDocument(DEADLINE_S), Statement: [fuseDocument(DEADLINE_S).Statement[0]] }),
    ],
    [
      "an Allow-bearing document",
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [{ Sid: "FuseTime", Effect: "Allow", Action: "*", Resource: "*" }],
      }),
    ],
    [
      "an extra statement",
      JSON.stringify({
        ...fuseDocument(DEADLINE_S),
        Statement: [
          ...fuseDocument(DEADLINE_S).Statement,
          { Sid: "Extra", Effect: "Allow", Action: "iam:GetRole", Resource: "*" },
        ],
      }),
    ],
    ["not JSON at all", "%7Bnot-json"],
  ])("refuses %s", (_name, text) => {
    expect(parseFuseDocument(text)).toBeNull();
  });

  it("judges a parsed deadline past, live or above the sanity window", () => {
    const nowS = DEADLINE_S;
    expect(fuseDeadlineState(0, nowS)).toBe("past");
    expect(fuseDeadlineState(nowS - 1, nowS)).toBe("past");
    expect(fuseDeadlineState(nowS + FUSE_GRACE_SECONDS, nowS)).toBe("live");
    expect(fuseDeadlineState(nowS + FUSE_GRACE_SECONDS + 86_400, nowS)).toBe("above");
    expect(parseFuseDocument(fuseDocumentText(253_370_764_800))).toEqual({ deadlineS: 253_370_764_800 });
    expect(fuseDeadlineState(253_370_764_800, nowS)).toBe("above");
  });

  it("keeps the fuse names under the Wardensec-Deploy- prefix and never under Wardensec-Deny-", () => {
    expect(FUSE_POLICY_NAMES).toEqual({ eks: "Wardensec-Deploy-Fuse", ecs: "Wardensec-Deploy-Ecs-Fuse" });
    for (const name of Object.values(FUSE_POLICY_NAMES)) {
      expect(name.startsWith("Wardensec-Deploy-")).toBe(true);
      expect(name.startsWith("Wardensec-Deny-")).toBe(false);
    }
    expect(FUSE_GRACE_SECONDS).toBe(6 * 60 * 60);
  });
});

// The fuse in the window's mechanics: sets per hosting, open order, detach order, renewal, the bell's extension.

const s = (ms: number) => Math.floor(ms / 1000);
const leaseOf = (o: WindowOpened) => {
  if (!o.ok) throw new Error(`${o.code}: ${o.detail}`);
  return o.lease;
};
const HUB = { region: "eu-central-1", stack: "wardensec-hub", token: "wardensec-00000000000000a1" };
const fuseDeadline = (w: WindowWorld, hosting: "eks" | "ecs" = "eks") =>
  parseFuseDocument(w.fuseDocs.get(fusePolicyArn(w.policyArns, hosting))?.versions.at(-1)?.text ?? "")?.deadlineS;

describe("the window sets and their records", () => {
  it("derives each hosting's fuse explicitly, last, and never drops the ECS one", () => {
    const w = new WindowWorld();
    const sets = windowPolicySets(w.policyArns);
    expect(sets.eks).toHaveLength(7);
    expect(sets.ecs).toHaveLength(7);
    expect(sets.eks.at(-1)).toBe(fusePolicyArn(w.policyArns, "eks"));
    expect(sets.ecs.at(-1)).toBe(fusePolicyArn(w.policyArns, "ecs"));
    expect(sets.ecs.slice(0, 6).every((a) => a.includes("Wardensec-Deploy-Ecs-"))).toBe(true);
    expect(completeWindowSet(w.policyArns, [...sets.eks])).toBe("eks");
    expect(completeWindowSet(w.policyArns, [...sets.ecs])).toBe("ecs");
  });

  it("keeps attachment records inside IAM's 256 characters, a removal token included", () => {
    const w = new WindowWorld();
    const digest = "a".repeat(24);
    const tokens = [
      "",
      `wardensec-remove-${digest}`,
      `wardensec-remove-${digest}-retain-cert`,
      `wd-edge-unprotect-${digest}`,
    ];
    const lengths: number[] = [];
    for (const defend of [false, true]) {
      for (const set of Object.values(windowPolicySets(w.policyArns, defend))) {
        for (const token of tokens) {
          const record = attachmentRecord(set) + (token === "" ? "" : `@${token}`);
          lengths.push(Buffer.byteLength(record));
          expect(record.split("@")[0]?.split(" ")).toHaveLength(7);
          expect(recordValue(w.policyArns, record)).toEqual(set);
        }
      }
    }
    expect(Math.max(...lengths)).toBeLessThanOrEqual(256);
    expect(Math.max(...lengths)).toBe(241);
  });

  it("reads a six-policy record written before the fuse as no complete record", () => {
    const w = new WindowWorld();
    const six = w.policyArns;
    expect(completeWindowSet(w.policyArns, [...six])).toBeNull();
  });
});

describe("the fuse in an open window", () => {
  it("sets and attaches the fuse before every grant, a full grace past the lease", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    const order = w.calls.filter((c) => c.startsWith("AttachRolePolicy") || c.startsWith("CreatePolicyVersion"));
    expect(order[0]).toContain("CreatePolicyVersion");
    expect(order[1]).toBe(`AttachRolePolicy ${FUSE_POLICY_NAMES.eks}`);
    expect(fuseDeadline(w)).toBe(lease.expires + FUSE_GRACE_SECONDS);
    expect(w.open()).toBe(true);
  });

  it("attaches the ECS fuse for an ECS install", async () => {
    const w = new WindowWorld();
    w.tags.set("wardensec:hosting", "ecs");
    leaseOf(await openWindow(w.port(), "gate"));
    expect(w.calls).toContain(`AttachRolePolicy ${FUSE_POLICY_NAMES.ecs}`);
    expect(w.calls).not.toContain(`AttachRolePolicy ${FUSE_POLICY_NAMES.eks}`);
    expect(fuseDeadline(w, "ecs")).toBeGreaterThan(s(w.nowMs));
  });

  it("refuses to open when the fuse policy does not exist, naming base-update, and attaches nothing", async () => {
    const w = new WindowWorld();
    w.fuseDocument(null);
    const opened = await openWindow(w.port(), "gate");
    expect(opened.ok).toBe(false);
    if (!opened.ok) expect(opened.detail).toContain(releaseCommand("base-update", undefined, [], "<release>"));
    expect(w.calls.filter((c) => c.startsWith("AttachRolePolicy"))).toEqual([]);
  });

  it("refuses to open on a damaged fuse document and attaches nothing", async () => {
    const w = new WindowWorld();
    w.fuseDocument(
      JSON.stringify({
        Version: "2012-10-17",
        Statement: [{ Sid: "FuseTime", Effect: "Allow", Action: "*", Resource: "*" }],
      }),
    );
    const opened = await openWindow(w.port(), "gate");
    expect(opened.ok).toBe(false);
    expect(w.calls.filter((c) => c.startsWith("AttachRolePolicy"))).toEqual([]);
  });

  it("lowers an above-window deadline, reports the drift, and opens", async () => {
    const w = new WindowWorld();
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 10 * 86_400));
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    expect(lease.fuseDrift).toBe(true);
    expect(fuseDeadline(w)).toBe(lease.expires + FUSE_GRACE_SECONDS);
  });

  it("never lowers a live deadline another lease is holding", async () => {
    const w = new WindowWorld();
    leaseOf(await openWindow(w.port(), "gate"));
    const held = fuseDeadline(w) ?? 0;
    const second = leaseOf(await openWindow(w.port(), "gate"));
    // The second lease expires later (its open settled), so the deadline may only move forward to its requirement.
    expect(fuseDeadline(w)).toBe(second.expires + FUSE_GRACE_SECONDS);
    expect(fuseDeadline(w) ?? 0).toBeGreaterThanOrEqual(held);
  });

  it("keeps versions pruned under IAM's five across repeated opens past the grace", async () => {
    const w = new WindowWorld();
    for (let i = 0; i < 6; i++) {
      leaseOf(await openWindow(w.port(), "gate"));
      // Age the deadline out of its hysteresis span so the next open must set again.
      const state = w.fuseDocs.get(fusePolicyArn(w.policyArns, "eks"));
      const last = state?.versions.at(-1);
      if (last) last.text = fuseDocumentText(s(w.nowMs) + 60);
      w.attached.clear();
      w.tags.clear();
    }
    const versions = w.fuseDocs.get(fusePolicyArn(w.policyArns, "eks"))?.versions ?? [];
    expect(versions.length).toBeLessThanOrEqual(5);
  });
});

describe("the fuse set's races and step failures", () => {
  const seedFiveAged = (w: WindowWorld) => {
    const arn = fusePolicyArn(w.policyArns, "eks");
    const state = w.fuseDocs.get(arn);
    if (!state) throw new Error("missing seeded fuse");
    state.versions = [1, 2, 3, 4, 5].map((n) => ({ id: `v${n}`, text: fuseDocumentText(s(w.nowMs) + 60) }));
    state.next = 6;
    return arn;
  };

  it("two openers setting the deadline at once leave one read-back deadline and at most five versions", async () => {
    const w = new WindowWorld();
    const arn = seedFiveAged(w);
    const required = s(w.nowMs) + LEASE_TTL_SECONDS + FUSE_GRACE_SECONDS;
    const port = w.port();
    await Promise.all([ensureFuse(port, arn, required, s(w.nowMs)), ensureFuse(port, arn, required, s(w.nowMs))]);
    expect(fuseDeadline(w)).toBe(required);
    expect((w.fuseDocs.get(arn)?.versions ?? []).length).toBeLessThanOrEqual(5);
  });

  it.each(["GetPolicyVersion", "CreatePolicyVersion", "ListPolicyVersions"] as const)(
    "refuses to open when the fuse %s step fails, attaches nothing",
    async (step) => {
      const w = new WindowWorld();
      w.failing.set(step, "AccessDenied");
      const opened = await openWindow(w.port(), "gate");
      expect(opened.ok).toBe(false);
      expect(w.calls.filter((c) => c.startsWith("AttachRolePolicy"))).toEqual([]);
    },
  );

  it("refuses to open when attaching the fuse itself fails, before any grant", async () => {
    const w = new WindowWorld();
    w.failing.set("AttachRolePolicy", "AccessDenied");
    const opened = await openWindow(w.port(), "gate");
    expect(opened.ok).toBe(false);
    expect([...w.attached]).toEqual([]);
  });
});

describe("the fuse detaches last", () => {
  it("never leaves a grant without its fuse when one grant detach fails", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.tags.delete(lease.key);
    // Exactly one grant refuses; every other detach, the fuse's included, would succeed on its own.
    const port = w.port();
    const oneGrantDown = {
      ...port,
      detachPolicy: (arn: string) =>
        arn.endsWith("Wardensec-Deploy-1")
          ? Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }))
          : port.detachPolicy(arn),
    };
    const report = await closeWindow(oneGrantDown, null);
    expect(report.detachFailed).toBe(true);
    expect(w.attached.has(fusePolicyArn(w.policyArns, "eks"))).toBe(true);
    expect(w.attached.has(w.policyArns[0] as string)).toBe(true);
  });

  it("detaches the fuse only after every grant is gone", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.tags.delete(lease.key);
    await closeWindow(w.port(), null);
    const detaches = w.calls.filter((c) => c.startsWith("DetachRolePolicy"));
    expect(detaches.at(-1)).toBe(`DetachRolePolicy ${FUSE_POLICY_NAMES.eks}`);
    expect(w.attached.size).toBe(0);
  });

  it("keeps the fuse on a frozen sweep that cannot detach a grant", async () => {
    const w = new WindowWorld();
    leaseOf(await openWindow(w.port(), "gate"));
    w.tags.clear();
    w.failing.set("DetachRolePolicy", "AccessDenied");
    await expect(detachFrozenOrphans(w.port(), () => Promise.resolve())).rejects.toThrow();
    expect(w.attached.has(fusePolicyArn(w.policyArns, "eks"))).toBe(true);
  });
});

describe("the fuse and the judged hold", () => {
  it("extends under the window's own marked operation and closes under a foreign one", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.tags.delete(lease.key);
    const set = w.fuseDocs.get(fusePolicyArn(w.policyArns, "eks"));
    if (set) set.versions = [{ id: "v1", text: fuseDocumentText(s(w.nowMs) + 60) }];
    const held = await closeWindow(w.port(), null);
    expect(held.detached).toBe(false);
    expect(fuseDeadline(w)).toBe(s(w.nowMs) + FUSE_GRACE_SECONDS);
    // Another operation runs on the stack next: its marker stops holding the window, and the fuse is not extended.
    w.op(HUB.region, HUB.stack, "someone-elses-token");
    if (set) set.versions = [{ id: "v1", text: fuseDocumentText(s(w.nowMs) + 60) }];
    const closed = await closeWindow(w.port(), null);
    expect(closed.detached).toBe(true);
    expect(w.attached.size).toBe(0);
  });

  it("renews the fuse with the lease and refuses below the floor when the write keeps failing", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    await renewLease(w.port(), lease);
    expect(fuseDeadline(w)).toBeGreaterThanOrEqual(lease.expires + FUSE_GRACE_SECONDS - FUSE_GRACE_SECONDS / 2);
    // The deadline is externally regressed to the template form: one renewal re-raises it.
    w.fuseDocument(fuseDocumentText(0));
    w.nowMs += 6 * 60_000;
    await renewLease(w.port(), lease);
    expect(fuseDeadline(w)).toBe(lease.expires + FUSE_GRACE_SECONDS);
    // Now the write keeps failing with almost no span left: the renewal refuses before writing its lease.
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));
    w.failing.set("CreatePolicyVersion", "AccessDenied");
    const before = lease.expires;
    await expect(renewLease(w.port(), lease)).rejects.toMatchObject({ reason: "fuse" });
    expect(lease.expires).toBe(before);
  });

  it("extends under an unread marked stack and under an unnamed marker, exactly as the close judges them", async () => {
    const unreadWorld = new WindowWorld();
    unreadWorld.stack(HUB.region, HUB.stack, "CREATE_IN_PROGRESS");
    const unreadLease = leaseOf(await openWindow(unreadWorld.port(), "gate", HUB));
    unreadWorld.tags.delete(unreadLease.key);
    unreadWorld.stack(HUB.region, HUB.stack, "throttled");
    unreadWorld.fuseDocument(fuseDocumentText(s(unreadWorld.nowMs) + 60));
    const unreadReport = await closeWindow(unreadWorld.port(), null);
    expect(unreadReport.unread).toHaveLength(1);
    expect(fuseDeadline(unreadWorld)).toBe(s(unreadWorld.nowMs) + FUSE_GRACE_SECONDS);

    const unnamedWorld = new WindowWorld();
    const unnamedLease = leaseOf(await openWindow(unnamedWorld.port(), "gate"));
    unnamedWorld.tags.delete(unnamedLease.key);
    unnamedWorld.tags.set("wardensec:window:stack:0123456789abcdef", "not a stack marker");
    unnamedWorld.fuseDocument(fuseDocumentText(s(unnamedWorld.nowMs) + 60));
    const unnamedReport = await closeWindow(unnamedWorld.port(), null);
    expect(unnamedReport.unnamed).toBe(1);
    expect(fuseDeadline(unnamedWorld)).toBe(s(unnamedWorld.nowMs) + FUSE_GRACE_SECONDS);
  });

  it("reports attached-but-expired as inert, and a damaged fuse as its own alarm state", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.tags.delete(lease.key);
    w.fuseDocument(fuseDocumentText(0));
    w.failing.set("DetachRolePolicy", "AccessDenied");
    const expired = await closeWindow(w.port(), null);
    expect(expired.fuse).toMatchObject({ attached: true, expired: true, deadlineS: 0 });
    expect(windowStale(expired, w.nowMs + 24 * 60 * 60_000)).toBe(false);
    w.fuseDocument("{not a fuse");
    const damaged = await closeWindow(w.port(), null);
    expect(damaged.fuse).toMatchObject({ attached: true, damaged: true });
    expect(windowStale(damaged, w.nowMs)).toBe(true);
    expect(staleWords(damaged)).toContain("fuse policy");
  });
});

// At every detach site: each grant's detach fails alone in turn, and the fuse is still attached afterwards.
describe("the fuse stays attached whichever grant detach fails, at every detach site", () => {
  const GRANTS = [0, 1, 2, 3, 4, 5] as const;
  const refused = () => Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
  /** A port whose detach of exactly one grant is refused; every other detach, the fuse's included, would succeed. */
  const oneDown = (port: WindowPort, bad: string): WindowPort => ({
    ...port,
    detachPolicy: (arn, ...rest) => (arn === bad ? refused() : port.detachPolicy(arn, ...rest)),
  });
  const expiredWindow = async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.tags.delete(lease.key);
    return { w, fuse: fusePolicyArn(w.policyArns, "eks") };
  };

  it("orders every set grants first and each fuse last, whatever order it came in", () => {
    const w = new WindowWorld();
    const sets = windowPolicySets(w.policyArns);
    const eksFuse = fusePolicyArn(w.policyArns, "eks");
    const ecsFuse = fusePolicyArn(w.policyArns, "ecs");
    expect(fuseLast([eksFuse, ...w.policyArns])).toEqual([...w.policyArns, eksFuse]);
    expect(fuseLast([...sets.ecs].reverse()).at(-1)).toBe(ecsFuse);
    expect(fuseLast([ecsFuse, eksFuse, ...sets.eks.slice(0, 6)]).slice(-2)).toEqual([ecsFuse, eksFuse]);
  });

  it.each(GRANTS)("the bell's close: grant %i refused", async (i) => {
    const { w, fuse } = await expiredWindow();
    const bad = w.policyArns[i] as string;
    const report = await closeWindow(oneDown(w.port(), bad), null);
    expect(report.detachFailed).toBe(true);
    expect(w.attached.has(fuse)).toBe(true);
    expect(w.attached.has(bad)).toBe(true);
  });

  it.each(GRANTS)("a close whose attachment list cannot be read: grant %i refused", async (i) => {
    const { w, fuse } = await expiredWindow();
    const bad = w.policyArns[i] as string;
    const port = oneDown(w.port(), bad);
    const unlisted: WindowPort = { ...port, attachedPolicies: () => refused() };
    await expect(closeWindow(unlisted, null)).rejects.toThrow();
    expect(w.attached.has(fuse)).toBe(true);
    expect(w.attached.has(bad)).toBe(true);
  });

  it.each(GRANTS)("installer recovery's reversed order: grant %i refused", async (i) => {
    const { w, fuse } = await expiredWindow();
    const bad = w.policyArns[i] as string;
    await closeWindow(oneDown(w.port(), bad), null, { reversePolicyOrder: true });
    expect(w.attached.has(fuse)).toBe(true);
    expect(w.attached.has(bad)).toBe(true);
  });

  it("installer recovery's reversed order detaches the grants last-attached first, then the fuse", async () => {
    const { w } = await expiredWindow();
    await closeWindow(w.port(), null, { reversePolicyOrder: true });
    const detaches = w.calls.filter((c) => c.startsWith("DetachRolePolicy")).map((c) => c.split(" ")[1]);
    expect(detaches).toEqual([
      ...w.policyArns.map((a) => a.slice(a.lastIndexOf("/") + 1)).reverse(),
      FUSE_POLICY_NAMES.eks,
    ]);
    expect(w.attached.size).toBe(0);
  });

  it.each(GRANTS)("the frozen-journal sweep: grant %i refused", async (i) => {
    const w = new WindowWorld();
    leaseOf(await openWindow(w.port(), "gate"));
    w.tags.clear();
    const bad = w.policyArns[i] as string;
    await detachFrozenOrphans(oneDown(w.port(), bad), () => Promise.resolve()).catch(() => undefined);
    expect(w.attached.has(fusePolicyArn(w.policyArns, "eks"))).toBe(true);
    expect(w.attached.has(bad)).toBe(true);
  });

  // Every call that detaches a window policy, found from the source: a new detach site fails here until it is
  // named, with its own fail-each-grant test above or in its module's suite. Ports that only forward a call are
  // listed by file; they detach whatever their caller's order says.
  it("knows every detach site in the product", () => {
    const SRC = fileURLToPath(new URL("..", import.meta.url));
    const walk = (dir: string): string[] =>
      readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
        e.isDirectory()
          ? e.name === "__fixtures__"
            ? []
            : walk(join(dir, e.name))
          : e.name.endsWith(".ts") && !e.name.endsWith(".test.ts")
            ? [join(dir, e.name)]
            : [],
      );
    const sites: Record<string, number> = {};
    for (const file of walk(SRC)) {
      const n = (readFileSync(file, "utf8").match(/\.detachPolicy\(/g) ?? []).length;
      if (n > 0) sites[relative(SRC, file)] = n;
    }
    expect(sites).toEqual({
      // finishClose's detach (both loops), the frozen sweep's, and the session journal's forwarding wrapper.
      "install/deploy-window.ts": 3,
      // forwarding wrappers: each passes one detach through to the port beneath.
      "install/journal-window-port.ts": 1,
      "install/removal-evidence.ts": 1,
      "install/window-journal-caller.ts": 1,
      "setup/uninstall/session-end.ts": 1,
      "setup/uninstall/window-freeze.ts": 1,
      // reservation recovery: grants loop, fresh non-fuse-empty readback, then fuse loop.
      "setup/recover-window.ts": 2,
      // a Proof run's teardown of its own throwaway roles: no window policy passes through it.
      "proof/runner/io/teardown.ts": 1,
    });
  });
});

describe("the fuse set's prune race and the bell's failed extension", () => {
  it("a pruner racing a pruner for the same old version still sets and reads back the deadline", async () => {
    const w = new WindowWorld();
    const arn = fusePolicyArn(w.policyArns, "eks");
    const state = w.fuseDocs.get(arn);
    if (!state) throw new Error("missing seeded fuse");
    state.versions = [1, 2, 3, 4, 5].map((n) => ({ id: `v${n}`, text: fuseDocumentText(s(w.nowMs) + 60) }));
    state.next = 6;
    const port = w.port();
    let raced = false;
    // The other pruner deletes the very version this one chose, just before this one's delete lands.
    const racing: WindowPort = {
      ...port,
      fuse: {
        ...port.fuse,
        deleteVersion: async (policy, id) => {
          if (!raced) {
            raced = true;
            await port.fuse.deleteVersion?.(policy, id);
          }
          return port.fuse.deleteVersion?.(policy, id);
        },
      },
    };
    const required = s(w.nowMs) + LEASE_TTL_SECONDS + FUSE_GRACE_SECONDS;
    await expect(ensureFuse(racing, arn, required, s(w.nowMs))).resolves.toMatchObject({ deadlineS: required });
    expect(raced).toBe(true);
    expect(fuseDeadline(w)).toBe(required);
    expect((w.fuseDocs.get(arn)?.versions ?? []).length).toBeLessThanOrEqual(5);
  });

  it("reports a failed extension under a held window and still makes the close judgement", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.tags.delete(lease.key);
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));
    w.failing.set("CreatePolicyVersion", "Throttling");
    const report = await closeWindow(w.port(), null);
    expect(report.fuse).toMatchObject({ attached: true, extensionFailed: true });
    expect(report.inProgress).toHaveLength(1);
    expect(report.detached).toBe(false);
    expect(w.attached.has(fusePolicyArn(w.policyArns, "eks"))).toBe(true);
  });
});

describe("R2 regressions: H3, H4, M2, M5, M6, L2", () => {
  it("H3a: close-time restoration refuses to attach grants when a competing opener has not yet set or validated the fuse", async () => {
    for (const badDoc of [
      fuseDocumentText(FUSE_TEMPLATE_DEADLINE_S),
      JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
    ]) {
      const w = new WindowWorld();
      const eksSet = windowPolicySets(w.policyArns).eks;
      const oldLeaseKey = "wardensec:window:gate:0000000000000001";
      w.tags.set(oldLeaseKey, String(s(w.nowMs) - 600));
      w.tags.set("wardensec:window:targets:gate:0000000000000001", attachmentRecord(eksSet));
      for (const arn of eksSet) w.attached.add(arn);
      w.fuseDocument(badDoc);
      // Competing opener publishes its live lease + complete record before setting the fuse.
      w.beforeDetach = () => {
        w.tags.set("wardensec:window:gate:0000000000000002", String(s(w.nowMs) + LEASE_TTL_SECONDS));
        w.tags.set("wardensec:window:targets:gate:0000000000000002", attachmentRecord(eksSet));
      };
      await closeWindow(w.port(), null);
      // Restoration MUST NOT re-attach any grant while the fuse is template-expired or damaged.
      expect(w.calls.filter((c) => c.startsWith("AttachRolePolicy"))).toEqual([]);
    }
  });

  it("H3b: dispatch repair refuses to re-attach grants when the fuse was damaged between open and repair", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    // Simulate a missing grant and fuse damage occurring after open.
    w.attached.delete(w.policyArns[0] as string);
    w.fuseDocument(
      JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
    );
    const callsBefore = w.calls.length;
    await expect(
      verifiedWindowCall(
        w.port(),
        lease,
        () => Promise.resolve("ok"),
        () => false,
      ),
    ).rejects.toThrow(/fuse/i);
    expect(w.calls.slice(callsBefore).filter((c) => c.startsWith("AttachRolePolicy"))).toEqual([]);
    expect(lease.verificationFailure).toBeDefined();
  });

  it("H4a: unread attachment inventory never detaches the fuse", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.tags.delete(lease.key);
    w.failing.set("ListAttachedRolePolicies", "Throttling");
    await expect(closeWindow(w.port(), null)).rejects.toThrow();
    expect(w.calls).not.toContain(`DetachRolePolicy ${FUSE_POLICY_NAMES.eks}`);
    expect(w.attached.has(fusePolicyArn(w.policyArns, "eks"))).toBe(true);
  });

  it("H4b: scoped closer keeps the fuse when a cross-hosting grant remains attached (close and frozen sweep)", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.tags.delete(lease.key);
    const ecsGrant = windowPolicySets(w.policyArns).ecs[0] as string;
    w.attached.add(ecsGrant);
    const scopedPort: WindowPort = { ...w.port(), policyScope: "eks" };
    const report = await closeWindow(scopedPort, null);
    expect(report.outsideScope).toBe(true);
    expect(w.attached.has(fusePolicyArn(w.policyArns, "eks"))).toBe(true);

    // Frozen orphan cleanup on scoped EKS must also refuse to detach the EKS fuse while an ECS grant remains.
    w.tags.clear();
    await expect(detachFrozenOrphans(scopedPort, () => Promise.resolve())).rejects.toThrow();
    expect(w.attached.has(fusePolicyArn(w.policyArns, "eks"))).toBe(true);
  });

  it("H4c: unconfirmed grant detach (NoSuchEntity fallthrough while grant still reads back) never detaches the fuse", async () => {
    const w = new WindowWorld();
    const lease = leaseOf(await openWindow(w.port(), "gate"));
    w.tags.delete(lease.key);
    const base = w.port();
    const grant0 = w.policyArns[0] as string;
    const flaky: WindowPort = {
      ...base,
      detachPolicy: (arn) =>
        arn === grant0
          ? Promise.reject(Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntity", code: "NoSuchEntity" }))
          : base.detachPolicy(arn),
    };
    const report = await closeWindow(flaky, null);
    expect(report.detachFailed).toBe(true);
    expect(w.attached.has(grant0)).toBe(true);
    expect(w.attached.has(fusePolicyArn(w.policyArns, "eks"))).toBe(true);
  });

  it("M2: concurrent writers with distinct deadlines do not regress, and above-window on last round or renewal error refuses", async () => {
    const w = new WindowWorld();
    const arn = fusePolicyArn(w.policyArns, "eks");
    const shortDeadline = s(w.nowMs) + FUSE_GRACE_SECONDS + 300;
    const longDeadline = s(w.nowMs) + FUSE_GRACE_SECONDS + 1100;
    const [rShort, rLong] = await Promise.all([
      ensureFuse(w.port(), arn, shortDeadline, s(w.nowMs)),
      ensureFuse(w.port(), arn, longDeadline, s(w.nowMs)),
    ]);
    expect(rLong.deadlineS).toBeGreaterThanOrEqual(longDeadline);
    expect(rShort.deadlineS).toBeGreaterThanOrEqual(shortDeadline);
    expect(fuseDeadline(w)).toBeGreaterThanOrEqual(longDeadline);

    // Last-round readback returning an above-window deadline must refuse rather than accept.
    const aboveDoc = fuseDocumentText(s(w.nowMs) + MAX_FUSE_SPAN_SECONDS + 7200);
    const stuckAbove: WindowPort = {
      ...w.port(),
      fuse: {
        ...w.port().fuse,
        document: () => Promise.resolve({ text: encodeURIComponent(aboveDoc), versionId: "v9" }),
        setDocument: () => Promise.resolve(),
      },
    };
    await expect(ensureFuse(stuckAbove, arn, shortDeadline, s(w.nowMs))).rejects.toBeInstanceOf(FuseReadbackError);

    // Renewal error path with an above-window deadline must refuse with RenewalRefused("fuse").
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    w.fuseDocument(aboveDoc);
    w.failing.set("CreatePolicyVersion", "Throttling");
    await expect(renewLease(w.port(), lease)).rejects.toBeInstanceOf(RenewalRefused);
  });

  it("M5: bellFuseReport distinguishes absent attachment, readback exhaustion, unread, and preserves multi-hosting failures", async () => {
    const w = new WindowWorld();
    const sets = windowPolicySets(w.policyArns);
    const eksFuse = fusePolicyArn(w.policyArns, "eks");
    const ecsFuse = fusePolicyArn(w.policyArns, "ecs");
    // Grants attached without fuse -> missingAttachment -> windowStale immediately true.
    w.attached.add(sets.eks[0] as string);
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 3600), "eks");
    const missingAtt = await bellFuseReport(
      w.port(),
      [{ fuseArn: eksFuse, grantArns: sets.eks.filter((a) => a !== eksFuse) }],
      false,
      s(w.nowMs),
    );
    expect(missingAtt).toMatchObject({ attached: false, missingAttachment: true });
    expect(
      windowStale(
        {
          attached: true,
          detached: false,
          restored: false,
          detachFailed: false,
          liveLeases: 0,
          inProgress: [],
          unread: [],
          unnamed: 0,
          idleSince: null,
          foreign: 0,
          fuse: missingAtt,
        },
        w.nowMs,
      ),
    ).toBe(true);

    // Readback exhaustion during extension is extensionFailed, NOT damaged.
    w.attached.add(eksFuse);
    const lowDoc = fuseDocumentText(s(w.nowMs) + 60);
    const stalePort: WindowPort = {
      ...w.port(),
      fuse: {
        ...w.port().fuse,
        document: () => Promise.resolve({ text: encodeURIComponent(lowDoc), versionId: "v1" }),
        setDocument: () => Promise.resolve(),
      },
    };
    const extFail = await bellFuseReport(
      stalePort,
      [{ fuseArn: eksFuse, grantArns: sets.eks.filter((a) => a !== eksFuse) }],
      true,
      s(w.nowMs),
    );
    expect(extFail).toMatchObject({ attached: true, extensionFailed: true });
    expect(extFail?.damaged).toBeUndefined();

    // Multi-hosting aggregation: eks damage is NOT overwritten by healthy attached ecs fuse.
    w.attached.clear();
    w.attached.add(ecsFuse);
    w.fuseDocument("not-a-fuse", "eks");
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 3600), "ecs");
    const multi = await bellFuseReport(
      w.port(),
      [
        { fuseArn: eksFuse, grantArns: sets.eks.filter((a) => a !== eksFuse) },
        { fuseArn: ecsFuse, grantArns: sets.ecs.filter((a) => a !== ecsFuse) },
      ],
      false,
      s(w.nowMs),
    );
    expect(multi?.damaged).toBe(true);
    expect(multi?.attached).toBe(true);
  });

  it("M6: frozen/ambiguous maintenance and ordinary scheduled sweep extend the fuse under held operations without stripping", async () => {
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
    // Lease expired (handed off to gate-only marker, NO installer proof tag); fuse about to expire.
    w.nowMs = (lease.expires + 600) * 1000;
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));

    // In-memory journal store implementing WindowJournalStore (versionId + etag + lastModified).
    const store = new Map<string, { body: Buffer; etag: string; versionId: string }>();
    let seq = 0;
    const s3 = {
      getObject: (_b: string, k: string) => {
        const hit = store.get(k);
        if (!hit) return Promise.resolve(null);
        return Promise.resolve({
          body: hit.body,
          etag: hit.etag,
          versionId: hit.versionId,
          lastModified: new Date(w.nowMs),
        });
      },
      putObjectIfAbsent: (_b: string, k: string, body: Uint8Array) => {
        if (store.has(k)) return Promise.resolve({ ok: false as const });
        const etag = `e${++seq}`;
        const versionId = `v${seq}`;
        store.set(k, { body: Buffer.from(body), etag, versionId });
        return Promise.resolve({ ok: true as const, etag, versionId });
      },
      putObjectIfMatch: (_b: string, k: string, body: Uint8Array, expectedEtag: string) => {
        const hit = store.get(k);
        if (!hit || hit.etag !== expectedEtag) return Promise.resolve({ ok: false as const });
        const etag = `e${++seq}`;
        const versionId = `v${seq}`;
        store.set(k, { body: Buffer.from(body), etag, versionId });
        return Promise.resolve({ ok: true as const, etag, versionId });
      },
    };
    const journal = windowJournal(s3, "wardensec-release-111122223333-abcd2345");
    await journal.initialize();
    // 1. Ordinary scheduled sweep (unfrozen journal): must NOT strip gate-only in-progress marker, and MUST extend fuse.
    const reports: (WindowReport | null)[] = [];
    const maint = gateWindowMaintenance(
      { ...w.port(), policyScope: "eks" },
      journal,
      () => 60_000,
      (r) => reports.push(r),
      () => Promise.resolve(undefined),
    );
    await maint.sweepRing();
    expect(w.attached.size).toBe(7);
    expect(fuseDeadline(w)).toBe(s(w.nowMs) + FUSE_GRACE_SECONDS);

    // 2. Frozen journal maintenance: must ALSO judge markers and extend fuse without stripping grants.
    store.set("deploy-window.json", {
      body: Buffer.from(
        JSON.stringify({
          protocol: 1,
          revision: "11111111-1111-4111-8111-111111111111",
          frozen: "22222222-2222-4222-8222-222222222222",
          pending: null,
          lastWrite: w.nowMs,
          emptyAt: null,
        }),
      ),
      etag: "efrozen",
      versionId: "vfrozen",
    });
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));
    const held = await maint.frozenWindow(true);
    expect(held).toBe("frozen");
    expect(w.attached.size).toBe(7);
    expect(fuseDeadline(w)).toBe(s(w.nowMs) + FUSE_GRACE_SECONDS);
    expect(reports.at(-1)?.fuse?.deadlineS).toBe(s(w.nowMs) + FUSE_GRACE_SECONDS);
  });

  it("L2: opener emits reportFuseDrift when lowering an above-window deadline", async () => {
    const w = new WindowWorld();
    const aboveS = s(w.nowMs) + MAX_FUSE_SPAN_SECONDS + 7200;
    w.fuseDocument(fuseDocumentText(aboveS));
    const drifts: unknown[] = [];
    const port: WindowPort = { ...w.port(), reportFuseDrift: (n) => drifts.push(n) };
    const opened = leaseOf(await openWindow(port, "gate"));
    expect(opened.fuseDrift).toBe(true);
    expect(drifts).toEqual([
      {
        fuseArn: fusePolicyArn(w.policyArns, "eks"),
        previousDeadlineS: aboveS,
        deadlineS: opened.expires + FUSE_GRACE_SECONDS,
      },
    ]);
  });
});

describe("R3 regressions: H2, H3, M4, M5, L1", () => {
  it("R2-H2a: openWindow verifies fuse attachment, canonical doc, and minDeadlineS inside each grant send", async () => {
    for (const fault of ["detached", "damaged", "shortened"] as const) {
      const w = new WindowWorld();
      const base = w.port();
      const fuse = fusePolicyArn(w.policyArns, "eks");
      let injected = false;
      const port: WindowPort = {
        ...base,
        attachPolicy: async (arn, owner, prepare) => {
          if (!injected && arn === w.policyArns[2]) {
            injected = true;
            if (fault === "detached") w.attached.delete(fuse);
            if (fault === "damaged")
              w.fuseDocument(
                JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }),
              );
            if (fault === "shortened") w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));
          }
          await base.attachPolicy(arn, owner, prepare);
        },
      };
      const opened = await openWindow(port, "gate");
      expect(opened.ok, fault).toBe(false);
      expect(injected, fault).toBe(true);
      expect(w.attached.has(w.policyArns[2] as string), fault).toBe(false);
    }
  });

  it("R2-H2b: dispatch repair refuses to re-attach a missing grant if fuse is detached or shortened before send", async () => {
    for (const fault of ["detached", "shortened"] as const) {
      const w = new WindowWorld();
      const lease = leaseOf(await openWindow(w.port(), "gate", HUB));
      const grant0 = w.policyArns[0] as string;
      const fuse = fusePolicyArn(w.policyArns, "eks");
      w.attached.delete(grant0);
      const base = w.port();
      let injected = false;
      const port: WindowPort = {
        ...base,
        attachPolicy: async (arn, owner, prepare) => {
          if (!injected && arn === grant0) {
            injected = true;
            if (fault === "detached") w.attached.delete(fuse);
            if (fault === "shortened") w.fuseDocument(fuseDocumentText(lease.expires - 10));
          }
          await base.attachPolicy(arn, owner, prepare);
        },
      };
      await expect(
        verifiedWindowCall(
          port,
          lease,
          () => Promise.resolve("ok"),
          () => false,
        ),
      ).rejects.toThrow(/fuse/i);
      expect(injected, fault).toBe(true);
      expect(w.attached.has(grant0), fault).toBe(false);
    }
  });

  it("R2-H2c: close-time restoration requires competing lease minDeadlineS and reports detachFailed when refused", async () => {
    const w = new WindowWorld();
    const eksSet = windowPolicySets(w.policyArns).eks;
    const oldLeaseKey = "wardensec:window:gate:0000000000000001";
    const competingExpires = s(w.nowMs) + LEASE_TTL_SECONDS;
    w.tags.set(oldLeaseKey, String(s(w.nowMs) - 600));
    w.tags.set("wardensec:window:targets:gate:0000000000000001", attachmentRecord(eksSet));
    for (const arn of eksSet) w.attached.add(arn);
    // Live relative to nowS (+60s), but shorter than competing lease's expiry (+1200s): must refuse restoration.
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));
    w.beforeDetach = () => {
      w.tags.set("wardensec:window:gate:0000000000000002", String(competingExpires));
      w.tags.set("wardensec:window:targets:gate:0000000000000002", attachmentRecord(eksSet));
    };
    const report = await closeWindow(w.port(), null);
    expect(report.restored).toBe(false);
    expect(report.detachFailed).toBe(true);
    expect(w.calls.filter((c) => c.startsWith("AttachRolePolicy"))).toEqual([]);
  });

  it("R2-H3: retains the fuse when a foreign managed policy, inline policy, unread inline list, or late policy is present", async () => {
    const foreignArn = "arn:aws:iam::111122223333:policy/CustomOperatorGrant";
    for (const fault of ["foreign-managed", "inline-policy", "list-inline-failed", "late-inline"] as const) {
      const w = new WindowWorld();
      const lease = leaseOf(await openWindow(w.port(), "gate"));
      const fuse = fusePolicyArn(w.policyArns, "eks");
      w.tags.delete(lease.key);
      if (fault === "foreign-managed") w.attached.add(foreignArn);
      if (fault === "inline-policy") w.inline.add("OperatorInline");
      if (fault === "list-inline-failed") w.failing.set("ListRolePolicies", "Throttling");
      const base = w.port();
      const port: WindowPort =
        fault === "late-inline"
          ? {
              ...base,
              detachPolicy: async (arn, owner) => {
                await base.detachPolicy(arn, owner);
                if (arn === w.policyArns[5]) w.inline.add("LateInline");
              },
            }
          : base;
      if (fault === "list-inline-failed") {
        await expect(closeWindow(port, null)).rejects.toThrow();
      } else {
        const report = await closeWindow(port, null);
        expect(report.detachFailed, fault).toBe(true);
      }
      expect(w.attached.has(fuse), fault).toBe(true);
      expect(w.calls, fault).not.toContain(`DetachRolePolicy ${FUSE_POLICY_NAMES.eks}`);

      // Frozen orphan sweep must likewise retain the fuse under the same faults.
      const w2 = new WindowWorld();
      leaseOf(await openWindow(w2.port(), "gate"));
      w2.tags.clear();
      if (fault === "foreign-managed") w2.attached.add(foreignArn);
      if (fault === "inline-policy") w2.inline.add("OperatorInline");
      if (fault === "list-inline-failed") w2.failing.set("ListRolePolicies", "Throttling");
      const base2 = w2.port();
      const port2: WindowPort =
        fault === "late-inline"
          ? {
              ...base2,
              detachPolicy: async (arn, owner) => {
                await base2.detachPolicy(arn, owner);
                if (arn === w2.policyArns[5]) w2.inline.add("LateInline");
              },
            }
          : base2;
      await expect(detachFrozenOrphans(port2, () => Promise.resolve())).rejects.toThrow();
      expect(w2.attached.has(fuse), `frozen:${fault}`).toBe(true);
    }
  });

  it("R2-M4: bellFuseReport flags idle above-window as damaged, distinguishes read vs extension failure, and ORs expiry across fuses", async () => {
    const w = new WindowWorld();
    const sets = windowPolicySets(w.policyArns);
    const eksFuse = fusePolicyArn(w.policyArns, "eks");
    const ecsFuse = fusePolicyArn(w.policyArns, "ecs");
    const eksGrants = sets.eks.filter((a) => a !== eksFuse);
    const ecsGrants = sets.ecs.filter((a) => a !== ecsFuse);

    // 1. Non-extending above-window deadline -> damaged: true -> windowStale true.
    w.attached.add(eksFuse);
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + MAX_FUSE_SPAN_SECONDS + 7200), "eks");
    const above = await bellFuseReport(w.port(), [{ fuseArn: eksFuse, grantArns: eksGrants }], false, s(w.nowMs));
    expect(above).toMatchObject({ attached: true, damaged: true });
    expect(
      windowStale(
        {
          attached: true,
          detached: false,
          restored: false,
          detachFailed: false,
          liveLeases: 0,
          inProgress: [],
          unread: [],
          unnamed: 0,
          idleSince: null,
          foreign: 0,
          fuse: above,
        },
        w.nowMs,
      ),
    ).toBe(true);

    // 2. Read failure on a held window -> unread: true, NOT extensionFailed.
    w.failing.set("GetPolicyVersion", "Throttling");
    const readFail = await bellFuseReport(w.port(), [{ fuseArn: eksFuse, grantArns: eksGrants }], true, s(w.nowMs));
    expect(readFail).toMatchObject({ attached: true, unread: true });
    expect(readFail?.extensionFailed).toBeUndefined();
    w.failing.delete("GetPolicyVersion");

    // 3. Two attached fuses: EKS expired, ECS live -> expired: true with EKS expired details preserved.
    w.attached.clear();
    w.attached.add(eksFuse);
    w.attached.add(ecsFuse);
    w.fuseDocument(fuseDocumentText(0), "eks");
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 3600), "ecs");
    const dual = await bellFuseReport(
      w.port(),
      [
        { fuseArn: eksFuse, grantArns: eksGrants },
        { fuseArn: ecsFuse, grantArns: ecsGrants },
      ],
      false,
      s(w.nowMs),
    );
    expect(dual).toMatchObject({ attached: true, expired: true, deadlineS: 0 });
  });

  it("R2-M5: installer-owned markers require exact stack + token match in closeWindow and frozen/ambiguous maintenance", async () => {
    const ownedRef = { region: HUB.region, stack: HUB.stack, token: HUB.token, owner: "0123456789abcdef" };
    const w = new WindowWorld();
    w.stack(HUB.region, HUB.stack, "UPDATE_IN_PROGRESS");
    w.op(HUB.region, HUB.stack, HUB.token);
    const lease = leaseOf(await openWindow(w.port(), "gate", ownedRef));
    w.tags.delete(lease.key);
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));

    // Matching token holds window and extends fuse.
    const held = await closeWindow(w.port(), null);
    expect(held.detached).toBe(false);
    expect(fuseDeadline(w)).toBe(s(w.nowMs) + FUSE_GRACE_SECONDS);

    // Ambiguous pending journal + matching token: frozenWindow holds and extends fuse.
    const store = new Map<string, { body: Buffer; etag: string; versionId: string }>();
    let seq = 0;
    const s3 = {
      getObject: (_b: string, k: string) => {
        const hit = store.get(k);
        return Promise.resolve(
          hit ? { body: hit.body, etag: hit.etag, versionId: hit.versionId, lastModified: new Date(w.nowMs) } : null,
        );
      },
      putObjectIfAbsent: (_b: string, k: string, body: Uint8Array) => {
        if (store.has(k)) return Promise.resolve({ ok: false as const });
        const etag = `e${++seq}`;
        store.set(k, { body: Buffer.from(body), etag, versionId: `v${seq}` });
        return Promise.resolve({ ok: true as const, etag, versionId: `v${seq}` });
      },
      putObjectIfMatch: (_b: string, k: string, body: Uint8Array, expectedEtag: string) => {
        const hit = store.get(k);
        if (!hit || hit.etag !== expectedEtag) return Promise.resolve({ ok: false as const });
        const etag = `e${++seq}`;
        store.set(k, { body: Buffer.from(body), etag, versionId: `v${seq}` });
        return Promise.resolve({ ok: true as const, etag, versionId: `v${seq}` });
      },
    };
    const journal = windowJournal(s3, "wardensec-release-111122223333-abcd2345");
    store.set("deploy-window.json", {
      body: Buffer.from(
        JSON.stringify({
          protocol: 1,
          revision: "11111111-1111-4111-8111-111111111111",
          frozen: null,
          pending: {
            actor: "installer",
            action: "attach",
            target: "Wardensec-Deploy",
            at: w.nowMs - 60_000,
          },
          lastWrite: w.nowMs - 60_000,
          emptyAt: null,
        }),
      ),
      etag: "epending",
      versionId: "vpending",
    });
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));
    const maint = gateWindowMaintenance(
      { ...w.port(), policyScope: "eks" },
      journal,
      () => 60_000,
      undefined,
      () => Promise.resolve(undefined),
    );
    expect(await maint.frozenWindow(true)).toBe("ambiguous");
    expect(w.attached.size).toBe(7);
    expect(fuseDeadline(w)).toBe(s(w.nowMs) + FUSE_GRACE_SECONDS);

    // Foreign token on the same stack stops holding the installer-owned marker -> closes cleanly!
    w.op(HUB.region, HUB.stack, "foreign-operation-token");
    w.fuseDocument(fuseDocumentText(s(w.nowMs) + 60));
    const closed = await closeWindow(w.port(), null);
    expect(closed.detached).toBe(true);
    expect(w.attached.size).toBe(0);
  });

  it("R2-L1: extendFuseIfDue never short-circuits on a past/expired deadline", async () => {
    const w = new WindowWorld();
    const arn = fusePolicyArn(w.policyArns, "eks");
    w.fuseDocument(fuseDocumentText(s(w.nowMs) - 30));
    const { extendFuseIfDue } = await import("./deploy-window-fuse.js");
    const res = await extendFuseIfDue(w.port(), arn, s(w.nowMs) + FUSE_GRACE_SECONDS, s(w.nowMs));
    expect(res.deadlineS).toBe(s(w.nowMs) + FUSE_GRACE_SECONDS);
    expect(fuseDeadline(w)).toBe(s(w.nowMs) + FUSE_GRACE_SECONDS);
  });

  it("R3-H3: ambiguous frozenWindow with pending IAM attach retains the fuse when role appears fuse-only", async () => {
    const w = new WindowWorld();
    const fuseArn = fusePolicyArn(w.policyArns, "eks");
    // Pending IAM attach is unresolved in the journal; ListAttachedRolePolicies currently shows only the fuse.
    w.attached.add(fuseArn);
    const { gateWindowMaintenance } = await import("../gate/window-maintenance.js");
    const { windowJournal } = await import("./window-journal.js");
    const store = new Map<string, { body: Buffer; etag: string; versionId: string }>();
    let seq = 1;
    const s3 = {
      getObject: (_b: string, k: string) => {
        const hit = store.get(k);
        return Promise.resolve(hit ? { ...hit, lastModified: new Date(w.nowMs) } : null);
      },
      putObjectIfAbsent: (_b: string, k: string, body: Uint8Array) => {
        if (store.has(k)) return Promise.resolve({ ok: false as const });
        const etag = `e${++seq}`;
        store.set(k, { body: Buffer.from(body), etag, versionId: `v${seq}` });
        return Promise.resolve({ ok: true as const, etag, versionId: `v${seq}` });
      },
      putObjectIfMatch: (_b: string, k: string, body: Uint8Array, expected: string) => {
        const hit = store.get(k);
        if (!hit || hit.etag !== expected) return Promise.resolve({ ok: false as const });
        const etag = `e${++seq}`;
        store.set(k, { body: Buffer.from(body), etag, versionId: `v${seq}` });
        return Promise.resolve({ ok: true as const, etag, versionId: `v${seq}` });
      },
    };
    store.set("deploy-window.json", {
      body: Buffer.from(
        JSON.stringify({
          protocol: 1,
          revision: "22222222-2222-4222-8222-222222222222",
          frozen: null,
          pending: {
            actor: "installer",
            action: "attach",
            target: "Wardensec-Deploy",
            at: w.nowMs - 60_000,
          },
          lastWrite: w.nowMs - 60_000,
          emptyAt: null,
        }),
      ),
      etag: "epending2",
      versionId: "vpending2",
    });
    const pages: string[] = [];
    const maint = gateWindowMaintenance(
      { ...w.port(), policyScope: "eks" },
      windowJournal(s3, "wardensec-release-111122223333-abcd2345"),
      () => 60_000,
      undefined,
      (msg) => {
        pages.push(msg);
        return Promise.resolve();
      },
    );
    expect(await maint.frozenWindow(true)).toBe("ambiguous");
    // Fuse MUST remain attached: zero DetachRolePolicy calls for the fuse while pending attach is unresolved.
    expect(w.attached.has(fuseArn)).toBe(true);
    expect(w.calls.filter((c) => c.startsWith("DetachRolePolicy"))).toEqual([]);
    expect(pages.some((p) => p.includes("unresolved"))).toBe(true);
  });

  it("R3-M3: multi-fuse aggregation preserves confirmed expired fuse, deadline, versionId, and policyArn when the other fuse fails", async () => {
    const { bellFuseReport } = await import("./deploy-window-fuse.js");
    const eksSet = windowPolicySets(new WindowWorld().policyArns);
    const eksFuse = fusePolicyArn(eksSet.eks, "eks");
    const ecsFuse = fusePolicyArn(eksSet.eks, "ecs");
    const expiredAt = s(new WindowWorld().nowMs) - 120;
    const hostings = [
      { fuseArn: eksFuse, grantArns: eksSet.eks.filter((a) => a !== eksFuse) },
      { fuseArn: ecsFuse, grantArns: eksSet.ecs.filter((a) => a !== ecsFuse) },
    ] as const;

    // 1. Fuse 1 expired, fuse 2 unread
    const wUnread = new WindowWorld();
    wUnread.attached.add(eksFuse);
    wUnread.attached.add(ecsFuse);
    wUnread.fuseDocument(fuseDocumentText(expiredAt), "eks");
    const baseUnread = wUnread.port();
    const resUnread = await bellFuseReport(
      {
        ...baseUnread,
        fuse: {
          ...baseUnread.fuse,
          document: (arn) => (arn === ecsFuse ? Promise.reject(new Error("throttled")) : baseUnread.fuse.document(arn)),
        },
      },
      hostings,
      false,
      0,
    );
    expect(resUnread).toMatchObject({
      attached: true,
      expired: true,
      deadlineS: expiredAt,
      policyArn: eksFuse,
      versionId: "v1",
      unread: true,
    });

    // 2. Fuse 1 expired, fuse 2 damaged
    const wDamaged = new WindowWorld();
    wDamaged.attached.add(eksFuse);
    wDamaged.attached.add(ecsFuse);
    wDamaged.fuseDocument(fuseDocumentText(expiredAt), "eks");
    wDamaged.fuseDocument('{"Version":"2012-10-17","Statement":[]}', "ecs");
    const resDamaged = await bellFuseReport(wDamaged.port(), hostings, false, 0);
    expect(resDamaged).toMatchObject({
      attached: true,
      expired: true,
      deadlineS: expiredAt,
      policyArn: eksFuse,
      versionId: "v1",
      damaged: true,
    });

    // 3. Fuse 1 expired + extension fails while held (still preserves expired observation alongside extensionFailed)
    const wExt = new WindowWorld();
    wExt.attached.add(eksFuse);
    wExt.fuseDocument(fuseDocumentText(expiredAt), "eks");
    const baseExt = wExt.port();
    const resExt = await bellFuseReport(
      {
        ...baseExt,
        fuse: {
          ...baseExt.fuse,
          setDocument: () => Promise.reject(new Error("Throttling")),
        },
      },
      [hostings[0]],
      true,
      s(wExt.nowMs) + LEASE_TTL_SECONDS,
    );
    expect(resExt).toMatchObject({
      attached: true,
      expired: true,
      deadlineS: expiredAt,
      policyArn: eksFuse,
      versionId: "v1",
      extensionFailed: true,
    });
  });

  it("bounds pre-gate admin windows directly via the base fuse policy before any gate stack or applier exists", async () => {
    const w = new WindowWorld();
    const baseNowS = s(w.nowMs);
    const opened = await openWindow(w.port(), "admin", null);
    expect(opened.ok).toBe(true);
    if (!opened.ok) return;
    const eksFuse = fusePolicyArn(w.port().policyArns, "eks");
    const firstAttach = w.calls.findIndex((c) => c.startsWith("AttachRolePolicy "));
    expect(w.calls[firstAttach]).toBe("AttachRolePolicy Wardensec-Deploy-Fuse");
    const readDoc = await w.port().fuse.document(eksFuse);
    const docText = typeof readDoc === "string" ? readDoc : readDoc.text;
    const doc = parseFuseDocument(docText);
    expect(doc).toEqual({ deadlineS: opened.lease.expires + FUSE_GRACE_SECONDS });
    expect(doc?.deadlineS).toBe(baseNowS + LEASE_TTL_SECONDS + FUSE_GRACE_SECONDS);
    // Without any gate sweep or manual close, advancing past the fuse deadline denies every action via IAM DateGreaterThan.
    const raw = JSON.parse(decodeURIComponent(docText)) as {
      Statement: { Sid: string; Effect: string; Condition: Record<string, Record<string, string>> }[];
    };
    const denyTime = raw.Statement.find((st) => st.Sid === "FuseTime");
    expect(denyTime?.Effect).toBe("Deny");
    expect(Date.parse(denyTime?.Condition.DateGreaterThan?.["aws:CurrentTime"] ?? "") / 1000).toBe(doc?.deadlineS);
  });
});

it("names the distinct v2 role in stale alarms and missing fuse readback", async () => {
  const world = new WindowWorld();
  const port = { ...world.port(), roleGeneration: "2" as const };
  const fuse = fusePolicyArn(world.policyArns, "eks");
  const role = "role/Wardensec-DeployV2";
  const report = {
    ...(await closeWindow(world.port(), null)),
    roleGeneration: "2" as const,
    fuse: { attached: true, deadlineS: null, expired: false, damaged: true as const },
  };
  expect(staleWords(report)).toContain(role);
  expect(fuseStaleWords(report, "Wardensec-DeployV2")).toContain(`${role} does not hold the fuse document`);
  expect(fuseStaleWords(report, "Wardensec-DeployV2")).toContain("Once the deploy window is closed");
  await expect(verifyAttachedFuseForGrant(port, fuse)).rejects.toThrow(`not attached to ${role}.`);
});

it("names the v2 role in both complete-inventory fuse-detach refusals", async () => {
  const world = new WindowWorld();
  const port = { ...world.port(), roleGeneration: "2" as const };
  const grant = world.policyArns[0];
  if (!grant) throw new Error("missing deploy grant fixture");
  world.attached.add(grant);
  await expect(assertSafeToDetachFuse(port)).rejects.toThrow(
    "non-fuse managed policies remain attached on role/Wardensec-DeployV2.",
  );
  world.attached.delete(grant);
  await expect(assertSafeToDetachFuse({ ...port, inlinePolicies: async () => ["unexpected"] })).rejects.toThrow(
    "inline policies remain on role/Wardensec-DeployV2.",
  );
});
