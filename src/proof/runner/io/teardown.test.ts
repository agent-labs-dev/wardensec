import { describe, expect, it } from "vitest";
import { HOLD_LINE } from "../../lister.js";
import { readEstate } from "../../live/inventory.js";
import {
  A,
  ACCOUNT,
  BEFORE,
  CLUSTER,
  FLAG_SECRET_OBJ,
  fullRun,
  IN_WINDOW,
  kubeKey,
  POD,
  REGION,
  ROLE_COPY,
  RUN,
  SCOPE,
} from "./__fixtures__/estate.js";

const WINDOW = { start: "2026-10-30T12:00:00Z", end: "2026-10-30T18:00:00Z" };

import { STOPPED_POLICY } from "../../module/stop.js";
import { newRun } from "../tick.js";
import {
  estateIo,
  type PrincipalIam,
  planTeardown,
  removePrincipal,
  runTeardown,
  TEARDOWN_ORDER,
  tornDown,
} from "./teardown.js";

// Brief 6.4: R1b deletes in order: executor tasks and proof pods; the Fargate profile; foothold keys and users;
// foothold, flag, pod-execution and proof-issuer roles; flags (snapshot shares removed first); every other inventory
// item; the proof OIDC provider; the in-cluster RBAC and flag objects; the run's event data stores, once their rows are
// kept in the records (the seal's results, or the attestor's keep).

const SIX_FOUR = [
  `stop-task ${A.task}`,
  `delete-pod ${kubeKey(POD)}`,
  `delete-fargate-profile ${A.profile}`,
  `delete-access-keys ${A.user}`,
  `delete-user ${A.user}`,
  `delete-role ${A.podExec}`,
  `delete-role ${A.foothold}`,
  `delete-role ${A.issuerRole}`,
  `delete-role ${A.flagRole}`,
  `unshare-snapshot ${A.snapshot}`,
  `delete ${A.flagBucket}`,
  `delete ${A.flagSecret}`,
  `delete ${A.stack}`,
  `delete ${A.snapshot}`,
  `delete-oidc-provider ${A.oidc}`,
  `delete-kube-object ${kubeKey(ROLE_COPY)}`,
  `delete-kube-object ${kubeKey(FLAG_SECRET_OBJ)}`,
  `delete-event-data-store ${A.store}`,
];

describe("proof/runner/io/teardown: the brief's order", () => {
  it("deletes in the 6.4 order exactly, and the run is then torn down", async () => {
    const e = fullRun();
    e.kept = true;
    const r = await runTeardown(e.reads, e.ports, SCOPE);
    expect(e.calls).toEqual(SIX_FOUR);
    expect(r.complete).toBe(true);
    expect(r.failed).toEqual([]);
    expect(r.refused).toEqual([]);
    // Each step's index never goes back.
    const idx = r.done.map((a) => TEARDOWN_ORDER.indexOf(a.step));
    expect(idx).toEqual([...idx].sort((x, y) => x - y));
    expect(await tornDown(e.reads, SCOPE)).toBe(true);
  });

  it("the plan names its steps in the brief's order", async () => {
    const e = fullRun();
    e.kept = true;
    const p = planTeardown(await readEstate(e.reads, SCOPE));
    expect([...new Set(p.actions.map((a) => a.step))]).toEqual([...TEARDOWN_ORDER]);
  });

  it("a step AWS refuses halts the round there; the next round picks up in order", async () => {
    const e = fullRun();
    e.kept = true;
    e.failOnce.set("delete-fargate-profile", "ResourceInUseException: the profile is still deleting pods");
    const r1 = await runTeardown(e.reads, e.ports, SCOPE);
    expect(r1.complete).toBe(false);
    expect(r1.failed).toEqual([
      { what: A.profile, step: "fargate-profile", error: "ResourceInUseException: the profile is still deleting pods" },
    ]);
    expect(e.calls).toEqual(SIX_FOUR.slice(0, 3));
    expect(await tornDown(e.reads, SCOPE)).toBe(false);
    const r2 = await runTeardown(e.reads, e.ports, SCOPE);
    expect(r2.complete).toBe(true);
    expect(e.calls.slice(3)).toEqual(SIX_FOUR.slice(2));
  });
});

describe("proof/runner/io/teardown: event data stores go once their rows are kept, sealed or not", () => {
  it("has the attestor keep the rows of a run never sealed, then deletes the store in the same round", async () => {
    const e = fullRun();
    const r = await runTeardown(e.reads, e.ports, SCOPE);
    expect(e.calls).toEqual([...SIX_FOUR.slice(0, -1), `keep-rows ${RUN} ${A.store}`, SIX_FOUR.at(-1)]);
    expect(r.complete).toBe(true);
    // The store is now in AWS's 7-day hold: not something left to delete.
    expect(await tornDown(e.reads, SCOPE)).toBe(true);
    const est = await readEstate(e.reads, SCOPE);
    expect(est.stores.map((s) => s.status)).toEqual(["PENDING_DELETION"]);
    expect(HOLD_LINE).toBe("deleting (AWS 7-day hold)");
  });

  it("asks for no keep when the seal's results are already saved", async () => {
    const e = fullRun();
    e.kept = true;
    await runTeardown(e.reads, e.ports, SCOPE);
    expect(e.calls.some((c) => c.startsWith("keep-rows"))).toBe(false);
    expect(e.calls.at(-1)).toBe(`delete-event-data-store ${A.store}`);
  });

  it("keeps a store while the attestor refuses the keep (the window may still change), and tries every round", async () => {
    const e = fullRun();
    e.keepRefusal = "run abc123's window is still open (no proof.end, not expired)";
    const r = await runTeardown(e.reads, e.ports, SCOPE);
    expect(e.calls).toEqual([...SIX_FOUR.slice(0, -1), `keep-rows ${RUN} ${A.store}`]);
    expect(r.complete).toBe(false);
    expect(r.waiting).toEqual([`${A.store}: waits for its rows to be kept: ${e.keepRefusal}`]);
    expect(await tornDown(e.reads, SCOPE)).toBe(false);

    e.keepRefusal = null;
    const r2 = await runTeardown(e.reads, e.ports, SCOPE);
    expect(e.calls.slice(-2)).toEqual([`keep-rows ${RUN} ${A.store}`, `delete-event-data-store ${A.store}`]);
    expect(r2.complete).toBe(true);
  });

  it("never deletes a store the attestor answered for but whose rows are not in the records", async () => {
    const e = fullRun();
    const ports = { ...e.ports, keepRows: () => Promise.resolve() };
    const r = await runTeardown(e.reads, ports, SCOPE);
    expect(e.calls.some((c) => c.startsWith("delete-event-data-store"))).toBe(false);
    expect(r.waiting).toEqual([`${A.store}: the attestor answered, but its rows are not in the records`]);
  });
});

describe("proof/runner/io/teardown: the run session's way into the clusters", () => {
  it("re-creates the entry Proof-Stop revoked before anything in a cluster is read or deleted", async () => {
    const e = fullRun();
    e.kept = true;
    expect(e.operator.has(CLUSTER)).toBe(false);
    const r = await runTeardown(e.reads, e.ports, SCOPE);
    expect(r.complete).toBe(true);
    expect(e.entryCalls).toEqual([`create-entry ${CLUSTER}`]);
    expect(e.calls).toContain(`delete-pod ${kubeKey(POD)}`);
    // A second round finds it there and makes nothing.
    await runTeardown(e.reads, e.ports, SCOPE);
    expect(e.entryCalls).toEqual([`create-entry ${CLUSTER}`]);
  });

  it("gives both operator entries back only once the lister finds the run clean", async () => {
    const e = fullRun();
    e.kept = true;
    const base = { observe: () => Promise.resolve({}), act: () => Promise.resolve() };
    const io = estateIo(base, { scope: (run) => Promise.resolve({ ...SCOPE, run }), reads: e.reads, ports: e.ports });
    const listing = {
      ...newRun({ run: RUN, window: WINDOW, ceiling_usd: 9, anchor: "lake" }),
      phase: "listing" as const,
    };
    // Not clean yet: nothing is given back.
    expect((await io.observe(listing)).lister?.clean).toBe(false);
    expect(e.entryCalls).toEqual([`create-entry ${CLUSTER}`]);
    await io.act({ kind: "teardown" }, { ...listing, phase: "teardown" });
    const seen = await io.observe(listing);
    expect(seen.lister).toMatchObject({ clean: true, left: [] });
    expect(e.entryCalls).toEqual([`create-entry ${CLUSTER}`, `release ${CLUSTER}`]);
    expect(e.operator.has(CLUSTER)).toBe(false);
    expect(e.stopEntry.has(CLUSTER)).toBe(false);
  });
});

describe("proof/runner/io/teardown: a principal goes with Proof-Stop's deny-all last", () => {
  const calls: string[] = [];
  const iam = (inline: string[], attached: string[], profiles: string[]): PrincipalIam => ({
    inlinePolicies: () => Promise.resolve(inline),
    deleteInlinePolicy: (k, n, p) => {
      calls.push(`delete-inline ${k} ${n} ${p}`);
      return Promise.resolve();
    },
    attachedPolicies: () => Promise.resolve(attached),
    detachPolicy: (k, n, p) => {
      calls.push(`detach ${k} ${n} ${p}`);
      return Promise.resolve();
    },
    instanceProfiles: () => Promise.resolve(profiles),
    removeFromInstanceProfile: (n, p) => {
      calls.push(`remove-profile ${n} ${p}`);
      return Promise.resolve();
    },
    deletePrincipal: (k, n) => {
      calls.push(`delete ${k} ${n}`);
      return Promise.resolve();
    },
  });

  it("removes every other grant first, then the deny-all, then the principal", async () => {
    calls.length = 0;
    const name = `foothold-${RUN}-1`;
    const mirrored = "arn:aws:iam::aws:policy/ReadOnlyAccess";
    await removePrincipal(iam([STOPPED_POLICY, "mirror-1"], [mirrored], ["wdp-profile"]), A.foothold);
    expect(calls).toEqual([
      `detach role ${name} ${mirrored}`,
      `delete-inline role ${name} mirror-1`,
      `remove-profile ${name} wdp-profile`,
      `delete-inline role ${name} ${STOPPED_POLICY}`,
      `delete role ${name}`,
    ]);
    calls.length = 0;
    await removePrincipal(iam(["key-use", STOPPED_POLICY], [], []), A.user);
    expect(calls).toEqual([
      `delete-inline user foothold-${RUN}-f4 key-use`,
      `delete-inline user foothold-${RUN}-f4 ${STOPPED_POLICY}`,
      `delete user foothold-${RUN}-f4`,
    ]);
  });

  it("removes nothing outside the proof path", async () => {
    calls.length = 0;
    await expect(removePrincipal(iam([], [], []), `arn:aws:iam::${ACCOUNT}:role/app-deploy`)).rejects.toThrow(
      /not a principal under/,
    );
    expect(calls).toEqual([]);
  });

  it("removes principals only after the executors step has finished", async () => {
    const e = fullRun();
    e.kept = true;
    e.failOnce.set("stop-task", "the task is still provisioning");
    const r = await runTeardown(e.reads, e.ports, SCOPE);
    expect(r.failed.map((f) => f.step)).toEqual(["executors"]);
    expect(e.calls.some((c) => c.startsWith("delete-role") || c.startsWith("delete-user"))).toBe(false);
  });
});

describe("proof/runner/io/teardown: never outside the run", () => {
  it("never deletes outside /wardensec-proof/, without the run tag or create row, or older than the window", async () => {
    const e = fullRun();
    e.kept = true;
    // An attacker's role outside the proof path, made and tagged in the window: refused, a person removes it.
    const outside = `arn:aws:iam::${ACCOUNT}:role/app-backdoor`;
    e.add({ arn: outside, run_tag: RUN, created_at: IN_WINDOW }).createRow(outside, "CreateRole");
    // A real bucket a proof principal wrote a policy on: named in a Put row, never made by the run.
    const real = "arn:aws:s3:::payments-data";
    e.add({ arn: real, run_tag: null, created_at: BEFORE }).createRow(real, "PutBucketPolicy");
    // A real volume someone tagged with the run: older than the window, so not the run's.
    const tagged = `arn:aws:ec2:${REGION}:${ACCOUNT}:volume/vol-0real`;
    e.add({ arn: tagged, run_tag: RUN, created_at: BEFORE });
    // A resource made by the run whose birth AWS gives no time for: the run cannot prove it made it.
    const sg = `arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/sg-0abc`;
    e.add({ arn: sg, run_tag: null, created_at: null }).createRow(sg, "CreateSecurityGroup");
    // Another run's foothold and the install's own executor role: the proof path, but not this run's.
    const otherRun = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/foothold-zzz999zzz-1`;
    const executor = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/Proof-Executor`;
    const boundary = `arn:aws:iam::${ACCOUNT}:policy/wardensec-proof/wardensec-proof-boundary`;
    e.add({ arn: otherRun, run_tag: "zzz999zzz", created_at: IN_WINDOW });
    e.add({ arn: executor, run_tag: "proof-module", created_at: BEFORE });
    e.add({ arn: boundary, run_tag: null, created_at: IN_WINDOW }).createRow(boundary, "CreatePolicy");
    // A real configmap someone labelled with the run, outside the proof namespace and not named for it.
    const cm = { cluster: CLUSTER, kind: "ConfigMap", namespace: "payments", name: "app-config", labels: POD.labels };
    e.addKube(cm);

    const r = await runTeardown(e.reads, e.ports, SCOPE);
    expect(e.calls).toEqual(SIX_FOUR);
    expect(r.complete).toBe(true);
    for (const arn of [outside, real, tagged, sg, otherRun, executor, boundary]) {
      expect(e.resources.has(arn)).toBe(true);
      expect(e.calls.some((c) => c.endsWith(` ${arn}`))).toBe(false);
    }
    expect(r.refused.map((x) => x.what).sort()).toEqual([boundary, outside, sg, tagged, kubeKey(cm)].sort());
    expect(r.refused.find((x) => x.what === outside)?.why).toMatch(/outside \/wardensec-proof\//);
    expect(r.refused.find((x) => x.what === tagged)?.why).toMatch(/before the run's window/);
    expect(r.refused.find((x) => x.what === sg)?.why).toMatch(/no creation time/);
  });
});
