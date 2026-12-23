import { describe, expect, it } from "vitest";
import type { ProofOrderView } from "../../authority/kernel/kinds/proof.js";
import { HOLD_LINE, lister } from "../lister.js";
import {
  A,
  ACCOUNT,
  BEFORE,
  CLUSTER,
  FLAG_SECRET_OBJ,
  fullRun,
  IN_WINDOW,
  NOT_BEFORE,
  REGION,
  RUN,
  SCOPE,
} from "../runner/io/__fixtures__/estate.js";
import { kubeLine, listerInput, orderInventory, readEstate, scopeOfOrder } from "./inventory.js";

const VOLUME = `arn:aws:ec2:${REGION}:${ACCOUNT}:volume/vol-0fake`;

describe("proof/live/inventory: the run's estate, read", () => {
  it("reads every tagged resource, the proof path's principals, the run's stores and labeled objects", async () => {
    const e = fullRun();
    const other = `arn:aws:iam::${ACCOUNT}:role/wardensec-proof/foothold-zzz999zzz-1`;
    e.add({ arn: other, run_tag: "zzz999zzz", created_at: IN_WINDOW });
    const est = await readEstate(e.reads, SCOPE);
    expect(est.tagged).toEqual([A.flagBucket, A.flagSecret, A.profile, A.snapshot, A.stack, A.task, A.oidc].sort());
    expect(est.principals.map((p) => p.arn)).toContain(other);
    expect(est.stores.map((s) => s.arn)).toEqual([A.store]);
    expect(est.k8s.map(kubeLine)).toContain(`${CLUSTER} Secret payments/${FLAG_SECRET_OBJ.name}`);
    const li = listerInput(est);
    // The lister picks the run's own principals out of the whole proof path; another run's role is not this run's.
    expect(lister({ run: RUN, ...li }).left.map((l) => l.what)).not.toContain(other);
  });

  it("a create row's resource is a survivor while it exists, and born only when made inside the window", async () => {
    const e = fullRun();
    const old = `arn:aws:ec2:${REGION}:${ACCOUNT}:volume/vol-0old`;
    const unknown = `arn:aws:ec2:${REGION}:${ACCOUNT}:security-group/sg-0abc`;
    e.add({ arn: VOLUME, run_tag: null, created_at: IN_WINDOW }).createRow(VOLUME);
    e.add({ arn: old, run_tag: null, created_at: BEFORE }).createRow(old);
    e.add({ arn: unknown, run_tag: null, created_at: null }).createRow(unknown, "CreateSecurityGroup");
    e.createRow(`arn:aws:ec2:${REGION}:${ACCOUNT}:volume/vol-0gone`);
    const est = await readEstate(e.reads, SCOPE);
    expect([...est.survivors].sort()).toEqual([old, unknown, VOLUME].sort());
    expect([...est.born]).toEqual([VOLUME]);
  });

  it("a Put or CreateTags row names a resource the run did not make: never born", async () => {
    const e = fullRun();
    const bucket = "arn:aws:s3:::payments-data";
    e.add({ arn: bucket, run_tag: null, created_at: IN_WINDOW })
      .createRow(bucket, "PutBucketPolicy")
      .createRow(bucket, "CreateTags");
    const est = await readEstate(e.reads, SCOPE);
    expect(est.survivors.has(bucket)).toBe(true);
    expect(est.born.has(bucket)).toBe(false);
  });

  it("an untagged create row that survives is left behind and the verdict is not clean", async () => {
    const e = fullRun();
    e.add({ arn: VOLUME, run_tag: null, created_at: IN_WINDOW }).createRow(VOLUME);
    const v = lister({ run: RUN, ...listerInput(await readEstate(e.reads, SCOPE)) });
    expect(v.left).toContainEqual({ what: VOLUME, why: "untagged, from its create row" });
    expect(v.record).toMatch(/^left behind: /);
  });

  it("a PENDING_DELETION store prints the 7-day hold line and is not counted", async () => {
    const e = fullRun();
    for (const arn of Object.values(A)) if (arn !== A.store) e.resources.delete(arn);
    e.k8s.clear();
    (e.resources.get(A.store) as { status?: string }).status = "PENDING_DELETION";
    const v = lister({ run: RUN, ...listerInput(await readEstate(e.reads, SCOPE)) });
    expect(v.left).toEqual([]);
    expect(v.holds).toEqual([`${A.store}: ${HOLD_LINE}`]);
    expect(v.record).toBe(`left behind: nothing\n${A.store}: ${HOLD_LINE}`);
  });

  it("the CLI's inventory reads the order's own scope", async () => {
    const e = fullRun();
    const view = {
      order: {
        run_id: RUN,
        scope: { accounts: [ACCOUNT], regions: [REGION], clusters: [CLUSTER] },
        not_before: NOT_BEFORE,
      },
    } as unknown as ProofOrderView;
    expect(scopeOfOrder(view)).toEqual(SCOPE);
    const inv = await orderInventory(e.reads)(view);
    expect(inv.tagged).toContain(A.stack);
    expect(inv.k8s).toHaveLength(3);
  });

  it("refuses a scope that is not an order's", async () => {
    const e = fullRun();
    await expect(readEstate(e.reads, { ...SCOPE, accounts: ["12"] })).rejects.toThrow(/12-digit/);
    await expect(readEstate(e.reads, { ...SCOPE, not_before: "soon" })).rejects.toThrow(/not_before/);
  });
});
