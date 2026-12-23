import { describe, expect, it } from "vitest";
import { readProgress } from "../../footprint/uninstall-progress.js";
import { pendingEcs } from "../../install/__fixtures__/pending-ecs.js";
import { EDGE_LOG_BUCKET, uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { expectUninstallWrites, signedUninstallScope } from "../../install/__fixtures__/uninstall-writes.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { removalToken } from "../../install/removal-target.js";
import { SDK_CREDS } from "../../testing/__fixtures__/awslite-fake.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { setupAws } from "../aws.js";
import { uninstallEntry } from "../uninstall-entry.js";

// `warden uninstall` on an ECS install, over its production composition (as index.test.ts does for EKS): the gate's
// own retire functions behind a Lambda endpoint, the uninstall's own ports, only AWS replaced. wardensec-ecs goes last,
// after the hub, whose checks function holds interfaces and a security group in its VPC, under the same signed
// decommission and exact identities; after it, the inactive task definitions; a delete held by Fargate's interfaces is
// waited out; the last read asks each service, not the tag index.

const HUB_ACCOUNT = "111111111111";
const REGION = "us-east-1";
const NOW = Date.parse("2026-10-23T10:00:00Z");
// Each family has three revisions in the fixture. Only the scanner runs on a schedule.
const SERVICES = ["wardensec-console", "wardensec-egress", "wardensec-lane", "wardensec-preview"];
const FAMILIES = [...SERVICES, "wardensec-scanner"];
const REVISIONS = FAMILIES.flatMap((family) =>
  [1, 2, 3].map((n) => `arn:aws:ecs:${REGION}:${HUB_ACCOUNT}:task-definition/${family}:${n}`),
);

async function run(
  e: ReturnType<typeof uninstallEstate>,
  files = new Map<string, { text: string; mode: number }>(),
  pending?: ReturnType<typeof pendingEcs>,
  sessionMs?: number,
) {
  const printed: string[] = [];
  // Each wait moves the clock, so a wait that never ends runs out of time as it would on AWS.
  let clock = Math.max(NOW, e.clock());
  e.clock = () => clock;
  const callsStart = e.calls.length;
  const writesStart = e.otherWrites.length;
  let approved = false;
  const r = await uninstallEntry({
    aws: setupAws({ region: REGION, loader: e.loader }),
    readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: pending?.transport ?? e.transport,
    ...(sessionMs === undefined ? {} : { credentials: SDK_CREDS, sessionEnds: new Date(clock + sessionMs) }),
    region: REGION,
    account: HUB_ACCOUNT,
    partition: "aws",
    caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
    ask: () => {
      approved = true;
      return Promise.resolve(e.inventory.install_id);
    },
    print: (lines) => void printed.push(...lines),
    now: () => clock,
    sleep: (ms: number) => {
      pending?.sleep(ms);
      clock += ms;
      return Promise.resolve();
    },
    fold: e.fold,
    journalDir: "/journal",
    namesIo: withdrawnZoneJournal(memoryNamesIo(files)),
  });
  expectUninstallWrites([...e.calls.slice(callsStart), ...e.otherWrites.slice(writesStart)], approved, (write) =>
    signedUninstallScope(e, write),
  );
  const last = e.progress.at(-1);
  const progress = last === undefined ? null : readProgress(JSON.parse(last.slice(last.indexOf("\n") + 1)));
  return { r, printed, progress };
}

const left = (e: ReturnType<typeof uninstallEstate>, status: string) =>
  [...e.taskDefinitions].filter(([, s]) => s === status).map(([arn]) => arn);

describe("warden uninstall on an ECS install", () => {
  it("closes the signed deploy window and stops before opening another on a short session", async () => {
    const e = uninstallEstate({ ecs: {} });
    const { r, printed } = await run(e, undefined, undefined, 5 * 60_000);
    expect(r.exit).toBe(1);
    expect(printed.join(" ")).toContain("Refresh your AWS sign-in and run warden uninstall --wait");
    expect(e.windows.calls.some((line) => line.startsWith("AttachRolePolicy"))).toBe(true);
    expect(e.windows.attached.size).toBe(0);
    expect(e.windows.leases()).toEqual([]);
    expect(e.windows.markers()).toEqual([]);
    expect(e.stacks.has("wardensec-edge")).toBe(true);
  });

  it.each(["gone", "new", "stuck"] as const)(
    "submits all signed families before the shared verification wait (%s)",
    async (outcome) => {
      const e = uninstallEstate({ ecs: {} });
      const pending = pendingEcs(
        e.taskDefinitions,
        e.transport,
        e.stacks,
        () => e.windows.attached.size === 0 && !e.windows.leases().length && !e.windows.markers().length,
        outcome,
      );
      const { r, printed, progress } = await run(e, undefined, pending);
      expect([...e.ownedRevisions].sort()).toEqual(REVISIONS);
      expect(pending.deregistered.sort(), printed.slice(-8).join("\n")).toEqual(REVISIONS);
      expect(pending.submits.sort()).toEqual(REVISIONS);
      expect(pending.waits[0]).toEqual({ submitted: REVISIONS.length, stacks: 0, closed: true });
      expect(pending.parallel()).toBe(FAMILIES.length);
      if (outcome === "gone") {
        expect(pending.waits).toHaveLength(1);
        expect(r, printed.slice(-8).join("\n")).toEqual({ exit: 0, code: null });
        expect(progress?.state).toBe("done");
        expect(e.taskDefinitions.size).toBe(0);
      } else {
        expect(r.exit).toBe(1);
        expect(progress?.proof).toBeNull();
        expect(printed.join(" ")).toContain(
          outcome === "new" ? "TaskDefinitionNotApproved" : "warden uninstall --wait",
        );
        expect(e.taskDefinitions.size).toBe(outcome === "new" ? 1 : REVISIONS.length);
        if (outcome === "stuck") expect(left(e, "DELETE_IN_PROGRESS").sort()).toEqual(REVISIONS);
      }
    },
  );

  it("verifies exact ECS services are at zero before removing anything", async () => {
    const e = uninstallEstate({ ecs: { scanner: { scheduled: 0, pending: 1, service: "owned" } } });
    const { r, printed } = await run(e);
    expect(r, printed.join("\n")).toMatchObject({ exit: 0 });
    const writes = e.otherWrites.map((x) => x.action);
    expect(writes).toContain("UpdateSchedule");
    const scaled = e.otherWrites.filter((x) => x.action === "UpdateService").map((x) => x.input.service);
    expect(scaled.sort()).toEqual(
      SERVICES.map((name) => `arn:aws:ecs:${REGION}:${HUB_ACCOUNT}:service/wardensec/${name}`),
    );
    expect(writes.indexOf("UpdateSchedule")).toBeLessThan(writes.indexOf("UpdateService"));
    expect(writes.lastIndexOf("UpdateService")).toBeLessThan(writes.indexOf("DeleteObjectVersion"));
    expect(writes).not.toContain("StopTask");
  });

  it("removes it whole: wardensec-ecs after the hub that stands in its VPC, then every inactive task definition", async () => {
    const e = uninstallEstate({ ecs: {} });
    expect(e.stacks.has("wardensec-ecs")).toBe(true);
    expect(e.stacks.has("wardensec-cluster")).toBe(false);
    const { r, printed, progress } = await run(e);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    // One stacks request under the decommission in force; there is no cluster, so no namespace step and no kube half.
    expect(e.retireCalls.map((c) => c.step)).toEqual(["stacks"]);
    expect((e.retireCalls[0]?.targets as Record<string, string | null> | undefined)?.["wardensec-ecs"]).toBe(
      e.stackIdOf("wardensec-ecs"),
    );
    expect(e.deletes.some((d) => d.startsWith("retire kube"))).toBe(false);
    const stackDeletes = e.deletes.filter((d) => d.includes(" stack "));
    expect(stackDeletes).toEqual([
      "retire stack wardensec-edge",
      "retire stack wardensec-address",
      "retire stack wardensec-defend",
      "retire stack wardensec-hub-global",
      "retire stack wardensec-hub",
      "admin stack wardensec-ecs",
      "admin stack wardensec-gate",
      "admin stack wardensec-release",
      "admin stack wardensec-base-deploy",
      "admin stack wardensec-boundaries",
      "admin stack wardensec-base-sign-in",
      "admin stack wardensec-base",
    ]);
    expect(e.stacks.size).toBe(0);
    expect(e.receipts.size).toBe(0);
    // Every revision the stack registered is deleted, after the stack, and none is left ACTIVE or INACTIVE.
    expect(left(e, "ACTIVE")).toEqual([]);
    expect(left(e, "INACTIVE")).toEqual([]);
    expect(left(e, "DELETE_IN_PROGRESS")).toEqual([]);
    const firstTaskDefinition = e.deletes.findIndex((d) => d.startsWith("admin task definition"));
    expect(firstTaskDefinition).toBeGreaterThan(e.deletes.indexOf("admin stack wardensec-ecs"));
    // The delete is this session's own ECS call, which the hub's ECS watcher pages on: the hub is gone by then.
    expect(firstTaskDefinition).toBeGreaterThan(e.deletes.indexOf("retire stack wardensec-hub"));
    // The tag index still lists the cluster, every revision, an endpoint and a secret: each is read from its own
    // service, so the proof passes on what really stands, and the ledger buckets and access logs are kept. The
    // endpoint and revisions are gone; the cluster's INACTIVE record and the secret in its recovery
    // window are AWS's records of deleted resources, counted and named as such.
    expect(progress?.state).toBe("done");
    expect(progress?.proof).toEqual({ left: 5, stray: 0 });
    expect(printed).toContain(
      "After uninstall: 5 left; 0 of them should not be there; 2 are AWS's records of deleted resources.",
    );
    expect(printed.some((l) => l.includes("vpc-endpoint"))).toBe(false);
    expect(e.buckets.has(EDGE_LOG_BUCKET)).toBe(true);
    // The last words name what AWS itself keeps, by name and why.
    const end = printed.slice(printed.lastIndexOf("Uninstall finished."));
    const text = end.join("\n");
    expect(text).toMatch(
      /wardensec \(ECS cluster\) in 111111111111\/us-east-1: AWS keeps an inactive ECS cluster record after deletion/,
    );
    // The hub stack's delete removed the secrets with no recovery window: none of them is said to stay.
    expect(text).not.toMatch(/\(secret\)|recovery window/);
    expect(text).toMatch(
      /AWSServiceRoleForECS \(service-linked role\) in 111111111111: AWS made this role for the whole account/,
    );
  });

  it("resumes step 16 from the saved journal with UPDATE_COMPLETE and live task, NAT and endpoint interfaces before its first delete", async () => {
    const e = uninstallEstate({ cutAfterHub: true, ecs: { liveUntilDelete: true } });
    const files = new Map<string, { text: string; mode: number }>();
    const first = await run(e, files);
    expect(first.r.exit).toBe(1);
    expect(e.stacks.has("wardensec-hub")).toBe(false);
    expect(e.stacks.has("wardensec-ecs")).toBe(true);
    expect(e.deletes.filter((line) => line.includes("stack wardensec-ecs"))).toEqual([]);
    const saved = [...files.entries()].filter(([name]) => name.endsWith("uninstall-approval"));
    expect(saved).toHaveLength(1);
    const again = await run(e, files);
    expect(again.r, again.printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(e.deletes.filter((line) => line.includes("stack wardensec-ecs"))).toEqual(["admin stack wardensec-ecs"]);
    const id = e.stackIdOf("wardensec-ecs");
    const sends = e.calls.filter((c) => c.action === "DeleteStack" && c.input.StackName === id);
    expect(sends.map((c) => c.input)).toEqual([
      { StackName: id, ClientRequestToken: removalToken(id, e.inventory.install_id, e.decommissionRef) },
    ]);
    expect(e.interfaceReads).toEqual([]);
    expect([...files.entries()].filter(([name]) => name.endsWith("uninstall-approval"))).toEqual(saved);
    expect(e.stacks.size).toBe(0);
  });

  it("keeps a same-family inactive revision from another install and removes the owned revisions", async () => {
    const e = uninstallEstate({ ecs: { foreignInactiveRevision: true } });
    const foreign = `arn:aws:ecs:${REGION}:${HUB_ACCOUNT}:task-definition/wardensec-scanner:4`;
    const { r, printed } = await run(e);
    expect(e.taskDefinitions.get(foreign)).toBe("INACTIVE");
    expect(left(e, "DELETE_IN_PROGRESS")).toEqual([]);
    expect(printed).toContain(
      `Kept ${foreign}: its tags did not prove it belongs to install ${e.inventory.install_id}.`,
    );
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
  });

  it("names denied ECS revision tag reads and starts no task definition deletes", async () => {
    const e = uninstallEstate({ ecs: { denyTaskTags: true } });
    const { r, printed } = await run(e);
    expect(left(e, "ACTIVE").sort()).toEqual(REVISIONS);
    expect(e.deletes).toEqual([]);
    const denial = printed.find((line) => line.startsWith("tag:GetResources on"));
    expect(denial).toMatch(/^tag:GetResources on wardensec-[a-z]+:/);
    expect(denial).toMatch(/: AccessDeniedException\.$/);
    expect(e.deletes.filter((line) => line.startsWith("admin task definition"))).toEqual([]);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
  });

  it.each([{ denyTaskSecondPage: true }, { omitTaskTag: true }])(
    "keeps every revision when an ECS listing is incomplete: %o",
    async (ecs) => {
      const e = uninstallEstate({ ecs });
      const { r } = await run(e);
      expect(r).toEqual({ exit: 1, code: "UNINSTALL_NOT_READ" });
      expect(left(e, "DELETE_IN_PROGRESS")).toEqual([]);
      expect(left(e, "ACTIVE").sort()).toEqual(REVISIONS);
      expect(e.deletes).toEqual([]);
    },
  );

  it("reports both accepted and failed revisions from the same ECS batch", async () => {
    const ecs = { partialTaskDeletes: true };
    const e = uninstallEstate({ ecs });
    const files = new Map();
    const { r, printed } = await run(e, files);
    expect(r).toEqual({ exit: 1, code: "UNINSTALL_STEP_FAILED" });
    expect(printed.some((line) => /:1: removal accepted\.$/.test(line))).toBe(true);
    expect(printed.some((line) => /:2: failed\.$/.test(line))).toBe(true);
    expect(left(e, "DELETE_IN_PROGRESS")).toEqual([]);
    ecs.partialTaskDeletes = false;
    const retry = await run(e, files);
    expect(retry.r.exit, retry.printed.join("\n")).toBe(0);
    expect(left(e, "INACTIVE")).toEqual([]);
  });

  it("waits for Fargate's network interfaces when the ECS stack's delete fails on its VPC, then deletes it again", async () => {
    const e = uninstallEstate({ ecs: { failFirstDelete: true } });
    const { r, printed, progress } = await run(e);
    expect(r, printed.join("\n")).toEqual({ exit: 0, code: null });
    expect(e.retireCalls.map((c) => c.step)).toEqual(["stacks"]);
    expect(e.interfaceReads).toEqual([2, 1, 0, 0]);
    expect(e.deletes.filter((line) => line.includes("stack wardensec-ecs"))).toEqual([
      "admin stack wardensec-ecs",
      "admin stack wardensec-ecs",
    ]);
    // The hub went in the first request; only Fargate's own interfaces were waited for.
    expect(e.deletes.indexOf("retire stack wardensec-hub")).toBeLessThan(
      e.deletes.indexOf("admin stack wardensec-ecs"),
    );
    expect(progress?.state).toBe("done");
  });

  it("preserves a same-family ACTIVE revision belonging to a different install", async () => {
    const e = uninstallEstate({ ecs: { activeRevision: true } });
    const { r, printed } = await run(e);
    expect(r.exit, printed.join("\n")).toBe(0);
    expect([...e.taskDefinitions.entries()]).toEqual([
      [`arn:aws:ecs:us-east-1:${HUB_ACCOUNT}:task-definition/wardensec-scanner:4`, "ACTIVE"],
    ]);
  });
});
