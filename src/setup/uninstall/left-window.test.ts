import { describe, expect, it } from "vitest";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { expectUninstallWrites, signedUninstallScope } from "../../install/__fixtures__/uninstall-writes.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { setupAws } from "../aws.js";
import { uninstallEntry } from "../uninstall-entry.js";

// Production composition (the gate's own retire behind a Lambda endpoint, the uninstall's own ports, only
// AWS replaced): when the signed removal's administrator session ends while its gate delete holds
// the deploy window; every later `warden uninstall` resumed and then stopped at the release stack with "Step 25 could not
// be confirmed (DeployWindowBusy)", three stacks standing and role/Wardensec-Deploy armed with all six policies.

const ACCOUNT = "111111111111";
const REGION = "us-east-1";
const NOW = Date.parse("2026-10-23T10:00:00Z");
const MIN = 60_000;
const GATE = "wardensec-gate";

type Files = Map<string, { text: string; mode: number }>;

function world(hosting: "eks" | "ecs", at = GATE) {
  const clock = { t: NOW };
  // The administrator's session, ending (every read refused) once the gate's delete has been sent when `ending` is set.
  const session = { ending: false, ended: false };
  let deletes: readonly string[] = [];
  const e = uninstallEstate({
    ...(hosting === "ecs" ? { ecs: {} } : {}),
    gateAsDeploy: true,
    denyRead: (action) => {
      if (session.ending && deletes.includes(`admin stack ${at}`)) session.ended = true;
      return session.ended && session.ending && action === "DescribeStacks";
    },
  });
  deletes = e.deletes;
  e.clock = () => clock.t;
  return { e, clock, session };
}

/** One `warden uninstall`. */
async function run(w: ReturnType<typeof world>, files: Files) {
  const { e, clock } = w;
  const lines: string[] = [];
  const callsStart = e.calls.length;
  const writesStart = e.otherWrites.length;
  let approved = false;
  const r = await uninstallEntry({
    aws: setupAws({ region: REGION, loader: e.loader }),
    readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: e.transport,
    region: REGION,
    account: ACCOUNT,
    partition: "aws",
    caller: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/you`,
    ask: () => {
      approved = true;
      return Promise.resolve(e.inventory.install_id);
    },
    print: (printed) => void lines.push(...printed),
    now: () => clock.t,
    sleep: (ms: number) => {
      clock.t += ms;
      return Promise.resolve();
    },
    fold: e.fold,
    journalDir: "/journal",
    namesIo: withdrawnZoneJournal(memoryNamesIo(files)),
  });
  expectUninstallWrites([...e.calls.slice(callsStart), ...e.otherWrites.slice(writesStart)], approved, (write) =>
    signedUninstallScope(e, write),
  );
  return { r, lines };
}

/** The first run: its session ends right after it asked for a stack's delete, inside the window that delete holds. */
async function interrupted(w: ReturnType<typeof world>, files: Files) {
  w.session.ending = true;
  const first = await run(w, files);
  w.session.ending = false;
  expect(w.session.ended).toBe(true);
  expect(first.r.exit).toBe(1);
  // What it left, as live: a lease, the gate's marker, every window policy.
  expect(w.e.windows.leases()).toEqual([expect.stringMatching(/^wardensec:window:admin:[0-9a-f]{16}$/)]);
  expect(w.e.windows.markers()).toHaveLength(1);
  expect(w.e.windows.open()).toBe(true);
  return first;
}

const SETTLED =
  "An earlier run of this removal left the deploy window of role Wardensec-Deploy open (its lease had expired; ‹wardensec-gate› in us-east-1 no longer ran its operation). This run closed it and read the role back closed, with 7 temporary policies detached. Going on.";

describe.each(["eks", "ecs"] as const)(
  "a %s removal whose session ended inside the gate's deploy window",
  (hosting) => {
    it("is finished by the next `warden uninstall`, which closes the window first", async () => {
      const w = world(hosting);
      const files: Files = new Map();
      await interrupted(w, files);
      w.clock.t += 5 * 60 * MIN;
      const again = await run(w, files);
      expect(again.r, again.lines.join("\n")).toEqual({ exit: 0, code: null });
      expect(again.lines.filter((l) => l === SETTLED)).toHaveLength(1);
      expect(again.lines.some((l) => l.includes("DeployWindowBusy"))).toBe(false);
      expect(again.lines).toContain("Uninstall finished.");
      expect(w.e.stacks.size).toBe(0);
      // Nothing of the window is left on the role, and the gate was asked to delete once.
      expect(w.e.windows.tags.size).toBe(0);
      expect(w.e.windows.attached.size).toBe(0);
      expect(w.e.deletes.filter((d) => d === `admin stack ${GATE}`)).toHaveLength(1);
    });

    it("refuses while the lease is live, with the time, and continues when run again after it", async () => {
      const w = world(hosting);
      const files: Files = new Map();
      await interrupted(w, files);
      w.clock.t += 5 * MIN;
      const early = await run(w, files);
      expect(early.r.exit).toBe(1);
      const paragraph = early.lines.find((l) =>
        l.startsWith("The deploy window of role Wardensec-Deploy is held by a lease"),
      );
      expect(paragraph, early.lines.join("\n")).toMatch(
        /^The deploy window of role Wardensec-Deploy is held by a lease that runs until (\d\d:\d\d) UTC: .* Run `warden uninstall` again after \1 UTC: it then closes what an earlier run of this removal left and continues from this step\.$/,
      );
      expect(w.e.windows.open()).toBe(true);
      w.clock.t += 30 * MIN;
      const later = await run(w, files);
      expect(later.r, later.lines.join("\n")).toEqual({ exit: 0, code: null });
      expect(later.lines.filter((l) => l === SETTLED)).toHaveLength(1);
      expect(w.e.windows.tags.size).toBe(0);
      expect(w.e.windows.attached.size).toBe(0);
    });

    it("interrupted inside the release store's window: the base-deploy step settles it before the policies go", async () => {
      const w = world(hosting, "wardensec-release");
      const files: Files = new Map();
      await interrupted(w, files);
      w.clock.t += 60 * MIN;
      const again = await run(w, files);
      expect(again.r, again.lines.join("\n")).toEqual({ exit: 0, code: null });
      expect(again.lines.filter((l) => l === SETTLED.replace(GATE, "wardensec-release"))).toHaveLength(1);
      expect(w.e.stacks.size).toBe(0);
      expect(w.e.windows.tags.size).toBe(0);
      expect(w.e.windows.attached.size).toBe(0);
    });
  },
);
