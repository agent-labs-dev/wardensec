import { existsSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { asInstances, HUB, inventory } from "../../footprint/__fixtures__/uninstall.js";
import { type InstallInventory, isAwsPlace } from "../../footprint/record.js";
import { uninstallEstate } from "../../install/__fixtures__/uninstall-estate.js";
import { readOnlyAws } from "../../install/checks/types.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../__fixtures__/retained-estate.js";
import { SdkError } from "../__fixtures__/sdk.js";
import { setupAws } from "../aws.js";
import { uninstallEntry } from "../uninstall-entry.js";

// A removal this release approved and began, finished by v0.1.0 itself to its last search. Only AWS is replaced: the
// released command runs whole, from a checkout named by WARDEN_V010_DIR.

const V010 = process.env.WARDEN_V010_DIR;
const ENTRY = V010 ? join(V010, "src", "setup", "uninstall-entry.ts") : "";
const REGION = "us-east-1";
const ACCOUNT = "111111111111";
type Files = Map<string, { text: string; mode: number }>;
type Rows = InstallInventory["rows"];
interface Release {
  readonly setupAws: typeof setupAws;
  readonly readOnlyAws: typeof readOnlyAws;
  readonly uninstallEntry: typeof uninstallEntry;
  readonly namesIo: (files: Files) => ReturnType<typeof withdrawnZoneJournal>;
}
const HERE: Release = {
  setupAws,
  readOnlyAws,
  uninstallEntry,
  namesIo: (files) => withdrawnZoneJournal(memoryNamesIo(files)),
};
async function released(): Promise<Release> {
  const load = (path: string) => import(pathToFileURL(join(V010 ?? "", "src", path)).href);
  const [aws, checks, entry, io] = await Promise.all([
    load("setup/aws.ts"),
    load("install/checks/types.ts"),
    load("setup/uninstall-entry.ts"),
    load("setup/__fixtures__/retained-estate.ts"),
  ]);
  return {
    setupAws: aws.setupAws,
    readOnlyAws: checks.readOnlyAws,
    uninstallEntry: entry.uninstallEntry,
    namesIo: (files) => io.withdrawnZoneJournal(io.memoryNamesIo(files)),
  };
}

async function run(release: Release, e: ReturnType<typeof uninstallEstate>, files: Files) {
  const printed: string[] = [];
  let clock = e.clock();
  e.clock = () => clock;
  const r = await release.uninstallEntry({
    aws: release.setupAws({ region: REGION, loader: e.loader }),
    readOnly: release.readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: e.transport,
    region: REGION,
    account: ACCOUNT,
    partition: "aws",
    caller: `arn:aws:sts::${ACCOUNT}:assumed-role/Admin/you`,
    ask: () => Promise.resolve(e.inventory.install_id),
    print: (lines) => void printed.push(...lines),
    now: () => clock,
    sleep: (ms: number) => {
      clock += ms;
      return Promise.resolve();
    },
    fold: e.fold,
    journalDir: "/journal",
    namesIo: release.namesIo(files),
  });
  return { r, text: printed.join("\n") };
}

const members = (...parts: string[]): Rows =>
  asInstances(inventory({ chart: false })).rows.filter((r) => parts.includes(r.part));
const acts = (): Rows => inventory({ members: false, chart: false }).rows.filter((r) => r.origin.startsWith("defend:"));
/** Defend's executor in this account, which the scan still records though its stack is already gone. */
const goneExecutor = (): Rows =>
  inventory({ chart: false }).rows.flatMap((r) => (r.part === "member-defend" ? [{ ...r, place: HUB }] : []));
/** One of them is declared in a member account and not there. */
const missingThere = (inv: InstallInventory): InstallInventory["drift"] => {
  const found = inv.rows.find((r) => r.part === "member-defend" && isAwsPlace(r.place) && r.place.account !== ACCOUNT);
  if (found === undefined) return inv.drift;
  const { id: _, state: __, quarantined: ___, ...row } = found;
  return { ...inv.drift, missing: [...inv.drift.missing, { ...row, name: "NotThere", why: null }] };
};
const JOURNEYS: readonly (readonly [string, Rows, boolean])[] = [
  ["a single-account install", [], false],
  ["a single-account install with Defend's finished acts", acts(), false],
  ["Watch in member accounts", members("member"), false],
  ["Defend in member accounts", members("member-defend"), false],
  ["Watch and Defend in member accounts", members("member", "member-defend"), false],
  ["Watch and Defend beside wardensec-org", members("member", "member-defend"), true],
  [
    "Watch and Defend in member accounts after Defend's executor here went",
    [...members("member", "member-defend"), ...goneExecutor()],
    false,
  ],
  ["Defend's StackSet in this account alone", members("member-defend").map((r) => ({ ...r, place: HUB })), false],
];

describe.skipIf(!V010 || !existsSync(ENTRY))("v0.1.0 itself", () => {
  let v010: Release;
  // Loading a whole release is no part of the first journey's time.
  beforeAll(async () => {
    v010 = await released();
  }, 120_000);

  describe.each(JOURNEYS)("finishes a removal of %s", (_name, rows, orgStack) => {
    it.each(["before", "after"] as const)("cut %s the hub is deleted", async (cut) => {
      const e = uninstallEstate({
        ...(orgStack ? { orgStack: true } : {}),
        ...(cut === "after" ? { cutAfterHub: true } : { interruptReceiptDrain: { once: true } }),
        written: (inv) => {
          const all = { ...inv, rows: [...inv.rows, ...rows] };
          return { ...all, drift: missingThere(all) };
        },
        historicalReads: {
          "cloudformation:DescribeStackSet": () => {
            throw new SdkError("StackSetNotFoundException", 404);
          },
        },
      });
      const files: Files = new Map();
      const first = await run(HERE, e, files);
      expect(first.r.exit, first.text).toBe(1);
      expect(e.stacks.has("wardensec-hub")).toBe(cut === "before");
      const approval = () => [...files].find(([path]) => path.endsWith("/uninstall-approval"))?.[1].text;
      const approved = approval();
      const kept = JSON.parse(approved ?? "null") as { inventory: InstallInventory };
      const places = [...kept.inventory.rows, ...kept.inventory.drift.unexpected, ...kept.inventory.drift.missing];
      const foreign = places.filter(({ place }) => isAwsPlace(place) && place.account !== ACCOUNT);
      expect.soft(foreign.map(({ part, name }) => `${part}/${name}`)).toEqual([]);
      // The organization's administrator lifts its guards once the hub is gone, whichever release goes on.
      Object.assign(e.guard, { hub: false, noData: false });
      for (let again = 0; again < 2; again += 1) {
        const there = await run(v010, e, files);
        expect(there.r, `run ${again}: ${there.text.slice(-3000)}`).toEqual({ exit: 0, code: null });
        expect(there.text).toContain("Uninstall finished.");
      }
      expect(e.stacks.size).toBe(0);
      expect(approval()).toBe(approved);
    });
  });
});
