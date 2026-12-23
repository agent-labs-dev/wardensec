import { mkdirSync, writeFileSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { pathToFileURL } from "node:url";
import { inventory } from "../src/footprint/__fixtures__/uninstall.js";
import { uninstallPlanLines } from "../src/footprint/uninstall-plan.js";
import { uninstallEstate } from "../src/install/__fixtures__/uninstall-estate.js";
import { readOnlyAws } from "../src/install/checks/types.js";
import { memoryNamesIo, withdrawnZoneJournal } from "../src/setup/__fixtures__/retained-estate.js";
import { setupAws } from "../src/setup/aws.js";
import { uninstallEntry } from "../src/setup/uninstall-entry.js";

// `npx tsx tools/uninstall-transcript.ts <absolute folder>`: what `warden uninstall` prints, start to finish, on the
// fake AWS estate the uninstall's end-to-end suite runs against (src/setup/uninstall/index.test.ts), for an EKS and an
// ECS install, so the statement checks read a removal's text without a live uninstall. DEMO ONLY: nothing here reaches
// AWS. The readers are setup's own and the ports src/install/uninstall-ports.ts, through the gate's own retire functions
// behind a fake Lambda endpoint; only AWS is replaced (src/install/__fixtures__/uninstall-estate.ts).
//
// Per hosting it writes <folder>/<eks|ecs>/ and <folder>/<eks|ecs>-without-defend/:
//   uninstall-plan.txt      `warden footprint --uninstall-plan` over the inventory the last full scan wrote
//   approval-card.txt       everything `warden uninstall` printed before it asked for the install id
//   uninstall-terminal.txt  everything it printed, through "Uninstall finished." and "What stays, and why:"
//   facts-after-{scan,uninstall}.json  independent observations from the fake estate
//   run-facts.json          what this run knows, for the statement checks' run-facts input
// The administrator's session ends SESSION_LEFT_MIN minutes after the command starts, shorter than any measured removal,
// so the warning a short session gets is printed.

const REGION = "us-east-1";
const HUB_ACCOUNT = "111111111111";
const NOW = Date.parse("2026-10-23T10:00:00Z");
/** The administrator's session left at launch: under the shortest removal with Defend measured live. */
export const SESSION_LEFT_MIN = 60;
/** The longest removal with Defend measured live. */
const OBSERVED_REMOVAL_MAX_MIN = 80;

export interface UninstallTranscript {
  readonly plan: readonly string[];
  readonly card: readonly string[];
  readonly terminal: readonly string[];
  readonly exit: number;
  readonly afterScan: { readonly stacks: Readonly<Record<string, string>> };
  readonly afterUninstall: { readonly k8s?: readonly { kind: string; name: string }[] };
  readonly runFacts: Readonly<Record<string, unknown>>;
}

export async function uninstallTranscript(hosting: "eks" | "ecs", defendStack = true): Promise<UninstallTranscript> {
  const scanned = inventory({ ecs: hosting === "ecs", defend: false, members: false, chart: false });
  const scannedEstate = defendStack
    ? scanned
    : { ...scanned, rows: scanned.rows.filter((r) => r.origin !== "stack:wardensec-defend") };
  const e = uninstallEstate({ scannedEstate, ...(hosting === "ecs" ? { ecs: {} } : {}) });
  const afterScan = {
    stacks: { "wardensec-defend": e.stacks.has("wardensec-defend") ? "CREATE_COMPLETE" : "ABSENT" },
  };
  // The lane creates this Lease at runtime. The fake estate keeps it outside Retire's approved chart reads.
  if (hosting === "eks") e.kube.add("Lease/wardensec-lane");
  let clock = NOW;
  const now = () => clock;
  e.clock = now;
  const printed: string[] = [];
  let card: string[] | null = null;
  const r = await uninstallEntry({
    aws: setupAws({ region: REGION, loader: e.loader }),
    readOnly: readOnlyAws({ region: REGION, loader: e.loader }),
    loader: e.loader,
    transport: e.transport,
    region: REGION,
    account: HUB_ACCOUNT,
    partition: "aws",
    caller: `arn:aws:sts::${HUB_ACCOUNT}:assumed-role/Admin/you`,
    ask: (q) => {
      card ??= [...printed, q];
      printed.push(q);
      return Promise.resolve(e.inventory.install_id);
    },
    print: (lines) => {
      printed.push(...lines);
    },
    now,
    sleep: (ms) => {
      clock += ms;
      return Promise.resolve();
    },
    sessionEnds: new Date(NOW + SESSION_LEFT_MIN * 60_000),
    fold: e.fold,
    journalDir: "/journal",
    // The removal that runs to its end follows a run that journaled the zone delegation withdrawn long enough ago.
    namesIo: withdrawnZoneJournal(memoryNamesIo(new Map())),
  });
  return {
    plan: uninstallPlanLines(e.inventory),
    card: card ?? [],
    terminal: printed,
    exit: r.exit,
    afterScan,
    afterUninstall:
      hosting === "ecs"
        ? {}
        : {
            k8s: [...e.kube].map((object) => {
              const [kind = "", name = "wardensec"] = object.split("/");
              return { kind, name };
            }),
          },
    runFacts: {
      uninstall_launches: 1,
      signed_kinds: ["install.decommission"],
      session_left_min_at_launch: SESSION_LEFT_MIN,
      ...(defendStack ? { observed_removal_max_min: OBSERVED_REMOVAL_MAX_MIN } : {}),
    },
  };
}

async function main(): Promise<void> {
  const out = process.argv[2];
  if (out === undefined || !isAbsolute(out)) {
    process.stderr.write("usage: npx tsx tools/uninstall-transcript.ts <absolute output folder>\n");
    process.exit(2);
  }
  for (const hosting of ["eks", "ecs"] as const) {
    for (const defendStack of [true, false]) {
      const t = await uninstallTranscript(hosting, defendStack);
      const dir = join(out, defendStack ? hosting : `${hosting}-without-defend`);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      const text = (lines: readonly string[]) => `${lines.join("\n")}\n`;
      writeFileSync(join(dir, "uninstall-plan.txt"), text(t.plan));
      writeFileSync(join(dir, "approval-card.txt"), text(t.card));
      writeFileSync(join(dir, "uninstall-terminal.txt"), text(t.terminal));
      for (const [name, facts] of [
        ["run-facts", t.runFacts],
        ["facts-after-scan", t.afterScan],
        ["facts-after-uninstall", t.afterUninstall],
      ] as const) {
        writeFileSync(join(dir, `${name}.json`), `${JSON.stringify(facts, null, 1)}\n`);
      }
      process.stdout.write(`${hosting}: exit ${t.exit}, ${t.terminal.length} lines printed, written to ${dir}\n`);
    }
  }
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) void main();
