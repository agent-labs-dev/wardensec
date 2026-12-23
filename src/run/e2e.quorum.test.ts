import { generateKeyPairSync } from "node:crypto";
import type { DestinationStream } from "pino";
import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { messageText } from "../render/blocks.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  installAwsMocks,
  makeOfflineEstate,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// The approvals notice through the composed stages: a quorum the listed passkeys cannot meet, and an
// approvals block a clean merge of two passing pull requests left invalid. Either way the run loads the file and
// completes, the scanner logs one warning in counts (readRunDecisions), and the thread it posts carries a clause in the
// parent and the line naming the fix in the run reply (renderStage hands the notice to the digest). The layout tests
// build that digest input by hand; this is the wiring from the loaded file to the channel.

const P256 = [0, 1].map(() =>
  generateKeyPairSync("ec", { namedCurve: "P-256" })
    .publicKey.export({ type: "spki", format: "der" })
    .toString("base64"),
);

// An operator entry: with a passkey, or `credentials: []`.
function operator(email: string, id: string | null, key: string | undefined): string {
  const credentials =
    id === null ? " []" : `\n      - id: ${id}\n        alg: -7\n        public_key: ${key}\n        added: 2026-09-12`;
  return `  - email: ${email}\n    credentials:${credentials}`;
}

async function runUnder(operatorsYaml: string, seed: string) {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML, operators: operatorsYaml });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const records: Record<string, unknown>[] = [];
  const destination: DestinationStream = {
    write: (msg: string) => {
      records.push(JSON.parse(msg) as Record<string, unknown>);
    },
  };
  installAwsMocks(estate.clock, estate.scenario);
  const result = await runLifecycle({
    config,
    log: createObsLogger({ level: "warn", destination }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom(seed),
    ...buildStages(estate.deps(1)),
  });
  const own = renderedDigest(result);
  const parent = own.parent.map(messageText).join("\n");
  const replies = own.replies.map(messageText);
  return { result, records, parent, replies };
}

// One operator with a passkey, a backup without one, and a quorum of two to silence a CRITICAL or add to an allowlist.
const SHORTFALL_YAML = `viewers: []
operators:
${operator("solo@example.com", "A".repeat(22), P256[0])}
${operator("backup@example.com", null, undefined)}
approvals:
  critical_suppress: 2
  accept_class: 1
  overlay: 2
`;
const SHORTFALL =
  "sets approvals.critical_suppress to 2 and approvals.overlay to 2 but only 1 operator holds a usable passkey, so every decision that silences a CRITICAL finding or adds to an allowlist stays pending: lower each to 1, or add a passkey for 1 more operator.";
const SHORTFALL_CLAUSE = "An approvals setting holds console decisions (in the thread).";

// Two operators with a passkey each, and what git makes of two pull requests that each passed: one raised
// critical_suppress to 2 while the other lowered overlay to 1.
const RACE_YAML = `viewers: []
operators:
${operator("solo@example.com", "A".repeat(22), P256[0])}
${operator("backup@example.com", "B".repeat(22), P256[1])}
approvals:
  critical_suppress: 2
  accept_class: 1
  overlay: 1
`;
const RACE =
  "sets approvals.overlay to 1, below approvals.critical_suppress at 2, so every decision that adds to an allowlist takes 2 operators: raise approvals.overlay to 2, or lower approvals.critical_suppress to 1.";
const RACE_CLAUSE = "The console's operators file needs a fix (in the thread).";

// This file's subject changed. The run does not read the retired operators file (every approval setting is a signed ledger
// record), so a file that once set a quorum no passkey could meet, or left an overlay quorum below critical_suppress,
// is ignored: the run completes and neither warns nor puts a clause or a line in the thread.
describe("a run beside a retired operators file", () => {
  it.each([
    [
      "a quorum the listed passkeys could not have met",
      SHORTFALL_YAML,
      "quorum-shortfall",
      SHORTFALL,
      SHORTFALL_CLAUSE,
    ],
    ["an overlay quorum below critical_suppress", RACE_YAML, "quorum-race", RACE, RACE_CLAUSE],
  ])(
    "%s: completes, warns of nothing and posts nothing about approvals",
    async (_name, yaml, seed, line, clause) => {
      const { result, records, parent, replies } = await runUnder(yaml, seed);

      expect(result.state).toBe("COMPLETE");
      expect(result.summary.exit_code).toBe(0);
      expect(records.filter((r) => r.msg === "policy.quorum.short")).toEqual([]);

      const posted = [parent, ...replies].join("\n");
      expect(posted).not.toContain(clause);
      expect(posted).not.toContain(line);
      expect(posted).not.toContain("console approvals");
      expect(posted).not.toMatch(/solo@|backup@|example\.com/);
    },
    60_000,
  );
});
