import { defendConfig } from "../../../authority/kernel/defend-on.js";
import { fold } from "../../../authority/kernel/fold.js";
import { a17ReadbackRecord } from "../../../authority/kernel/genesiscarry.js";
import { inventoryHash, inventoryScope } from "../../../rules/clauses/standing-inventory.js";
import { INSTALL_ID, type VerifierWorld } from "../../../testing/verifier-world.js";

export const installationParams = Object.entries({
  ManagementAccount: "false",
  DeployRoleSuffix: "",
  TrailLogGroupName: "audit",
  TrailLogGroupInAccount: "true",
}).map(([name, shown]) => ({ stack: "hub", name, shown, value_sha256: inventoryHash(shown) }));

export function scan(
  w: VerifierWorld,
  at: number,
  extra: Record<string, unknown> = {},
  change: Record<string, unknown> = {},
) {
  const state = fold(
    w.L.input({ commitments: { ...w.L.input().commitments, a17_readback: a17ReadbackRecord(w.genesisSha256) } }),
    w.L.now(),
  );
  const accounts = defendConfig(state)?.scope.accounts ?? [];
  const run = "01K5W9Y6QFFJJX60WQB2ZFH2AB";
  const key = `wardensec/${INSTALL_ID}/runs/${run}`;
  const prev_chain_hash = "a".repeat(64);
  const report_hash = "b".repeat(64);
  const manifest = {
    run_id: run,
    instance_id: INSTALL_ID,
    profile: "full",
    state: "COMPLETE",
    started: new Date(at - 60_000).toISOString(),
    finished: new Date(at).toISOString(),
    prev_chain_hash,
    report_hash,
    chain_hash: inventoryHash(`${prev_chain_hash}${report_hash}${run}`),
    coverage: {
      accounts,
      regions_by_account: Object.fromEntries(accounts.map((account) => [account, ["us-east-1"]])),
      organization: { role: "member" },
      unwatched: { accounts: [], regions: [], clusters: [] },
      receipts: accounts.flatMap((account) => [
        { account, collector: "iam", region: "global", status: "OK" },
        { account, collector: "lambda", region: "us-east-1", status: "OK" },
      ]),
    },
    standing: {
      scope: inventoryScope(state, accounts),
      management: "999999999999",
      jewels: [],
      consumers: [],
      rules: [],
      trails: [],
      roles: [],
      ...extra,
    },
    ...change,
  };
  const text = JSON.stringify(manifest);
  w.state.clock = () => at;
  const name = `${key}.manifest.json`;
  w.state.put(name, text);
  w.state.put(
    `${key}.objects.json`,
    JSON.stringify([{ key: name, sha256: inventoryHash(text), bytes: Buffer.byteLength(text) }]),
  );
  w.state.clock = null;
  return { name, state, accounts, manifest };
}
