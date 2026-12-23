import type { CapabilityArea } from "./index.js";

// The runtime defender. With Defend off it grants nothing, so the release's manifest is the one it was.
export const DEFEND_AREA: CapabilityArea = {
  area: "defend",
  who: ["verifier", "defend-act", "defend-k8s", "fence-writer"],
  dial: [],
  rows: ({ facts, defend }) => ({
    write: defend
      ? [
          { who: "verifier", where: `s3://${facts.stateBucket}/wardensec/${facts.instance}/defend/*` },
          { who: "verifier", where: "logs:/wardensec/ledger-defend" },
          { who: "verifier", where: "sns:wardensec-pager" },
          {
            who: "defend-act",
            where:
              "each Defend account: the actions of DEFEND_ACTIONS, under Wardensec-Defend-Act, only from the enclave",
          },
          {
            who: "defend-k8s",
            where: "each Defend cluster: the ClusterRole wardensec-defend, as the group wardensec-defend",
          },
          // the fence writer, the only writer of a fence policy, which it renders itself and only as denies.
          {
            who: "fence-writer",
            where:
              "each Defend account: attaches and detaches only the fixed Warden deny policy, under Wardensec-Defend-FenceWriter",
          },
        ]
      : [],
    dial: {},
    receive: [],
  }),
};
