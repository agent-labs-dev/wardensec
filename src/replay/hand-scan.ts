// Hand-scan parity (DESIGN): the questions a careful one-off hand scan of an estate answers, as steps the product must
// answer on every build — and the two shapes that scan called benign, which the product must keep silent on.

import { baseInput } from "../rules/__fixtures__/estate.js";
import { orgRecords } from "../rules/__fixtures__/V-009.js";
import { instanceRecord, securityGroupRecord } from "../rules/__fixtures__/V-014b.js";
import { probeEstate } from "../rules/__fixtures__/V-017a.js";
import type { RuleCtxInput } from "../rules/ctx.js";
import type { ReplayScenario } from "./scenario.js";

const NODE = instanceRecord("cluster-node", { groups: ["node-ports"] });
const METRICS = instanceRecord("metrics-host", { groups: ["metrics"] });

export const HAND_SCAN: ReplayScenario = {
  id: "hand-scan",
  name: "Hand-scan parity: what a careful operator finds by hand",
  steps: [
    {
      id: "public-metrics-port",
      attck: ["T1190"],
      what: "An unauthenticated metrics exporter port, on a host the internet can address",
      expect: { rule: "V-014b", title: "Non-web port open to the internet on a public instance" },
    },
    {
      id: "console-login-probe",
      attck: ["T1110"],
      what: "Console sign-in attempts against the account from a residential connection, one of them naming no user",
      expect: { rule: "V-017a", title: "Console sign-in attempts from an unknown network" },
    },
    {
      id: "node-with-node-ports",
      attck: ["T1190"],
      what: "A cluster node with a public address whose group opens only the node-port range, as an NLB with instance targets needs",
      expect: { silent: NODE.eid, rule: "V-014b" },
    },
  ],
  input(): RuleCtxInput {
    return baseInput({
      evidence: [
        ...orgRecords(),
        NODE,
        securityGroupRecord("node-ports", [{ from: 30000, to: 32767, v4: true }]),
        METRICS,
        securityGroupRecord("metrics", [
          { from: 9100, v4: true },
          { from: 443, v4: true },
        ]),
      ],
      events: [...(probeEstate().events ?? [])],
    });
  },
};
