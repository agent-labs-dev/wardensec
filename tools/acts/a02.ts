import { APPLIER_STACK } from "../../src/install/contract.js";
import { BOOTSTRAP_ACTIONS } from "../../src/setup/bootstrap/door.js";
import { type ActSpec, MINUTE } from "./spec.js";

// A02 IS THE BOOTSTRAP TREE'S ONE ACT.
export const A02: ActSpec = {
  id: "A02",
  title: "Base and gate",
  kind: "local",
  who: "the account administrator, with their own session, once",
  purpose:
    "Create the administrator foundation, operator roles, reserved export key and any licensed Defend confirmation key. Create the independent applier and its artifact store. Prepare the deploy policies, then put the install service zip and gate template into the release bucket. With warden setup do, review the change list and confirm its plan hash.",
  cardNotes: [
    "The approval lists the applier template and archive digests. Rerunning setup continues from the recorded stacks.",
    "CloudFormation reads the install service's template from the release bucket, and setup refuses to execute the install service's change set unless the template CloudFormation read is the release's.",
    "On EKS, a cluster administrator applies Warden's verified cluster access manifest before A11.",
    "The base subscribes the alert address to the regional Pager; setup continues as a session of the Wardensec-Installer role the base made, and waits for that confirmation once, before Warden starts.",
  ],
  performs: {
    stacks: [
      { stack: "wardensec-base", as: "with your own session" },
      { stack: "wardensec-base-sign-in", as: "with your own session" },
      { stack: "wardensec-boundaries", as: "with your own session" },
      { stack: "wardensec-base-deploy", as: "with your own session" },
      { stack: "wardensec-release", as: "as Wardensec-Deploy inside a deploy window" },
      { stack: APPLIER_STACK, as: "with your own session" },
      { stack: "wardensec-gate", as: "as Wardensec-Deploy inside a deploy window" },
    ],
    irreversible: [
      "wardensec-release and wardensec-gate take Wardensec-Deploy as their CloudFormation service role, which CloudFormation never takes off a stack: every later change to them, their delete included, runs as that role, which holds no grant outside a deploy window. wardensec-base and wardensec-base-deploy never take it.",
    ],
    onFailure: [
      "When a stack fails, CloudFormation rolls it back and A02 stops: it prints the first failed event, what it made before, and the next step. For the base or the deploy policies that is a delete line you run; the release store or the install service A02 deletes itself on the next run, as Wardensec-Deploy inside a deploy window, once you say yes.",
      "When removing your session from the release store fails, CloudFormation puts the store back as Wardensec-Deploy, or, if it cannot, the next run of warden setup finishes putting it back as Wardensec-Deploy inside a deploy window; either way your session stays named until that next run removes it again.",
      "If CloudFormation refuses the applier stack, setup stops with its code and the next step. A rerun checks the exact template and continues.",
      "A stack another release made, or that A02 cannot continue from, stops A02 before anything is written, and show says so too.",
    ],
    willNot: [
      "update a stack this release's A02 did not create",
      "write a deployable object without checking it against the verified release",
      "leave your session in the release store after A02 reports done",
    ],
    actions: BOOTSTRAP_ACTIONS,
  },
  needs: ["A01"],
  because: [
    "the base and the install service are created from the verified release's own bytes, so the release comes first",
  ],
  optional: false,
  verifiedBy: "R0b",
  typicalMs: 8 * MINUTE,
};
