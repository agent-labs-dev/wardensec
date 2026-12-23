import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
// Words for the live IAM role readback on Install beside the static release identity catalogue.

import { NOT_READ_LABEL } from "./status.js";
export const OBSERVED_ROLES_WORDS = Object.freeze({
  heading: "Roles observed on this install",
  declared_heading: "Identities declared by this release",
  declared_note:
    "Declared by this release, not a live account inventory. Roles observed on this install are read back separately above.",
  found_by_install_tag: "found by install tag",
  inventory_at: (at: string) => `Read back by the install inventory at ${at}.`,
  inventory_empty: "No IAM role rows were returned in this inventory.",
  unread_stacks: (n: number) =>
    `${n} ${n === 1 ? "stack read did not complete" : "stack reads did not complete"}, so roles in unread stacks are marked Not read rather than absent. Review the incomplete stacks in Pieces.`,
  unread_tags: (n: number, places: string) =>
    `${n} ${n === 1 ? "install tag read did not complete" : "install tag reads did not complete"} (${places}), so tagged roles there may not be listed.`,
  gate_at: (at: string, stacks: string) =>
    `Read back from CloudFormation by the install service at ${at}. Only the stacks the install service reads (${stacks}) appear before the first full scan writes an install inventory.`,
  gate_after_unread_inventory: (at: string, stacks: string) =>
    `The install inventory could not be read. The inventory read failed. Check the latest run and reload Pieces. Showing roles read back from CloudFormation by the install service at ${at} (${stacks}).`,
  gate_at_no_stacks: (at: string) => `Read back from CloudFormation by the install service at ${at}.`,
  gate_after_unread_no_stacks: (at: string) =>
    `The install inventory could not be read. The inventory read failed. Check the latest run and reload Pieces. Showing the install service’s CloudFormation read at ${at}.`,
  gate_after_unread_failed: (at: string) =>
    failureCopy`The install inventory could not be read. The inventory read failed. Check the latest run and reload Pieces. The install service read CloudFormation at ${at}.`,
  gate_incomplete: (stacks: string) => readFailures.roles("incomplete", stacks),
  gate_all_failed: (stacks: string) =>
    failureCopy`Stack role reads failed for ${stacks}, so live roles cannot be shown yet. Check CloudFormation access and reload Pieces.`,
  gate_all_failed_none:
    "The install service’s stack role reads failed, so live roles cannot be shown yet. Check CloudFormation access and reload Pieces.",
  gate_empty: "No IAM role resources were listed in the install service’s stack read.",
  gate_empty_partial: "No IAM role resources were listed in the stacks that were read.",
  stack_labels: Object.freeze({
    hub: "core",
    gate: "install service",
    runtime: "runtime",
  } as const),
  stack_issues: Object.freeze({
    unread: failureCopy`stack unread`,
    absent: "stack not deployed",
    not_settled: "stack not settled",
    list_failed: failureCopy`resource list failed`,
    partial: "partial resource list",
  } as const),
  unread_failed: failureCopy`The install inventory could not be read, so live roles cannot be shown yet. The inventory read failed. Check Runs and reload Pieces.`,
  unread_none:
    "No install inventory or stack observation has been read yet, so live roles cannot be shown yet. Check Runs after the first full scan.",
  states: Object.freeze({
    present: "Observed",
    not_read: NOT_READ_LABEL,
    recorded: "Recorded",
    unexpected: "Unexpected",
    missing: "Declared but not found",
  } as const),
});
