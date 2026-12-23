// The kinds the kernel reads that nothing in this release acts on, each with the one sentence the draft route,
// Pending's Approve, sign-offline and `authority submit` refuse it with.

export const NOT_IN_RELEASE_KINDS = Object.freeze([
  "cluster.enrol",
  "cluster.rekey",
  "cluster.unenrol",
  "witness.bind",
  "witness.change",
  "witness.ack",
  "chain.acknowledge",
  // The test run's early end. The order, its signed statement, the statement's publication and taking a publication
  // back are drafted for the stolen-key test (console/authority/proof-forms.ts); a run ends at its window's end and
  // its own stop, so nothing in this release drafts or signs an early end.
  "proof.end",
] as const);
export type NotInReleaseKind = (typeof NOT_IN_RELEASE_KINDS)[number];

export const NOT_IN_RELEASE_WORDS: Readonly<Record<NotInReleaseKind, string>> = Object.freeze({
  "cluster.enrol": "This release has no in-cluster reader to enroll, so this decision would change nothing.",
  "cluster.rekey": "This release enrolls no cluster, so there is no reader key to replace.",
  "cluster.unenrol": "This release enrolls no cluster, so there is nothing to unenroll.",
  "witness.bind":
    "This release has no separate checker to bind, so a binding would raise a standing alarm that no check ever clears.",
  "witness.change": "This release has no separate checker, so there is no checker code to change.",
  "witness.ack": "Nothing in this release checks an acknowledgement of the daily letter, so it would prove nothing.",
  "chain.acknowledge": "Nothing in this release finds a fork in the run records, so there is nothing to acknowledge.",
  "proof.end":
    "This release does not end a test run early by a signed record: a run stops at the end of its signed window.",
});

export function notInReleaseWords(kind: string): string | null {
  return Object.hasOwn(NOT_IN_RELEASE_WORDS, kind) ? NOT_IN_RELEASE_WORDS[kind as NotInReleaseKind] : null;
}
